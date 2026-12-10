# PRD — PR-12: Hybrid Search Engine (Gmail-Syntax AST, 3-Valued Monotonic Server Algebra, Embeddings, RRF Orchestrator & Saved Searches)

**Status:** Implemented (`crates/engine/src/search/`)  
**Crate License:** `MIT OR Apache-2.0` (strictly permissive dependency tree; zero SQL/DB-driver imports; zero `match provider` logic)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), all `src/` `.rs` files `< 750` lines (all `.rs` files `< 1,000` lines)

---

## 1. Objective & Scope

PR-12 delivers Corvus's provider-agnostic, database-agnostic Hybrid Search Engine inside `crates/engine/src/search/`, accessible from `ScopedWorkspace::search(&self) -> ScopedSearch<'_>` and backed by an optional live-reconfigurable `Arc<dyn EmbeddingProvider>` on `CorvusEngine`.

### Deliverables

| Module | Responsibilities |
| --- | --- |
| `search/ast.rs` & `search/parser.rs` | Bounded recursive-descent Gmail-syntax parser (`MAX_DEPTH = 64`, `MAX_QUERY_LEN = 8_192`, `MAX_QUERY_TOKENS = 256`), supporting quoted phrases, escaped quotes, implicit `AND`, explicit `OR`, grouping `(a OR b)`, `-foo`/`NOT foo`, and all field operators (`from:`, `to:`, `cc:`, `bcc:`, `subject:`, `has:attachment`, `has:star`/`is:starred`/`is:flagged`, `is:unread`, `is:read`, `is:important`, `in:`/`label:`/`folder:`, `after:`/`before:`/`older_than:`/`newer_than:`, `larger:`/`smaller:`, `filename:`, `rfc822msgid:`/`msgid:`, `category:`, `account:`, `profile:`). Emits deterministic `ParseDiagnostic`s on malformed input and projects soundly to `core_model::SearchQueryAst`. |
| `search/server_algebra.rs`, `search/server_compilers.rs` & `search/local_eval.rs` | 3-valued sound over-approximating algebra (`ServerQueryPlan::{All, Nothing, Some(F)}`) with exactness tracking (`CompiledServerPlan<F>`), NNF negation pushdown, and contradiction detection. Compiles to IMAP `SEARCH`, JMAP `FilterOperator`/`FilterCondition` JSON, Gmail `q=`, Microsoft Graph `$filter`/`$search`, and remote `SearchExpr`, paired with exact local post-filter `eval_ast_locally(&SearchExpr, &Message, Option<&MessageBody>) -> bool`. |
| `search/embeddings.rs` | `EmbeddingProvider` trait (`model_id`, `dimensions`, `embed_batch`), L2 normalization, SSRF-hardened `OpenAiCompatibleEmbedder` (OpenAI, Ollama, vLLM, Voyage, LiteLLM `/v1/embeddings` via `EndpointRuntime` with bounded batch/response/retry limits, secret redaction, and 429/5xx retries), and zero-API `HashDeterministicEmbedder`. |
| `search/mod.rs`, `search/orchestrator.rs` & `search/enrich.rs` | `ScopedSearch<'a>`: `SearchMode::{Lexical, Semantic, Hybrid, Remote}` orchestrator enforcing `PermissionSet::MAIL_READ`, strict `ResourceScope` account & container intersection, `include_spam_trash = false` default, graceful `Hybrid -> Lexical` fallback (`degraded_to_lexical: true`), snippet & highlight enrichment, and scoped `index_message` / `remove_message_index`. |
| `search/saved.rs` | Saved Search CRUD (`create_saved_search`, `list_saved_searches`, `get_saved_search`, `delete_saved_search`, `run_saved_search`) with strict tenant/principal scope pinning, isolation (`NotFound` on out-of-scope access), audit logging, and outbox event emission. |

---

## 2. Hybrid BM25 + Vector RRF Search Pipeline

```mermaid
flowchart TD
    Req["SearchRequest (query, mode, account_ids, profile_id, include_spam_trash, limit)"]
    Auth["ScopedSearch::search\n1. ensure_active_principal\n2. resolve_target_accounts (ResourceScope ∩ MAIL_READ)"]
    Parse["parser::parse_search_query\nRecursive-descent (MAX_DEPTH=64)\n-> RichSearchExpr + SearchQueryAst + ParseDiagnostics"]

    Req --> Auth --> Parse --> Mode{"SearchMode"}

    Mode -- "Lexical" --> Lex["SearchAndVectorStore::search_lexical\n(FTS5 BM25 / Postgres tsvector+trgm)"]
    Mode -- "Semantic" --> SemCheck{"EmbeddingProvider\nconfigured?"}
    SemCheck -- "No" --> ErrNoEmb["422 search.embedding_provider_unavailable"]
    SemCheck -- "Yes" --> EmbSem["provider.embed_batch(semantic_text)"] --> VecOnly["SearchAndVectorStore::search_vector\n(Cosine / pgvector HNSW)"]

    Mode -- "Hybrid" --> HybCheck{"EmbeddingProvider\nconfigured?"}
    HybCheck -- "No" --> Degrade["Graceful Degradation\nmode_executed = Lexical\ndegraded_to_lexical = true"] --> Lex
    HybCheck -- "Yes" --> EmbHyb["provider.embed_batch(semantic_text)"] --> RRF["SearchAndVectorStore::search_hybrid\nReciprocal Rank Fusion (K = 60)\nBM25 Rank + Vector Rank + Affinity/Recency"]

    Mode -- "Remote" --> Algebra["3-Valued compile_remote_ast_plan\nNNF + Monotonic Over-Approximation"]
    Algebra -- "Nothing" --> ShortCircuit["Empty Result\n(Skip upstream round-trip)"]
    Algebra -- "All | Some(F)" --> Driver["MailDriver::server_search\n(when supports_server_search == true)"]

    Lex & VecOnly & RRF & Driver --> PostFilter["Strict Local Verification & Enrichment\n1. ResourceScope::is_message_visible (ignores virtual containers)\n2. Exclude Trash/Junk unless include_spam_trash && permitted\n3. eval_rich_locally / eval_rich_structured_only\n4. UTF-8-safe snippet window + highlights"]
    PostFilter --> Resp["SearchResponse\n(hits, parsed_ast, mode_executed, degraded_to_lexical, diagnostics)"]
```

---

## 3. 3-Valued Monotonic Server-Search Over-Approximation Algebra

To prevent **false negatives** when upstream protocols lack native predicates (for example, IMAP lacks `has:attachment`, `category:`, and sub-day timestamps; Graph forbids combining `$filter` and `$search` under `OR`), Corvus compiles queries through Negation Normal Form (NNF) into `CompiledServerPlan<F>` tracking `(plan: ServerQueryPlan<F>, exact: bool)`:

| Operation | Algebraic Rule | Exactness / Soundness Guarantee |
| --- | --- | --- |
| `AND(Nothing, X)` | `Nothing` | Provable contradiction (`is:unread AND is:read`) skips remote I/O |
| `AND(All, X)` | `X` | Retains remote pushdown on supported sibling; marks `exact = false` if `All` was `Unknown` |
| `OR(All, X)` | `All` | Superset union guarantees zero dropped candidates |
| `OR(Nothing, X)` | `X` | Identity element |
| `NOT(All, exact=true)` | `Nothing` | Exact tautology negation |
| `NOT(Nothing, exact=true)` | `All` | Exact contradiction negation |
| `NOT(All, exact=false)` | **`All` (`Unknown`)** | **Monotonic widening:** negating an unsupported predicate NEVER collapses to `Nothing` |
| `NOT(Some(f), exact=false)` | **`All` (`Unknown`)** | Negating an over-approximated filter (e.g. day-granularity IMAP `SINCE`) widens to `All` |

```mermaid
flowchart LR
    AST["SearchExpr / RichSearchExpr"] --> NNF["De Morgan NNF Pushdown\nNOT(A ∧ B) -> ¬A ∨ ¬B\nNOT(A ∨ B) -> ¬A ∧ ¬B"]
    NNF --> Contra{"Contradiction?\n(P ∧ ¬P, unread ∧ read)"}
    Contra -- "Yes" --> Nothing["ServerQueryPlan::Nothing\n(Skip remote search)"]
    Contra -- "No" --> Leaf["Compile Literal per Target\n(IMAP / JMAP / Gmail / Graph)"]
    Leaf --> Supported{"Exact backend\npredicate?"}
    Supported -- "Yes" --> Exact["Some(F), exact=true"]
    Supported -- "Superset only\n(e.g. IMAP SINCE)" --> Approx["Some(F), exact=false\n(NOT widens -> All)"]
    Supported -- "Unsupported\n(e.g. category:)" --> Unk["All (Unknown), exact=false\n(NOT stays -> All)"]
    Exact & Approx & Unk --> Combine["3-Valued AND / OR Combinators"]
    Combine --> Superset["Remote Candidate Superset\n(Guaranteed 0 False Negatives)"]
    Superset --> LocalEval["Exact Local Post-Filter\neval_ast_locally / eval_rich_locally"]
    LocalEval --> ExactSet["100% Exact Scoped Results"]
```

---

## 4. Security & SOLID Invariants

1. **Zero SQL / DB-Driver Imports:** `crates/engine/src/search/` depends exclusively on `storage_core::SearchAndVectorStore` and `storage_core::MailStore`.
2. **Zero `match provider` Logic:** Remote search dispatch inspects only `MailDriverCapabilities::supports_server_search` and delegates through `MailDriver::server_search`.
3. **SSRF-Hardened Embeddings:** `OpenAiCompatibleEmbedder::new` routes every `/v1/embeddings` HTTP call through `EndpointRuntime::http_client()` (`SsrfSafeHttpClient`), blocking raw loopback/IMDS literals, private CIDRs (unless operator-allowlisted), redirects, and DNS rebinding.
4. **Zero Container-Scope or Spam/Trash Leakage:** Every hit across `Lexical`, `Semantic`, `Hybrid`, and `Remote` passes `ResourceScope::is_message_visible` (ignoring virtual containers such as `[Gmail]/All Mail`) and excludes Trash/Junk unless `include_spam_trash == true` AND the container is permitted.
5. **Bounded Parser Depth (`MAX_DEPTH = 64`):** Deeply nested parentheses or negation chains terminate safely with `search.max_depth_exceeded` rather than risking stack overflow.
