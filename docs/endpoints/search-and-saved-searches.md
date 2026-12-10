# Search, Server-Search Algebra, Embeddings & Saved Searches Reference

This document maps the `crates/engine/src/search/` domain API (`ScopedSearch`, Gmail-syntax parser, 3-valued server-search compilers, `EmbeddingProvider`, and Saved Searches) to Corvus HTTP (`/v1/search`, `/v1/saved-searches`, `/v1/embeddings/reindex`), MCP (`search_mail`), and CLI (`mailctl search`) endpoints.

---

## 1. Engine Wiring & Embedding Provider Configuration

- `CorvusEngine::with_embedding_provider(provider: Arc<dyn EmbeddingProvider>)` / `engine.set_embedding_provider(Option<Arc<dyn EmbeddingProvider>>)`:
  - Live-configures the optional embedding provider without restarting `corvusd`.
  - Built-in implementations:
    - **`OpenAiCompatibleEmbedder::new(OpenAiCompatibleConfig, Arc<EndpointRuntime>)`**: SSRF-validated HTTP client compatible with OpenAI, Ollama, vLLM, Voyage, and LiteLLM `/v1/embeddings` endpoints. Supports batch chunking (`max_batch_size`), bounded exponential-backoff retries on HTTP 429 / 5xx, index-order reconstruction, dimension verification, and L2 unit normalization.
    - **`HashDeterministicEmbedder::new(dimensions)`**: Fast, pure-Rust word + character-trigram feature-hashing embedder for zero-API offline deployments and deterministic testing.
- `ws.search() -> ScopedSearch<'_>`:
  - Returns the workspace-scoped search handle bound to the authenticated `Principal`.

---

## 2. Gmail-Syntax Query DSL (`parse_search_query`)

Bounded recursive-descent parser (`MAX_DEPTH = 64`) producing `ParsedSearchQuery` (`expr: Option<SearchExpr>`, `rich_expr: Option<RichSearchExpr>`, `diagnostics: Vec<ParseDiagnostic>`, `text_terms: Vec<String>`):

| Syntax / Operator | Meaning & Normalization |
| --- | --- |
| `"quarterly report"` | Exact contiguous phrase (supports `\"` and `\\` escapes; unclosed quote emits `search.unclosed_quote` warning and recovers) |
| `a b`, `a AND b`, `a OR b`, `(a OR b)` | Implicit `AND`, explicit uppercase `AND`/`OR`, parenthesized grouping (lowercase `and`/`or`/`not` stay plain terms) |
| `-foo`, `NOT foo`, `-(a OR b)` | Unary negation (bounded by `MAX_DEPTH = 64`) |
| `from:`, `to:`, `cc:`, `bcc:`, `subject:` | Participant & subject substring match (supports quoted values like `subject:"Q4 plan"`) |
| `has:attachment`, `has:star` | Attachment presence / starred keyword (`$flagged`) |
| `is:unread`, `is:read`, `is:starred`, `is:flagged`, `is:important` | Keyword and importance filters |
| `in:`, `folder:`, `label:` | Container name/role/ID or label filter (`in:spam`, `in:trash`, `in:anywhere`) |
| `after:`, `before:`, `older_than:`, `newer_than:` | ISO `YYYY-MM-DD`, `YYYY/MM/DD`, RFC 3339, or relative durations (`12h`, `7d`, `2w`, `2m`, `1y`) normalized to UTC RFC 3339 |
| `larger:`, `smaller:` | Byte sizes (`512`, `10K`, `5M`, `1G`, `1.5M`) normalized to decimal byte strings |
| `filename:` | Attachment filename substring filter |
| `rfc822msgid:`, `msgid:` | Normalized RFC 5322 `Message-ID` match |

---

## 3. Search Execution (`POST /v1/search` -> `ScopedSearch::search`)

### Request Fields (`SearchRequest`)
- `query`: Gmail-syntax query string.
- `mode`: `lexical` | `semantic` | `hybrid` (default) | `remote`.
- `account_ids` / `profile_id`: Optional scope narrowing (always intersected with `principal.scope`; requesting an out-of-scope account returns `404 resource.not_found`).
- `include_spam_trash`: Defaults to `false`. Trash/Junk messages remain excluded unless explicitly `true` **and** permitted by `principal.scope`.
- `limit`: Clamped to `1..=200` (default `50`).
- `rrf_config`: Optional `RrfConfig` override (`K = 60` default).

### Mode Semantics
- **`lexical`**: Runs `SearchAndVectorStore::search_lexical`, enforces strict `ResourceScope::is_message_visible` + exact `eval_rich_locally`, and enriches hits with subjects, UTF-8-safe snippets, and matched highlights.
- **`semantic`**: Embeds query text via `EmbeddingProvider` (returns `422 search.embedding_provider_unavailable` if unconfigured), runs `search_vector`, and enforces container visibility + structured predicates (`from:`, `has:attachment`, `after:`, etc.).
- **`hybrid`**: Runs `SearchAndVectorStore::search_hybrid` (BM25 + Vector RRF). When no `EmbeddingProvider` is configured, gracefully degrades to `lexical` and sets `mode_executed = "lexical"`, `degraded_to_lexical = true`.
- **`remote`**: Compiles query via `compile_remote_ast_plan`:
  - `ServerQueryPlan::Nothing`: Skips upstream `MailDriver::server_search` round-trip.
  - `ServerQueryPlan::All | Some(expr)`: Dispatches to `MailDriver::server_search` for accounts where `capabilities.supports_server_search == true`, resolves remote locators, enforces container visibility, and applies exact local `eval_rich_locally` post-filtering.

### Target Server Compilers (`server_algebra`)
- `compile_imap_search` -> RFC 3501 / RFC 9051 `SEARCH` criteria (`FROM`, `SUBJECT`, `TEXT`, `UNSEEN`, `FLAGGED`, `SINCE`, `BEFORE`, `LARGER`, `SMALLER`, `HEADER Message-ID`, `OR`, `NOT`).
- `compile_jmap_filter` -> RFC 8621 `Email/query` `FilterOperator`/`FilterCondition` JSON.
- `compile_gmail_query` -> Gmail REST `q=` query string.
- `compile_graph_query` -> Microsoft Graph OData `$filter` / KQL `$search` `GraphQueryPlan`.
- `eval_ast_locally(&SearchExpr, &Message, Option<&MessageBody>) -> bool` -> Exact local post-filter verifier.

---

## 4. Indexing (`POST /v1/embeddings/reindex` -> `ScopedSearch::index_message`)

- `ws.search().index_message(account_id, message_id) -> IndexMessageOutcome`:
  - Enforces `MAIL_READ` and strict container visibility.
  - Indexes `subject`, context-engineered `body_text`, and `participants_text` via `SearchAndVectorStore::index_message_lexical`.
  - When an `EmbeddingProvider` is configured, computes the L2-normalized vector and persists it via `SearchAndVectorStore::upsert_message_embedding`.
- `ws.search().remove_message_index(account_id, message_id)` removes both lexical and vector entries.

---

## 5. Saved Searches (`CRUD /v1/saved-searches` -> `ScopedSearch`)

- `create_saved_search(CreateSavedSearchInput) -> SavedSearch`: Validates name/query, requires `MAIL_READ`, pins restricted principals to their visible account scope, persists via `SearchAndVectorStore::upsert_saved_search`, records audit `search.saved.create`, and emits `saved_search.created`.
- `list_saved_searches(Option<ProfileId>) -> Vec<SavedSearch>`: Returns only saved searches whose scoped accounts are strictly visible to the caller.
- `get_saved_search(id) -> SavedSearch`: Returns `404 resource.not_found` for missing or cross-tenant saved searches.
- `run_saved_search(id, RunSavedSearchOptions) -> SearchResponse`: Executes the saved query under the caller's live permissions and container visibility scope.
- `delete_saved_search(id) -> bool`: Enforces visibility and `MAIL_READ`, deletes the saved search, records audit `search.saved.delete`, and emits `saved_search.deleted`.
