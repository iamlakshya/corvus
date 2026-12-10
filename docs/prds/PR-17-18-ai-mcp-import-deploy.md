# PRD: PR-17 & PR-18 — Privacy-First Translation, Streaming AI Assistant, `rmcp` MCP Server, Foreign Mail Imports, DB+CAS Snapshots & Production Deploy

## 1. Overview & Architecture Goals

PR-17 and PR-18 deliver Corvus's intelligence, agentic interoperability, migration, and production operations surface while strictly upholding Corvus's SOLID boundaries:

- **`crates/ai-translate`** *(zero SQL/DB deps)*: DOM-safe HTML/Markdown translation across DeepL, LibreTranslate, and OpenAI-compatible LLMs with explicit privacy opt-in, PII redaction hooks, and 15-day content-hashed caching; streaming SSE OpenAI-compatible AI assistant with CSPRNG prompt spotlighting, hallucination URL/email/phone diffing, and 4-tier inbox routing.
- **`crates/api-mcp`** *(zero SQL/DB deps, built on `rmcp` 3.13)*: Dual **stdio** and **Axum Streamable HTTP (`/mcp`)** MCP server enforcing dynamic `EffectivePermissions` tool filtering, per-response CSPRNG prompt-injection spotlighting, and `GuardrailGate`/`VerifiedOutbound` outbound send & approval queue workflows.
- **`crates/migration-snapshots`** *(DB-agnostic over `storage-core::StorageBundle`)*: Streaming RFC 4155 `mboxrd`, Maildir (`:2,DFPRST`), Thunderbird, K-9 Mail `.k9s`, Apple Mail `.emlx`, `.eml`, and zip-slip/zip-bomb-guarded `.zip` importers, plus portable SHA-256 manifest-verified DB+CAS snapshot export, verification, and restore.
- **Production Deploy & Release (`deploy/*`, `.github/workflows/release.yml`, `docs/operations.md`)**: Multi-stage non-root Docker image (Distroless + hardened runtime), Docker Compose profiles (zero-daemon SQLite + PostgreSQL 17 `pgvector`), `.env.example`, and multi-platform tagged GitHub Release workflow with CycloneDX SBOM & SHA-256 checksums.

---

## 2. MCP Dynamic Permission Filtering & CSPRNG Spotlighting

```mermaid
flowchart TD
    Caller["MCP Client (stdio or Streamable HTTP /mcp)"] --> Auth["Bearer Auth Middleware / Static Principal"]
    Auth --> Scope["CorvusEngine::scope(&principal) -> ScopedWorkspace"]
    Scope --> Resolve["CallerEffectiveSummary::resolve()<br/>(L1 Instance ∩ L2 Account ∩ L3 Grant ∩ L4 Principal + SendMode)"]

    Resolve --> ListTools["tools/list<br/>Dynamically hides unauthorized tools<br/>(e.g. ReadOnly omits triage/draft/send;<br/>SendMode::Disabled omits mail_send)"]
    Resolve --> CallTool["tools/call<br/>Re-verifies tool permission (defense in depth)"]

    CallTool --> ReadPath{"Read Tool<br/>(list_threads / read_thread_context / search / approvals_list)"}
    CallTool --> SendPath{"mail_send Tool"}

    ReadPath --> Spot["ResponseSpotlighter::new()<br/>Fresh 128-bit CSPRNG hex nonce"]
    Spot --> Neutralize["Neutralize spoofed <<<UNTRUSTED_EMAIL_DATA_<br/>and <<<END_UNTRUSTED_EMAIL_DATA_ markers"]
    Neutralize --> Wrap["Wrap subject/body/snippet/filename in<br/><<<UNTRUSTED_EMAIL_DATA_<nonce>>>> ... <<<END_UNTRUSTED_EMAIL_DATA_<nonce>>>>"]
    Wrap --> Output["JSON + SpotlightingMetadata boundary notice"]

    SendPath --> Gate["ScopedMail::send_message -> GuardrailGate"]
    Gate -->|SendMode::ApprovalQueue| Queue["Persist CAS Payload + ApprovalRequest (apr_...)"]
    Gate -->|SendMode::Autonomous| Witness["Mint VerifiedOutbound<RawMimePayload> -> MailDriver"]
    Queue --> HumanReview["Human/Admin calls approvals_decide(approve)<br/>-> Mint VerifiedOutbound -> MailDriver"]
```

---

## 3. Streaming AI Assistant & Hallucination Link/Phone Diffing

```mermaid
sequenceDiagram
    participant Caller as Caller / Thread Context
    participant AI as AiAssistant (ai-translate)
    participant Net as EndpointRuntime (SSRF-Safe HTTP)
    participant LLM as OpenAI-Compatible /v1/chat/completions
    participant Diff as Hallucination Diff Engine

    Caller->>AI: summarize_thread / draft_reply (subject + turns)
    AI->>AI: Generate 128-bit CSPRNG nonce & wrap untrusted email text
    AI->>Net: POST /v1/chat/completions (stream: true, redacted API key)
    Net->>LLM: SSRF-verified TLS request
    loop Incremental SSE chunks (bounded by MAX_AI_RESPONSE_BYTES)
        LLM-->>Net: data: {"choices":[{"delta":{"content":"..."}}]}
        Net-->>AI: Stream chunk
    end
    LLM-->>Net: data: [DONE]
    AI->>Diff: check_hallucinations(source_corpus, generated_text)
    Diff->>Diff: Extract & canonicalize URLs, emails, and E.164 phone numbers
    Diff-->>AI: HallucinationReport { verified, fabricated_urls, fabricated_phones, fabricated_emails }
    alt strip_fabricated_entities == true && !verified
        AI->>AI: Replace fabricated entities with [REDACTED_UNVERIFIED_*]
    end
    AI-->>Caller: SummaryResult / DraftReplyResult + HallucinationReport
```

---

## 4. Foreign Mail Import & Portable DB+CAS Snapshot Pipelines

```mermaid
flowchart LR
    subgraph Imports["Foreign Mail & Account Importers (crates/migration-snapshots)"]
        Mbox["mboxrd (RFC 4155<br/>>From unescaping)"]
        Maildir["Maildir (cur/ + new/<br/>:2,DFPRST flags)"]
        Clients["Thunderbird (skip .msf)<br/>Apple .emlx (byte count + plist)<br/>K-9 .k9s XML / Raw .eml"]
        Zip[".zip Archive<br/>(Zip-Slip + Zip-Bomb Guards)"]
    end

    Mbox --> Ingest["ingest_raw_message()<br/>SHA-256 Locator Idempotency"]
    Maildir --> Ingest
    Clients --> Ingest
    Zip --> Ingest

    Ingest --> Mime["mime_context::inbound + dom_slicer"]
    Mime --> CAS["BlobCasStore (raw MIME + attachments)"]
    Mime --> Thread["ThreadResolver::resolve_and_link"]
    Thread --> Store["MailStore (Message + MessageBody + Thread + Locator)"]

    subgraph Snapshots["Portable DB + CAS Snapshots"]
        Export["export_snapshot()<br/>Logical JSONL + CAS blobs + manifest.json (SHA-256)"]
        Verify["verify_snapshot()<br/>Path-traversal guard + full SHA-256 verification"]
        Restore["restore_snapshot()<br/>Fail-closed verify -> CAS put -> FK-ordered JSONL replay"]
    end

    Store --> Export
    CAS --> Export
    Export --> Verify
    Verify --> Restore
```

---

## 5. SOLID Boundaries & Verification Gates

- **Zero DB-Driver Leakage:** `crates/ai-translate`, `crates/api-mcp`, and `crates/migration-snapshots` (`src/`) import zero `sqlx`, `storage-sqlite`, or `storage-postgres` crates.
- **Safety Invariants:** `#![forbid(unsafe_code)]`, zero `.unwrap()` / `.expect()` in `src/`, every `.rs` file `< 1,000` LOC, permissive SPDX licenses only (`cargo deny check`).
- **Verification Matrix:**
  - DeepL / LibreTranslate / OpenAI DOM-safe HTML+Markdown translation, XSS escaping, PII redaction, local-only opt-in gate, and 15-day TTL cache hit/expiry tests.
  - Streaming SSE AI assistant, API-key Debug redaction, CSPRNG spotlighting, fabricated URL/phone/email detection & stripping, and 4-tier routing (deterministic + LLM fallback) tests.
  - MCP stdio + Streamable HTTP `/mcp` dynamic tool filtering (`ReadOnly` vs `Standard` vs `SendMode::Disabled` vs `ApprovalQueue`), delimiter spoofing neutralization, and `ApprovalQueue` -> `VerifiedOutbound` dispatch tests.
  - `mboxrd`, Maildir, Thunderbird, K-9 `.k9s`, Apple `.emlx`, `.eml`, zip-slip/zip-bomb `.zip`, and full DB+CAS snapshot export -> tamper rejection -> restore roundtrip tests.
