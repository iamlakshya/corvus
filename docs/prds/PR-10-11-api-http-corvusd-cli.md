# PRD — PR-10 & PR-11: `api-http` (OpenAPI 3.1 / Scalar / SSE / WebSocket / Standard Webhooks v1), `corvusd` Composition Root & `mailctl` CLI

**Status:** Implemented (`crates/api-http`, `crates/corvusd`, `crates/mailctl`, `openapi/openapi.v1.json`)  
**Crate License:** `MIT OR Apache-2.0` (strictly permissive dependency graph; `cargo deny check` green)  
**Safety & SOLID Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), all `.rs` files `< 1,000` lines, and **zero** `sqlx`/`storage-sqlite`/`storage-postgres` dependencies in `api-http` or `mailctl`.

---

## 1. Objective & Scope

PR-10 and PR-11 deliver the headless transport layer, composition-root daemon, committed OpenAPI 3.1 contract, and operator CLI on top of the provider-agnostic, database-agnostic `CorvusEngine` (`crates/engine`):

| Deliverable | Crate / Path | Key Responsibilities |
| --- | --- | --- |
| **REST + OpenAPI 3.1 + Scalar + Streams + Webhooks** | `crates/api-http` | Axum 0.8 router, `utoipa 5` + `utoipa-scalar` (`/docs` + `/openapi.json`), RFC 9457 `ProblemDetails` (`application/problem+json` + `x-request-id` & `instance` enrichment), Bearer token SHA-256 `AuthContext` -> `ScopedWorkspace`, live L1 `PUT /v1/policy` (default `PermissionPreset::Standard`), full v1 CRUD/triage/send/approval/audit/webhook routes, SSE (`Last-Event-ID`), WebSocket bidirectional stream, and Standard Webhooks v1 HMAC dual-secret dispatcher. |
| **Committed Zero-Drift Contract** | `openapi/openapi.v1.json` | Machine-generated directly from `api_http::openapi_spec()`; enforced byte-for-byte in CI via `crates/api-http/tests/openapi_zero_drift.rs`. |
| **Composition Root Daemon** | `crates/corvusd` | **Only** crate wiring concrete DB adapters (`SqliteStorage` vs `PostgresStorage` selected strictly from `DATABASE_URL`), CAS backends (`LocalPosixCas` vs `ObjectStoreCas` S3), `KeyringVault`, `CORVUS_ROLE=all\|server\|worker\|mcp`, first-run bootstrap admin token, background worker loop (`SyncSupervisor`, `wake_due_snoozes`, `check_due_reminders`, `WebhookDispatcher`), and graceful `SIGINT`/`SIGTERM` shutdown. |
| **Operator & Automation CLI** | `crates/mailctl` | `clap 4.5` + `clap_complete` shell completions, JSON/table/YAML output formatting, pure-Rust `--jq <expr>` filter engine, 3-path PKCE OAuth helper (`loopback`, `manual`, `headless`), `ps`-safe `--token-file` / `0600` credential storage, deterministic exit codes (`0..5`), and `events watch` SSE tailing. |

---

## 2. HTTP, SSE, WebSocket & Standard Webhooks v1 Fanout Architecture

Every mutating HTTP request runs through `AuthContext` -> `ScopedWorkspace` -> `CorvusEngine` and commits monotonic events into `EventOutboxStore` (`events.seq`). Both backend-native wakeups (SQLite in-process broadcast / PostgreSQL `LISTEN corvus_events`) and handler flush hooks fan events out to live SSE/WebSocket subscribers and durable Standard Webhooks v1 deliveries:

```mermaid
flowchart LR
    Client["HTTP / mailctl / Browser Client"] -->|Bearer cvk_...| MW["tower-http\nRequestId · Trace · CORS · BodyLimit · RFC9457 Enrich"]
    MW --> Auth["AuthContext\nSHA-256 -> Principal -> ScopedWorkspace"]
    Auth --> Routes["/v1/* REST Handlers\n(L1∩L2∩L3∩L4 Policy + GuardrailGate)"]
    Routes --> Engine["CorvusEngine\n(storage-core traits ONLY)"]
    Engine --> Outbox[("EventOutboxStore\nMonotonic seq")]

    Outbox -->|"SQLite broadcast / PG LISTEN"| Hub["EventBroadcaster\n(High-Water Seq Dedup)"]
    Outbox -->|"Last-Event-ID / after_seq Replay"| SSE["GET /v1/events/stream\n(ResourceScope Filtered + KeepAlive)"]
    Outbox -->|"after_seq Replay"| WS["GET /v1/ws\n(Subscribe/Unsubscribe + Heartbeat)"]
    Hub --> SSE
    Hub --> WS

    Outbox --> Worker["corvusd WorkerLoop\n(enqueue_matching_deliveries)"]
    Worker --> Deliveries[("webhook_deliveries\nFenced Claim + Backoff + DLQ")]
    Deliveries --> Signer["WebhookDispatcher\nStandard Webhooks v1 HMAC-SHA256\nDual-Secret Rotation (v1,primary v1,prev)"]
    Signer -->|"EndpointRuntime SSRF-Safe HTTP POST"| Dest["External Webhook Receiver"]
```

---

## 3. `corvusd` Composition Root & Runtime DB Selection

`crates/api-http`, `crates/engine`, and `crates/mailctl` have **zero** SQL or database driver imports. Switching between zero-ops local SQLite and horizontally scalable PostgreSQL 17 / Neon requires changing only `DATABASE_URL`:

```mermaid
flowchart TD
    Env["Environment Config\nDATABASE_URL · CORVUS_ROLE · CORVUS_CAS_BACKEND · CORVUS_VAULT_KEY_*"] --> Selector{"DATABASE_URL\nScheme?"}
    Selector -->|"postgres:// or postgresql://"| PG["PostgresStorage\n(PgPool · pgvector · SKIP LOCKED · LISTEN corvus_events)"]
    Selector -->|"sqlite:// or local path (default)"| SQLite["SqliteStorage\n(WAL · FTS5 · Atomic Leases · In-Process Broadcast)"]

    Env --> CasSel{"CORVUS_CAS_BACKEND?"}
    CasSel -->|"local (default)"| LocalCas["LocalPosixCas\n(./data/blobs/ab/cd/sha256)"]
    CasSel -->|"s3"| S3Cas["ObjectStoreCas\n(AWS S3 / R2 / Garage / MinIO)"]

    Env --> Vault["KeyringVault\n(HKDF-SHA256 + AES-256-GCM AAD)"]

    PG --> Bundle["StorageBundle (10 Segregated Traits)"]
    SQLite --> Bundle
    LocalCas --> Bundle
    S3Cas --> Bundle
    Vault --> Bundle

    Bundle --> Bootstrap["ensure_bootstrap_admin\n(Creates Full Human Admin if 0 Principals)"]
    Bootstrap --> Engine["CorvusEngine\n(Initial L1 = PermissionPreset::Standard)"]

    Engine --> Role{"CORVUS_ROLE"}
    Role -->|"all"| Both["Axum HTTP/SSE/WS Server + WorkerLoop"]
    Role -->|"server"| HttpOnly["Stateless Axum HTTP/SSE/WS Server"]
    Role -->|"worker"| WorkerOnly["WorkerLoop (Sync · Snooze · Reminders · Webhooks)"]
    Role -->|"mcp"| McpMode["MCP Role Standby Slot"]
```

---

## 4. Security & Operational Invariants

1. **Zero Hardcoded Read-Only Lock:** `CorvusConfig` and `CorvusEngine` default to `PermissionPreset::Standard`. Operators can live-reconfigure L1 via `PUT /v1/policy` (`full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`, `custom`) without restarting `corvusd`.
2. **RFC 9457 Everywhere:** Every 4xx/5xx response returns `Content-Type: application/problem+json` containing `type`, `title`, `status`, `detail`, `instance`, `error_code`, `request_id`, `retryable`, `retry_after_secs`, `violated_layer`, `required_capability`, and `remediation`.
3. **Zero-Downtime Webhook Secret Rotation & Replay Protection:** `POST /v1/webhooks/{id}/rotate-secret` retains `previous_secret_ref` alongside the newly sealed `secret_ref`, and `WebhookDispatcher` signs deliveries with BOTH secrets space-delimited (`webhook-signature: v1,<primary> v1,<previous>`) verified in constant time via `subtle::ConstantTimeEq` with a default 5-minute (`300s`) replay-tolerance window.
4. **SSRF-Safe Webhook Registration & Delivery:** `POST /v1/webhooks` and `PATCH /v1/webhooks/{id}` validate URLs against `EndpointRuntime::policy()` (`https://` required unless explicitly allowlisted, blocking loopback/link-local/IMDS/private CIDRs/embedded credentials), and production `WebhookDispatcher::new` transmits exclusively through `EndpointRuntime::http_client()` (`IpPolicy::strict()`, DNS-rebinding defense, no redirects, no ambient proxies).
5. **Strict Account & Container Scope Isolation on Streams:** Both `/v1/events/stream` and `/v1/ws` enforce `EVENTS_READ`, reject invalid `Last-Event-ID` headers (`400`), enforce bounded backpressure and WebSocket frame caps (`64 KiB`), and filter every replayed and live `OutboxEvent` through the caller's full `ResourceScope` (both account and container visibility).
