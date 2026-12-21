# Architecture

Corvus is a 23-crate Rust 2024 workspace built for headless mail automation and isolated agent-to-agent messaging.

## Workspace Design Principles

- **Memory and panic safety:** Every crate enforces `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"` in non-test code.
- **Maintainable file boundaries:** CI enforces a `<1,000` lines-per-file ceiling across all Rust sources (`./scripts/check_file_lengths.sh --max-lines 999`).
- **Zero-drift API contract:** `openapi/openapi.v1.json` is verified byte-for-byte against the Axum router in CI (`openapi_zero_drift`).
- **Strict dependency seams:** Domain, HTTP, MCP, and CLI crates never import SQL dialects or database drivers directly.

---

## Daemon vs. Library Boundary

`corvusd` is the composition-root daemon wiring the active HTTP/SSE/WS/MCP surfaces, Gmail REST driver, Agent Mail hub, A2A v1.0 gateway, and storage backends. Additional protocol drivers and PIM domains live in workspace library crates ready to embed in custom Rust hosts.

```mermaid
flowchart TB
    CLI["mailctl CLI & Plugins"]

    subgraph Daemon["corvusd (Wired Runtime)"]
        HTTP["api-http (REST · SSE · WS)"]
        MCP["api-mcp (Optional /mcp)"]
        Worker["WorkerLoop"]
        Engine["engine (Two Planes)"]
        Gmail["drivers-cloud-mail (Gmail)"]
        StoreCore["storage-core (11 Traits)"]
        SQLite["storage-sqlite"]
        PG["storage-postgres"]
        CAS["blob-cas & KeyringVault"]

        HTTP --> Engine
        MCP --> Engine
        Worker --> Engine
        Engine --> Gmail
        Engine --> StoreCore
        StoreCore --> SQLite
        StoreCore --> PG
        SQLite --> CAS
        PG --> CAS
    end

    CLI --> HTTP
    CLI -. "opt-in bridge" .-> MCP

    subgraph Libs["Embeddable Library Crates"]
        Drivers["IMAP · SMTP · JMAP · Graph"]
        Domains["Calendar · Contacts · Files · Rules"]
    end

    Drivers -. "driver traits" .-> Engine
    Domains -. "uses engine" .-> Engine
```

---

## Request & Two-Plane Flow

Every authenticated request entering `api-http` or `api-mcp` resolves a `Principal` from its SHA-256 Bearer token digest and constructs a `ScopedWorkspace` inside `engine`:

1. **Human Mail Plane (`L1 ∩ L2 ∩ L3 ∩ L4`):** `ScopedWorkspace` verifies human-plane capability bits (returning a uniform `403 policy.human_plane_denied` for `agent_mail_only` callers before touching storage), enforces account and fail-closed container scopes, and routes outbound sends through `GuardrailGate` to mint a single-use `VerifiedOutbound<T>` witness before invoking a registered mail driver.
2. **Agent Mail Plane (`L1 ∩ L4`):** `ScopedAgentMail` handles opt-in mailboxes, `#channels`, delivery receipts (`ack`/`nack`), `agent_blobs` ownership, and Google A2A v1.0 task projections with zero access to human accounts, vault OAuth credentials, or mail drivers.
3. **Outbox & Real-Time Fan-out:** State mutations commit domain records, append-only audit rows, and monotonic `OutboxEvent` rows together. An outbox bridge (SQLite in-process broadcast or PostgreSQL `LISTEN corvus_events`) fans events into `EventBroadcaster` for SSE and WebSocket subscribers, while `WorkerLoop` dispatches Standard Webhooks v1 deliveries, wakes snoozes/reminders, dispatches due scheduled sends (`process_due_scheduled_sends`, including reply-aware `cancel_if_replied`), runs fenced mail syncs (auto-resetting expired cursors on `DriverError::CursorExpired`), and sweeps expired Agent Mail heartbeats and deliveries.

For full details, see [Permissions & Guardrails](permissions.md), [Agent Mail Guide](agent-mail.md), and [Security Architecture](security.md).

---

## Database-Agnostic Storage Seam

All persistence in `engine`, `api-http`, and `api-mcp` goes through **`storage_core::StorageBundle`**, which groups **11 async, object-safe traits**:

- `AccountAndPrincipalStore` · `MailStore` · `SearchAndVectorStore` · `CalendarStore` · `ContactsStore` · `FilesStore` · `WorkflowAndLeaseStore` · `EventOutboxStore` · `SecretVaultStore` · `BlobCasStore` · `AgentMailboxStore`

**21 of the 23 workspace crates** have **zero `sqlx` dependency**—`sqlx` is used exclusively inside `storage-sqlite` and `storage-postgres`. Only `corvusd` links both storage adapters in production to select the backend at runtime from `DATABASE_URL` (plus test-only `storage-sqlite` dev-dependencies in `api-mcp`, `driver-conformance`, and `migration-snapshots`).

| Adapter | Selection (`DATABASE_URL`) | Backend Highlights |
| :--- | :--- | :--- |
| **`storage-sqlite`** | `sqlite://...` (default) | Embedded single-file DB, WAL mode, FTS5 lexical search, chunked cosine similarity + RRF fusion in `storage-core`, atomic leases, `agent_blobs` |
| **`storage-postgres`** | `postgres://` or `postgresql://` | PostgreSQL 17 / Neon, `pgvector`, `lz4` compression, `SKIP LOCKED` delivery claims, `LISTEN/NOTIFY` outbox bridge, `agent_blobs` |

Both adapters are verified for identical behavior against the shared `storage-conformance` test suite. See [ADR 0001](adr/0001-solid-db-agnostic-storage-seam.md) for the architectural decision record.

---

## Embedding Drivers in a Custom Host

`corvusd` restores persisted `GmailRest` accounts automatically on startup and exposes `/v1/accounts/{acc}/gmail/connect` for runtime enrollment. To wire additional providers (`drivers-mail` IMAP/SMTP/POP3, `drivers-jmap`, Microsoft Graph), build a small Rust host binary that constructs `CorvusEngine`, registers drivers per `AccountId`, and mounts `api_http::build_router(...)`:

```rust,ignore
use std::sync::Arc;
use api_http::{AppState, build_router};
use core_model::{AccountId, PermissionPreset, PolicyLayer};
use engine::{AccountDrivers, CorvusEngine, DriverRegistry};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};

// 1. Open SqliteStorage or PostgresStorage and convert into StorageBundle.
// 2. Register concrete drivers (from drivers-mail, drivers-jmap, drivers-cloud-mail):
let drivers = Arc::new(DriverRegistry::new());
drivers.register_account(
    account_id,
    AccountDrivers {
        mail: Some(Arc::new(my_mail_driver)),
        ..AccountDrivers::default()
    },
);

// 3. Construct CorvusEngine and mount the HTTP router (plus api-mcp if desired):
let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default())?);
let engine = CorvusEngine::with_instance_policy(
    storage_bundle,
    drivers,
    runtime,
    PolicyLayer::from_preset(PermissionPreset::Standard),
);
let router = build_router(AppState::new(engine.clone()));
```

---

## Workspace Crate Map (23 Crates)

### Runtime Binaries

| Crate | Role | Wired in `corvusd` |
| :--- | :--- | :--- |
| [`corvusd`](../crates/corvusd) | Composition-root daemon wiring SQLite/PostgreSQL, CAS, vault, HTTP API, optional MCP server, and background `WorkerLoop` | Binary |
| [`mailctl`](../crates/mailctl) | Operator and zero-MCP agent CLI (`--jq`, `--spotlight`, JSON/table/YAML output, `agent` CLI + SSE `watch`, lifecycle hooks, plugin installer, `mcp` stdio bridge, `agent-reconcile`, completions) | Binary |

### Core, Storage, Network & APIs

| Crate | Role | Wired in `corvusd` |
| :--- | :--- | :--- |
| [`core-model`](../crates/core-model) | Typed UUIDv7 IDs, domain models, 31-bit permission sets, guardrails, RFC 9457 error specs, shared `NonceSpotlighter` | Yes |
| [`storage-core`](../crates/storage-core) | 11 async persistence traits (`StorageBundle`) and Reciprocal Rank Fusion (RRF) helpers | Yes |
| [`storage-sqlite`](../crates/storage-sqlite) | SQLite adapter (`sqlx`, WAL, FTS5, chunked cosine RRF, atomic leases, `agent_blobs`) | Yes (`sqlite://`) |
| [`storage-postgres`](../crates/storage-postgres) | PostgreSQL 17 / Neon adapter (`sqlx`, `pgvector`, `lz4`, `SKIP LOCKED`, `LISTEN/NOTIFY`, `agent_blobs`) | Yes (`postgres://`) |
| [`storage-conformance`](../crates/storage-conformance) | Shared cross-backend storage conformance test suite | Test suite |
| [`blob-cas`](../crates/blob-cas) | Streaming SHA-256 POSIX and S3-compatible CAS + HKDF AES-256-GCM `KeyringVault` | Yes |
| [`runtime-net`](../crates/runtime-net) | 4-stage SSRF `EndpointRuntime`, HTTP/SOCKS5 proxies, TLS pinning, OAuth broker, autoconfig, circuit breakers | Yes |
| [`mime-context`](../crates/mime-context) | MIME parser, HTML DOM slicer, OpenPGP/MIME crypto, S/MIME inspection, OTP scanner, signals, RFC 5322 composer | Yes |
| [`engine`](../crates/engine) | `ScopedWorkspace`, `VerifiedOutbound`, `GuardrailGate`, Agent Mail service, driver traits, threading, workflows, hybrid search | Yes |
| [`api-http`](../crates/api-http) | Axum OpenAPI 3.1 REST, Agent Mail + SSE, inbound/outbound Google A2A v1.0 HTTP+JSON/SSE, `/llms.txt`, Scalar `/docs`, WebSockets, Standard Webhooks v1 | Yes |
| [`api-mcp`](../crates/api-mcp) | Optional `rmcp` Streamable HTTP (`/mcp`) and stdio MCP server with RBAC tool filtering, live revocation, and spotlighting | Yes |

### Mail Drivers

| Crate | Role | Wired in `corvusd` |
| :--- | :--- | :--- |
| [`drivers-cloud-mail`](../crates/drivers-cloud-mail) | Gmail REST v1 (+ host-pinned Google OAuth 2.0) and Microsoft Graph Mail drivers | Gmail wired; Graph library only |
| [`drivers-mail`](../crates/drivers-mail) | IMAP4rev2/rev1, SMTP, HTTP MTA relays, POP3, local archive, and clean-room provider autodiscovery (`discover`) | Provider discovery wired; mail drivers library only |
| [`drivers-jmap`](../crates/drivers-jmap) | JMAP RFC 8620 / 8621 driver | Library only |
| [`driver-conformance`](../crates/driver-conformance) | Protocol-neutral `MailDriver` conformance test suite verifying Gmail, Microsoft Graph, JMAP, and IMAP/SMTP drivers | Test suite |

### Domain & Integration Library Crates

| Crate | Role | Wired in `corvusd` |
| :--- | :--- | :--- |
| [`rules-engine`](../crates/rules-engine) | Two-phase rules, ManageSieve/JMAP/Gmail/Graph offload, local Sieve subset evaluator, auto-reply, cloud links | Library only |
| [`calendar-engine`](../crates/calendar-engine) | iCalendar/JSCalendar codecs, `RRULE` expansion, CalDAV/Google/Graph/JMAP drivers, iMIP | Library only |
| [`contacts-engine`](../crates/contacts-engine) | vCard 2.1–4.0 diff patcher, CardDAV/Google/Graph/JMAP drivers, ETag merge | Library only |
| [`files-engine`](../crates/files-engine) | WebDAV, JMAP `FileNode`, `uncertain` WAL reconciler, attachment virtual drive | Library only |
| [`ai-translate`](../crates/ai-translate) | DOM-safe email translation, streaming OpenAI-compatible client, verification checks, routing | Library only |
| [`migration-snapshots`](../crates/migration-snapshots) | Foreign mail/account importers (`mboxrd`, Maildir, Thunderbird, K-9, `.emlx`) and JSONL+CAS snapshots | Library only |
