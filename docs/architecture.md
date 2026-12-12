# Architecture

Corvus is organized as a 22-crate Rust 2024 workspace (`#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, and `expect_used = "deny"` across every crate).

## Current wiring vs. library crates

```mermaid
flowchart TB
    CLI["mailctl CLI & Zero-MCP Plugins (SKILL.md + Lifecycle Hooks)"]

    subgraph Daemon["corvusd binary (wired today)"]
        HTTP["api-http (Axum REST, Agent Mail, A2A v1.0 HTTP+JSON/SSE, /llms.txt, Scalar, SSE, WS, Webhooks)"] --> Engine["engine (ScopedWorkspace, GuardrailGate, workflows, Agent Mail)"]
        MCP["api-mcp (optional rmcp Streamable HTTP /mcp & stdio)"] --> Engine
        Worker["WorkerLoop"] --> Engine
        Engine --> Gmail["drivers-cloud-mail (Gmail REST v1 + Google OAuth 2.0)"]
        Engine --> StoreCore["storage-core (11 async traits)"]
        StoreCore --> SQLite["storage-sqlite"]
        StoreCore --> PG["storage-postgres"]
        SQLite & PG --> CAS["blob-cas + KeyringVault + agent_blobs"]
    end

    CLI --> HTTP
    CLI -. "optional legacy `mailctl mcp` bridge" .-> MCP

    subgraph Libs["Workspace library crates (embeddable, not yet wired into corvusd)"]
        Drivers["drivers-mail · drivers-jmap · Microsoft Graph"]
        Domains["calendar · contacts · files · rules · ai-translate · migration-snapshots"]
    end

    Drivers -. implements traits in .-> Engine
    Domains -. uses .-> Engine
```

## Zero-MCP agent integration and plane separation

Coding-agent integrations (Antigravity, Claude Code, Codex CLI) talk directly to `api-http` rather than loading an eager MCP server by default:

- **Progressive-disclosure skills and deterministic CLI:** Checked-in bundles under [`plugins/`](../plugins/) ship `SKILL.md` (~49 tokens/turn idle frontmatter) plus native lifecycle hooks invoking `mailctl agent-hook` (`SessionStart`, `UserPromptSubmit` / `PreInvocation`, `Stop`, `SessionEnd`). Active sessions invoke `mailctl agent` (with `--output json|table|yaml`, built-in `--jq`, CSPRNG `--spotlight`, and exit codes `0..6`) or hit `/v1/agent-mail/*` and `/a2a/agents/{handle}/*` directly in Code Mode via `GET /llms.txt` and `GET /v1/agent-mail/openapi.json`.
- **Optional MCP surface:** `api-mcp` remains co-hosted at `/mcp` (and selectable standalone via `CORVUS_ROLE=mcp`) for non-shell / enterprise MCP clients or opt-in `--with-legacy-mcp` plugin installs backed by the authenticated `mailctl mcp` stdio bridge.
- **Shared security primitives:** Prompt-injection spotlighting (`core_model::spotlighting::NonceSpotlighter`) lives once in `core-model` and is reused across `mailctl` (CLI and hooks), `api-mcp`, and `ai-translate`. Agent-plane blob ownership is isolated from human email attachments in the `agent_blobs` table (`0003_agent_blobs.sql`). See [Agent Mail](agent-mail.md) and [Security Architecture](security.md) for full details.

## Storage boundary

Nineteen of the 22 crates have zero production database driver dependencies. All persistence in `engine` and `api-http` goes through the trait bundle in `storage-core`. Only `storage-sqlite`, `storage-postgres`, and `corvusd` link `sqlx` (plus test-only dev-dependencies in `api-mcp` and `migration-snapshots`). Both adapters run against the shared conformance suite in `storage-conformance`.

## Embedding drivers in a custom host

`corvusd` automatically restores persisted `GmailRest` accounts on startup and exposes `/v1/accounts/{acc}/gmail/connect` for runtime enrollment. To wire additional providers (IMAP/SMTP/POP3, JMAP, Microsoft Graph) or drive scheduled sends (`ScopedMail::dispatch_scheduled_send`), build a small Rust host binary that constructs `CorvusEngine`, registers drivers per `AccountId`, and serves `api_http::build_router(...)`:

```rust,ignore
use std::sync::Arc;
use api_http::{AppState, build_router};
use core_model::{AccountId, PermissionPreset, PolicyLayer};
use engine::{AccountDrivers, CorvusEngine, DriverRegistry};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};

// 1. Open SqliteStorage or PostgresStorage and convert into StorageBundle.
// 2. Register concrete drivers (e.g. from drivers-mail, drivers-jmap, drivers-cloud-mail):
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

// 4. If using delayed/scheduled sends, also drive ScopedMail::dispatch_scheduled_send
//    from your background scheduler; corvusd's WorkerLoop does not call it yet.
```

## Workspace crates

| Crate | Role | Wired in `corvusd` |
| --- | --- | --- |
| [`core-model`](../crates/core-model) | Typed UUIDv7 IDs, domain models, permission bitmasks, guardrails, RFC 9457 error specs, shared CSPRNG spotlighting | Yes |
| [`storage-core`](../crates/storage-core) | Async storage traits (`StorageBundle`) and RRF fusion helpers | Yes |
| [`blob-cas`](../crates/blob-cas) | Streaming SHA-256 POSIX / S3 blob store and HKDF AES-256-GCM vault | Yes |
| [`runtime-net`](../crates/runtime-net) | SSRF DNS/IP policy, HTTP/SOCKS5 proxies, TLS pinning, OAuth broker, autoconfig, circuit breakers | Yes |
| [`mime-context`](../crates/mime-context) | MIME parser, HTML DOM slicer, OpenPGP/MIME crypto, S/MIME envelope inspection, OTP scanner, signals, RFC 5322 composer | Yes |
| [`storage-conformance`](../crates/storage-conformance) | Shared storage conformance test suite | Test suite |
| [`storage-sqlite`](../crates/storage-sqlite) | SQLite adapter (WAL, FTS5, chunked cosine RRF, atomic leases, `agent_blobs` registry) | Yes (`sqlite://`) |
| [`storage-postgres`](../crates/storage-postgres) | PostgreSQL 17 / Neon adapter (`pgvector`, `lz4`, `SKIP LOCKED`, `LISTEN/NOTIFY`, `agent_blobs` registry) | Yes (`postgres://`) |
| [`engine`](../crates/engine) | `ScopedWorkspace`, `VerifiedOutbound`, Agent Mail service (with blob/thread/task isolation), driver traits, threading, workflows, hybrid search | Yes |
| [`api-http`](../crates/api-http) | Axum OpenAPI 3.1 REST, Agent Mail & SSE, full A2A v1.0 HTTP+JSON/SSE gateway (inbound & outbound), `/llms.txt`, `/v1/agent-mail/openapi.json`, Scalar `/docs`, WebSockets, Standard Webhooks v1 | Yes |
| [`api-mcp`](../crates/api-mcp) | Optional `rmcp` Streamable HTTP (`/mcp`, 16 MiB cap) and stdio MCP server with RBAC filtering, live principal revocation, Agent Mail/A2A tools, and spotlighting | Yes |
| [`corvusd`](../crates/corvusd) | Daemon binary wiring storage, CAS, vault, HTTP API, optional MCP server, and background worker loop | Binary |
| [`mailctl`](../crates/mailctl) | Operator & agent CLI (`--jq`, `--spotlight`, JSON/table/YAML output, `agent` CLI + SSE `watch`, lifecycle hooks, zero-MCP plugin installer with `--with-legacy-mcp`, `mcp` stdio bridge, `agent-reconcile`, completions, PKCE OAuth helper) | Binary |
| [`drivers-mail`](../crates/drivers-mail) | IMAP4rev2/rev1, SMTP, HTTP MTA relays, POP3, local archive | Library only |
| [`drivers-jmap`](../crates/drivers-jmap) | JMAP RFC 8620/8621 driver | Library only |
| [`drivers-cloud-mail`](../crates/drivers-cloud-mail) | Gmail REST v1 (+ official-host-pinned Google OAuth 2.0) and Microsoft Graph Mail drivers | Gmail wired; Graph library only |
| [`rules-engine`](../crates/rules-engine) | Two-phase rules, ManageSieve/JMAP/Gmail/Graph offload, local Sieve subset evaluator, auto-reply, cloud links | Library only |
| [`calendar-engine`](../crates/calendar-engine) | iCalendar/JSCalendar codecs, `RRULE` expansion, CalDAV/Google/Graph/JMAP drivers, iMIP | Library only |
| [`contacts-engine`](../crates/contacts-engine) | vCard 2.1–4.0 diff patcher, CardDAV/Google/Graph/JMAP drivers, ETag merge | Library only |
| [`files-engine`](../crates/files-engine) | WebDAV, JMAP `FileNode`, `uncertain` WAL reconciler, attachment virtual drive | Library only |
| [`ai-translate`](../crates/ai-translate) | DOM-safe translation, streaming OpenAI-compatible client, translation verification checks, routing | Library only |
| [`migration-snapshots`](../crates/migration-snapshots) | Foreign mail/account importers (`mboxrd`, Maildir, Thunderbird, K-9, `.emlx`) and snapshots | Library only |
