# Architecture

Corvus is organized as a 22-crate Rust 2024 workspace (`#![forbid(unsafe_code)]` across every crate).

## Current wiring vs. library crates

```mermaid
flowchart TB
    CLI["mailctl CLI"] --> HTTP["api-http (Axum REST, Scalar, SSE, WS, Webhooks)"]

    subgraph Daemon["corvusd binary (wired today)"]
        HTTP --> Engine["engine (ScopedWorkspace, GuardrailGate, workflows)"]
        Worker["WorkerLoop"] --> Engine
        Engine --> Gmail["drivers-cloud-mail (Gmail REST v1 + Google OAuth 2.0)"]
        Engine --> StoreCore["storage-core (10 async traits)"]
        StoreCore --> SQLite["storage-sqlite"]
        StoreCore --> PG["storage-postgres"]
        SQLite & PG --> CAS["blob-cas + KeyringVault"]
    end

    subgraph Libs["Workspace library crates (embeddable, not yet wired into corvusd)"]
        MCP["api-mcp (rmcp stdio & /mcp)"]
        Drivers["drivers-mail · drivers-jmap · Microsoft Graph"]
        Domains["calendar · contacts · files · rules · ai-translate · migration-snapshots"]
    end

    MCP -. uses .-> Engine
    Drivers -. implements traits in .-> Engine
    Domains -. uses .-> Engine
```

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
| [`core-model`](../crates/core-model) | Typed UUIDv7 IDs, domain models, permission bitmasks, guardrails, RFC 9457 error specs | Yes |
| [`storage-core`](../crates/storage-core) | Async storage traits (`StorageBundle`) and RRF fusion helpers | Yes |
| [`blob-cas`](../crates/blob-cas) | Streaming SHA-256 POSIX / S3 blob store and HKDF AES-256-GCM vault | Yes |
| [`runtime-net`](../crates/runtime-net) | SSRF DNS/IP policy, HTTP/SOCKS5 proxies, TLS pinning, OAuth broker, autoconfig, circuit breakers | Yes |
| [`mime-context`](../crates/mime-context) | MIME parser, HTML DOM slicer, OpenPGP/MIME crypto, S/MIME envelope inspection, OTP scanner, signals, RFC 5322 composer | Yes |
| [`storage-conformance`](../crates/storage-conformance) | Shared storage conformance test suite | Test suite |
| [`storage-sqlite`](../crates/storage-sqlite) | SQLite adapter (WAL, FTS5, chunked cosine RRF, atomic leases) | Yes (`sqlite://`) |
| [`storage-postgres`](../crates/storage-postgres) | PostgreSQL 17 / Neon adapter (`pgvector`, `lz4`, `SKIP LOCKED`, `LISTEN/NOTIFY`) | Yes (`postgres://`) |
| [`engine`](../crates/engine) | `ScopedWorkspace`, `VerifiedOutbound`, driver traits, threading, workflows, hybrid search | Yes |
| [`api-http`](../crates/api-http) | Axum OpenAPI 3.1 REST, Scalar `/docs`, SSE, WebSockets, Standard Webhooks v1 | Yes |
| [`corvusd`](../crates/corvusd) | Daemon binary wiring storage, CAS, vault, HTTP API, and background worker loop | Binary |
| [`mailctl`](../crates/mailctl) | Operator CLI (`--jq`, JSON/table/YAML output, shell completions, PKCE OAuth helper) | Binary |
| [`drivers-mail`](../crates/drivers-mail) | IMAP4rev2/rev1, SMTP, HTTP MTA relays, POP3, local archive | Library only |
| [`drivers-jmap`](../crates/drivers-jmap) | JMAP RFC 8620/8621 driver | Library only |
| [`drivers-cloud-mail`](../crates/drivers-cloud-mail) | Gmail REST v1 (+ Google OAuth 2.0) and Microsoft Graph Mail drivers | Gmail wired; Graph library only |
| [`rules-engine`](../crates/rules-engine) | Two-phase rules, ManageSieve/JMAP/Gmail/Graph offload, local Sieve subset evaluator, auto-reply, cloud links | Library only |
| [`calendar-engine`](../crates/calendar-engine) | iCalendar/JSCalendar codecs, `RRULE` expansion, CalDAV/Google/Graph/JMAP drivers, iMIP | Library only |
| [`contacts-engine`](../crates/contacts-engine) | vCard 2.1–4.0 diff patcher, CardDAV/Google/Graph/JMAP drivers, ETag merge | Library only |
| [`files-engine`](../crates/files-engine) | WebDAV, JMAP `FileNode`, `uncertain` WAL reconciler, attachment virtual drive | Library only |
| [`ai-translate`](../crates/ai-translate) | DOM-safe translation, streaming OpenAI-compatible client, translation verification checks, routing | Library only |
| [`api-mcp`](../crates/api-mcp) | Embeddable `rmcp` stdio and `/mcp` Axum router with RBAC filtering and spotlighting | Library only |
| [`migration-snapshots`](../crates/migration-snapshots) | Foreign mail/account importers (`mboxrd`, Maildir, Thunderbird, K-9, `.emlx`) and snapshots | Library only |
