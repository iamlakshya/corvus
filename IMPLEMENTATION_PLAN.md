# Corvus (`iamlakshya/corvus`) — SOLID Rust Headless Mail, PIM & Context Engine Implementation Plan

**Companion Reference Artifacts:**
- Clean-Room Research Synthesis (`flectar/mail` + `rustmailer` + "Design It Twice"): [RESEARCH.md](RESEARCH.md)
- Locked Rust v1 Specification & Glossary: [SPEC.md](SPEC.md) · [GLOSSARY.md](GLOSSARY.md)
- Architecture Decision Records & PRDs: [docs/adr/](docs/adr/) · [docs/prds/](docs/prds/)

---

## Goal Description

Build **Corvus** (`iamlakshya/corvus`, dual-licensed `MIT OR Apache-2.0`, daemon **`corvusd`**, CLI **`mailctl`**)—a **clean-room, provider-agnostic, database-agnostic SOLID Rust headless communications & context engine** combining the multi-protocol Mail/PIM/Files/Rules feature set of `flectar/mail` with the headless middleware ergonomics of `rustmailer`:

- **Locked Architectural Choices:**
  1. **Private Repo & Identity:** `iamlakshya/corvus` (`corvusd` daemon + `mailctl` CLI; messenger raven constellation).
  2. **Default Permission Preset = `standard`:** Zero hardcoded read-only lock! Fresh instances and accounts default to `standard` (full read, triage, drafts, autonomous send, calendar/contacts/files/rules/AI enabled; irreversible `mail:purge` and `sieve:raw` opt-in), dynamically reconfigurable across `full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`, and `custom` (`(Preset | AllowExtra) & !Forbid` `u128` bitmask + `Disabled | ApprovalQueue | Autonomous` send modes).
  3. **Strict SOLID Database-Agnostic Persistence (`DIP` + `ISP` + `OCP` + `LSP`):** `crates/engine` depends **exclusively** on segregated traits in `crates/storage-core`—zero SQL dialect or DB-driver crate imports in business logic! Ships **two interchangeable production storage adapters** verified by a shared **`crates/storage-conformance`** Liskov test suite:
     - **`crates/storage-sqlite`:** Zero-daemon embedded WAL + `FTS5` + SIMD cosine vector RRF + atomic `UPDATE ... RETURNING` leases (runs all local CI tests natively in milliseconds with zero Docker dependency!).
     - **`crates/storage-postgres`:** Horizontally scalable PostgreSQL 17 / Neon serverless adapter (`pgvector` `halfvec` HNSW + `COMPRESSION lz4` + `FOR UPDATE SKIP LOCKED` + `LISTEN/NOTIFY`), switchable via a single `DATABASE_URL` env var!
  4. **Target Surfaces:** OpenAPI 3.1 REST (`/v1/*`) + embedded **Scalar** UI (`/docs`) + **SSE** (`/v1/events/stream`) + **WebSocket** (`/v1/ws`) + **Standard Webhooks v1** (with programmable filter/transform & optional NATS sink) + **MCP** (`rmcp` stdio + Streamable HTTP `/mcp`) + **`mailctl` CLI** (no gRPC duplication).
  5. **Dual M365 Support:** Ships both `ImapMailDriver` (with `ExchangeOnline` quirk profile + Delegated Shared Mailboxes) **and** native `GraphMailDriver` (`Prefer: IdType="ImmutableId"`).
  6. **Wave-Parallelized Subagent Execution:** Independent crates/PRs within each DAG wave are built in parallel in isolated worktrees/branches, while every PR passes **PRDs + Mermaid Data Flows + Endpoint Docs**, **`thermo-nuclear-code-quality-review`** (`< 1,000` LOC file ceiling), and **`deslop`** before merge.

---

## Architecture Overview

> [!IMPORTANT]
> **SOLID Database-Agnostic Seam (`storage-core` + `storage-sqlite` + `storage-postgres`):**
> Because `crates/engine` only sees `Arc<StorageBundle>` traits (`AccountAndPrincipalStore`, `MailStore`, `SearchAndVectorStore`, `CalendarStore`, `ContactsStore`, `FilesStore`, `WorkflowAndLeaseStore`, `EventOutboxStore`, `SecretVaultStore`, `BlobCasStore`), adding or swapping a database (SQLite/Turso/LibSQL $\leftrightarrow$ Postgres/Neon/CockroachDB) touches **zero** lines of `engine`, `drivers-*`, `api-http`, `api-mcp`, or `mailctl`.

```mermaid
flowchart TB
    subgraph Callers["Headless Surfaces"]
        HTTP["api-http (Axum + Utoipa OpenAPI 3.1 + Scalar + SSE + WS + Webhooks)"]
        MCP["api-mcp (rmcp Stdio + Streamable HTTP /mcp)"]
        CLI["mailctl (Clap + Dynamic Completions + jaq)"]
    end

    subgraph Core["Pure Domain & Engine (ZERO SQL / Provider Imports)"]
        CM["core-model (Prefixed UUIDv7s, Entities, PermissionSet, Guardrails)"]
        ENG["engine (ScopedWorkspace, VerifiedOutbound, Mail/Cal/Card/Files/Rules/AI)"]
        SC["storage-core (Segregated SOLID Traits: MailStore, SearchStore, LeaseStore...)"]
    end

    subgraph StorageAdapters["Interchangeable Storage Adapters (Verified by storage-conformance)"]
        SQLITE["storage-sqlite (Embedded WAL + FTS5 + SIMD Vector RRF)"]
        PG["storage-postgres (Postgres 17 / Neon + pgvector HNSW + SKIP LOCKED + NOTIFY)"]
        CAS["blob-cas (Streaming SHA-256 POSIX / S3 object_store + AES-256-GCM Vault)"]
    end

    subgraph DriverAdapters["5 Coarse Domain-Slice Driver Families (Backed by runtime-net)"]
        DM["drivers-mail (IMAP4rev2 + M365 Shared, JMAP, Gmail, Graph Mail, POP3, SMTP/MTA)"]
        DP["drivers-pim-files (CalDAV, Google, Graph, CardDAV, WebDAV, JMAP, ManageSieve, Links)"]
    end

    HTTP & MCP --> ENG
    CLI --> HTTP
    ENG --> CM & SC & DM & DP
    SQLITE & PG & CAS -. "implements" .-> SC
```

---

## Wave-Parallelized Orchestration & PR Gates

Every PR (`PR-01` through `PR-18`) follows the strict 6-step pipeline enforced via [.agents/rules/pr-standards.md](.agents/rules/pr-standards.md) and [.github/pull_request_template.md](.github/pull_request_template.md):
1. **`domain-modeling`:** Update [GLOSSARY.md](GLOSSARY.md) (and [docs/adr/](docs/adr/) only when the 3-part ADR bar holds).
2. **PRD + Data Flows + Endpoint Docs:** Write `docs/prds/PR-XX-<slug>.md` (with Mermaid sequence/state diagrams) + `docs/endpoints/<domain>.md` + `openapi/openapi.v1.json`.
3. **Parallel Wave Implementation:** Fan out independent crate slices within each wave on isolated branches following `codebase-design` deep-module seams.
4. **Gate 1 — `thermo-nuclear-code-quality-review`:** Audit diff for `< 1,000` LOC file ceiling, zero `match provider` or SQL dialect leaks, atomic state updates, and "code-judo" simplifications.
5. **Gate 2 — `deslop`:** Strip redundant comments, unnecessary defensive wrappers on internal invariants, cast churn, and deep nesting.
6. **CI & GitHub PR (`gh pr create`):** Pass `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo deny check`, `./scripts/check_file_lengths.sh`, and `cargo nextest run`.

```mermaid
flowchart TD
    W0["Wave 0 (Foundation): PR-01 Governance & Docs + PR-02 core-model & storage-core Traits"]
    W0 --> P3A["Wave 1A: PR-03a storage-sqlite + storage-conformance + blob-cas"]
    W0 --> P3B["Wave 1B: PR-03b storage-postgres (Postgres 17 / Neon + pgvector)"]
    W0 --> P4["Wave 1C: PR-04 runtime-net (EndpointRuntime, OAuth, SSRF, Proxies, Autoconfig)"]
    W0 --> P5["Wave 1D: PR-05 mime-context (MIME, DOM Slicer, rPGP/cms, OTP, Signals, Composer)"]

    P3A & P3B & P4 & P5 --> W2["Wave 2 (Integration Seam): PR-06 engine Core (ScopedWorkspace, VerifiedOutbound, 5 Driver Traits)"]

    W2 --> P7["Wave 3A: PR-07 IMAP4rev2, SMTP/MTA, POP3, M365 Shared & Local Archive"]
    W2 --> P8["Wave 3B: PR-08 JMAP Mail Driver (Sync, SSE, HOLDFOR Held Sends)"]
    W2 --> P9["Wave 3C: PR-09 Gmail REST + MS Graph Mail (ImmutableId) Drivers"]
    W2 --> P10["Wave 3D: PR-10 api-http + corvusd + PR-11 mailctl CLI"]
    W2 --> P12["Wave 3E: PR-12 Hybrid BM25+Vector Search & Monotonic Server Search"]

    P7 & P8 & P9 & P10 & P12 --> P13["Wave 4A: PR-13 Rules, ManageSieve/Server-Rules, 5-Backend OOO & Cloud Links"]
    P7 & P8 & P9 & P10 & P12 --> P14["Wave 4B: PR-14 Calendars (CalDAV/Google/Graph/JMAP) & iMIP Invitations"]
    P7 & P8 & P9 & P10 & P12 --> P15["Wave 4C: PR-15 Contacts (CardDAV/People/Graph/JMAP) & vCard 2.1-4.0"]
    P7 & P8 & P9 & P10 & P12 --> P16["Wave 4D: PR-16 Files (WebDAV + JMAP FileNode) & Attachment FTS Drive"]
    P7 & P8 & P9 & P10 & P12 --> P17["Wave 4E: PR-17 Translation, AI & rmcp MCP + PR-18 Imports, Snapshots & Deploy"]
```

---

## Phased Delivery Breakdown

### Wave 0: Private Repo Initialization, Governance & Pure Core Contracts (`PR-01` & `PR-02`)

- **`PR-01` — Governance, Specification, Domain Glossary, ADRs & CI Gates:**
  - Sync [SPEC.md](SPEC.md), [RESEARCH.md](RESEARCH.md), [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md), and [README.md](README.md).
  - Establish [GLOSSARY.md](GLOSSARY.md), initial ADRs under [docs/adr/](docs/adr/), [docs/prds/PR-01-workspace-governance.md](docs/prds/PR-01-workspace-governance.md), and [docs/endpoints/README.md](docs/endpoints/README.md).
  - Add `LICENSE-APACHE`, `LICENSE-MIT`, `rust-toolchain.toml`, `clippy.toml`, `deny.toml`, `scripts/check_file_lengths.sh`, `.agents/rules/pr-standards.md`, `.github/pull_request_template.md`, and `.github/workflows/ci.yml`.
- **`PR-02` — Workspace `Cargo.toml`, `crates/core-model` & `crates/storage-core`:**
  - Rust 2024 workspace (`resolver = "3"`), `#![forbid(unsafe_code)]`, pinned workspace dependencies.
  - `crates/core-model/src/{lib.rs, ids.rs, mail.rs, calendar.rs, contacts.rs, files.rs, rules.rs, search_ast.rs, permissions.rs, guardrails.rs, errors.rs}` — prefixed UUIDv7 identifiers (`acc_`, `prf_`, `mbx_`, `thd_`, `msg_`, `dft_`, `mta_`, `cal_`, `cev_`, `inv_`, `abk_`, `ctc_`, `spc_`, `fil_`, `rul_`, `tok_`, `apr_`, `whk_`, `evt_`), canonical entities across all 5 domains, `PermissionPreset::Standard` default, `(Preset | AllowExtra) & !Forbid` `u128` `PermissionSet`, and `SendMode::{Disabled, ApprovalQueue, Autonomous}`.
  - `crates/storage-core/src/{lib.rs, tx.rs, accounts.rs, mail.rs, search.rs, calendar.rs, contacts.rs, files.rs, workflows.rs, outbox.rs, cas_vault.rs}` — pure SOLID `#[async_trait]` repository & coordination seams (`StorageBundle`):

```rust
pub struct StorageBundle {
    pub accounts: Arc<dyn AccountAndPrincipalStore>,
    pub mail: Arc<dyn MailStore>,
    pub search: Arc<dyn SearchAndVectorStore>,
    pub calendar: Arc<dyn CalendarStore>,
    pub contacts: Arc<dyn ContactsStore>,
    pub files: Arc<dyn FilesStore>,
    pub workflows: Arc<dyn WorkflowAndLeaseStore>,
    pub outbox: Arc<dyn EventOutboxStore>,
    pub vault: Arc<dyn SecretVaultStore>,
    pub blobs: Arc<dyn BlobCasStore>,
}
```

---

### Wave 1 (4 Parallel Slices): Dual DB Adapters, Network Runtime & MIME/Context (`PR-03a`, `PR-03b`, `PR-04`, `PR-05`)

- **`PR-03a` — `crates/blob-cas`, `crates/storage-conformance` & `crates/storage-sqlite`:**
  - `crates/blob-cas/src/{lib.rs, posix.rs, s3.rs, vault.rs}` — Streaming SHA-256 CAS (`LocalPosixCas` + `S3CompatibleCas` via `object_store`) + HKDF-SHA256 / AES-256-GCM AAD `SecretVault`.
  - `crates/storage-conformance/src/{lib.rs, accounts_suite.rs, mail_suite.rs, search_rrf_suite.rs, lease_outbox_suite.rs, pim_files_suite.rs}` — Shared Liskov substitution test harness (`run_full_conformance_suite(&StorageBundle)`).
  - `crates/storage-sqlite/src/{lib.rs, migrations/*.sql, accounts.rs, mail.rs, search_fts_vec.rs, calendar.rs, contacts.rs, files.rs, workflows.rs, outbox.rs}` — Bundled SQLite WAL + contentless `FTS5` + `f16` SIMD vector RRF + atomic `UPDATE ... RETURNING` leases/outbox passing 100% of `storage-conformance` with zero external services.
- **`PR-03b` — `crates/storage-postgres` (PostgreSQL 17 / Neon Serverless + `pgvector`):**
  - `crates/storage-postgres/src/{lib.rs, migrations/*.sql, accounts.rs, mail.rs, search_pgvector.rs, calendar.rs, contacts.rs, files.rs, workflows.rs, outbox.rs}` — `sqlx::PgPool` + `sea-query` + `pgvector` `halfvec` HNSW iterative scan + `COMPRESSION lz4` + `FOR UPDATE SKIP LOCKED` + `LISTEN/NOTIFY`, compiled against identical `storage-core` traits & wired to `storage-conformance`.
- **`PR-04` — `crates/runtime-net` (`EndpointRuntime`, Token Broker, SSRF, Proxies, Autoconfig & Watchdogs):**
  - `crates/runtime-net/src/{lib.rs, runtime.rs, oauth_broker.rs, ssrf.rs, proxy_tunnel.rs, tls.rs, autoconfig.rs, pacing.rs, watchdogs.rs}` — Per-`(AccountId, Audience)` single-flight OAuth refresh (Entra dual-audience aware), token-bucket quota pacing, `Retry-After` backoff, Happy Eyeballs v2, SOCKS5 & 1-byte greeting-safe HTTP `CONNECT`, pre-STARTTLS buffer guard (CVE-2021-3618), Proton Bridge PEM pinning, 4-vector SSRF DNS resolver, concurrent `.well-known`/ISPDB/MX+`psl`/SRV autoconfig, and sync-staleness + OS-thread runtime watchdogs.
- **`PR-05` — `crates/mime-context` (MIME, 4-Stage DOM Slicer, `rPGP`/`cms` Crypto, OTP, Signals & Composer):**
  - `crates/mime-context/src/{lib.rs, inbound.rs, mime_plan.rs, flowed.rs, dom_slicer.rs, signals.rs, otp.rs, crypto_pgp.rs, crypto_smime.rs, outbound.rs, preflight.rs, photo_shrink.rs}` — Selective `BODYSTRUCTURE` `MimePlan` v5, Gmail double-UTF-8 & lenient QP decoders, `<=256` HTML nesting guard, `lol_html` + `ammonia` + `kuchikiki` 0DIN hidden-CSS pruning & inline-reply-preserving quote slicer + `htmd` GFM Markdown, `mail-auth` statistical server vouching, DKIM RFC 8058 unsubscribe check, DSN/ARF/MDN parsers, zero-regex OTP trie, pure-Rust OpenPGP/MIME (`pgp`) & S/MIME (`cms`), 4-invariant reply composer, forgotten-attachment preflight, and EXIF-stripping `<=1600px` JPEG shrinker.

---

### Wave 2: `crates/engine` Core Seam — `ScopedWorkspace`, `VerifiedOutbound<T>` & 5 Coarse Driver Traits (`PR-06`)

- `crates/engine/src/{lib.rs, drivers.rs, workspace.rs, guardrails.rs, threading.rs, sync_supervisor.rs, mail/{mod.rs, triage.rs, compose.rs, transfers.rs}, workflows/{snooze.rs, reminders.rs, approvals.rs}}`
- Connects `storage-core` (`StorageBundle`), `mime-context`, and the 5 coarse driver traits (`MailDriver`, `CalendarDriver`, `ContactsDriver`, `FilesDriver`, `ServerRulesDriver`) behind `ScopedWorkspace` (15ns permission bitmask evaluation + container intersection + 7-day reversible action undo + `VerifiedOutbound<T>` compile-time witness).

---

### Wave 3 (5 Parallel Slices): Mail Drivers, HTTP/SSE/WS/Webhook Server, `mailctl` CLI & Hybrid Search (`PR-07`–`PR-12`)

- **`PR-07` — IMAP4rev2 (`imap-next`), SMTP (`mail-send`), MTA Relays, POP3, M365 Shared Mailboxes & Local Archive:**
  - `crates/drivers-mail/src/{lib.rs, quirks.rs, imap/{mod.rs, sync.rs, idle.rs, search.rs}, smtp.rs, mta_relay.rs, pop3.rs, local_archive.rs}`
- **`PR-08` — JMAP Mail Driver (`jmap-client`):**
  - `crates/drivers-mail/src/jmap/{mod.rs, sync.rs, push.rs, held_send.rs, identities.rs}`
- **`PR-09` — Gmail REST Driver & Native Microsoft Graph Mail Driver:**
  - `crates/drivers-mail/src/{gmail/{mod.rs, oauth.rs, sync.rs, watch.rs}, graph_mail/{mod.rs, sync.rs}}`
- **`PR-10` & `PR-11` — `crates/api-http`, `crates/corvusd` & `crates/mailctl` CLI:**
  - `crates/api-http/src/{lib.rs, openapi.rs, problem.rs, auth_extractor.rs, sse_ws.rs, webhook_dispatcher.rs, routes/*.rs}`
  - `crates/corvusd/src/main.rs` (Runtime `DATABASE_URL` factory wiring `SqliteStorage` or `PostgresStorage` into `StorageBundle`)
  - `crates/mailctl/src/{main.rs, config.rs, oauth_flow.rs, output.rs, commands/*.rs}`
- **`PR-12` — Hybrid Search Engine (`SearchQueryAst`, RRF, 3-Valued Server Search & Saved Searches):**
  - `crates/engine/src/search/{mod.rs, parser.rs, server_algebra.rs, embeddings.rs}` + `/v1/search` & `/v1/saved-searches` routes.

---

### Wave 4 (5 Parallel Slices): Rules/Sieve/OOO/Links, Calendars/iMIP, Contacts, Files, AI/MCP & Import/Deploy (`PR-13`–`PR-18`)

- **`PR-13` — Canonical Rules, ManageSieve/JMAP/Gmail/Graph Server-Rule Offload, 5-Backend OOO & Cloud Share Links:**
  - `crates/engine/src/rules/{mod.rs, compiler.rs, ooo.rs}`
  - `crates/drivers-pim-files/src/{sieve_managesieve.rs, sieve_jmap.rs, rules_gmail.rs, rules_graph.rs, cloud_links/{gdrive.rs, onedrive.rs, nextcloud.rs}}`
- **`PR-14` — Calendar Engine (`calcard`), CalDAV/Google-Hybrid/Graph/JMAP Drivers & `AnswerRoute` iMIP Invitations:**
  - `crates/engine/src/calendar/{mod.rs, edit_ics.rs, invitations.rs, reminders.rs}`
  - `crates/drivers-pim-files/src/calendar/{caldav.rs, google_hybrid.rs, graph_cal.rs, jmap_cal.rs}`
- **`PR-15` — Contacts Engine, CardDAV/Google-People/Graph/JMAP Drivers, Learned Directory & vCard 2.1–4.0 Import/Merge:**
  - `crates/engine/src/contacts/{mod.rs, vcard_patch.rs, import_merge.rs, learned.rs}`
  - `crates/drivers-pim-files/src/contacts/{carddav.rs, google_people.rs, graph_contacts.rs, jmap_contacts.rs}`
- **`PR-16` — Unified Files (`WebDAV` + `JMAP FileNode`) & Mail Attachment Full-Text Virtual Drive:**
  - `crates/engine/src/files/{mod.rs, attachment_drive.rs}`
  - `crates/drivers-pim-files/src/files/{webdav.rs, jmap_files.rs}`
- **`PR-17` & `PR-18` — Privacy-First Translation, Streaming AI Assistant, `rmcp` MCP Server, Foreign Mail/Account Imports, Snapshots & Deploy:**
  - `crates/engine/src/{translate/{mod.rs, dom_tags.rs, providers.rs}, ai/{mod.rs, hallucination.rs, categorize.rs}, import/{mod.rs, scan.rs, mbox.rs, thunderbird.rs, k9.rs}, snapshot.rs}`
  - `crates/api-mcp/src/{lib.rs, tools.rs, spotlighting.rs}`
  - `deploy/{Dockerfile, compose.yaml, .env.example}`, `.github/workflows/release.yml`, `docs/{quickstart.md, oauth-setup.md, operations.md}`

---

## Verification Plan

### Automated Tests (Executed Natively on Every PR)

```bash
# 1. Formatting, strict Clippy lints, license compliance, and <1,000 LOC ceiling
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check licenses bans advisories
./scripts/check_file_lengths.sh --max-lines 999

# 2. Full unit, wire-protocol, and SOLID storage-conformance suite (runs natively against storage-sqlite;
#    also runs against storage-postgres in GitHub Actions or when TEST_POSTGRES_URL is set)
cargo nextest run --workspace --all-features

# 3. OpenAPI 3.1 contract zero-drift check
cargo test -p api-http openapi_spec_is_up_to_date
```

### Manual Verification
1. Launch `corvusd` locally in zero-daemon mode (`DATABASE_URL=sqlite://./data/corvus.db cargo run -p corvusd`) and verify Scalar API docs at `http://127.0.0.1:8080/docs`, `/health/ready`, and `<35 MB` RSS—then point `DATABASE_URL=postgres://...` (local Postgres or Neon) and verify identical API behavior with zero code changes.
2. Enroll test accounts via `mailctl accounts connect`, verify configurable `standard` $\leftrightarrow$ `triage_and_draft` $\leftrightarrow$ `read_only` $\leftrightarrow$ `full` policy transitions, SSE `/v1/events/stream`, and `mailctl mcp stdio`.
