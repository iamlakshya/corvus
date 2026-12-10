<div align="center">

<picture>
  <img src="docs/assets/corvus-banner.svg" alt="Corvus — Clean-room, provider-agnostic, database-agnostic headless communications & context engine in Rust" width="100%" />
</picture>

<br />

[![Rust 1.95+](https://img.shields.io/badge/Rust-1.95%2B%20(Edition%202024)-F97316?style=for-the-badge&logo=rust&logoColor=white)](rust-toolchain.toml)
[![Safety](https://img.shields.io/badge/unsafe__code-forbid-22C55E?style=for-the-badge&logo=shield&logoColor=white)](Cargo.toml)
[![Workspace](https://img.shields.io/badge/Workspace-22%20Crates-38BDF8?style=for-the-badge)](Cargo.toml)
[![Tests](https://img.shields.io/badge/Tests-436%20Passing-10B981?style=for-the-badge&logo=checkmarx&logoColor=white)](.github/workflows/ci.yml)
[![OpenAPI 3.1](https://img.shields.io/badge/OpenAPI-3.1%20%2B%20Scalar-818CF8?style=for-the-badge&logo=openapiinitiative&logoColor=white)](openapi/openapi.v1.json)
[![MCP](https://img.shields.io/badge/MCP-rmcp%20stdio%20%2B%20HTTP-6366F1?style=for-the-badge)](docs/endpoints/ai-mcp-and-operations.md)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-0EA5E9?style=for-the-badge)](LICENSE-APACHE)

<p align="center">
  <strong>Clean-room, provider-agnostic, database-agnostic headless communications, PIM &amp; context engine in Rust.</strong><br />
  One self-hosted daemon (<code>corvusd</code>) and fast operator CLI (<code>mailctl</code>) unifying <strong>Mail</strong>, <strong>Calendars</strong>, <strong>Contacts</strong>, <strong>Files</strong>, <strong>Rules</strong>, and <strong>AI/MCP</strong>—with zero database lock-in and zero hardcoded <code>read_only</code> lockouts.
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security--guardrails">Security &amp; Guardrails</a> ·
  <a href="#feature-matrix">Feature Matrix</a> ·
  <a href="#workspace-topology">22-Crate Topology</a> ·
  <a href="docs/README.md">Documentation Hub</a>
</p>

</div>

---

## Why Corvus?

Modern mail, calendar, contact, and file ecosystems are fragmented across incompatible wire protocols, undocumented provider quirks, and fragile client-side state. **Corvus** isolates all of that behind a strict SOLID Rust core:

| Pillar | What Corvus Guarantees |
| --- | --- |
| **Database-Agnostic (SOLID)** | Switch between embedded zero-daemon **SQLite** (`WAL` + `FTS5` + cosine RRF) and horizontally scalable **PostgreSQL 17 / Neon** (`pgvector` HNSW + `LZ4` + `FOR UPDATE SKIP LOCKED` + `LISTEN/NOTIFY`) using a single `DATABASE_URL` env var. All 14 non-storage crates have **zero** `sqlx`/SQLite/Postgres dependencies. |
| **Provider-Agnostic** | Five coarse domain-slice driver traits (`MailDriver`, `CalendarDriver`, `ContactsDriver`, `FilesDriver`, `ServerRulesDriver`) + `MtaRelayDriver`. Zero `match provider` branches inside `crates/engine`. |
| **Compile-Time Outbound Safety** | Every outbound mutation (`send_raw`, iMIP scheduling, cloud share links) requires a single-use, non-`Clone` linear `VerifiedOutbound<T>` witness minted exclusively by `GuardrailGate`. |
| **Configurable Policy (`standard` Default)** | Four-layer `(Preset \| AllowExtra) & !Forbid` `u128` bitmask (`full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`, `custom`), strict container `ResourceScope` intersection, `SendMode::{Disabled, ApprovalQueue, Autonomous}`, and 7-day reversible action undo. |
| **Agent-Ready & Human-Ready Surfaces** | OpenAPI 3.1 REST (`/v1/*`) + embedded **Scalar** docs (`/docs`) + **SSE** (`/v1/events/stream`) + **WebSockets** (`/v1/ws`) + **Standard Webhooks v1** + **MCP (`rmcp` stdio + Streamable HTTP `/mcp`)** with CSPRNG prompt-injection spotlighting + **`mailctl`** CLI. |
| **Clean-Room & Memory-Safe** | `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"`, every `.rs` file strictly `< 1,000` lines, dual-licensed `MIT OR Apache-2.0`, enforced via `cargo deny check` (zero LGPL/GPL/AGPL crates). |

---

## Live Preview

<div align="center">
  <img src="docs/assets/corvus-terminal.svg" alt="Corvus daemon and mailctl CLI interactive preview" width="88%" />
</div>

---

## Architecture

### System Overview

```mermaid
flowchart TB
    subgraph Surfaces["Headless Surfaces (Zero DB Dependencies)"]
        HTTP["api-http · Axum 0.8 + OpenAPI 3.1 + Scalar /docs + SSE + WS + Standard Webhooks v1"]
        MCP["api-mcp · rmcp stdio + Streamable HTTP /mcp + Dynamic RBAC + CSPRNG Spotlighting"]
        CLI["mailctl · Clap 4.5 + Completions + Embedded --jq + 3-Path PKCE OAuth"]
    end

    subgraph Composition["Composition Root"]
        Daemon["corvusd · DATABASE_URL Runtime Selector (SQLite | Postgres 17/Neon) + CORVUS_ROLE"]
    end

    subgraph Engines["Domain & Orchestration Engines (Zero DB Dependencies · Zero match provider)"]
        Engine["engine · ScopedWorkspace + VerifiedOutbound<T> + Threading + Workflows + Hybrid Search"]
        Rules["rules-engine · 2-Phase Sorter + Sieve/Cloud Offload + 5-Backend OOO + Cloud Links"]
        Cal["calendar-engine · iCalendar/JSCalendar + Bounded RRULE + Surgical Patch + AnswerRoute iMIP"]
        Contacts["contacts-engine · vCard 2.1–4.0 Patcher + 3-Way ETag Merge + Learned Directory"]
        Files["files-engine · WebDAV LOCK/If/ACL + JMAP FileNode + Uncertain WAL + Attachment Drive"]
        AI["ai-translate · DOM-Safe Translation + Streaming AI + Hallucination Diff + 4-Tier Routing"]
        Mig["migration-snapshots · mboxrd/Maildir/Thunderbird/K-9/emlx/zip + SHA-256 Snapshots"]
    end

    subgraph Drivers["Protocol Drivers (Backed by runtime-net::EndpointRuntime)"]
        Classic["drivers-mail · IMAP4rev2/M365 Shared · SMTP data_dot_sent · MTA Relays · POP3 · Archive"]
        JMAP["drivers-jmap · RFC 8620/8621 · EventSource SSE · HOLDFOR · Wildcard Identities"]
        Cloud["drivers-cloud-mail · Gmail REST v1 (Quota + history.list) · MS Graph (ImmutableId)"]
    end

    subgraph Foundations["Pure Core, Security, MIME & Interchangeable Storage"]
        Core["core-model + storage-core (10 Segregated Async Ports)"]
        NetMime["runtime-net (4-Vector SSRF · OAuth · Proxies · Autoconfig) + mime-context (DOM Slicer · rPGP/S-MIME)"]
        SQLite["storage-sqlite · WAL + FTS5 + Cosine RRF"]
        PG["storage-postgres · PG 17/Neon + pgvector HNSW + LZ4 + SKIP LOCKED + LISTEN/NOTIFY"]
        CAS["blob-cas · Streaming SHA-256 (POSIX / S3) + HKDF AES-256-GCM Vault"]
    end

    Surfaces --> Engine
    Daemon --> HTTP & MCP & SQLite & PG & CAS
    Engines --> Engine & Core & NetMime
    Engine --> Drivers & Core
    SQLite & PG --> Core & CAS
```

---

## Security & Guardrails

<div align="center">
  <img src="docs/assets/corvus-pipeline.svg" alt="Corvus VerifiedOutbound security pipeline and SOLID database-agnostic storage switch" width="100%" />
</div>

### Outbound Dispatch & Approval Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Caller as REST / MCP / mailctl
    participant WS as ScopedWorkspace
    participant Gate as GuardrailGate
    participant CAS as BlobCasStore & Storage
    participant Driver as MailDriver / MtaRelay

    Caller->>WS: send_message(req, Idempotency-Key)
    WS->>WS: Evaluate 4-Layer EffectivePermissions & ResourceScope
    WS->>Gate: verify_mail_outbound(canonical_payload_sha256)
    Gate->>CAS: Reserve Idempotency-Key & check sliding-window rate caps + domain policy + RFC 3834
    alt SendMode::ApprovalQueue
        Gate->>CAS: Persist MIME payload in CAS & create ApprovalRequest
        Gate-->>Caller: 202 PendingApproval (apr_019...)
        Note over Caller,WS: Distinct principal approves (self-approval blocked)
        Caller->>WS: approve_send(apr_019...)
        WS->>Gate: Mint single-use VerifiedOutbound<RawMimePayload>
    else SendMode::Autonomous
        Gate->>WS: Mint single-use VerifiedOutbound<RawMimePayload>
    end
    WS->>Driver: send_raw(VerifiedOutbound) [stamp Auto-Submitted if non-human]
    alt Post-dispatch I/O drop (SMTP post-dot / HTTP 5xx / timeout)
        Driver-->>WS: DriverError::AmbiguousSend (zero retries)
        WS->>CAS: Park AutomationState::MaybeSent + AuditEntry
    else Confirmed
        Driver-->>WS: ProviderReceipt (or JMAP HOLDFOR receipt)
        WS->>CAS: Complete idempotency, file Sent copy, append 7d AuditEntry & EventOutbox
    end
```

### Permission Presets & Outbound Send Modes

Corvus defaults to **`PermissionPreset::Standard`** and supports live reconfiguration via `PUT /v1/policy` or `mailctl policy set` with zero daemon restart:

| Preset | Read Mail/PIM/Files | Triage & Drafts | Send Mail / Invite | Manage Rules / Admin |
| --- | :---: | :---: | :---: | :---: |
| `full` | Yes | Yes | Yes | Yes |
| `standard` *(default)* | Yes | Yes | Yes *(subject to `SendMode`)* | Account-scoped |
| `triage_and_draft` | Yes | Yes | No | No |
| `triage_only` | Yes | Triage only | No | No |
| `read_only` | Yes | No | No | No |
| `custom` | Explicit `AllowExtra` & `Forbid` bitmask | Explicit | Explicit | Explicit |

---

## Feature Matrix

<details open>
<summary><strong>Mail Protocols, Context Engineering &amp; Cryptography</strong></summary>

- **IMAP4rev2 / rev1 (`drivers-mail`):** `QRESYNC`/`VANISHED`, `CONDSTORE`, `IDLE` with 14-min renewal, `LIST-STATUS`, `UIDPLUS`, selective `BODYSTRUCTURE` -> `MimePlan`, server quirk profiles (Exchange Online, Gmail IMAP, Proton Bridge, Dovecot, Fastmail/Cyrus), and **M365 Delegated Shared Mailboxes**.
- **JMAP (`drivers-jmap`):** RFC 8620/8621 session discovery, `#resultOf` batching, `Email/changes`, `cannotCalculateChanges` recovery, wildcard identity matching (`*@domain`), RFC 8621 **`HOLDFOR`** delayed send + cancellation, and WHATWG **`EventSource` SSE** push.
- **Gmail REST & Microsoft Graph (`drivers-cloud-mail`):** Gmail quota-unit pacing, `history.list` draft-churn coalescing, `404` reconciliation, Pub/Sub `users.watch` decoder; native MS Graph with mandatory **`Prefer: IdType="ImmutableId"`**, `/me` + `/users/{shared}` shared mailboxes, delta sync (`410 Gone` recovery), and `>3 MiB` upload sessions.
- **SMTP, Standalone MTA Relays, POP3 & Archive (`drivers-mail`):** RFC 5321 dot-stuffing + **`data_dot_sent`** crash fence (`AmbiguousSend`), `SmtpMtaRelay` + `HttpMtaRelay` (Resend, Postmark, Mailgun, SES), POP3 `UIDL` + pre-`QUIT` fence, and offline `LocalArchiveDriver`.
- **MIME, DOM Slicer & Crypto (`mime-context`):** 4-stage DOM slicer stripping **0DIN hidden-CSS** prompt injections while preserving interleaved inline replies as GFM Markdown `segments[]`, `format=flowed` (RFC 3676), pure-Rust **OpenPGP/MIME (`pgp` `rPGP`)** & **S/MIME** detection, statistical `Authentication-Results` vouching, zero-regex multilingual OTP trie, DKIM-verified RFC 8058 One-Click Unsubscribe, DSN/ARF/MDN signals, and EXIF-stripping `<=1600px` JPEG shrinker.

</details>

<details>
<summary><strong>Hybrid Search, Rules, ManageSieve, 5-Backend OOO &amp; Cloud Links</strong></summary>

- **Hybrid BM25+Vector Search (`engine/src/search`):** Bounded Gmail-syntax AST parser (`from:`, `to:`, `cc:`, `bcc:`, `subject:`, `has:attachment`, `is:unread|starred`, `after:`/`older_than:`, `larger:`, `rfc822msgid:`), **3-valued monotonic server-search algebra** (`All | Nothing | Some`) compiling to IMAP/JMAP/Gmail/Graph with zero false negatives under negation, OpenAI-compatible & deterministic local embedders, Reciprocal Rank Fusion (RRF), and tenant-isolated Saved Searches.
- **Rules & Offload (`rules-engine`):** Pure 2-phase local sync sorter, **longest-prefix capability partitioning** compiling rules to RFC 5228 Sieve, Gmail Filters, or MS Graph `messageRule`s while preserving exact priority semantics, hardened ManageSieve (RFC 5804) & JMAP Sieve (RFC 9661) drivers, and a bounded pure-Rust local Sieve evaluator.
- **5-Backend Vacation/OOO & Cloud Links (`rules-engine`):** JMAP `VacationResponse`, Gmail Vacation, MS Graph Automatic Replies, ManageSieve RFC 5230 `vacation`, and RFC 3834 loop-proof Local Fallback; SSRF-safe Google Drive, OneDrive, and Nextcloud (`OCS-APIRequest`) share links guarded by `VerifiedOutbound`.

</details>

<details>
<summary><strong>Calendars, iMIP Invitations, Contacts &amp; Unified Files</strong></summary>

- **Calendars & Invitations (`calendar-engine`):** RFC 5545 iCalendar & RFC 8984 JSCalendar codecs, Exchange `GlobalObjectId` `series_uid` normalization, bounded O(1)-fast-forwarding `RRULE` expander, surgical `.ics` & 6-bit Graph `EditedFields` `PATCH`, CalDAV / Google Calendar / Graph / JMAP drivers, RFC 9074 / MS-OXORMDR reminders, and **`AnswerRoute`** (`NativeCalendarApi`, `ImipEmailReply`, `NativeAndImip`, `LocalOnly`) iMIP coordinator.
- **Contacts & Directory (`contacts-engine`):** vCard 2.1/3.0/4.0 codec (QP, `ITEMn.X-ABLabel`, JSContact), **surgical line-indexed vCard patcher** preserving untouched `X-*` properties byte-for-byte, CardDAV / Google People / Graph / JMAP drivers, **3-way ETag `412` conflict merge**, prospective **Learned Contacts** autocomplete (`tokio::try_join!`), and bulk `.vcf` deduplicating import.
- **Unified Files & Attachment Drive (`files-engine`):** WebDAV (`PROPFIND`, RFC 3744 ACLs, `LOCK`/`If`/`UNLOCK`, `MOVE`/`COPY`) + JMAP `FileNode` (`SubmissionOnce`), crash-safe **`uncertain` WAL recovery** reconciling mid-wire drops without clobbering, and a scoped read-only **Mail Attachment Full-Text Virtual Drive** (`/by-date/`, `/by-sender/`, `/by-thread/`, `/by-type/`).

</details>

<details>
<summary><strong>AI, DOM-Safe Translation, MCP Server, Imports &amp; Snapshots</strong></summary>

- **Translation & AI (`ai-translate`):** AST-level DOM-safe HTML/Markdown translation preserving `<a href>`, `<code>`, `<pre>`, URLs, and emails with CSPRNG collision-free PII redaction and 15-day content-hashed caching (DeepL, LibreTranslate, OpenAI-compatible LLM); streaming SSE `/v1/chat/completions`, **hallucination URL/email/phone diffing** against source threads, and **4-tier inbox routing**.
- **MCP Server (`api-mcp` on `rmcp 3.13`):** Dual **stdio** and **Streamable HTTP (`/mcp`)** server dynamically filtering `tools/list` & `tools/call` by `EffectivePermissions` & `SendMode`, with per-response 128-bit OS CSPRNG **prompt-injection spotlighting** and fixed-point delimiter-spoofing neutralization.
- **Migration & Snapshots (`migration-snapshots`):** Streaming `mboxrd` (RFC 4155), Maildir (`:2,DFPRST`), Thunderbird, K-9 `.k9s`, Apple Mail `.emlx`, `.eml`, and zip-slip/zip-bomb-hardened `.zip` importers, plus atomic SHA-256 manifest-verified DB+CAS backup & restore snapshots.

</details>

---

## Quickstart

### 1. Run `corvusd` Locally (Zero-Daemon SQLite)

```bash
# Default: embedded SQLite (WAL + FTS5 + cosine RRF) & PermissionPreset::Standard
DATABASE_URL="sqlite://./data/corvus.db" cargo run -p corvusd
```

Switch to **PostgreSQL 17 / Neon Serverless (`pgvector`)** with zero code changes:

```bash
DATABASE_URL="postgres://user:pass@ep-example.neon.tech/corvus?sslmode=require" \
  cargo run -p corvusd
```

Explore the live **OpenAPI 3.1 Scalar UI** at **`http://127.0.0.1:8080/docs`** (and raw schema at `/openapi.json`).

### 2. Operate with `mailctl`

```bash
# Save your Bearer token securely (0600 credentials file)
cargo run -p mailctl -- auth set-token --bearer-token "cvk_..."

# Check daemon health, storage backend, and caller capabilities
cargo run -p mailctl -- status --output table

# Inspect or live-update L1 instance policy (standard default, zero restart)
cargo run -p mailctl -- policy get
cargo run -p mailctl -- policy set --preset standard

# List accounts & query mail with built-in pure-Rust --jq filtering
cargo run -p mailctl -- accounts list --output table
cargo run -p mailctl -- mail list --account acc_019... --jq '.items[] | .subject'

# Review outbound approval queue or tail real-time SSE events
cargo run -p mailctl -- approvals list
cargo run -p mailctl -- events watch
```

### 3. Deploy with Docker Compose

```bash
cp deploy/.env.example deploy/.env

# Profile A: Zero-daemon SQLite (single container)
docker compose -f deploy/compose.yaml --profile sqlite up -d

# Profile B: Horizontally scaled PostgreSQL 17 (pgvector) + separate server & worker roles
docker compose -f deploy/compose.yaml --profile postgres up -d
```

---

## Workspace Topology

Corvus is organized as **22 modular Rust 2024 crates** (`394` `.rs` files, `169,283` LOC, every file `<= 903` lines) with strict dependency inversion verified by `cargo tree`:

| Layer | Crate | Responsibility | DB Deps |
| --- | --- | --- | :---: |
| **Core** | [`crates/core-model`](crates/core-model) | 25 typed UUIDv7 IDs, 5 domain models, 4-layer `PermissionSet`, guardrails, RFC 9457 errors | `0` |
| **Core** | [`crates/storage-core`](crates/storage-core) | 10 segregated async storage & coordination ports (`StorageBundle`) + RRF fusion | `0` |
| **Infra** | [`crates/blob-cas`](crates/blob-cas) | Streaming SHA-256 `LocalPosixCas` & S3 `ObjectStoreCas` + HKDF AES-256-GCM `KeyringVault` | `0` |
| **Infra** | [`crates/runtime-net`](crates/runtime-net) | `EndpointRuntime`, 4-vector SSRF DNS, greeting-safe proxies, OAuth broker, autoconfig, watchdogs | `0` |
| **Infra** | [`crates/mime-context`](crates/mime-context) | MIME parser, 4-stage DOM slicer, rPGP/S-MIME, OTP trie, signals, composer, photo shrinker | `0` |
| **Storage** | [`crates/storage-conformance`](crates/storage-conformance) | 6 backend-agnostic Liskov Substitution conformance suites verifying all 10 ports | `0` |
| **Storage** | [`crates/storage-sqlite`](crates/storage-sqlite) | Embedded SQLite 3.54+ (`sqlx 0.9`) adapter: WAL, FTS5, cosine RRF, atomic leases | `sqlite` |
| **Storage** | [`crates/storage-postgres`](crates/storage-postgres) | PostgreSQL 17 / Neon (`sqlx 0.9`) adapter: `pgvector`, `lz4`, `SKIP LOCKED`, `LISTEN/NOTIFY` | `postgres` |
| **Engine** | [`crates/engine`](crates/engine) | `ScopedWorkspace`, linear `VerifiedOutbound<T>`, 5 driver traits, threading, workflows, hybrid search | `0` |
| **Drivers** | [`crates/drivers-mail`](crates/drivers-mail) | IMAP4rev2/M365 Shared Mailboxes, SMTP (`data_dot_sent`), MTA relays, POP3, Local Archive | `0` |
| **Drivers** | [`crates/drivers-jmap`](crates/drivers-jmap) | JMAP RFC 8620/8621 MailDriver (`Email/changes`, `EventSource` SSE, `HOLDFOR`, wildcards) | `0` |
| **Drivers** | [`crates/drivers-cloud-mail`](crates/drivers-cloud-mail) | Gmail REST v1 (quota pacing, `history.list`, watch) & MS Graph (`ImmutableId`, delta sync) | `0` |
| **Domains** | [`crates/rules-engine`](crates/rules-engine) | 2-phase sorter, longest-prefix Sieve/Gmail/Graph offload, 5-backend OOO, Cloud Share Links | `0` |
| **Domains** | [`crates/calendar-engine`](crates/calendar-engine) | iCalendar/JSCalendar, bounded `RRULE`, surgical patch, 4 calendar drivers, reminders, iMIP | `0` |
| **Domains** | [`crates/contacts-engine`](crates/contacts-engine) | Surgical vCard 2.1–4.0 patcher, 4 contacts drivers, 3-way ETag merge, learned directory | `0` |
| **Domains** | [`crates/files-engine`](crates/files-engine) | WebDAV (`LOCK`/`If`/ACL), JMAP `FileNode`, `uncertain` WAL recovery, Attachment Virtual Drive | `0` |
| **AI & Mig** | [`crates/ai-translate`](crates/ai-translate) | DOM-safe translation (DeepL/LibreTranslate/LLM), streaming AI, hallucination diff, 4-tier routing | `0` |
| **AI & Mig** | [`crates/migration-snapshots`](crates/migration-snapshots) | `mboxrd`/Maildir/Thunderbird/K-9/`.emlx`/`.zip` importers & SHA-256 DB+CAS snapshots | `0` |
| **Surfaces** | [`crates/api-http`](crates/api-http) | Axum 0.8 OpenAPI 3.1 REST + Scalar `/docs` + SSE + WebSockets + Standard Webhooks v1 | `0` |
| **Surfaces** | [`crates/api-mcp`](crates/api-mcp) | `rmcp` stdio + Streamable HTTP `/mcp` server with dynamic RBAC & CSPRNG spotlighting | `0` |
| **Surfaces** | [`crates/mailctl`](crates/mailctl) | Operator CLI (`clap 4.5`, completions, `--jq`, JSON/YAML/table, 3-path PKCE OAuth) | `0` |
| **Root** | [`crates/corvusd`](crates/corvusd) | Composition root binary (`DATABASE_URL`, `CORVUS_ROLE=all\|server\|worker\|mcp`, worker loop) | `both` |

---

## Configuration Reference

Core environment variables for `corvusd` (see [`deploy/.env.example`](deploy/.env.example) for the complete list):

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite://./data/corvus.db` | Selects `SqliteStorage` (`sqlite://`) or `PostgresStorage` (`postgres://` / `postgresql://`) |
| `CORVUS_BIND_ADDR` | `127.0.0.1:8080` | HTTP / Scalar / SSE / WebSocket / MCP listen address |
| `CORVUS_ROLE` | `all` | Process role: `all`, `server`, `worker`, or `mcp` |
| `CORVUS_INITIAL_PRESET` | `standard` | Initial L1 policy preset (`full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`) |
| `CORVUS_CAS_BACKEND` | `local` | Blob CAS backend: `local` (POSIX) or `s3` (`object_store` S3-compatible) |
| `CORVUS_VAULT_KEY_HEX` | *(auto `0600` file)* | 256-bit master key for `KeyringVault` (or `CORVUS_VAULT_KEY_BASE64`) |
| `CORVUS_BOOTSTRAP_TOKEN_FILE` | *(optional)* | Atomic `0600` path to write first-run bootstrap admin token |

---

## Verification & Quality Gates

Every commit on `main` passes all six local and CI gates:

```bash
# 1. Hard <= 999 LOC ceiling across all 394 Rust files
./scripts/check_file_lengths.sh --max-lines 999

# 2. Strict Rust formatting
cargo fmt --all -- --check

# 3. Zero-warning Clippy across all crates and targets (#![forbid(unsafe_code)])
cargo clippy --workspace --all-targets -- -D warnings

# 4. Supply-chain & permissive-license audit (zero advisories, zero LGPL/GPL/AGPL)
cargo deny check

# 5. Full workspace unit, mock-protocol, security-regression, and OpenAPI zero-drift tests (436 passing)
cargo nextest run --workspace

# 6. Optional: run shared storage-conformance suite against live PostgreSQL 17 / Neon
TEST_POSTGRES_URL="postgres://user:pass@localhost:5432/corvus_test" \
  cargo nextest run -p storage-postgres -- --ignored
```

---

## Documentation

Start at the **[Documentation Hub (`docs/README.md`)](docs/README.md)** for full links to:

- **[SPEC.md](SPEC.md)** — Locked v1 architecture, permission matrix & API specification
- **[GLOSSARY.md](GLOSSARY.md)** — Canonical ubiquitous domain language
- **[docs/operations.md](docs/operations.md)** — Deployment, backup/snapshot, key rotation & monitoring runbook
- **[docs/adr/](docs/adr/)** — Architecture Decision Records (`0001`–`0003`)
- **[docs/endpoints/](docs/endpoints/)** — 16 endpoint, protocol, and wire-contract references
- **[docs/prds/](docs/prds/)** — 18 subsystem PRDs with Mermaid data-flow diagrams
- **[openapi/openapi.v1.json](openapi/openapi.v1.json)** — Committed OpenAPI 3.1.0 contract

---

## License

Dual-licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option.
