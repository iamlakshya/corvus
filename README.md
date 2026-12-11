<p align="center">
  <img src="docs/assets/corvus-header.png" alt="Corvus — headless communications engine in Rust" width="100%" />
</p>

<p align="center">
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-1.95%2B-18181b?style=flat-square" alt="Rust 1.95+" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/unsafe__code-forbid-18181b?style=flat-square" alt="forbid unsafe_code" /></a>
  <a href="openapi/openapi.v1.json"><img src="https://img.shields.io/badge/openapi-3.1-18181b?style=flat-square" alt="OpenAPI 3.1" /></a>
  <a href="LICENSE-APACHE"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-18181b?style=flat-square" alt="MIT OR Apache-2.0" /></a>
</p>

Corvus is a self-hosted Rust daemon (`corvusd`), CLI (`mailctl`), and embeddable MCP server crate (`api-mcp`) that puts mail, calendars, contacts, files, and filtering rules behind HTTP, WebSocket, SSE, webhook, and MCP interfaces.

It is written clean-room in Rust 2024 (`#![forbid(unsafe_code)]`, dual-licensed MIT / Apache-2.0). The core engine does not import any database driver or branch on mail providers. Swap between embedded SQLite and PostgreSQL 17 / Neon with `DATABASE_URL`, and connect IMAP, JMAP, Gmail, Microsoft Graph, POP3, CalDAV, CardDAV, WebDAV, or ManageSieve accounts without rewriting callers.

---

## Architecture

```mermaid
flowchart TB
    subgraph Surfaces
        HTTP["api-http (REST, Scalar, SSE, WS, Webhooks)"]
        MCP["api-mcp (rmcp stdio & /mcp)"]
        CLI["mailctl CLI"]
    end

    Daemon["corvusd (DATABASE_URL composition root)"]

    subgraph Core["Engine & domain crates (0 DB deps)"]
        Engine["engine (ScopedWorkspace, VerifiedOutbound, search)"]
        Domains["rules · calendar · contacts · files · ai-translate · migration"]
        Drivers["drivers-mail · drivers-jmap · drivers-cloud-mail"]
    end

    subgraph Storage["Interchangeable storage (storage-core traits)"]
        SQLite["storage-sqlite (WAL, FTS5, cosine RRF)"]
        PG["storage-postgres (PG 17 / Neon, pgvector, SKIP LOCKED)"]
        CAS["blob-cas (POSIX / S3) + KeyringVault"]
    end

    HTTP & MCP --> Engine
    CLI --> HTTP
    Daemon --> HTTP & SQLite & PG & CAS
    Domains --> Engine
    Engine --> Drivers
    SQLite & PG --> CAS
```

Every crate outside `storage-sqlite`, `storage-postgres`, and `corvusd` depends only on the 10 async repository traits in [`crates/storage-core`](crates/storage-core). Both storage backends run against the shared storage conformance suite in [`crates/storage-conformance`](crates/storage-conformance).

---

## Outbound safety and permissions

Corvus defaults to the `standard` permission preset rather than locking instances into `read_only`. Permissions evaluate in four layers as `(Preset | AllowExtra) & !Forbid`, intersected with per-principal container scopes.

Any code path that sends mail, dispatches an iMIP calendar reply, or mints an external cloud share link must consume a single-use, non-`Clone` `VerifiedOutbound<T>` witness produced by `GuardrailGate`. Drivers cannot be called directly with raw payloads.

```mermaid
sequenceDiagram
    participant Caller as REST / MCP / CLI
    participant WS as ScopedWorkspace
    participant Gate as GuardrailGate
    participant Store as Storage & CAS
    participant Driver as Driver

    Caller->>WS: send_message(req, Idempotency-Key)
    WS->>Gate: verify_mail_outbound(payload_sha256)
    Gate->>Store: reserve idempotency key, check rate caps & RFC 3834
    alt SendMode::ApprovalQueue
        Gate->>Store: store MIME blob & open ApprovalRequest
        Gate-->>Caller: 200 approval_required
        Caller->>WS: approve_send (must be a distinct principal)
        WS->>Gate: mint VerifiedOutbound
    else SendMode::Autonomous
        Gate-->>WS: mint VerifiedOutbound
    end
    WS->>Driver: send_raw(VerifiedOutbound)
    alt post-dispatch drop (post-dot SMTP / HTTP 5xx / timeout)
        Driver-->>WS: AmbiguousSend (never retried)
        WS->>Store: park MaybeSent + audit record
    else accepted
        Driver-->>WS: receipt (or JMAP HOLDFOR id)
        WS->>Store: complete idempotency & emit message.sent outbox event
    end
```

Presets can be changed live via `PUT /v1/policy` or `mailctl policy set`:

| Preset | Read | Triage & drafts | Outbound send | Admin |
| --- | --- | --- | --- | --- |
| `full` | Yes | Yes | Subject to `SendMode` | Yes |
| `standard` (default) | Yes | Yes | Subject to `SendMode` | No (opt-in) |
| `triage_and_draft` | Yes | Yes | No | No |
| `triage_only` | Yes | Triage only | No | No |
| `read_only` | Yes | No | No | No |
| `custom` | Explicit bitmask | Explicit | Explicit | Explicit |

---

## What is implemented

### Mail, context, and search

Classic mail protocols live in `drivers-mail`: IMAP4rev2 and rev1 (`QRESYNC`, `CONDSTORE`, `IDLE` renewal, `LIST-STATUS`, selective `BODYSTRUCTURE`, Exchange/Gmail/Proton/Dovecot quirk profiles, and M365 delegated shared mailboxes), SMTP with a `data_dot_sent` crash fence, standalone SMTP and HTTP MTA relays (Resend, Postmark, Mailgun, SES), POP3 (`UIDL` with a pre-`QUIT` fence), and an offline local archive driver.

Modern protocols are split across `drivers-jmap` (RFC 8620/8621 session discovery, `#resultOf` batching, `Email/changes` with `cannotCalculateChanges` recovery, wildcard identities, `HOLDFOR` delayed sends and cancellation, and `EventSource` SSE push) and `drivers-cloud-mail` (Gmail REST v1 with quota-unit pacing, `history.list` draft-churn coalescing, `404` recovery, and Pub/Sub watch decoding; Microsoft Graph Mail with `Prefer: IdType="ImmutableId"`, shared mailboxes, delta sync, and upload sessions for messages over 3 MiB).

Inbound and outbound message processing lives in `mime-context`, covering selective `BODYSTRUCTURE` planning, RFC 3676 `format=flowed`, a four-stage HTML DOM slicer that strips hidden-CSS prompt injections while preserving inline replies as Markdown segments, pure-Rust OpenPGP/MIME (`pgp`) and S/MIME inspection, `Authentication-Results` vouching, zero-regex OTP extraction, RFC 8058 one-click unsubscribe verification, and EXIF-stripping photo downscaling.

Hybrid search (`engine/src/search`) combines a Gmail-syntax query parser, a three-valued monotonic server-search compiler (`All | Nothing | Some`) targeting IMAP, JMAP, Gmail, and Graph with exact local post-filtering, BM25 + vector RRF fusion, OpenAI-compatible and local embedders, and scoped saved searches.

### PIM, rules, files, AI, and MCP

`rules-engine` implements two-phase rule evaluation, longest-prefix offloading to ManageSieve (RFC 5804), JMAP Sieve (RFC 9661), Gmail Filters, and MS Graph rules with a pure-Rust local Sieve fallback, five-backend vacation responders (including an RFC 3834 local fallback), and Google Drive, OneDrive, and Nextcloud share links.

`calendar-engine` handles iCalendar and JSCalendar codecs, Exchange `GlobalObjectId` normalization, bounded `RRULE` expansion, surgical `.ics` and 6-bit Graph `EditedFields` patching, CalDAV/Google/Graph/JMAP drivers, RFC 9074 reminders, and `AnswerRoute` iMIP/iTIP replies. `contacts-engine` parses vCard 2.1, 3.0, and 4.0 with a line-indexed surgical patcher that preserves unknown `X-*` and Apple `ITEMn.X-ABLabel` properties, alongside CardDAV/Google People/Graph/JMAP drivers, three-way ETag `412` conflict merging, learned contact autocomplete, and bulk `.vcf` deduplication.

`files-engine` provides WebDAV (`PROPFIND`, RFC 3744 ACLs, `LOCK`/`If`/`UNLOCK`, `MOVE`/`COPY`), JMAP `FileNode`, a crash-safe `uncertain` WAL reconciler for dropped writes, and a read-only full-text virtual drive over scoped mail attachments.

Optional intelligence and migration crates cover DOM-safe translation (DeepL, LibreTranslate, OpenAI-compatible) with PII redaction and 15-day caching (`ai-translate`), streaming `/v1/chat/completions` with hallucinated URL/email/phone diffing and four-tier routing, an `rmcp` MCP server over stdio and `/mcp` with per-caller tool filtering and CSPRNG prompt spotlighting (`api-mcp`), and `mboxrd`/Maildir/Thunderbird/K-9/`.emlx`/`.zip` importers plus SHA-256 manifest-verified DB+CAS snapshots (`migration-snapshots`).

---

## Quickstart

### Run `corvusd` locally

With embedded SQLite (zero external services):

```bash
DATABASE_URL="sqlite://./data/corvus.db" cargo run -p corvusd
```

With PostgreSQL 17 / Neon (`pgvector`):

```bash
DATABASE_URL="postgres://user:pass@ep-example.neon.tech/corvus?sslmode=require" \
  cargo run -p corvusd
```

Interactive OpenAPI 3.1 docs (Scalar) are served at `http://127.0.0.1:8080/docs` and the raw spec at `/openapi.json`.

### Use `mailctl`

```bash
cargo run -p mailctl -- auth set-token --bearer-token "cvk_..."
cargo run -p mailctl -- status --output table
cargo run -p mailctl -- policy set --preset standard
cargo run -p mailctl -- accounts list --output table
cargo run -p mailctl -- mail list --account acc_019... --jq '.items[] | .subject'
cargo run -p mailctl -- approvals list
cargo run -p mailctl -- events watch
```

### Run with Docker Compose

```bash
cp deploy/.env.example deploy/.env

# Single-container SQLite profile
docker compose -f deploy/compose.yaml --profile sqlite up -d

# PostgreSQL 17 (pgvector) + split server and worker roles
docker compose -f deploy/compose.yaml --profile postgres up -d
```

---

## Workspace layout

The workspace contains 22 crates; 19 of them have zero production database driver dependencies.

| Crate | Purpose |
| --- | --- |
| [`core-model`](crates/core-model) | Typed UUIDv7 IDs, domain models, 4-layer `PermissionSet`, guardrails, RFC 9457 errors |
| [`storage-core`](crates/storage-core) | 10 async storage traits (`StorageBundle`) and RRF fusion |
| [`blob-cas`](crates/blob-cas) | Streaming SHA-256 POSIX / S3 CAS and HKDF AES-256-GCM `KeyringVault` |
| [`runtime-net`](crates/runtime-net) | SSRF DNS policy, greeting-safe HTTP/SOCKS5 proxies, OAuth broker, autoconfig, watchdogs |
| [`mime-context`](crates/mime-context) | MIME parser, DOM slicer, OpenPGP/S-MIME, OTP scanner, signals, composer, photo shrinker |
| [`storage-conformance`](crates/storage-conformance) | Shared storage conformance suites verifying all 10 storage traits |
| [`storage-sqlite`](crates/storage-sqlite) | SQLite (`sqlx 0.9`) adapter with WAL, FTS5, cosine RRF, and atomic leases |
| [`storage-postgres`](crates/storage-postgres) | PostgreSQL 17 / Neon (`sqlx 0.9`) adapter with `pgvector`, `lz4`, `SKIP LOCKED`, `LISTEN/NOTIFY` |
| [`engine`](crates/engine) | `ScopedWorkspace`, `VerifiedOutbound`, driver traits, threading, workflows, hybrid search |
| [`drivers-mail`](crates/drivers-mail) | IMAP4rev2 (including M365 shared mailboxes), SMTP, MTA relays, POP3, local archive |
| [`drivers-jmap`](crates/drivers-jmap) | JMAP RFC 8620/8621 driver (`Email/changes`, `EventSource` SSE, `HOLDFOR`, wildcards) |
| [`drivers-cloud-mail`](crates/drivers-cloud-mail) | Gmail REST v1 and Microsoft Graph Mail (`ImmutableId`) drivers |
| [`rules-engine`](crates/rules-engine) | Two-phase sorter, Sieve/Gmail/Graph offload, local Sieve, 5-backend OOO, cloud links |
| [`calendar-engine`](crates/calendar-engine) | iCalendar/JSCalendar, bounded `RRULE`, surgical patching, 4 drivers, reminders, iMIP |
| [`contacts-engine`](crates/contacts-engine) | Surgical vCard 2.1–4.0 patcher, 4 drivers, 3-way ETag merge, learned contacts |
| [`files-engine`](crates/files-engine) | WebDAV, JMAP `FileNode`, `uncertain` WAL recovery, virtual mail attachment drive |
| [`ai-translate`](crates/ai-translate) | DOM-safe translation, streaming OpenAI-compatible client, hallucination diff, routing |
| [`migration-snapshots`](crates/migration-snapshots) | Foreign mail/account importers and SHA-256 DB+CAS snapshots |
| [`api-http`](crates/api-http) | Axum 0.8 OpenAPI 3.1 REST, Scalar `/docs`, SSE, WebSockets, Standard Webhooks v1 |
| [`api-mcp`](crates/api-mcp) | Embeddable `rmcp` stdio and Streamable HTTP `/mcp` router with RBAC filtering and spotlighting |
| [`mailctl`](crates/mailctl) | Operator CLI (`clap 4.5`, completions, `--jq`, 3-path PKCE OAuth) |
| [`corvusd`](crates/corvusd) | Daemon binary wiring storage, CAS, HTTP/Scalar/SSE/WS API, and background workers |

---

## Configuration

Core environment variables for `corvusd` (full annotated list in [`deploy/.env.example`](deploy/.env.example)):

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite://./data/corvus.db` | Backend selector (`sqlite://` or `postgres://`) |
| `CORVUS_BIND_ADDR` | `127.0.0.1:8080` | HTTP, Scalar, SSE, and WebSocket bind address |
| `CORVUS_ROLE` | `all` | Process role (`all`, `server`, `worker`, `mcp` standby) |
| `CORVUS_INITIAL_PRESET` | `standard` | Initial L1 preset (`full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`) |
| `CORVUS_CAS_BACKEND` | `local` | Blob CAS storage (`local` or `s3`) |
| `CORVUS_VAULT_KEY_HEX` | auto-generated `0600` key file | 256-bit vault master key (or `CORVUS_VAULT_KEY_BASE64`) |
| `CORVUS_BOOTSTRAP_TOKEN_FILE` | unset | Path to write first-run bootstrap admin token with `0600` perms |

---

## Development and verification

```bash
./scripts/check_file_lengths.sh --max-lines 999
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
cargo nextest run --workspace
```

To run the shared storage conformance suite against a live PostgreSQL 17 / Neon database:

```bash
TEST_POSTGRES_URL="postgres://user:pass@localhost:5432/corvus_test" \
  cargo nextest run -p storage-postgres -- --ignored
```

---

## Documentation

See [`docs/README.md`](docs/README.md) for the complete index, including:

- [`SPEC.md`](SPEC.md) and [`GLOSSARY.md`](GLOSSARY.md)
- [`docs/operations.md`](docs/operations.md)
- [`docs/adr/`](docs/adr/) (ADRs `0001`–`0003`)
- [`docs/endpoints/`](docs/endpoints/) (16 endpoint and protocol specs)
- [`docs/prds/`](docs/prds/) (18 subsystem PRDs)
- [`openapi/openapi.v1.json`](openapi/openapi.v1.json)

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
