# Corvus (`corvusd` & `mailctl`)

**Clean-room, provider-agnostic, database-agnostic headless communications & context engine in Rust.**  
Dual-licensed `MIT OR Apache-2.0` · `#![forbid(unsafe_code)]` · OpenAPI 3.1 · MCP · CLI

Corvus unifies **Mail**, **Calendars & Invitations**, **Contacts**, **Files & Attachments**, and **Rules & Workflows** behind a single self-hosted Rust daemon (`corvusd`) and `<4 ms` CLI (`mailctl`). Built for homelab operators, custom mail/PIM clients, backend automations, and AI agents—with zero hardcoded `read_only` lockouts and zero database lock-in.

---

## Architecture

```mermaid
flowchart TB
    subgraph Surfaces["Headless Surfaces (Zero Business Logic)"]
        HTTP["api-http: REST /v1 · OpenAPI 3.1 + Scalar · SSE · WebSockets · Webhooks"]
        MCP["api-mcp: rmcp (stdio + Streamable HTTP /mcp)"]
        CLI["mailctl: Clap + Dynamic Completions + embedded jaq"]
    end

    subgraph Engine["Pure Domain & Policy Engine (ZERO SQL / Provider Imports)"]
        CM["core-model: Prefixed UUIDv7s · Entities · PermissionSet · Guardrails"]
        SW["engine::ScopedWorkspace: 15ns 4-Layer Policy · VerifiedOutbound<T>"]
        SC["storage-core: Segregated SOLID Repository & Coordination Traits"]
    end

    subgraph Storage["Interchangeable Storage Backends (LSP storage-conformance)"]
        SQLITE["storage-sqlite: Zero-Daemon WAL · FTS5 · SIMD Vector RRF"]
        PG["storage-postgres: Postgres 17 / Neon · pgvector HNSW · SKIP LOCKED"]
        CAS["blob-cas: Streaming SHA-256 (POSIX / S3) · AES-256-GCM Vault"]
    end

    subgraph Drivers["5 Coarse Domain-Slice Drivers (Backed by runtime-net::EndpointRuntime)"]
        MAIL["MailDriver: IMAP4rev2 (+ M365 Shared) · JMAP · Gmail · Graph · POP3 · SMTP/MTA"]
        PIM["Calendar · Contacts · Files · ServerRules: CalDAV · CardDAV · WebDAV · Google · Graph · JMAP · ManageSieve"]
    end

    HTTP & MCP --> SW
    CLI --> HTTP
    SW --> CM & SC & MAIL & PIM
    SQLITE & PG & CAS -. "implements" .-> SC
```

---

## Key Capabilities

- **Multi-Protocol Mail & Relays:** IMAP4rev2/rev1 (`IDLE`, `QRESYNC`, `OBJECTID`, M365 delegated shared mailboxes), JMAP (`HOLDFOR`), Gmail REST, native Microsoft Graph (`ImmutableId`), POP3, SMTP (`maybe_sent` fence), standalone `MtaRelay` profiles, and local archive sync.
- **Calendars & iMIP Invitations:** CalDAV, Google Calendar Hybrid, Microsoft Graph Calendar, and JMAP Calendar with surgical `.ics` round-tripping, `RRULE` overrides, Exchange `GlobalObjectId` matching, and duplicate-free `AnswerRoute` RSVPs.
- **Contacts & Unified Directory:** CardDAV, Google People, Microsoft Graph Contacts, and JMAP Contacts with lossless vCard 2.1–4.0 patching, ETag conflict resolution, and non-mutating **LearnedContact** affinity lookup.
- **Files & Attachment Virtual Drive:** WebDAV (`LOCK`/`If`, ACLs), JMAP `FileNode` blob dedup, Google Drive / OneDrive / Nextcloud share links, and full-text searchable mail attachments.
- **Rules, ManageSieve & Workflows:** Two-phase **EngineRule** evaluation with longest-prefix **ServerRule** compilation (ManageSieve, JMAP Sieve, Gmail Filters, Graph Rules), 5-backend server Vacation/OOO, Snooze, Reply Reminders, Undo-Send, Send-Later, and `minijinja` templates.
- **Context Engineering, AI & MCP:** 4-stage HTML DOM slicer with 0DIN hidden-CSS prompt-injection stripping, inline-reply-preserving GFM Markdown `segments[]`, statistical `Authentication-Results` vouching, multilingual OTP extraction, pure-Rust OpenPGP (`rPGP`) & S/MIME (`cms`), optional untrusted spotlighting, AI hallucination diffing, and permission-filtered `rmcp` MCP tools.
- **Configurable Permissions (`standard` Default):** Four-layer `(Preset | AllowExtra) & !Forbid` `u128` bitmask evaluation (`full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`, `custom`), strict `ResourceScope` container intersection, three outbound `SendMode`s (`disabled`, `approval_queue`, `autonomous`), 7-day action undo, and compile-time `VerifiedOutbound<T>` guardrail proofs.
- **SOLID DB-Agnostic Storage:** `crates/engine` depends solely on `crates/storage-core` traits. Swap between zero-daemon embedded **SQLite** and horizontally scalable **PostgreSQL 17 / Neon** via a single `DATABASE_URL` environment variable—both verified by `crates/storage-conformance`.

---

## Quickstart

> [!NOTE]
> Corvus is built iteratively across waves `PR-01` through `PR-18` (see [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)). Once `corvusd` and `mailctl` land in Wave 3, the commands below start the local daemon and CLI.

```bash
# 1. Run Corvus daemon with zero-daemon embedded SQLite (default preset: `standard`)
DATABASE_URL="sqlite://./data/corvus.db" cargo run -p corvusd

# Or point the exact same binary at PostgreSQL 17 / Neon with pgvector
DATABASE_URL="postgres://user:pass@localhost:5432/corvus" cargo run -p corvusd

# 2. Explore interactive OpenAPI 3.1 docs (Scalar UI)
open http://127.0.0.1:8080/docs

# 3. Connect an account and inspect threads via mailctl
mailctl accounts connect
mailctl threads list --profile work --json

# 4. Run the MCP server over stdio for local AI clients
mailctl mcp stdio
```

### Local Verification Gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny check licenses bans advisories
./scripts/check_file_lengths.sh --max-lines 999
cargo nextest run --workspace --all-features
```

---

## Documentation Map

- [SPEC.md](SPEC.md) — Locked v1 architecture, cargo workspace topology, permission matrix, and API catalog
- [GLOSSARY.md](GLOSSARY.md) — Canonical implementation-free ubiquitous domain language
- [RESEARCH.md](RESEARCH.md) — Clean-room protocol & architecture synthesis
- [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) — Wave-parallelized PR roadmap (`PR-01`–`PR-18`)
- [docs/adr/](docs/adr/) — High-bar Architecture Decision Records
- [docs/prds/](docs/prds/) — Per-PR Product Requirement Documents & Mermaid data-flow diagrams
- [docs/endpoints/README.md](docs/endpoints/README.md) — `/v1` HTTP, auth, RFC 9457 error, cursor, and webhook conventions

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
