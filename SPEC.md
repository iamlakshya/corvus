# Corvus (`corvusd` / `mailctl`) — Unified Communications & Context Engine v1 Specification

**Repository:** `iamlakshya/corvus` (Private, Dual-Licensed `MIT OR Apache-2.0`)  
**Status:** Locked v1 Normative Architecture, Domain Glossary & API Contract  
**Companion Artifacts:** [RESEARCH.md](RESEARCH.md) · [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) · [GLOSSARY.md](GLOSSARY.md)

---

## 1. Domain Glossary (`domain-modeling` Standard)

> This section mirrors the canonical ubiquitous vocabulary maintained at [GLOSSARY.md](GLOSSARY.md) along with wire-level entity ID prefixes.

**ConnectedAccount** (`acc_`):
A user-enrolled identity representing a mailbox and its optional companion calendars, address books, file spaces, and server filter rules. A **ConnectedAccount** may bind a single unified provider (such as JMAP) or a composite of separate protocol endpoints (such as IMAP, SMTP, CalDAV, CardDAV, WebDAV, and ManageSieve).
_Avoid_: Provider account, user, tenant, connection

**EndpointBinding**:
A configured network transport and credential reference connecting a **ConnectedAccount** to one upstream protocol server for a specific **ResourceDomain**.
_Avoid_: Account type, driver config, socket

**MtaRelay** (`mta_`):
A standalone outbound mail transfer configuration used to transmit transactional or application mail independently of any synced **ConnectedAccount**.
_Avoid_: Outbound account, SMTP profile

**Profile** (`prf_`):
A named, color-tagged grouping of **ConnectedAccount**s (such as *Work* or *Personal*) that scopes unified views, searches, **SavedSearch**es, and unread counts.
_Avoid_: Workspace, persona, folder group

**Container** (`mbx_`):
A mailbox folder, provider label, or virtual view within a **ConnectedAccount** that holds or categorizes **Message**s.
_Avoid_: Folder, label, tag, directory

**Thread** (`thd_`):
A chronological conversation of related **Message**s and **Draft**s within a **ConnectedAccount**, linked either by authoritative provider conversation ID or by RFC 5322 reference headers.
_Avoid_: Conversation, chain, topic

**Message** (`msg_`):
An immutable received or sent email record with normalized envelope metadata, **Container** memberships, positive **Keyword**s, context-sliced Markdown segments, machine **Signal**s, and **Attachment**s.
_Avoid_: Email, mail item, letter

**Draft** (`dft_`):
A mutable message-in-progress with a stable public identifier whose underlying provider message locator may rotate across edits, optionally owned by a specific **Principal** until edited by another actor.
_Avoid_: Unsent message, compose session

**Locator**:
An internal-only mapping between a canonical entity (`msg_`, `dft_`, `cev_`, `ctc_`, `fil_`) and its mutable upstream protocol coordinates (such as IMAP `UIDVALIDITY`/`UID`, ETag, or Graph ID).
_Avoid_: External ID, native ID, remote key

**Invitation** (`inv_`):
An iTIP/iMIP scheduling payload (`REQUEST`, `REPLY`, `CANCEL`, `COUNTER`) carried inside a **Message** that bridges email communication to a **CalendarEvent**.
_Avoid_: ICS attachment, meeting mail

**LearnedContact** (`lct_`) vs. **SavedContact** (`ctc_`):
A **SavedContact** is an authoritative vCard/JSContact entry stored in an **AddressBook** (`abk_`); a **LearnedContact** is a prospective recipient/sender affinity record derived from mail traffic without mutating any **AddressBook**.
_Avoid_: Auto-contact, shadow contact, suggestion

**ServerRule** vs. **EngineRule** (`rul_`):
A **MailRule** defines ordered inbox matching conditions and triage actions; its longest semantics-preserving prefix may compile into a **ServerRule** (ManageSieve, JMAP Sieve, Gmail Filter, or Graph Rule) while all rules execute authoritatively as **EngineRule**s during sync.
_Avoid_: Filter, client rule, workflow

**Principal** (`tok_`):
An authenticated caller (`Human`, `Automation`, or `AiAgent`) bearing a scoped credential whose effective capabilities equal the intersection of Instance, **ConnectedAccount**, Provider Grant, and **Principal** policies.
_Avoid_: User token, API key, client

**SendMode**:
The configurable outbound disposition policy for a **Principal**: `Disabled`, `ApprovalQueue` (durable headless review request `apr_`), or `Autonomous` (direct queued dispatch subject to **Guardrail**s and optional undo hold).
_Avoid_: Read-only lock, GUI send prompt

---

## 2. Core Principles & System Architecture

1. **Provider-Agnostic Multi-Domain Core:** Supports **Mail**, **Calendar & Invitations**, **Contacts**, **Files & Attachments**, and **Rules & Workflows** across IMAP4rev2/rev1, JMAP, Gmail REST, Microsoft Graph, POP3, SMTP, CalDAV, CardDAV, WebDAV, and ManageSieve with zero `match provider` logic in domain orchestration.
2. **Configurable Zero-Dogma Access & Guardrails (Default Preset: `standard`):** There is **no hardcoded `read_only` restriction**. Instances and newly connected accounts default to **`standard`** (full read, triage, drafts, autonomous send, calendar/contacts/files/rules/AI CRUD enabled; irreversible `mail:purge` and `sieve:raw` opt-in), and operators can switch any instance, account, or token across presets (`full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`, `custom`) plus `(Preset | AllowExtra) & !Forbid` `u128` bitmasks, 3 outbound **SendMode**s (`disabled | approval_queue | autonomous`), and 7-day action undo.
3. **SOLID Database-Agnostic Persistence (`storage-core` Seams):** `crates/engine` depends exclusively on backend-neutral repository, transaction, search, lease, outbox, vault, and CAS traits in `crates/storage-core` (`DIP`, `ISP`, `LSP`). Switching between embedded zero-ops **SQLite** (`storage-sqlite`: WAL + FTS5 + SIMD vector scan) and horizontally scalable **PostgreSQL 17 / Neon** (`storage-postgres`: `pgvector` `halfvec` HNSW + `SKIP LOCKED` + `LISTEN/NOTIFY`) requires changing a single `DATABASE_URL` string in `corvusd`, verified by a shared `storage-conformance` suite.
4. **Context-Engineered & AI-Safe by Construction:** 4-stage DOM quote/MSO/0DIN-hidden-CSS slicer preserving interleaved inline replies as GFM Markdown `segments[]`, `.eml` provenance isolation, statistical `Authentication-Results` vouching, OTP extraction, DSN/ARF parsing, and optional MCP untrusted spotlighting + AI hallucination link/phone diffing.
5. **Thermo-Nuclear Code Modularity:** 14-crate Cargo workspace DAG with `#![forbid(unsafe_code)]` and a CI-enforced **`< 1,000` lines per `.rs` file** ceiling.

---

## 3. Cargo Workspace Topology & Module Seams

```text
corvus/
├── GLOSSARY.md                       # Canonical ubiquitous language (domain-modeling skill)
├── Cargo.toml                        # Rust 2024 edition, workspace lints, pinned deps
├── openapi/openapi.v1.json           # Committed OpenAPI 3.1.0 + webhooks spec (CI zero-drift checked)
├── docs/
│   ├── adr/                          # High-bar Architecture Decision Records
│   ├── prds/                         # Per-PR Product Requirement & Mermaid Data-Flow Docs
│   └── endpoints/                    # Domain-grouped endpoint & webhook reference docs
└── crates/
    ├── core-model/                   # ZERO I/O deps! Prefixed UUIDv7s, entities, PermissionSet, Guardrails
    ├── storage-core/                 # ZERO DB-driver deps! Segregated SOLID traits (MailStore, SearchStore, LeaseStore, CasStore...)
    ├── storage-conformance/          # Backend-agnostic LSP contract suite executed against every DB adapter
    ├── storage-sqlite/               # Embedded zero-daemon adapter (WAL + FTS5 + SIMD cosine RRF + atomic leases)
    ├── storage-postgres/             # Scalable cloud/Neon/homelab adapter (Postgres 17 + pgvector HNSW + SKIP LOCKED + NOTIFY)
    ├── blob-cas/                     # Streaming SHA-256 CAS (LocalPosixCas + S3/R2/Garage via object_store) + AES-256-GCM Vault
    ├── mime-context/                 # mail-parser, mail-builder, mail-auth, calcard, pgp, cms, DOM slicer, OTP
    ├── runtime-net/                  # EndpointRuntime: TokenBroker, Quota, Backoff, Breaker, Proxies, SSRF DNS, Autoconfig
    ├── engine/                       # ScopedWorkspace + Mail/Calendar/Contacts/Files/Rules/Search/AI (depends ONLY on storage-core!)
    ├── drivers-mail/                 # imap-next (+ M365 Shared & QuirkProfile), jmap, gmail, graph, pop3, mail-send
    ├── drivers-pim-files/            # libdav (CalDAV/CardDAV/WebDAV), Google Cal/People/Drive, Graph Cal/Contacts/Drive, Sieve
    ├── api-http/                     # axum 0.8 + utoipa 5 + Scalar + SSE + WS + RFC 9457 + Webhooks/VRL/NATS
    ├── api-mcp/                      # rmcp 3.x (stdio + Streamable HTTP /mcp) with dynamic permission-filtered tools
    ├── corvusd/                      # Composition root & watchdog supervisor (DATABASE_URL selects sqlite vs postgres; ROLE=all|server|worker|mcp)
    └── mailctl/                      # clap 4.5 + CompleteEnv + embedded jaq-core headless CLI
```

### 3.1 Five Coarse Domain-Slice Driver Traits (`crates/engine`)
A `ConnectedAccount` resolves at runtime to `AccountDrivers`, where every driver delegates wire resilience (single-flight OAuth refresh, token-bucket quota pacing, `Retry-After` backoff, circuit breaking, proxy tunneling, and SSRF validation) to concrete `runtime_net::EndpointRuntime`:

| Driver Trait | Implementations | Key Capabilities Encapsulated |
| --- | --- | --- |
| `MailDriver` | `ImapMailDriver` (+ `ServerQuirkProfile` for Exchange/Proton/Generic), `JmapMailDriver`, `GmailRestDriver`, `GraphMailDriver`, `Pop3MailDriver`, `LocalArchiveDriver` | Container sync & CRUD, windowed backfill + cursor delta sync (`IDLE`/`StreamingPull`/`EventSource`/`UIDL`), selective `MimePlan` body/attachment streaming, triage mutations, server search, draft rotation, and `VerifiedOutbound<RawMime>` send (+ `SentCopyPolicy` & JMAP `HOLDFOR`). |
| `CalendarDriver` | `CalDavDriver`, `GoogleCalendarHybridDriver`, `GraphCalendarDriver`, `JmapCalendarDriver` | Calendar discovery, delta/sync-token pull, surgical `.ics` / bitmask `PATCH`, occurrence overrides, native vs iMIP RSVP, cross-client alarm ack/snooze, online meeting creation. |
| `ContactsDriver` | `CardDavDriver`, `GooglePeopleOrCardDavDriver`, `GraphContactsDriver`, `JmapContactsDriver` | Address book discovery, sync-token/delta pull, lossless vCard/JSContact create/patch/delete, contact groups, ETag conflict capture. |
| `FilesDriver` | `WebDavFilesDriver`, `JmapFilesDriver`, `CloudShareDriver` (GDrive, OneDrive, Nextcloud) | Space/tree sync, streaming `AsyncRead` upload/download, WebDAV `LOCK`/`If` & ACLs, JMAP `blobId` dedup copy, chunked resumable share-link creation/revocation. |
| `ServerRulesDriver` | `ManageSieveDriver` (`io-managesieve`), `JmapSieveDriver`, `GmailFiltersDriver`, `GraphRulesDriver` | Longest-prefix `MailRule` offload, non-destructive user script chaining (`include :personal :optional`), raw Sieve CRUD/validation, and 5-backend server Vacation/Auto-Reply configuration. |

---

## 4. Configurable Permission & Guardrail System (`ScopedWorkspace`)

### 4.1 Four-Layer Configurable Intersection (15ns Bitwise Evaluation)
Every policy layer (`L1 Instance Config`, `L2 ConnectedAccount Policy`, `L3 Verified Provider Grant`, `L4 Principal Policy`) uses the identical composable schema:

```rust
pub struct PolicyLayer {
    pub preset: PermissionPreset,    // Full | Standard | TriageAndDraft | TriageOnly | ReadOnly | Custom
    pub allow_extra: PermissionSet,  // u128 bitflags across mail:*, calendar:*, contacts:*, files:*, rules:*, ai:*, admin:*
    pub forbid: PermissionSet,       // Explicit forbid ALWAYS wins: (preset.bits() | allow_extra) & !forbid
}
// EffectivePermissions = L1.resolve() & L2.resolve() & L3.grant_ceiling() & L4.resolve()
```

| Preset | Included Capabilities | Typical Use Case |
| --- | --- | --- |
| **`full`** | All `mail:*` (incl. `mail:purge` & `sieve:raw`), `calendar:*`, `contacts:*`, `files:*`, `rules:*`, `workflows:*`, `ai:*`, `webhooks:*`, `admin:*` (`SendMode::Autonomous`) | Unrestricted self-hosted operator / full client replacement |
| **`standard`** *(Recommended Default)* | Full read/triage/draft/send (`Autonomous`), calendar/contacts/files/rules/workflows/AI CRUD; requires explicit `allow_extra` only for irreversible `mail:purge` and `sieve:raw` | Everyday homelab API, `mailctl`, web/desktop apps, trusted backend services |
| **`triage_and_draft`** | Read across domains + `mail:triage`, `mail:draft:own`, `workflows:snooze`, `SendMode::ApprovalQueue` | Autonomous AI inbox assistant with human send approval |
| **`triage_only`** | Read + `mail:mark`, `mail:move`, `mail:label` (no drafts, no send) | Sorting / labeling automation |
| **`read_only`** | `*:read` + `events:read` only (zero upstream writes; requests minimal OAuth scopes like `gmail.readonly` when enrolled in this mode) | Pure RAG / search indexer / analytics pipeline |
| **`custom`** | `0` base bits; 100% defined by `allow_extra`, `forbid`, `ResourceScope`, `SendMode`, and `Guardrails` | Micro-scoped webhooks, calendar-only bots, send-only MTA tokens |

### 4.2 Resource Scoping, Send Modes & Compile-Time `VerifiedOutbound<T>`
- **Strict Container Intersection (`ResourceScope`):** Supports account allow/denylists and container visibility rules (e.g., hiding `Spam`/`Trash` or shared namespaces from `AiAgent` principals). A message is visible **iff** *every* non-virtual container it belongs to is permitted by `ResourceScope`.
- **Configurable E2EE & Spotlighting Policy:** Per-principal `e2ee_policy` (`DecryptIfConfigured | ExposeCiphertext | WithholdEncrypted`) and `content_framing` (`StructuredJson | UntrustedSpotlighting` with CSPRNG `<<<untrusted-{hex}...>>>`).
- **Three Outbound `SendMode`s:**
  1. `Disabled` (`403 policy.send_disabled`).
  2. `ApprovalQueue` — persists draft + `send_approvals` (`apr_...`), emits `approval.requested` over SSE/WS/Webhooks, and dispatches immediately once any authorized `Human`/`Admin` principal calls `POST /v1/approvals/:id/approve`.
  3. `Autonomous` — queues directly into `scheduled_automations` (honoring configurable `undo_send_secs`, sliding-window hourly/daily rate caps, IDN-normalized recipient allow/blocklists, optional `Idempotency-Key` enforcement, and RFC 3834 bounce/mailing-list auto-reply loop blocking, stamping `Auto-Submitted: auto-replied` when `actor_kind != Human`).
- **Unforgeable Witness:** `MailDriver::send_raw`, `CalendarDriver::send_scheduling`, `FilesDriver::create_share_link`, and `MtaRelay::send` accept `VerifiedOutbound<T>` (constructible *only* inside `engine::guardrails`), guaranteeing at compile time that no route or worker can bypass guardrails.

---

## 5. SOLID Database-Agnostic Persistence (`storage-core` + Dual `SQLite` / `PostgreSQL` Adapters + CAS)

To satisfy **Dependency Inversion (`DIP`)**, **Interface Segregation (`ISP`)**, **Open/Closed (`OCP`)**, and **Liskov Substitution (`LSP`)**, `crates/engine` never imports `sqlx`, `rusqlite`, or SQL dialect types. Instead, `corvusd` wires a `StorageBundle` of segregated `storage-core` traits selected at boot via `DATABASE_URL` (`sqlite://...` or `postgres://...`), with both adapters verified against `crates/storage-conformance`:

| Segregated `storage-core` Port | Logical Entities & Operations | `storage-sqlite` Implementation (Zero-Daemon Local) | `storage-postgres` Implementation (Cloud / Neon / Multi-Worker) |
| --- | --- | --- | --- |
| **`AccountAndPrincipalStore`** | `profiles`, `connected_accounts`, `endpoint_bindings`, `account_auth_trust`, `mta_relays`, `principals`, `idempotency_records`, `principal_audit_log` + `audit_undo_ops`, `send_approvals` | `sqlx::SqlitePool` (`WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, read pool + serialized write tx) | `sqlx::PgPool` (MVCC, native `UUID` & `JSONB`) |
| **`MailStore` & `LocatorStore`** | `containers`, `labels`, `sender_identities`, `signatures`, `templates`, `blocked_senders`, `threads`, `messages` (protocol-free!), `message_refs`, `message_bodies`, `message_translations`, `drafts`, `attachments`, `returned_receipts`, `*_locators`, `mail_transfers` | Normalized membership join tables + zstd/lz4 application-transparent body compression | GIN-indexed `UUID[]`/`TEXT[]` arrays + PostgreSQL 17 native `COMPRESSION lz4` on `message_bodies` |
| **`SearchAndVectorStore`** | Unified `SearchQueryAst`, `saved_searches`, hybrid lexical + semantic Reciprocal Rank Fusion (`K = 60`) + contact-affinity boosts | Contentless `FTS5` (`bm25()`) + memory-mapped / chunked `f16` SIMD dot-product scan filtered by allowed scopes | Weighted `tsvector` + `pg_trgm` GIN + `pgvector` `halfvec` HNSW iterative index scan in a single RRF CTE |
| **`CalendarStore`, `ContactsStore`, `FilesStore`** | `calendars`, `calendar_events` (`edited_fields` bitmask, `series_uid`), `message_invitations`, `event_reminders`, `address_books`, `saved_contacts`, `contact_values`, `contact_conflicts`, `learned_contacts`, `file_spaces`, `file_nodes`, `file_operations`, `cloud_share_links` | Single unified SQLite DB (WAL concurrent readers + short write batches—no broken 3-DB foreign-key split!) | Native relational FK tables + trigram/FTS indexes |
| **`WorkflowAndLeaseStore` & `EventOutboxStore`** | `mail_rules`, `server_rule_mirrors`, `auto_replies`, `snoozes`, `reply_reminders`, `sync_checkpoints`, `sync_leases` (fenced `lease_epoch` + `pending_wakeup_seq`), `scheduled_automations`, `events` (`seq`), `webhook_subscriptions`, `webhook_deliveries` | Atomic `UPDATE ... RETURNING` lease/job claims + in-process `tokio::sync::broadcast` wakeup signal | `FOR UPDATE SKIP LOCKED` multi-node claims + `LISTEN / NOTIFY` cross-process wakeup |
| **`SecretVaultStore` & `BlobCasStore`** (`crates/blob-cas`) | Envelope-encrypted credentials (`enc:v1:<kid>:<nonce>:<ct>` with HKDF-SHA256 + AES-256-GCM AAD `(account_id, purpose)`) and streaming SHA-256 content-addressed blobs (`blobs` ref-count + `pinned` flag) | Shared across all DB backends (`LocalPosixCas` `/ab/cd/<sha256>` default or `S3CompatibleCas` via `object_store`) | Shared across all DB backends (`LocalPosixCas` or `S3CompatibleCas` for S3/R2/Garage/MinIO) |

---

## 6. Complete Headless API Contract (`/v1`, OpenAPI 3.1, SSE, WS, Webhooks, MCP & `mailctl`)

All errors return **RFC 9457 `application/problem+json`** (`{ type, title, status, detail, code, violated_layer, required_capability, remediation }`). List endpoints use HMAC-signed keyset cursors and accept `?profile_id=prf_...` or `?account_ids=acc_...`. See [docs/endpoints/README.md](docs/endpoints/README.md) for cross-cutting HTTP conventions.

### 6.1 Endpoint Catalog by Domain

| Domain | REST Endpoints (`/v1/...`) | Key Capabilities & Data Flows |
| --- | --- | --- |
| **1. System, Auth, Profiles & Principals** | `GET /health/{live,ready}`, `GET /metrics`, `GET /docs` (Scalar), `GET /v1/autoconfig`, `CRUD /v1/profiles`, `CRUD /v1/principals`, `GET /v1/audit`, `POST /v1/audit/:id/undo`, `GET /v1/approvals`, `POST /v1/approvals/:id/{approve,reject}` | Autoconfig discovery; multi-profile scoping; dynamic token & policy CRUD; 7-day reversible audit undo; headless send-approval queue. |
| **2. Accounts, OAuth, Identities, MTAs & Proxies** | `CRUD /v1/accounts`, `POST /v1/accounts/oauth/{start,exchange,external}`, `PATCH /v1/accounts/:id/policy`, `POST /v1/accounts/:id/{sync,reauth}`, `POST /v1/accounts/:id/shared-mailboxes`, `CRUD /v1/accounts/:id/identities`, `CRUD /v1/accounts/:id/signatures`, `CRUD /v1/accounts/:id/pgp-keys`, `CRUD /v1/mtas`, `POST /v1/mtas/:id/test`, `CRUD /v1/proxies` | 3-path PKCE OAuth (HTTPS, CLI loopback, URL paste-back) + external token injection; M365 shared mailboxes; sender aliases + auto-Cc/Bcc; pure-Rust OpenPGP/S-MIME key vault; standalone MTA relays; SOCKS5/HTTP `CONNECT` proxies. |
| **3. Containers, Labels, Messages & Threads** | `CRUD /v1/containers`, `POST /v1/containers/:id/mark-all-read`, `POST /v1/containers/:id/cleanup`, `CRUD /v1/labels`, `GET /v1/messages`, `GET /v1/messages/:id`, `GET /v1/messages/:id/raw`, `GET /v1/messages/:id/attachments/:att_id`, `POST /v1/messages/:id/decrypt`, `GET /v1/threads`, `GET /v1/threads/:id`, `GET /v1/threads/:id/context` | Role overrides, visibility/sync toggles, oldest-first order; `Whole` vs `Part` mark-all-read; folder-entry-age Trash/Spam cleanup; deduplicated `ThreadContext` (`latest_markdown` turns + signals + OTP + attachments). |
| **4. Triage, Transfers, Hygiene & Receipts** | `POST /v1/messages/:id/triage`, `POST /v1/messages/batch-triage`, `POST /v1/actions/:id/undo`, `POST /v1/transfers`, `GET /v1/transfers/:id`, `GET /v1/messages/:id/unsubscribe`, `POST /v1/messages/:id/unsubscribe`, `CRUD /v1/blocked-senders`, `POST /v1/messages/:id/read-receipt` | Read/star/importance/archive/trash/spam/move/copy/label; 3-stage cross-account transfers; DKIM-verified RFC 8058 One-Click / `mailto:` unsubscribe; blocked senders with compound undo; RFC 8098 MDN respond/ignore. |
| **5. Drafts, Templates, Cloud Links, Send & Outbox** | `CRUD /v1/drafts`, `POST /v1/drafts/shrink-photos`, `CRUD /v1/templates`, `POST /v1/templates/render`, `CRUD /v1/cloud-links/connections`, `POST /v1/cloud-links/upload`, `POST /v1/messages/preflight`, `POST /v1/messages/send`, `POST /v1/messages/:id/{reply,forward}`, `POST /v1/drafts/:id/send`, `GET /v1/outbox/sends`, `POST /v1/outbox/sends/:id/{cancel,send-now,reschedule,retry}`, `POST /v1/outbox/sends/batch-retry` | Principal draft ownership handoff; JPEG `<=1600px` EXIF-stripping shrinker; `minijinja` placeholder templates; GDrive/OneDrive/Nextcloud chunked links; preflight warnings (missing subject, forgotten attachment, unfilled vars, PGP); Undo-Send, Send-Later (JMAP `HOLDFOR` + fenced worker), `dry_run`, and operator retry. |
| **6. Snooze, Reply Reminders, Rules, Sieve & OOO** | `POST /v1/threads/:id/{snooze,unsnooze}`, `GET /v1/snoozes`, `POST /v1/messages/:id/reply-reminder`, `DELETE /v1/reply-reminders/:id`, `CRUD /v1/rules`, `POST /v1/rules/reorder`, `POST /v1/rules/:id/{preview,run}`, `GET /v1/accounts/:id/server-rules`, `PUT /v1/accounts/:id/server-rules`, `CRUD /v1/accounts/:id/sieve-scripts`, `POST /v1/accounts/:id/sieve-scripts/validate`, `GET/PUT /v1/accounts/:id/auto-reply` | Auto-unsnooze on human reply; "Remind me if no reply"; 2-phase sync rules + retroactive run with undo; longest-prefix Sieve/Gmail/Graph offload + raw Sieve scripts; 5-backend server Vacation/OOO. |
| **7. Search, Saved Searches, Translation & AI** | `POST /v1/search` (`mode: local | hybrid | server`), `CRUD /v1/saved-searches`, `POST /v1/embeddings/reindex`, `GET/PUT /v1/translation/settings`, `POST /v1/messages/:id/translate`, `POST /v1/translate/text`, `GET/PUT /v1/ai/settings`, `POST /v1/ai/{summarize,quick-replies,draft,rewrite,ask,plan-rule,learn-voice}`, `POST /v1/threads/:id/route` | Gmail-DSL hybrid BM25 + `pgvector` RRF search + monotonic server search; saved searches with unread badges; DOM-safe DeepL/LibreTranslate/LLM translation; streaming SSE AI endpoints with hallucination diffing & 4-tier inbox routing. |
| **8. Calendars, Invitations & Reminders** | `CRUD /v1/calendar-connections`, `CRUD /v1/calendars`, `GET/POST /v1/calendars/:id/events`, `PATCH/DELETE /v1/calendars/:id/events/:evt_id` (`scope: this | all`), `POST /v1/calendars/:id/meetings`, `GET /v1/messages/:id/invitation`, `POST /v1/invitations/:id/respond`, `GET /v1/reminders`, `POST /v1/reminders/:id/{snooze,dismiss}` | CalDAV / Google Hybrid / Graph / JMAP sync; `RRULE` expansion & occurrence overrides; Teams/Meet creation; `AnswerRoute` iMIP coordinator; cross-client alarm snooze/dismiss. |
| **9. Contacts & Directory** | `CRUD /v1/contact-connections`, `CRUD /v1/address-books`, `CRUD /v1/contacts`, `GET /v1/contacts/:id/photo`, `POST /v1/contacts/:id/resolve-conflict`, `GET /v1/contacts/directory` (`include_learned`), `POST /v1/contacts/import` (`preview | skip | merge | duplicate`), `GET /v1/contacts/export.vcf` | CardDAV / Google People / Graph / JMAP sync; surgical vCard patch; ETag conflict resolution; learned + saved unified autocomplete; vCard 2.1–4.0 import/export. |
| **10. Files, Attachments, Import/Migration & Events** | `CRUD /v1/file-connections`, `GET /v1/file-spaces`, `CRUD /v1/file-spaces/:id/nodes`, `POST /v1/file-spaces/:id/nodes/:nid/{copy,move,lock,share}`, `GET /v1/attachments/search`, `POST /v1/imports/{scan,accounts,mail}`, `GET /v1/exports/mbox`, `POST /v1/admin/snapshots/{create,restore}`, `GET /v1/events`, `GET /v1/events/stream` (SSE), `GET /v1/ws` (WebSocket), `CRUD /v1/webhooks`, `POST /v1/webhooks/test-transform`, `POST /v1/webhooks/:id/{ping,rotate-secret,redrive}` | WebDAV & JMAP `FileNode` drive + attachment full-text search; Thunderbird/K-9/`mbox`/`Maildir`/`.eml`/`.zip` import & upload; consistent DB+CAS snapshots; pull/SSE/WS event stream + Standard Webhooks v1 (with VRL/filter transform & NATS sink). |

### 6.2 MCP Server (`crates/api-mcp`) & CLI (`crates/mailctl`)
- **MCP (`/mcp` Streamable HTTP + `mailctl mcp stdio`):** Dynamically projects only tools permitted by the caller `Principal`'s `EffectivePermissions` across 14 high-leverage intent tools (`list_accounts_and_profiles`, `search_mail`, `read_thread_context`, `triage_messages`, `manage_draft`, `send_or_request_approval`, `manage_snooze_and_reminders`, `manage_rules_and_ooo`, `query_or_edit_calendar`, `respond_to_invitation`, `search_or_edit_contacts`, `browse_or_search_files`, `ai_assist`, `undo_principal_action`).
- **`mailctl` CLI:** Consumes the OpenAPI-generated Rust client exclusively (`<4 ms` cold start, dynamic shell completions via `CompleteEnv`, embedded `jaq-core` `--jq`, `--json`/`--ndjson`/`--plain`, deterministic exit codes `0..5, 130`, and `ps`-safe secret ingestion).
