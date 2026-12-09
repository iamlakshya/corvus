# Clean-Room Reference Research: `flectar/mail`, `rustmailer`, & Headless Rust Synthesis

**Companion Artifacts:**
- Normative Rust Specification & Domain Glossary: [SPEC.md](SPEC.md) · [GLOSSARY.md](GLOSSARY.md)
- Phased PR-by-PR Implementation Plan: [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)
- Architecture Decision Records: [docs/adr/](docs/adr/)

---

## 1. Licensing & Clean-Room Engineering Boundaries

> [!CAUTION]
> **Strict Clean-Room Reimplementation Required:**
> - **`flectar/mail`** (`https://github.com/flectar/mail`) is licensed **`AGPL-3.0-only`** (strong network copyleft).
> - **`rustmailer/rustmailer`** (`https://github.com/rustmailer/rustmailer`, `rustmailer.com`) is **Proprietary / Source-Available** (*RustMailer License Agreement v1.0*, prohibiting derivative works, redistribution, or cloning).
> - **`sequoia-openpgp`** in the Rust ecosystem is **`LGPL-2.0-or-later`** (problematic for static binary distribution).
>
> Accordingly, **zero source code, SQL migrations, or proto definitions are copied from either reference repository**. We adopt only uncopyrightable protocol mechanics, RFC edge-case invariants, supervision concepts, and permissive (`Apache-2.0` / `MIT`) open-source Rust crates (including pure-Rust `pgp` [`rPGP`] and RustCrypto `cms` instead of `sequoia-openpgp` or `gpg` subprocesses).

---

## 2. Ecosystem Comparison: `flectar/mail` vs. `rustmailer` vs. Corvus

| Dimension | `flectar/mail` (`v0.2.29`) | `rustmailer/rustmailer` (`v1.7.6`) | Corvus (`corvusd` + `mailctl`) |
| --- | --- | --- | --- |
| **Primary Form Factor** | Native desktop/mobile GUI (`slint` + `blitz-dom` HTML engine); local-only Unix/Named-Pipe MCP bridge | Headless REST (`poem-openapi`) + gRPC (`poem-grpc`) email middleware + React admin SPA | **Headless-first Rust daemon (`corvusd`)**: OpenAPI 3.1 REST + Scalar UI, SSE, WebSockets, Standard Webhooks v1, MCP (`rmcp`), and `<4 ms` CLI (`mailctl`) |
| **License** | `AGPL-3.0-only` | Proprietary (14-day trial JWT lock) | **Permissive OSS (`MIT OR Apache-2.0`)**, 100% clean-room |
| **Mail Protocols** | Gmail REST, JMAP, IMAP4rev1 (`IDLE`, `LIST-STATUS`), POP3 (`UIDL`), SMTP, M365 IMAP+SMTP (incl. Shared Mailboxes), Local archive | IMAP4rev1 (polling only), SMTP, Gmail REST, MS Graph Mail REST (partial/buggy), standalone MTA relays | **All 6 + Relays:** IMAP4rev2 (`imap-next` sans-I/O, `IDLE`, `QRESYNC`, `OBJECTID`), JMAP, Gmail REST (+ optional `StreamingPull`), MS Graph Mail (`ImmutableId`) **and** M365 Shared Mailboxes, POP3, SMTP + standalone **MTA Relay Registry**, Server-Local Archive |
| **PIM & Cloud Domains** | **Full suite:** CalDAV, Google REST+CalDAV, MS Graph Calendar, CardDAV, Google CardDAV, vCard 2.1–4.0, WebDAV, JMAP `FileNode`/Blobs, Drive/OneDrive/Nextcloud share links | None | **Full suite via 5 Coarse Domain-Slice Drivers:** `MailDriver`, `CalendarDriver`, `ContactsDriver` (adding Google People + Graph Contacts!), `FilesDriver`, `ServerRulesDriver` |
| **Rules, Sieve & Workflows** | Local `MailRule` AST + Longest-Prefix compiler to ManageSieve, JMAP Sieve, Gmail Filters, Outlook Rules; 5-backend Vacation/OOO; Snooze, Undo Send, Send Later (`HOLDFOR`), Reply Reminders, Templates, Blocked Senders, Cleanup | Outbound VRL webhook script + Handlebars send templates + scheduled SMTP task; zero inbox rules, Sieve, snooze, or OOO | **Complete union:** Canonical `MailRule` + `sieve-rs` local execution + ManageSieve/JMAP/Gmail/Graph offload + raw Sieve API + 5-backend OOO + Snooze/Send-Later/Undo-Send/Reply-Reminders + `minijinja` Templates + VRL/filterable Webhooks |
| **Permissions & Access Control** | Global `AgentAccess` booleans for local MCP only; `send_draft` hardcoded to pop open a desktop GUI modal window | `enable_access_token=false` default; `AccessTokenScope` is dead code (unchecked in `ApiGuard`) | **Configurable `ScopedWorkspace` Policy Engine:** Zero hardcoded read-only lock! Operator/Account/Principal presets (`full`, `standard`, `triage_and_draft`, `read_only`, `custom`) + `(Preset \| AllowExtra) & !Forbid` `u128` bitmask + 3 send modes (`disabled`, `approval_queue`, `autonomous`) + `VerifiedOutbound<T>` compile-time witness |
| **Storage & Search** | 3 split SQLite files (`mail.db`, `calendar.db`, `files.db`, 88 objects) + single reader thread + FTS5 + CPU Candle embeddings | 3 `native_db`/`redb` KV files + `cacache` CAS; 3 separate vendor envelope tables; **zero local FTS** | **SOLID `storage-core` Traits + Interchangeable SQLite (`WAL` + `FTS5` + SIMD RRF) & PostgreSQL 17 (`pgvector` `halfvec` HNSW + `COMPRESSION lz4` + `SKIP LOCKED` + `LISTEN/NOTIFY`)** + streaming **SHA-256 CAS (`object_store` / POSIX)** |
| **Code Maintainability** | **47 files > 1,000 LOC** (`lib.rs` = **21,116 LOC**, `gmail.rs` = 7,861 LOC, `mail.rs` = 6,604 LOC); ~60 scattered `match protocol` blocks | Manual REST<->gRPC `From` duplication (~2,400 LOC); inline 100k-iter PBKDF2 on Tokio threads; swallowed `429` sync data loss | **Compiler-enforced 14-crate workspace DAG**; strict **`< 1,000` LOC file ceiling** (`thermo-nuclear` gate); zero `match provider` or SQL dialect leaks in `crates/engine` |

---

## 3. High-Value Protocol & Domain Invariants Extracted from `flectar/mail`

### 3.1 Mail Protocols, Auth, Autoconfig & Sync
1. **Orthogonal Ecosystem vs. Wire Quirk Profiles:** Separating identity/OAuth provider (`Google`, `Microsoft`, `Generic`) from protocol transport (`Imap`, `Jmap`, `GmailRest`, `GraphRest`, `Pop3`, `Smtp`)—and modeling Exchange Online (`outlook.office365.com`) as a declarative **`ServerQuirkProfile`** (`max_background_connections = 1`, `max_batch_fetch_bytes = 4 MiB`, `submission_auto_files_sent = true`, `delegated_shared_mailbox = true`)—eliminates `if provider == Microsoft` checks inside generic IMAP/SMTP code.
2. **Microsoft Entra Single-Audience Token Broker:** Entra ID refuses to issue one access token covering both `outlook.office.com` (`IMAP`/`SMTP`) and `graph.microsoft.com` (`Calendars`/`Contacts`/`Mail`/`Files`). Our `TokenBroker` caches access tokens keyed by `(AccountId, ResourceAudience)` while sharing and atomically rotating the underlying encrypted multi-resource `refresh_token` under a per-account single-flight mutex.
3. **M365 Shared Mailboxes:** Authenticates IMAP as `XOAuth2 { user: shared_email, token: owner_token }` (probing `SELECT INBOX` because Exchange accepts `AUTHENTICATE` before rejecting unauthorized mailboxes with `BAD`) and SMTP as `XOAuth2 { user: owner_email, token: owner_token }` with `MAIL FROM:<shared_address>`, holding sibling shared-mailbox sends for 60 minutes on `5.2.252 SendAsDenied` so tenant-wide throttling is never tripped.
4. **Ranked Concurrent Autoconfig + Trust Provenance:** Races `.well-known` HTTPS, `autoconfig.<domain>` HTTPS/HTTP, and Mozilla ISPDB first; falls back to DNS MX (`psl` registrable domain) + RFC 6764 `_caldavs`/`_carddavs` SRV *only* when no proxy is active (preventing DNS leaks). Any plain-HTTP, unauthenticated MX, or cross-domain SRV result sets `trusted = false` so callers require explicit host confirmation.
5. **Pre-STARTTLS Command-Injection Guard (CVE-2021-3618) & 1-Byte Proxy `CONNECT` Reader:** Every `STARTTLS` upgrade (`IMAP`, `POP3`, `SMTP`, `ManageSieve`) aborts if unread plaintext bytes remain buffered after `OK`/`+OK`/`220`. HTTP `CONNECT` proxy tunnels read headers 1 byte at a time until `\r\n\r\n` so coalesced server-speaks-first greetings are never swallowed.
6. **Crash-Safe Outbound & POP3 Fences:**
   - **SMTP `maybe_sent` Fence:** Persists `data_dot_sent = true` *before* transmitting `\r\n.\r\n`. If the connection drops before `250 OK`, recovery marks the task `uncertain` (`maybe_sent`) instead of blindly resending duplicates.
   - **POP3 `QUIT` Fence:** Flushes blobs (`sync_data`) and commits DB state *before* issuing `DELE` + `QUIT`; any error drops TCP without `QUIT` so the POP3 server rolls back deletions.
   - **Sent-Copy Idempotency:** Stamps `X-Corvus-Submission-Id` alongside `<Message-ID>`; `ExplicitAppend` probes `\Sent` before `IMAP APPEND` so retries never duplicate sent mail.

### 3.2 MIME, Context Engineering, Security & Search
1. **Selective `BODYSTRUCTURE` `MimePlan` & Edge-Case Decoders:**
   - Fetches text/calendar/MDN MIME parts selectively over IMAP without downloading multi-MB binary attachments.
   - Handles RFC 3501 single-part `whole_body` numbering (`HEADER.FIELDS` + `TEXT` rather than broken `1.MIME`), Exchange gateway-mangled `quoted-printable` (`lenient_qp_decode`), and **Gmail's double-UTF-8 trap** (Gmail REST inline `body.data` is already UTF-8 even when part headers declare `ISO-8859-1`, whereas `attachments.get` returns raw charset bytes!).
   - Disambiguates real attachments from inline `cid:` images (`Content-Disposition: attachment` wins even when Gmail/Exchange stamps a `Content-ID`).
   - Strips Unicode `Bidi_Control` (`U+202A..202E`, `U+2066..2069`) from filenames/display names to defeat `invoice_\u{202E}fdp.exe` spoofing.
2. **0DIN Hidden-CSS Prompt-Injection Defense & Quadratic HTML Guard:**
   - Caps open HTML element depth (`<= 256`) before DOM tree construction to defeat $O(D^2)$ `html5ever` stalls.
   - Strips hidden text (`display:none`, `visibility:hidden`, `opacity<=0.01`, `font-size<2px`, `color:transparent`, `mso-hide:all`, `<2px` `overflow:hidden` preheaders, offscreen `-500px` blocks) *before* Markdown conversion, LLM summarization, or MCP agent projection.
3. **Statistical `Authentication-Results` Server Vouching & RFC 8058 Unsubscribe:**
   - Reads the **topmost** `Authentication-Results` header (stripping nested RFC 5322 comments) and trusts it *only* on accounts where $\ge 80\%$ of sampled inbound mail carries MTA-stamped `Authentication-Results`.
   - Executes RFC 8058 One-Click `POST` *only* when a verified `dkim=pass` signature covers single-instance `List-Unsubscribe` and `List-Unsubscribe-Post` headers, over an SSRF-pinned HTTPS client with redirects disabled.
4. **Zero-Regex Multilingual OTP Extractor:** Character-trie lexicon + proximity tie-scorer extracting 4–10 char 2FA codes while rejecting years, prices, phone numbers, backup-code lists, URL query tokens, and Zoom/Meet passcodes.
5. **Hybrid Lexical + Vector Search with Monotonic Server Widening:**
   - Full Gmail-syntax query AST (`OR` binding tighter than space-`AND`) compiled to SQLite `FTS5` + SIMD vector scan or Postgres weighted `tsvector` + `pg_trgm` + `pgvector` `halfvec` Reciprocal Rank Fusion (`K = 60`) + contact-affinity/recency boosts.
   - Three-valued polarity algebra (`All | Nothing | Some(Q)`) guarantees server-side search translations (`IMAP SEARCH`, `Gmail`, `JMAP`, `Graph`) always form a **superset** even under nested `NOT (...)` when a protocol lacks an operator like `filename:`.

### 3.3 Rules, Sieve, Workflows, AI, Calendar, Contacts & Files
1. **Two-Phase Sync Rules + Longest-Prefix Server Rule Offload:**
   - Evaluates `MailRule`s during sync (holding notifications in `rules_waiting` up to 5m if a body rule awaits body hydration).
   - Compiles the longest exact-semantics prefix to ManageSieve (`include :personal :optional` preserving user scripts + embedding `vacation` in the same script so Cyrus/Stalwart never deactivate rules!), JMAP Sieve, Gmail Filters, or MS Graph `messageRules`, plus exposes a `raw_sieve` escape hatch.
2. **iMIP / iTIP Invitation Bridge (`AnswerRoute` + Exchange `GlobalObjectId`):**
   - Stores verbatim `.ics` per message (`message_invitations`) alongside live `calendar_events`; suppresses Spam/Trash/Blocked invites and strips organizer `VALARM`s (RFC 9671).
   - Extracts third-party UIDs and zeroes bytes `16..20` of Exchange `GlobalObjectId` (`series_uid`) so emailed `.ics` invites link directly to Microsoft Graph recurring series.
   - Routes RSVPs cleanly (`Server` for Google REST / Graph / auto-scheduling CalDAV; `ServerAndMail` for non-scheduling CalDAV; `Mail` for mail-only invites) so organizers never receive duplicate emails and foreign invites are never uploaded as user-organized events on Google/Graph.
3. **Surgical ICS & vCard Round-Tripping:**
   - Edits `.ics` (`VTIMEZONE`, `RRULE`, `RECURRENCE-ID`, `EditedFields` bitmask for Graph `PATCH`) and `.vcf` (line-indexed `EMAIL`/`TEL`) in place so third-party properties, rooms, categories, and Apple/Google extensions survive untouched; auto-rebases CalDAV ETag conflicts caused solely by concurrent guest `PARTSTAT` changes.

---

## 4. High-Value Headless Patterns Extracted from `rustmailer`

While avoiding `rustmailer`'s storage (`native_db`), polling-only sync, and auth flaws, five headless middleware patterns directly strengthen our API:
1. **Embedded Multi-Viewer OpenAPI 3.1 Portal (`/docs` via Scalar):** Zero-setup interactive API documentation served straight from `corvusd`.
2. **Standalone `MtaRelay` Profiles:** First-class transactional SMTP relay endpoints (`/v1/mtas`) usable independently of mailbox-synced `ConnectedAccount`s for app/system notifications.
3. **Outbox Task Visibility & Operator Redrive APIs:** Queryable outbound send tasks (`/v1/outbox/sends`, with `dry_run`, single retry, and time-window batch retry) and webhook delivery tasks (`/v1/webhooks/:id/deliveries`, `/redrive`).
4. **Inbound DSN (`message/delivery-status`) & ARF (`message/feedback-report`) Events:** Emitting structured `message.bounced` and `message.complaint` events alongside conversational mail events.
5. **Programmable Webhook Filtering/Shaping + Watchdogs:** Cached compiled filter/transform expressions (with `/v1/webhooks/test-transform` dry-run), optional NATS JetStream event sink alongside HTTP Standard Webhooks & SSE, and two-tier sync semaphores + sync-staleness + OS-thread Tokio heartbeat watchdogs.

---

## 5. Thermo-Nuclear Critique of `flectar/mail` & "Design It Twice" Synthesis

### 5.1 What We Refuse to Carry Over from `flectar/mail`
1. **No God-Objects or >1,000 LOC Files:** `flectar-mail-core/src/lib.rs` (21,116 lines, 214 methods) and 46 other >1k-line files mixed SQL, network calls, crypto, and protocol `match` arms. Our workspace enforces a hard **`< 1,000` line CI gate** (targeting 200–600 lines per focused module) and keeps zero business logic in the CLI/HTTP transport crates (fixing Flectar's leakage of MCP, HTML DoS sanitization, `Scope`, photo shrinking, attachment reminders, and template placeholders into its UI crate).
2. **No 3-File SQLite Split or 45-Column Protocol-Polluted `messages` Table:** Whether backed by unified WAL SQLite (`storage-sqlite`) or PostgreSQL 17 MVCC (`storage-postgres`), Corvus keeps all relational domains inside one FK-consistent database behind `storage-core` traits—eliminating cross-DB foreign-key loss and 100-patch data-repair migrations (`projection_version` on `message_bodies` allows clean background re-projection without schema surgery). Protocol coordinates live strictly in `*_locators` and `sync_checkpoints`.

### 5.2 "Design It Twice" Outcome (`codebase-design`)

```mermaid
flowchart TB
    subgraph Transports["Headless Transport Adapters (Zero Business Logic)"]
        HTTP["api-http (Axum + Utoipa OpenAPI 3.1 + SSE + WS)"]
        MCP["api-mcp (rmcp Stdio + Streamable HTTP)"]
        CLI["mailctl (Clap + Dynamic Completions + jaq)"]
        WHK["Webhook & NATS Outbox Dispatcher"]
    end

    subgraph Engine["crates/engine — Pre-Resolved ScopedWorkspace (15ns Bitmask Gate)"]
        SW["ScopedWorkspace (Principal + Policy Intersection)"]
        SM["ScopedMail"]
        SC["ScopedCalendar & InvitationCoordinator"]
        SCon["ScopedContacts"]
        SF["ScopedFiles"]
        SR["ScopedRules & Workflows (sieve-rs + Scheduler)"]
        VO["VerifiedOutbound<T> (Compile-Time Guardrail Proof)"]
    end

    subgraph Drivers["5 Coarse Domain-Slice Driver Seams"]
        MD["MailDriver (IMAP / JMAP / Gmail / Graph / POP3 / SMTP)"]
        CD["CalendarDriver (CalDAV / Google Hybrid / Graph / JMAP)"]
        ConD["ContactsDriver (CardDAV / Google People / Graph / JMAP)"]
        FD["FilesDriver (WebDAV / JMAP Blob / Cloud Links)"]
        RD["ServerRulesDriver (ManageSieve / JMAP / Gmail / Graph)"]
    end

    subgraph Infra["Shared Infrastructure (SOLID Seams)"]
        ER["runtime-net::EndpointRuntime (OAuth Broker, Quota, Retry, Breaker, SSRF DNS)"]
        SCore["storage-core (Segregated Traits) -> storage-sqlite | storage-postgres + blob-cas"]
    end

    HTTP --> SW
    MCP --> SW
    CLI --> HTTP
    SW --> SM & SC & SCon & SF & SR
    SM & SC & SF --> VO
    VO --> MD & CD & FD
    SM --> MD
    SC --> CD
    SCon --> ConD
    SF --> FD
    SR --> RD
    MD & CD & ConD & FD & RD --> ER
    SM & SC & SCon & SF & SR --> SCore
    SCore --> WHK
```

We evaluated three distinct architectures across **Depth**, **Locality**, and **Seam Placement**:
- *Option 1 (Single Command Bus + `Authorized<C>`):* Minimal 2-method surface, but bloats payloads into giant cross-domain enums and breaks streaming `AsyncRead` ergonomics for large attachments/WebDAV files.
- *Option 2 (Dynamic `TypeMap` of 20+ Micro-Facets + Stringly ABAC):* Flexible for composite accounts, but erases compile-time safety and recreates shallow wrapper explosion.
- **Winning Hybrid — Option 3 (`ScopedWorkspace` + 5 Coarse Domain-Slice Drivers + Wire `EndpointRuntime`) + Option 1's `VerifiedOutbound<T>` Witness:**
  - **Deletes ~200 Decorator Wrappers:** Moving OAuth single-flight refresh, token-bucket quota pacing, `Retry-After` backoff, circuit breaking, and 4-vector SSRF defense into concrete `EndpointRuntime` keeps drivers clean without wrapping 8 traits × 7 decorators.
  - **Composite Accounts Without `match provider`:** A `ConnectedAccount` holds `Option<Arc<dyn ...>>` for `Mail`, `Calendar`, `Contacts`, `Files`, and `ServerRules`—supporting Fastmail JMAP (all 5 from one session), ISP IMAP+SMTP+CalDAV+CardDAV+WebDAV+ManageSieve, or POP3+SMTP (with local folders, Snooze, Send-Later, and `sieve-rs` transparently synthesized by `ScopedMail`/`ScopedRules`).
  - **Configurable Zero-Dogma Policy + Compile-Time Safety:** `ScopedWorkspace` computes `(Preset | AllowExtra) & !Forbid` across Instance $\cap$ Account $\cap$ Grant $\cap$ Principal in 15ns, while `VerifiedOutbound<T>` makes bypassing rate/recipient/RFC-3834/approval-queue checks a hard Rust compile error.
