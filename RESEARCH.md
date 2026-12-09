# First-Principles Architecture Research: Self-Hosted Unified Mail & Context API

**Research Date:** December 2026  
**Companion Documents:** Normative contract in [SPEC.md](SPEC.md) · Phased execution in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)

---

## 1. Critical Corrections to Common & Shallow Unified-Mail Assumptions

First-principles verification against official Google Workspace, Microsoft Graph, IETF (JMAP/IMAP/MIME), and Standard Webhooks specifications exposed **ten major architectural traps** that break naive unified mail engines:

1. **Google's May–Nov 2026 Gmail Quota Overhaul Changed Sync Economics by 30×:**
   - Per [Gmail API Quotas](https://developers.google.com/workspace/gmail/api/guides/quotas), new Cloud projects (≥ May 1, 2026) enforce **6,000 quota units/minute/user** (~100 units/sec, down from 15,000) and apply a **3× dynamic `format` cost**: `messages.get` costs **20 units** (`metadata`/`minimal`) vs **60 units** (`full` [the default!] or `raw`), capping full message hydration at **100 messages/min/mailbox** (~1.67 msgs/sec, down from 3,000/min). `threads.get` costs **40** (`metadata`/`minimal`) vs **120** (`full`, cheaper than `messages.get` whenever a thread has ≥ 3 messages, and does *not* support `format=raw`).
2. **Gmail OAuth Scope Asymmetry Cannot Separate "Triage Modify" from "Send" at Google's Token Layer:**
   - `gmail.labels` only edits label definitions (`labels.*`); mutating message labels (`messages.modify`, `batchModify`) or trashing mail (`messages.trash`) requires `gmail.modify` — which **inherently grants `messages.send` and `drafts.*`**. Separating *"Read + Triage (no send)"* **must** be enforced by a domain policy engine (`canSend: false`), whereas *"Read + Send (no modify)"* **is** natively separable via `gmail.readonly + gmail.send` (noting `gmail.send` rejects `drafts.*` with `403`, which require `gmail.compose` or `gmail.modify`). Furthermore, Google's post-2019 **granular consent checkboxes** allow users to uncheck requested scopes, so servers must parse `tokens.scope` from the token response rather than trusting requested scopes.
3. **Google "Desktop App" OAuth Clients Do Not Support Incremental Authorization (`include_granted_scopes=true`):**
   - Google's [Native App OAuth docs](https://developers.google.com/identity/protocols/oauth2/native-app) explicitly state installed/desktop clients cannot use `include_granted_scopes=true`, and RFC 8628 Device Flow blocks all `gmail.*` scopes. Because our **self-hosted daemon** is a confidential server, configuring a **`Web application` OAuth client** with `http://localhost:<port>/v1/auth/oauth/google/callback` (+ optional HTTPS FQDN) unlocks true incremental scope upgrades (`prompt=consent` + `login_hint`) while working across local, Tailscale, and headless SSH sessions via a 3-path CLI relay / tunnel / URL paste-back flow.
4. **`DraftId !== MessageId` (Even on Gmail):**
   - Gmail messages are immutable: every `users.drafts.update` (and every Gmail Web auto-save!) **destroys the old `message.id` (`messagesDeleted`) and mints a new `message.id` (`messagesAdded`)** while keeping `draft.id` constant. Draining all `history.list` pages and coalescing `messagesDeleted` against `messagesAdded` *before* calling `messages.get` saves 60 quota units per draft keystroke burst, and `Draft` must be modeled separately from its rotating `backingMessageId`.
5. **Provider Message IDs Mutate on Folder Move in Graph & IMAP:**
   - Microsoft Graph message IDs change on every folder move unless `Prefer: IdType="ImmutableId"` is sent on *every* REST call *and* `/subscriptions` webhook registration. Standard IMAP `(Mailbox, UIDVALIDITY, UID)` always mutates on move without RFC 8474 `OBJECTID`. Public API IDs must be **synthetic canonical IDs** (`msg_...`, `thd_...`, `mbx_...`, `dft_...`) backed by an internal re-bindable `ProviderMessageLocator` table.
6. **Gmail Reply Threading Requires Four Simultaneous Invariants:**
   - Passing `threadId` alone fails for external recipients, and passing RFC headers alone fails if `Subject` drifts. Replies must simultaneously supply: (1) outer JSON `threadId`, (2) parent's case-insensitively extracted RFC 5322 `Message-ID` header (Gmail's MTA writes `Message-Id:` — **never** use Gmail's hex `message.id`!), (3) RFC 5322 folded `In-Reply-To` and `References`, and (4) normalized matching `Subject` (`Re: <baseSubject>` RFC 2047 encoded).
7. **Plain-Text Regex Reply Stripping Destroys Context; DOM-First Slicing Wins:**
   - Raw email HTML carries 200-char `&zwnj;&nbsp;` preheader hacks, MSO conditional blocks, layout tables, tracking pixels, and client-specific quote wrappers (`.gmail_quote`, `#divRplyFwdMsg`, `div.OutlookMessageHeader`, `blockquote[type="cite"]`). Slicing quote trees in a single-pass DOM (`linkedom`) *before* GFM Markdown conversion (`turndown`) — while checking quote blocks for **interleaved inline replies** and isolating nested `message/rfc822` `.eml` attachments — produces dramatically cleaner context for downstream services and prevents indirect prompt injection.
8. **Storing 20–40 MB Attachments in PostgreSQL `bytea` Degrades Homelab Databases:**
   - Each 25 MB incompressible attachment splits into ~12,800 `pg_toast` chunks, causing >2× WAL write amplification, evicting index pages from `shared_buffers`, and bloating `pg_dump` archives. Attachments belong behind a streaming, SHA-256 content-addressed **`BlobStorePort`** (`LocalFilesystemCAS` default on a Docker volume + optional `S3CompatibleCAS` for Deuxfleurs Garage, SeaweedFS, or R2).
9. **`pg-boss` `exclusive` Queues Silently Drop Mid-Sync Wake-Ups:**
   - Calling `boss.send(..., { singletonKey: accountId })` on an `exclusive` queue while a sync job is active returns `null` and drops the trigger, stranding newly arrived mail until the next cron tick. Pairing `pg-boss` scheduling with a monotonic `pending_wakeup_seq` / `processed_wakeup_seq` lease watermark in `account_sync_state` guarantees single-writer safety with **zero lost wake-ups**.
10. **Pre-Flight Webhook URL Checks Fail Against `TTL=0` DNS Rebinding:**
    - Validating a webhook hostname before `fetch()` allows an attacker or misconfigured DNS entry to rebind to `127.0.0.1`, `169.254.169.254`, or `::ffff:169.254.169.254` on socket connect. SSRF protection must validate resolved IPs inside a custom `undici.Agent` `connect.lookup` hook with `redirect: 'error'`, unconditionally blocking loopback/IMDS/link-local while honoring operator-configured `WEBHOOK_ALLOWED_INTERNAL_CIDRS` for homelab LAN/Tailscale services.

---

## 2. Ecosystem & Architecture Benchmark

| Platform / Standard | Architecture Pattern | Strengths | Limitations for This Goal |
| --- | --- | --- | --- |
| **Nylas v2 (Legacy)** | Full cloud mirror of all raw MIME & attachments | Fast unified search across providers | Multi-TB storage bloat, multi-hour backfills, third-party cloud custody. |
| **Nylas v3** | Stateless pass-through for Gmail/Graph + 90-day rolling IMAP cache | Low vendor storage footprint | Leaky IMAP semantics (`query_imap=true`, broken threads >90d), cloud SaaS only. [Nylas v3](https://developer.nylas.com/docs/v3/) |
| **EmailEngine** | Self-hosted Node.js + Redis metadata/cursor index + on-demand body/attachment streaming + webhooks + MCP | Proven operational balance; supports Gmail API, MS Graph, IMAP/SMTP | **Commercial source-available license** (14-day trial); requires Redis; leaks IMAP `[folder, uidvalidity, uid]` move mutability in packed IDs. [EmailEngine](https://learn.emailengine.app/docs) |
| **DaMail** | MIT-licensed self-hosted mail API + signed webhooks | Permissive open source | Uses IMAP rather than native Gmail REST history/scopes; web-first enrollment. [DaMail](https://github.com/gopkg-dev/damail) |
| **JMAP (RFC 8620 / 8621) & Stalwart** | Standardized JSON model (`Mailbox`, `Thread`, `Email`, `EmailSubmission`, state tokens, keywords) | Cleanest mathematical unification of folders, labels, flags, MIME parts, and threads | Mail server protocol rather than a client-side aggregator for external Gmail/O365 accounts. [RFC 8621](https://www.rfc-editor.org/rfc/rfc8621.html) · [Stalwart](https://stalw.art/) |

### Architectural Synthesis
> **"Model JMAP Internally, Index Metadata & Clean Context in PostgreSQL, Store Binaries in SHA-256 CAS, Expose Ergonomic OpenAPI 3.1 REST + CLI + Unified Event Outbox."**

---

## 3. Five-Protocol Comparison & Adapter Extensibility Analysis

Designing interfaces around Gmail alone guarantees a rewrite when attaching Microsoft Graph, generic IMAP4rev2+SMTP, JMAP, or Proton Mail Bridge (`Gluon`). Comparing all five protocols establishes the true invariants:

| Dimension | Gmail REST API | Microsoft Graph Mail | IMAP4rev2 + SMTP | Proton Mail Bridge (`Gluon`) | JMAP (RFC 8620/8621) |
| --- | --- | --- | --- | --- | --- |
| **Native Identity & Move Stability** | Immutable hex `id` per account | **Mutates on move** unless `Prefer: IdType="ImmutableId"` is sent everywhere (including webhooks) | `(Mailbox, UIDVALIDITY, UID)` **mutates on move** unless RFC 8474 `OBJECTID` (`EMAILID`) is present | Local IMAP UIDs; `UIDVALIDITY` can reset on local vault rebuild | Immutable `Email.id` + `blobId` |
| **Organizational Model** | Non-exclusive `labelIds` on each message (`INBOX`, `TRASH`, user labels) | Exclusive `mailFolders` (`parentFolderId`) + non-exclusive `categories` | Hierarchical folders; copies across folders have independent UIDs & flags | Exposes **both** `Folders/*` (exclusive), `Labels/*` (tags), and virtual `All Mail` simultaneously | `mailboxIds: Record<Id, true>` (supports single- or multi-mailbox per server `mayCreateTopLevelMailbox` / capabilities) |
| **Unread & Flag Polarity** | **Inverted:** `UNREAD` label absence = read; `STARRED` label; no mutable `ANSWERED` label | `isRead: boolean`, `flag.flagStatus`, `isDraft` | `\Seen`, `\Flagged`, `\Answered`, `\Draft`, `$Forwarded`, custom keywords | IMAP flags synced to Proton state | `keywords: Record<string, true>` (`$seen`, `$flagged`, `$answered`, `$draft`) |
| **Threading** | Native account-wide `threadId` | Native `conversationId` (with quirks on forked subjects) | Single-folder `THREAD=REFERENCES` (RFC 5256) or optional `THREADID` (RFC 8474); **misses Sent+Inbox** | No `OBJECTID` `THREADID`; requires client header threading | Native server `Thread` object (`Thread/get`) |
| **Incremental Sync Cursor** | Account-wide `uint64` `historyId` (`404` when expired) | **Per-folder** `@odata.deltaLink` (`410` / `syncStateNotFound` when expired) | **Per-mailbox** `(UIDVALIDITY, UIDNEXT, HIGHESTMODSEQ)` via `CONDSTORE`/`QRESYNC` | IMAP `UIDNEXT` / `UIDVALIDITY` over `127.0.0.1:1143` STARTTLS (self-signed cert) | Account-wide `Email/changes` `state` token (`cannotCalculateChanges` on expiry) |
| **Push Wake-Up** | GCP Pub/Sub (`StreamingPull` or Push); `watch` expires in 7d | Graph `/subscriptions` webhook (max ~4230m ≈ 2.9d expiry) | `IDLE` (RFC 2177, per selected folder) or `NOTIFY` (RFC 5465) | Local `IDLE` over loopback | `EventSource` SSE or WebPush |
| **Archive Semantics** | `removeLabelIds: ['INBOX']` (no `Archive` system label) | `POST /messages/{id}/move` to `archive` well-known folder | `UID MOVE` to `\Archive` mailbox (RFC 6154) | Move to `Folders/Archive` or remove `INBOX` | `Email/set` replacing `inbox` ID with `archive` ID |
| **Outbound Send & `\Sent` Copy** | `messages.send` / `drafts.send` auto-stores in `SENT` | `POST /sendMail` (`saveToSentItems: true`) | **Split protocol:** SMTP `587/465` send; Postfix/Dovecot needs `IMAP APPEND \Sent`, whereas Gmail/O365 SMTP auto-saves! | Local SMTP `127.0.0.1:1025` **auto-saves to `Sent`** (explicit `APPEND` duplicates!) | `EmailSubmission/set` with `onSuccessUpdateEmail` |

### Resulting Architectural Invariants
1. **Canonical JMAP-Style `Container` + `SystemKeyword` Model:** Unify folders and labels via `Container` (`kind: 'folder' | 'label' | 'virtual'`, `role: StandardContainerRole | null`, `isExclusive: boolean`). Mark `[Gmail]/All Mail` and Proton `All Mail` as `kind: 'virtual'` to prevent 2×–4× sync duplication. Normalize flags to positive JMAP keywords (`$seen`, `$flagged`, `$answered`, `$draft`, `$junk`).
2. **Locator Indirection + Cross-Folder `ThreadResolverService`:** Store protocol coordinates in `message_locators` and `draft_locators`. Use trusted native `threadId` when provided (Gmail, JMAP); otherwise resolve conversations across `Inbox` + `Sent` + `Archive` via an incremental `Message-ID` / `In-Reply-To` / `References` union-find graph (supporting phantom ancestor nodes and **refusing** subject-only smearing of unrelated `"Invoice"` messages).
3. **Encapsulated `SentCopyPolicy`:** `CompositeImapSmtpAdapter` encapsulates `server_auto | explicit_append | auto_detect` (probing `\Sent` by pre-minted `Message-ID`) inside `MessageSendPort` so `application/` never knows SMTP and IMAP are separate protocols.

---

## 4. Verified Gmail API Quotas, Sync & OAuth Deep Dive

### 4.1 Verified Gmail REST Quota Table (Post-May/Nov 2026 Overhaul)

- **Project Limit:** `1,200,000` units/min · **Per-User Limit (new projects):** `6,000` units/min (~100 units/sec) · **Concurrent Requests:** ~50 in-flight/mailbox · **Standard Tier Cost:** `$0` (no 5,000/day cap on REST; that cap applies solely to `gmailmcp.googleapis.com`, and Google's Feb 1, 2027 AI Addendum explicitly exempts internal/self-hosted deployments).

| Gmail REST Method | Units | Operational Rule |
| --- | :---: | --- |
| `users.getProfile`, `labels.list`, `labels.get` | **1** | `labels.list` omits unread/total counts and colors — call `labels.get` (1 unit) for active system/user labels. |
| `users.history.list` (`maxResults=500`) | **2** | Primary incremental sync primitive. Always compare `historyId` via **`BigInt`**, never JS `number` or string sort. |
| `users.messages.list`, `drafts.list`, `untrash` | **5** | Always request `maxResults=500`. Note `messages.list` defaults `includeSpamTrash=false`; `drafts.list` defaults `true`. |
| `users.messages.modify` / `threads.modify` | **5 / 10** | Cheap single-item triage. |
| `users.messages.batchModify` (up to 1,000 IDs) | **50** | **Break-even rule:** loop `messages.modify` (`5 × N`) for `1–9` messages; call `batchModify` (`50` flat) for `≥ 10` messages. |
| `users.drafts.create` / `update` / `delete` | **10 / 15 / 10** | `drafts.update` rotates the underlying `message.id`! |
| `users.messages.get` (`metadata` / `minimal`) | **20** | Use for label/header checks when body is already cached. |
| `users.messages.attachments.get`, `messages.trash` | **20** | Stream large non-inlined attachment parts on demand; always call `messages.trash` (not label add `TRASH`) for proper retention. |
| `users.messages.get` (`full` / `raw`), `drafts.get` (`full` / `raw`) | **60** | **`full` is default!** Budget strictly via per-mailbox Token Bucket (`90 units/sec` refill, `600` burst, HTTP/2 concurrency `≤ 10`). |
| `users.threads.get` (`metadata` / `full`) | **40 / 120** | Does **not** support `format=raw`, but `full` (`120` units) beats `messages.get` (`60 × K`) whenever a thread has `≥ 3` messages. |
| `users.messages.send`, `drafts.send`, `watch` | **100** | Most expensive calls; gate sends with mandatory `Idempotency-Key` and sliding-window rate caps. |

> **Why HTTP/2 Multiplexing Beats `/batch/gmail/v1`:** Multipart HTTP batching saves **zero** quota units, isn't supported natively by `googleapis`, and fires 50 sub-requests simultaneously (`50 × 60 = 3,000` units in 1ms), triggering `429 Too many concurrent requests` or `403 userRateLimitExceeded`. Native HTTP/2 (`google.options({ http2: true })`) + a `90 units/sec` Token Bucket paces requests smoothly over a single TLS connection.

### 4.2 Quota-Smart Sync, Coalescing & `404` Recovery
- **Pre-Scan Baseline:** Record `getProfile().historyId` *before* initial `messages.list` backfill (default 90-day window, newest-first so recent mail is queryable in `<15s`), then run `history.list(startHistoryId=baseline)` so zero messages arriving mid-backfill are missed.
- **In-Memory History Coalescing:** Drain all `history.list` pages first; fold `labelsAdded`/`labelsRemoved` and let `messagesDeleted` cancel earlier `messagesAdded` in the same batch (eliminating 60-unit fetches on deleted auto-saved drafts); treat residual `404` on `messages.get` as benign purge.
- **2,000× Cheaper `404` Cursor Reconciliation:** When `history.list` returns `404` (expired `historyId` after extended downtime), diff window IDs via `messages.list` (`5` units / 500 IDs) and reconcile read/inbox/star membership across existing cached messages via `messages.list(labelIds=['UNREAD'])`, `['INBOX']`, `['STARRED']` (**5 units per 500 messages** instead of 20 units *per message*!).
- **Adaptive Polling + Optional Outbound `StreamingPull`:** Default to `15–30s` `history.list` polling (`4–8` units/min = `0.1%` of quota, zero GCP Pub/Sub setup). Offer GCP Cloud Pub/Sub **`StreamingPull`** (100% outbound gRPC over `443`, works behind strict homelab NAT/CGNAT, daily `users.watch` renewal + 5-min fallback poll) for `<1s` real-time delivery.

### 4.3 Homelab OAuth Lifecycle Traps
- **"Testing" (7-Day Expiry) vs. Personal "In Production":** External GCP OAuth screens in *Testing* kill refresh tokens every 168 hours. Switching a personal homelab project to *In Production* (clicking *Advanced → Go to App (unsafe)* once; 100-user cap, no CASA audit needed for personal owner use) yields persistent refresh tokens (100 live tokens/account/client limit; **revoked immediately on Google password change**, handled via `reauthorization_required` state + `account.auth_error` event).

---

## 5. DOM-First Context Extraction, Machine Signals & Loop Safety

Downstream AI agents, search indexers, and workflow automations need **clean conversational signal**, not 150 KB of nested Outlook VML tables and repeated thread history.

### 5.1 Multi-Stage Inbound Parsing Pipeline

1. **Stage 0 — Byte Bounds & Pre-Sanitization Charset Shim:** Process raw `Uint8Array` buffers (avoiding UTF-16 string heap bloat) with `postal-mime` (`maxNestingDepth: 64`, `maxPartCount: 500`, `maxHeadersSize: 512 KiB`, `forceRfc822Attachments: true`). Decode rare non-WHATWG charsets (`UTF-7`, `ISO-2022-KR/CN`, `HZ-GB-2312`) via `iconv-lite` *before* DOM parsing to prevent UTF-7 XSS smuggling.
2. **Stage 1 — Sub-Message & Crypto Provenance:** Parse attached `.eml` (`message/rfc822`) parts recursively (depth ≤ 3) into isolated `attachedMessages[]` rather than concatenating them into the parent body (preventing indirect prompt injection). Unwrap cleartext S/MIME `.p7m` (`signed-data`) and explicitly flag encrypted PGP / S/MIME envelopes (`contentUnavailableReason: 'encrypted'`). Rewrite `cid:` references to authenticated API asset URLs (never multi-megabyte inline Base64 Markdown).
3. **Stage 2 — Single-Pass `linkedom` DOM Cleaning & Quote Partitioning (Before Markdown!):**
   - Strip MSO conditional comments (`<!--[if mso]>...<![endif]-->`), `<o:*>`/`<v:*>` VML, invisible preheader padding floods (`&zwnj;&nbsp;&#847;&shy;`), hidden elements (`display:none`, `mso-hide:all`, `opacity:0`, `font-size:0`), and 1×1 tracking pixels.
   - Partition client quote wrappers — Gmail (`.gmail_quote`), Outlook (`#divRplyFwdMsg`, `#appendonsend`, `div.OutlookMessageHeader`, `div[style*="border-top:solid #E1E1E1"]` + following siblings), Apple Mail (`blockquote[type="cite"]`), Yahoo (`.yahoo_quoted`), ProtonMail (`.protonmail_quote`), Thunderbird (`.moz-cite-prefix`), Fastmail, Superhuman, HEY — **while inspecting quote trees for interleaved unquoted user replies** so inline point-by-point responses are preserved in `segments[]` with minimal `> ` quote context!
   - Unwrap layout tables (`role="presentation"`, nested tables) while keeping true data tables intact for `turndown` + `@truto/turndown-plugin-gfm`, followed by a multi-language plain-text reply/signature/disclaimer state machine (`email-reply-parser` + multi-line `"On ... wrote:"` unwrapper).
4. **Stage 3 — Rich Machine Signals:**
   - **Calendar Invites (`ical.js`):** Extract `text/calendar` (`REQUEST`, `REPLY`, `CANCEL`, `uid`, `summary`, `start`, `end`, `timezone`, `rrule`, `conferenceUrl`, `organizer`, `attendees[]`) into `calendarEvents[]`.
   - **Bounce DSNs & Trust (`mailauth` / RFC 8601):** Parse `multipart/report` (`message/delivery-status`) into structured `bounceReport` diagnostics, `List-Unsubscribe` (RFC 8058 one-click HTTPS vs `mailto:`), and `Authentication-Results` (`spf`, `dkim`, `dmarc`, `arc`).
   - **8-Check Auto-Reply Safety Gate (`signals.autoReplySafety`):** Flags null `Return-Path: <>`, `noreply@`/`mailer-daemon@`, RFC 3834 `Auto-Submitted != no`, `X-Auto-Response-Suppress`, `Precedence: bulk|list|junk`, `List-Id`/`List-Unsubscribe`, DSN/MDN reports, and per-sender rate circuit breakers.

---

## 6. SOLID Monorepo, Persistence, Webhooks & CLI Stack

| Layer | Selected Stack | Why It Wins |
| --- | --- | --- |
| **Monorepo & Compiler** | `pnpm` Workspaces + TS 5.7+ Project References (`composite`, `isolatedDeclarations`, `NodeNext`) | `@mail-api/domain` has `"dependencies": {}` — compiler-enforced DIP/ISP DAG; compiles into **one** container image (`MODE=all \| server \| worker`). |
| **Cross-Cutting Resilience** | 7-Stage Functional Port Interceptor Chain | `WithPolicyGate` $\rightarrow$ `WithIdempotency` $\rightarrow$ `WithTelemetry` $\rightarrow$ `WithCircuitBreaker` $\rightarrow$ `WithQuotaBudget` $\rightarrow$ `WithRetryBackoff` $\rightarrow$ `WithGrantRefresh`. Zero boilerplate inside protocol adapters. |
| **Database & Search** | PostgreSQL 17 + **Kysely** + SQL Migrations + `kysely-codegen` | Immutable fluent builder excels at 12-facet search, row-value keyset pagination `(received_at, id) < ($1, $2)`, weighted `tsvector` + `pg_trgm` GIN indexes, and vertical-partitioned `message_bodies` (`COMPRESSION lz4`). |
| **Jobs & Sync Locks** | **`pg-boss` v12** + `account_sync_state` Coalescing Lease + `events` Outbox | Zero Redis dependency; `pg-boss` handles cron/retries while `pending_wakeup_seq` prevents lost mid-sync triggers. |
| **Attachment Storage** | Streaming SHA-256 CAS **`BlobStorePort`** (`LocalFilesystemCAS` + `S3CompatibleCAS`) | Atomic POSIX staging + 2-level hex fanout (`/ab/cd/<sha256>`) by default; drop-in S3 adapter for Garage, SeaweedFS, or Cloudflare R2. |
| **HTTP, OpenAPI & SDK** | Fastify v5 + `@fastify/type-provider-typebox` + `@fastify/swagger` + `@hey-api/openapi-ts` | Zero-translation JSON Schema Draft 2020-12 $\rightarrow$ OpenAPI 3.1 (including top-level `webhooks:`) $\rightarrow$ drift-checked SDK + RFC 9457 Problem Details. |
| **Event Delivery** | **Standard Webhooks v1** (`thin` default + gated `context`) + `GET /v1/events` + SSE `/v1/events/stream` | `whsec_` HMAC-SHA256 with dual-secret rotation, `undici` DNS-rebinding-safe LAN SSRF filter, plus zero-port pull/SSE consumption off the same `events` table. |
| **Headless CLI** | `commander` + `@commander-js/extra-typings` + `@bomb.sh/tab` | `<20ms` cold startup, native `bash`/`zsh`/`fish`/`pwsh` completions, pipe-safe `--json`/`--ndjson`/`--jq`, deterministic exit codes, no `--token` `ps aux` leaks. |
