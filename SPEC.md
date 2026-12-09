# Unified Mail & Context API — v1 Technical Specification

**Status:** Normative v1 Architecture & Protocol Contract  
**Companion Documents:** Evidence & protocol analysis in [RESEARCH.md](RESEARCH.md) · Phased roadmap in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)

---

## 1. System Boundary & Non-Negotiable Principles

1. **Self-Hosted Homelab First, Permissive Open Source:** Runs entirely inside the operator's infrastructure (Docker Compose, zero mandatory external cloud dependencies beyond upstream mail providers, zero Redis requirement). Licensed permissively (Apache-2.0 or MIT; default **Apache-2.0** recommended for patent/trademark clarity, configurable by repo owner).
2. **Strict Read-Only Default, Fail-Closed Capability Gating:** Every instance, newly connected account, OAuth request, and issued API token defaults to **`read_only`** (`gmail.readonly`). Triage mutations, draft management, and sending mail are governed by a **5-Layer Defense-in-Depth Policy Engine** that fails closed (`403 application/problem+json`) in `<0.5 ms` before touching upstream credentials or network sockets whenever any layer disallows the capability.
3. **Protocol-Agnostic Core (Zero-Refactor Extensibility):** Domain entities, sync state, and use cases model mail using JMAP-inspired abstractions (`Container`, `Keyword`, `Thread`, `Message`, `Draft`, `ProviderLocator`). Gmail REST is implemented in v1; Microsoft Graph, IMAP4rev2+SMTP, Proton Mail Bridge (`Gluon`), and JMAP attach via segregated capability ports without altering `@mail-api/domain`, `@mail-api/application`, or `@mail-api/contracts`.
4. **Context-Engineered for Downstream Services & Agents:** First-class DOM-first quote/signature/noise stripping, inline-reply preservation, GFM Markdown rendering, `.eml` sub-message provenance isolation, calendar invite (`.ics`) extraction, DSN bounce parsing, authentication trust signals, and RFC 3834 auto-reply loop prevention.
5. **Headless Consumption Parity:** OpenAPI 3.1 drives runtime validation, the generated TypeScript SDK, the pipe-friendly CLI (`mailctl`), Standard Webhooks v1, and a zero-inbound-port pull/SSE event stream (`/v1/events`).

---

## 2. Monorepo Topology & Compile-Time SOLID Architecture

To enforce **Dependency Inversion (DIP)**, **Single Responsibility (SRP)**, and **Interface Segregation (ISP)** structurally via the TypeScript compiler (`tsc -b` with `composite: true`, `isolatedDeclarations: true`, `module: "NodeNext"`) and `pnpm` strict symlink isolation:

```text
mail-client/
├── .github/workflows/                # Lint, typecheck, OpenAPI drift, Testcontainers CI, native amd64+arm64 GHCR
├── pnpm-workspace.yaml
├── tsconfig.base.json
├── openapi/
│   └── openapi.v1.json               # Committed OpenAPI 3.1 + webhooks spec (CI zero-drift verified)
├── packages/
│   ├── domain/                       # ZERO runtime npm deps! Entities, IDs, Segregated Ports, 5-Layer Policy Engine
│   ├── contracts/                    # TypeBox JSON Schema Draft 2020-12 definitions + RFC 9457 Problem Details
│   ├── parser/                       # postal-mime, iconv-lite shim, linkedom quote slicer, turndown GFM, ical.js, MailComposer
│   ├── application/                  # Use cases, ThreadResolverService, 7-stage Port Interceptor Pipeline
│   ├── storage-postgres/             # Kysely + SQL migrations + kysely-codegen + AES-256-GCM Vault + Outbox/Leases
│   ├── blob-store/                   # Streaming SHA-256 CAS BlobStorePort (LocalFilesystemCAS + S3CompatibleCAS)
│   ├── provider-gmail/               # Pure Gmail OAuth, HTTP/2 REST sync, StreamingPull watch, triage, draft & send
│   ├── webhook-dispatcher/           # Standard Webhooks v1 HMAC-SHA256 signer + undici DNS-rebinding-safe HTTP client
│   └── sdk/                          # Generated fetch-only TypeScript SDK (@hey-api/openapi-ts)
├── apps/
│   ├── server/                       # Fastify v5 HTTP/SSE server + OpenAPI exporter + MODE=all composition root
│   ├── worker/                       # pg-boss v12 scheduler + sync worker + outbox dispatcher + blob GC
│   └── cli/                          # mailctl CLI (commander + @bomb.sh/tab) consuming @mail-api/sdk ONLY
├── deploy/                           # Hardened multi-stage Dockerfile, compose.yaml, .env.example, backup scripts
└── docs/                             # Architecture, ADRs, Google Cloud setup, security policy, operator runbooks
```

- **Deployment Flexibility without Microservice Overhead:** All packages compile into **one non-root container image** supporting `ROLE=all` (API + worker in a single Node.js process for `<150 MB` homelab RAM) or horizontally split `ROLE=server` and `ROLE=worker` processes.
- **Boundary Invariant:** `packages/domain/package.json` declares `"dependencies": {}`. Importing `googleapis`, `fastify`, `kysely`, or `pg` in `domain` or `application` is a hard compile error.

---

## 3. Canonical Domain Model & Locator Indirection

### 3.1 Prefixed Public Identifiers & Internal Locators
All public identifiers are URL-safe prefixed TypeIDs / UUIDv7s (`acc_`, `mbx_`, `thd_`, `msg_`, `dft_`, `att_`, `evt_`, `whk_`, `tok_`). Upstream protocol coordinates never leak into REST URLs or consumer payloads; they live in `message_locators` and `draft_locators`:
- **Move Stability:** Re-binds locators transparently when Microsoft Graph or non-`OBJECTID` IMAP mutates native UIDs across folder moves (via `[COPYUID]` RFC 4315 or `(rfcMessageId, receivedAt, sizeBytes)` fingerprint).
- **Virtual & Multi-Placement Deduplication:** Marks `[Gmail]/All Mail` and Proton Bridge `All Mail` as `Container.kind = 'virtual'`, merging multi-folder placements into **one** canonical `Message` with a set of `containerIds`.
- **`Draft` vs. `Message` Decoupling:** `Draft` (`dft_...`) maintains a stable ID across unlimited edits while `backingMessageId` rotates transparently whenever Gmail (`users.drafts.update`), IMAP, or JMAP destroys and recreates the underlying immutable message.

### 3.2 Canonical Entities
- **`Container`:** `{ id, accountId, parentId, name, fullPath, kind: 'folder' | 'label' | 'virtual', role: StandardContainerRole | null, isExclusive, isSelectable, color, totalMessages, unreadMessages }`. Roles follow RFC 6154 / RFC 8621 (`inbox`, `archive`, `drafts`, `sent`, `trash`, `junk`, `important`, `flagged`, `all`, `category_*`).
- **`Keyword`:** Normalized positive system keywords (`$seen`, `$flagged`, `$answered`, `$draft`, `$forwarded`, `$junk`) plus provider custom tags (inverting Gmail's negative `UNREAD` label at the adapter edge).
- **`Message` & Context Schema:**
  - **Addressing & Threading:** `id`, `accountId`, `threadId`, `version` (monotonic decimal string), `containerIds`, `keywords`, `rfcMessageId`, `inReplyTo[]`, `references[]`, `subject`, `normalizedSubject`, `from[]`, `sender[]`, `to[]`, `cc[]`, `bcc[]`, `replyTo[]`, `sentAt`, `receivedAt`, `sizeBytes`, `snippet`.
  - **`content` (Context-Engineered Body):**
    - `latestMarkdown` & `latestText`: Clean latest reply/message with quoted thread chains, signatures, hidden preheaders, MSO markup, and layout tables stripped (falls back to full content with `cleanFallbackUsed: true` on pure forwards).
    - `segments[]`: Ordered `{ kind: 'reply' | 'inline_quote_context' | 'trailing_quote' | 'signature' | 'disclaimer', markdown }` — **preserving interleaved inline replies** inside quote blocks!
    - `rawText` & `rawHtml`: Unmodified plain text and untrusted HTML (inert JSON strings; never auto-executed).
  - **`signals`:**
    - `category`: `'personal_or_direct' | 'mailing_list' | 'bulk_marketing' | 'transactional_notification' | 'auto_reply_vacation' | 'bounce_dsn' | 'read_receipt_mdn' | 'abuse_feedback_report'`.
    - `autoReplySafety`: `{ allowed: boolean, blockReasons: string[], recommendedReplyTarget: string | null }`.
    - `list`: `{ listId, unsubscribe: { rfc8058OneClickHttpsUrl, httpsUrl, mailtoUrl } }`.
    - `trust`: `{ verdict, spf, dkim, dmarc, arc }` (parsed from verified top `Authentication-Results`).
    - `crypto`: `{ encrypted: boolean, signatureStatus, contentUnavailableReason }`.
  - **Structured Extractions:** `calendarEvents[]` (parsed `.ics` `VEVENT`s), `bounceReport` (parsed `message/delivery-status`), `attachments[]` (`id`, `sha256`, `filename`, `mimeType`, `sizeBytes`, `disposition`, `contentId`, `location: 'active_body' | 'signature_or_quote' | 'standalone_attachment'`, `isLikelyDecorative`, `availability`), and bounded recursive `attachedMessages[]` (isolated `.eml` parts, depth ≤ 3).
- **`Thread` & `ThreadContext`:** Chronological conversation (`messageIds[]`, `draftIds[]`, `participants[]`, unioned `containerIds` & `keywords`, `unreadCount`). `GET /v1/threads/{id}/context` returns deduplicated chronological `latestMarkdown` turns + participant roster + attachment & calendar summaries without $O(N^2)$ quoted-reply bloat.

---

## 4. Segregated Provider Ports & 7-Stage Decorator Pipeline

### 4.1 Segregated Capability Ports (`@mail-api/domain`)

| Port | Required? | Responsibility |
| --- | :---: | --- |
| `AccountAuthPort` | Core | Resolve requested capabilities to provider OAuth scopes; generate PKCE auth URL; exchange/refresh/revoke grants; parse *actually granted* scopes and OIDC identity (`issuer`, `subject`, `email`). |
| `ContainerCatalogPort` | Core | Sync remote folders/labels to canonical `Container`s and roles; optional `ContainerMutationPort` for user label CRUD. |
| `MailboxSyncPort` | Core | Windowed `bootstrapSync`, cursor-driven `incrementalSync` (throwing typed `SyncCursorInvalidatedError` on `404`/`410`/`UIDVALIDITY` reset), and bounded `fetchMessage`. |
| `AttachmentStreamPort` | Core | Stream attachment bytes in $O(1)$ memory (`Readable`) for CAS ingestion or on-demand lazy hydration. |
| `PushWatchPort` | Optional | Register, renew, and stop upstream push watches (e.g., Gmail `users.watch` + outbound Pub/Sub `StreamingPull`). |
| `TriageMutationPort` | Optional (Gated) | Execute semantic triage intents (`setKeywords`, `archive`, `trash`, `untrash`, `markSpam`, `modifyContainers`). |
| `DraftPort` | Optional (Gated) | Create, update (returning rotated `backingMessageLocator`), and delete server drafts. |
| `MessageSendPort` | Optional (Gated) | Submit validated RFC 5322 MIME (`sendMessage`, `sendDraft`), encapsulating `SentCopyPolicy` for split IMAP+SMTP providers. |

### 4.2 Deterministic 7-Stage Port Interceptor Chain (`@mail-api/application`)
Protocol adapters contain **zero** policy, retry, rate-limit, token-refresh, or logging code. Every port method is composed at startup inside:
1. **`WithPolicyGate`** *(outermost)* — Evaluates all 5 policy layers in `<0.5 ms` before touching quota or sockets.
2. **`WithIdempotency`** — Deduplicates `triage`, `draft`, and `send` mutations by `(actorId, operation, idempotencyKey)` + SHA-256 request payload hash.
3. **`WithTelemetry`** — Emits redacted OpenTelemetry spans, Prometheus metrics, and `policy_audit_events`.
4. **`WithCircuitBreaker`** — Per-`accountId` breaker isolating revoked tokens (`invalid_grant`) or provider outages.
5. **`WithQuotaBudget`** — Per-account Token Bucket acquiring verified method unit costs *per physical wire attempt*.
6. **`WithRetryBackoff`** — Truncated exponential backoff with jitter (`429`, `403 rateLimitExceeded`, `5xx`), honoring `Retry-After`.
7. **`WithGrantRefresh`** *(innermost)* — Per-account single-flight Promise mutex proactively refreshing expiring access tokens (`expiry - 120s`) and persisting rotated encrypted grants.

---

## 5. Five-Layer Policy & Capability Gate (`Default: read_only`)

`EffectiveAccess = L1 (Instance Ceiling) ∩ L2 (Account Policy) ∩ L3 (Verified Provider Grant) ∩ L4 (Caller Token RBAC/ABAC) ∩ L5 (Outbound Safety Guardrails)`

| Layer | Default | Controls & Enforcement | RFC 9457 Problem `code` (`403` / `409` / `422` / `429`) |
| --- | --- | --- | --- |
| **L1: Instance Ceiling** | `ALLOW_TRIAGE=false`, `ALLOW_DRAFTS=false`, `ALLOW_SEND=false`, `ALLOW_CONTEXT_WEBHOOKS=false` | Immutable boot/env operator ceiling. Permanent hard-delete (`mail.google.com/`) is unconditionally prohibited in v1. | `policy.instance_capability_disabled` |
| **L2: Account Policy** | `mode = 'read_only'`, all write/send flags `false` | Per-account granular flags (`canMarkRead`, `canStar`, `canArchive`, `canLabel`, `canTrash`, `canManageDrafts`, `canSend`), `protectedContainerIds`. **Crucially:** enforces *"Triage without Send"* when Gmail's `gmail.modify` token inherently includes send! | `policy.account_capability_disabled` |
| **L3: Verified OAuth Grant** | Requests **only** `gmail.readonly` on default enrollment | Parses actual `tokens.scope` returned by Google (handling unchecked granular consent boxes!). Maps: `read` $\rightarrow$ `gmail.readonly`; `read+send` $\rightarrow$ `gmail.readonly + gmail.send`; `triage` or `drafts` or `full` $\rightarrow$ `gmail.modify`. | `policy.insufficient_provider_grant` |
| **L4: Caller API Key** | Explicit `accountIds` + `['mail:read']` | Scopes: `mail:read`, `mail:triage`, `mail:draft`, `mail:send`, `events:read`, `webhooks:manage`, `webhooks:write:context`, `admin`. Out-of-scope accounts always return `404 not_found`. Includes `actorType: 'human' \| 'automation' \| 'ai_agent'`. | `policy.caller_scope_denied` |
| **L5: Outbound Safety Guardrails** | Always enforced on `send` / `reply` / `draft:send` | 1. **Mandatory `Idempotency-Key`** (`400` if missing; `409` on payload mismatch)<br/>2. **Sliding-window caps:** `maxSendsPerHour` (default 20), `maxSendsPerDay` (default 100)<br/>3. **Recipient ABAC:** IDN-normalized `recipientAllowlist` / `recipientBlocklist`<br/>4. **RFC 3834 & Bounce Loop Gate:** Blocks replies when `signals.autoReplySafety.allowed === false` unless policy + request explicitly override; stamps `Auto-Submitted: auto-replied` / `X-Auto-Response-Suppress: All` when `actorType !== 'human'`. | `policy.guardrail_recipient_blocked`, `policy.guardrail_auto_reply_blocked`, `policy.guardrail_send_rate_exceeded`, `idempotency.payload_mismatch` |

Every denial writes an append-only row to `policy_audit_events` (zero PII/body) and returns RFC 9457 `application/problem+json` with `violatedLayer`, `requiredCapability`, and actionable `remediation`.

---

## 6. Universal 3-Path Homelab OAuth & Gmail Sync Engine

### 6.1 OAuth Enrollment, Incremental Upgrade & Downgrade
- **Google Client Type:** Configured as a Google Cloud **`Web application` OAuth Client** owned by the homelab server (enabling confidential `client_secret` + PKCE `S256` + `include_granted_scopes=true` incremental auth, which Google blocks on `Desktop app` clients).
- **Three Seamless Completion Paths (`mailctl accounts connect gmail`):**
  1. **Direct HTTPS Callback:** Browser hits `https://<homelab-fqdn>/v1/auth/oauth/google/callback` directly (Tailscale HTTPS / reverse proxy).
  2. **Laptop CLI Local Relay (`127.0.0.1:<port>`):** Laptop CLI catches Google's localhost redirect and relays `{ code, state }` over authenticated TLS/Tailscale to `POST /v1/accounts/oauth/exchange`.
  3. **Headless SSH Paste-Back Fallback:** `Promise.race([loopbackListener, stderrUrlPrompt])` lets an SSH user with zero port forwarding paste the browser's final `http://localhost:.../?code=...&state=...` URL directly into `mailctl`!
- **Incremental Upgrade & Clean Downgrade:** Upgrades pass `include_granted_scopes=true`, `prompt=consent`, and `login_hint=<email>` (verifying matching OIDC `iss` + `sub`, else `409 account_conflict`). Scope downgrades explicitly call Google's `/revoke` endpoint first and re-authorize with `include_granted_scopes=false` so Google does not re-merge prior broader scopes.
- **Password Change / `invalid_grant` Handling:** Transitions account to `reauthorization_required`, halts provider jobs immediately, preserves authorized local cache reads, and emits `account.auth_error`.

### 6.2 Quota-Verified Gmail Synchronization & Reply Threading
- **Token Bucket Pacing (May 2026 Quota Rules):** HTTP/2 multiplexed client (`concurrency ≤ 10`), `90 quota units/sec` refill (`600` burst) against Google's `6,000 units/min/user` ceiling, charging exact verified costs (`getProfile=1`, `labels=1`, `history.list=2`, `messages.list=5`, `modify=5`, `batchModify=50` [used only when $N \ge 10$], `get(minimal/metadata)=20`, `attachments.get=20`, `trash=20`, `get(full/raw)=60`, `threads.get(full)=120`, `send=100`, `watch=100`).
- **Windowed Bootstrap & Coalescing Sync:** Captures `getProfile().historyId` *before* newest-first backfill (default 90-day cutoff; recent inbox ready in `<15s`), drains all `history.list(maxResults=500)` pages comparing `BigInt(historyId)`, coalesces `messagesDeleted` against `messagesAdded` in memory *before* calling `messages.get` (eliminating 60-unit fetches on deleted auto-saved drafts), and uses `account_sync_state` (`pending_wakeup_seq` / `processed_wakeup_seq` + fenced lease) so mid-sync wake-ups are never lost.
- **Low-Quota `404` Cursor Recovery:** On `history.list` `404`, reconciles window IDs via `messages.list` (`5` units / 500 IDs) and refreshes `INBOX`/`UNREAD`/`STARRED` memberships across existing messages via `messages.list(labelIds=[...])` (`5` units / 500 messages rather than `20` units/message).
- **Wake-Ups:** Zero-config `15–30s` adaptive `history.list` polling (`~0.1%` of quota) is active by default; optional outbound GCP Cloud Pub/Sub **`StreamingPull`** (`@google-cloud/pubsub` over TCP `443`, daily `users.watch` renewal + 5-min fallback poll) provides `<1s` latency behind homelab NAT/CGNAT.
- **4-Invariant Outbound Reply Threading:** `POST /v1/messages/{id}/reply` composes MIME via `nodemailer/lib/mail-composer` enforcing: (1) outer JSON `threadId`, (2) parent's case-insensitively extracted RFC 5322 `Message-ID` header (`<...>`, never Gmail's hex ID), (3) line-folded `In-Reply-To` + middle-truncated `References` (`[rootId, ...last19Ids]`), and (4) RFC 2047 UTF-8 encoded matching `Subject: Re: <baseSubject>`, plus case-insensitive `Reply-All` self-alias exclusion.

---

## 7. Persistence (`PostgreSQL 17`) & Content-Addressed `BlobStorePort`

- **Relational Engine (`@mail-api/storage-postgres`):** Kysely + explicit forward-only SQL migrations + CI `kysely-codegen` parity check.
  - Vertical partitioning: `messages` keeps hot filter/sort metadata skinny; `message_bodies` stores `latest_markdown`, `latest_text`, `raw_text`, `raw_html`, and `segments_json` with PostgreSQL **`COMPRESSION lz4`**.
  - Search & Pagination: Generated weighted `tsvector` (`subject` weight `A`, `latest_text` weight `B`) + `pg_trgm` GIN indexes; HMAC-signed row-value keyset cursors `(received_at, id) < ($1, $2)`.
  - Encryption at Rest: HKDF + AES-256-GCM envelope encryption (`enc:k1:...`) with AAD binding `(accountId, purpose)` for OAuth grants and webhook secrets, supporting zero-downtime key rotation.
- **Attachment CAS (`@mail-api/blob-store`):** Binary attachments above inline thresholds stream directly to `BlobStorePort` keyed by `sha256` (deduplicating repeated attachments across threads):
  - `LocalFilesystemCAS` *(default)*: Streams to temp staging file, `datasync`s, and atomically `rename`s into `/ab/cd/<sha256>` on a dedicated Docker volume.
  - `S3CompatibleCAS` *(optional)*: Streams to Deuxfleurs Garage, SeaweedFS, or Cloudflare R2.
  - Supports configurable eager hydration (`≤ 5 MiB`) vs. lazy stream-through hydration (`5–35 MiB` fetched via `AttachmentStreamPort` on first download) + 24h grace-period mark-and-sweep GC.

---

## 8. REST API, Unified Event Outbox (Webhooks + Poll + SSE) & CLI

### 8.1 Core REST Endpoints (`/v1`, Bearer `umail_...`, OpenAPI 3.1)

| Endpoint Group | Routes | CLI (`mailctl`) |
| --- | --- | --- |
| **Accounts & OAuth** | `GET /v1/accounts`, `GET /v1/accounts/:id`, `POST /v1/accounts/oauth/start`, `POST /v1/accounts/oauth/exchange`, `PATCH /v1/accounts/:id/policy`, `POST /v1/accounts/:id/sync`, `POST /v1/accounts/:id/disconnect`, `POST /v1/accounts/:id/purge` | `accounts list`, `accounts status`, `accounts connect gmail`, `accounts upgrade-grant`, `accounts policy`, `accounts sync`, `accounts disconnect`, `accounts purge` |
| **Containers** | `GET /v1/containers` | `containers list` |
| **Messages & Attachments** | `GET /v1/messages`, `GET /v1/messages/:id`, `GET /v1/messages/:id/raw`, `GET /v1/messages/:id/attachments/:attId` | `messages list`, `messages get`, `messages raw`, `attachments download` |
| **Threads & Context** | `GET /v1/threads`, `GET /v1/threads/:id`, `GET /v1/threads/:id/messages`, **`GET /v1/threads/:id/context`** | `threads list`, `threads get`, `threads messages`, **`threads context`** |
| **Gated Triage (`mail:triage`)** | `POST /v1/messages/:id/triage`, `POST /v1/messages/batch-triage` | `messages mark-read`, `messages star`, `messages archive`, `messages trash`, `messages label` |
| **Gated Drafts & Send (`mail:draft` / `mail:send`)** | `POST /v1/drafts`, `PATCH /v1/drafts/:id`, `DELETE /v1/drafts/:id`, `POST /v1/drafts/:id/send`, `POST /v1/messages/send`, `POST /v1/messages/:id/reply` | `drafts create/update/delete/send`, `messages send`, `messages reply` |
| **Unified Events (Pull & SSE)** | **`GET /v1/events?after_seq=`** (`410 Gone` if compacted), **`GET /v1/events/stream`** (`Last-Event-ID` SSE + 15s `: ping`) | `events list`, **`events tail`** |
| **Webhooks (`webhooks:manage`)** | `POST /v1/webhooks`, `GET /v1/webhooks`, `DELETE /v1/webhooks/:id`, `POST /v1/webhooks/:id/rotate-secret`, `POST /v1/webhooks/:id/ping`, `GET /v1/webhooks/:id/deliveries`, `POST /v1/webhooks/:id/redrive` | `webhooks add/list/disable/rotate-secret/ping/deliveries/redrive` |
| **Tokens & Health** | `POST /v1/tokens`, `GET /v1/tokens`, `DELETE /v1/tokens/:id`, `GET /health/live`, `GET /health/ready` | `tokens issue/list/revoke`, `doctor`, `health` |

### 8.2 Standard Webhooks v1 & Homelab SSRF Protection
- **Event Types:** `message.created`, `message.updated`, `message.deleted`, `message.sent`, `draft.updated`, `account.ready`, `account.auth_error`.
- **Payload Modes:**
  - `thin` *(default, `<500 B`)*: `{ id, seq, type, schemaVersion: "1.0", occurredAt, accountId, resource: { kind, id, version, url } }`.
  - `context` *(requires L1 `ALLOW_CONTEXT_WEBHOOKS=true` + `webhooks:write:context`, capped `<20 KiB`)*: Adds `context` (`threadId`, `subject`, `from`, `to`, `cc`, `keywords`, `containerRoles`, `latestMarkdown` [truncated to cap], `signals`, `calendarEvents`, `attachments` manifest).
- **Wire Security:** Standard Webhooks v1 (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64_hmac>` with `whsec_` secrets and dual-signature rotation grace window), 8-attempt jittered backoff (~27.5h), auto-disable circuit breaker after 50 consecutive failures, and DLQ redrive.
- **Socket-Level DNS Rebinding Defense:** Custom `undici.Agent` `connect.lookup` hook (`ipaddr.js`, `redirect: 'error'`) unconditionally blocks loopback (`127.0.0.0/8`, `::1`), cloud IMDS & link-local (`169.254.0.0/16`, `fd00:ec2::254`, `fe80::/10`), IPv4-mapped IPv6 (`::ffff:...`), and NAT64 tunnels, while permitting RFC1918 / Tailscale CGNAT (`100.64.0.0/10`) *only* when matched by `WEBHOOK_ALLOWED_INTERNAL_CIDRS` / `WEBHOOK_ALLOWED_INTERNAL_HOSTS`.

### 8.3 Headless CLI (`mailctl`) Ergonomics
- Built on `commander` + `@commander-js/extra-typings` + `@bomb.sh/tab` (`<20 ms` cold start, `bash`/`zsh`/`fish`/`pwsh` completions).
- Strict `stdout` (data) vs `stderr` (prompts/diagnostics); auto-JSON when `!stdout.isTTY`; `--json`, `--ndjson`, `--jq`, `--plain` flags; deterministic exit codes (`0` OK, `1` Error, `2` Usage, `3` Policy/Auth `401/403`, `4` Not Found `404/410`, `5` Retryable `429/5xx`, `130` `SIGINT`).
- **Token Security:** `--token <secret>` flag is forbidden (`ps aux` exposure); accepts `--token-stdin`, `--token-file`, `MAILCTL_TOKEN`, or `0600` `${XDG_CONFIG_HOME}/mailctl/config.json`.

---

## 9. Hardened Homelab Operations & Release Acceptance Gates

- **Container Hardening:** Non-root `1000:1000`, `read_only: true` rootfs, `cap_drop: [ALL]`, `no-new-privileges`, `stop_grace_period: 30s` (ordered `SIGTERM` drain closing SSE with `retry: 3000`, draining HTTP + `pg-boss` + outbox claims), `_FILE` mounted secrets, Pino `fast-redact` zero-PII logging, and internal Prometheus `:9090/metrics`.
- **Six Mandatory Verification Gates:**
  1. **Compile-Time Architecture & Zero-Drift Gate:** `tsc -b` strict DAG check, `kysely-codegen` DB parity check, and OpenAPI 3.1 $\leftrightarrow$ `@mail-api/sdk` zero-diff check.
  2. **5-Layer Policy & Loop-Prevention Matrix:** Exhaustive tests proving every disabled layer (`L1`..`L5`) rejects triage/draft/send in `<1 ms` with exact RFC 9457 `violatedLayer` codes and zero upstream calls — including Gmail's `gmail.modify` *"Triage Allowed, Send Blocked"* case and RFC 3834 bounce/newsletter auto-reply blocks.
  3. **OAuth & Sync Resilience Gate:** 3-path OAuth flow (`Web application` PKCE + SSH URL paste-back + incremental scope upgrade/downgrade), mid-sync wake-up coalescing (`pending_wakeup_seq`), draft-churn history coalescing, `404` cursor reconciliation, and worker crash recovery.
  4. **DOM Context & MIME Corpus Gate:** Outlook MSO/VML, `&zwnj;` preheader floods, inline interleaved replies inside `.gmail_quote`/`#divRplyFwdMsg`, `.eml` attachment isolation, `.ics` invites, DSN bounces, non-UTF8 charsets (`UTF-7`, `Shift_JIS`), and 4-rule Gmail reply threading.
  5. **Outbox, Webhook SSRF & CAS Blob Gate:** Standard Webhooks v1 byte-exact verification, dual-secret rotation, simulated `TTL=0` DNS-rebinding attack blocked by `undici` lookup hook, SSE `Last-Event-ID` resume, and streaming SHA-256 CAS deduplication + GC.
  6. **Multi-Protocol Adapter Contract Gate:** `FakeImapFolderAdapter` (mutating folder UIDs + split `SentCopyPolicy`) and `FakeGraphDeltaAdapter` (per-folder delta cursors) pass the full application use-case suite with zero core changes.
