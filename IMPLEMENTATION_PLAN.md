# Unified Mail & Context API — Phased Implementation Plan

**Normative Contract:** [SPEC.md](SPEC.md) · **First-Principles Research:** [RESEARCH.md](RESEARCH.md)

---

## 1. Engineering Stack & Pinning Strategy

| Package / Layer | Selected Libraries | Purpose & Architectural Role |
| --- | --- | --- |
| **Workspace & Build** | `pnpm` Workspaces + TypeScript 5.7+ (`tsc -b`, `composite`, `isolatedDeclarations`, `NodeNext`) + `biome` | Compiler-enforced acyclic DAG (`@mail-api/domain` has zero runtime npm deps); single multi-stage Docker image (`ROLE=all \| server \| worker`). |
| **`@mail-api/domain`** | Pure TypeScript (`dependencies: {}`) | Prefixed TypeIDs (`acc_`, `msg_`, `thd_`, `dft_`), JMAP-inspired entities, 8 segregated capability ports, and the **5-Layer Policy Engine**. |
| **`@mail-api/contracts`** | `@sinclair/typebox` | Shared `$id` JSON Schema Draft 2020-12 definitions + RFC 9457 Problem Details schemas (`violatedLayer`, `requiredCapability`, `remediation`). |
| **`@mail-api/parser`** | `postal-mime`, `iconv-lite`, `linkedom`, `turndown`, `@truto/turndown-plugin-gfm`, `email-reply-parser`, `ical.js`, `mailauth`, `nodemailer` (`MailComposer`) | Pre-sanitization charset shim, DOM-first quote/MSO/preheader slicing preserving inline replies, `.eml` sub-message isolation, `.ics` & DSN extraction, RFC 3834 loop safety, and 4-rule RFC 5322 reply composition. |
| **`@mail-api/application`** | Pure TypeScript (`@mail-api/domain` only) | Use cases, cross-folder `ThreadResolverService` (union-find on `Message-ID`/`References`), and the **7-Stage Port Interceptor Pipeline**. |
| **`@mail-api/storage-postgres`** | `pg`, `kysely`, `kysely-codegen`, `pg-boss` v12, `node:crypto` | Explicit SQL migrations, `COMPRESSION lz4` on `message_bodies`, weighted `tsvector` + `pg_trgm` GIN search, HKDF + AES-256-GCM AAD vault, `account_sync_state` coalescing leases, and transactional `events` outbox. |
| **`@mail-api/blob-store`** | `node:fs/promises`, `@aws-sdk/client-s3` (optional) | Streaming $O(1)$-memory SHA-256 CAS (`LocalFilesystemCAS` default with atomic staging + `datasync` + `/ab/cd/<sha256>` fanout; `S3CompatibleCAS` for Garage, SeaweedFS, or R2). |
| **`@mail-api/provider-gmail`** | `googleapis` (`http2: true`) / `google-auth-library`, `jose`, `@google-cloud/pubsub` (optional) | `Web application` PKCE + incremental OAuth (`include_granted_scopes`), May 2026 quota cost weights, `history.list` draft-churn coalescing, optional `StreamingPull`, triage, draft rotation, and send. |
| **`@mail-api/webhook-dispatcher`** | `undici`, `ipaddr.js`, `node:crypto` | Standard Webhooks v1 (`whsec_` HMAC-SHA256 + dual-secret rotation) + socket-level `connect.lookup` DNS-rebinding-safe homelab SSRF filter. |
| **`apps/server` & `@mail-api/sdk`** | `fastify` v5, `@fastify/type-provider-typebox`, `@fastify/swagger`, `@hey-api/openapi-ts`, `pino`, `prom-client` | REST + `/v1/events/stream` SSE server, build-time `openapi/openapi.v1.json` emitter, and zero-drift generated fetch SDK. |
| **`apps/cli` (`mailctl`)** | `commander`, `@commander-js/extra-typings`, `@bomb.sh/tab` | `<20 ms` startup CLI consuming `@mail-api/sdk`, 3-path headless/SSH OAuth relay & paste-back, shell completions, and strict pipe/token hygiene. |

---

## 2. Seven Verification-Gated Phases

### Phase 1 — Monorepo DAG, Open-Source Governance & Pure Domain Core
1. Scaffold `pnpm-workspace.yaml`, `tsconfig.base.json` (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `isolatedDeclarations`, `composite`), `biome.json`, `.editorconfig`, `.gitignore`, OSS files (`LICENSE` [Apache-2.0], `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`), and `docs/adr/` (ADRs for JMAP canonical model, 5-layer policy gate, CAS blob store, and `Web application` OAuth client).
2. Implement `@mail-api/domain`:
   - Branded prefixed IDs (`acc_`, `mbx_`, `thd_`, `msg_`, `dft_`, `att_`, `evt_`, `whk_`, `tok_`).
   - Canonical entities (`Account`, `Container`, `Keyword`, `Thread`, `Message`, `Draft`, `SyncCheckpoint`, `ProviderMessageLocator`, `ProviderDraftLocator`).
   - 8 segregated provider ports (`AccountAuthPort`, `ContainerCatalogPort`, `MailboxSyncPort`, `AttachmentStreamPort`, `PushWatchPort`, `TriageMutationPort`, `DraftPort`, `MessageSendPort`) + `BlobStorePort`.
   - **5-Layer Policy Engine (`L1`..`L5`)** enforcing `read_only` defaults, Gmail `gmail.modify` *"Triage Allowed / Send Blocked"* separation, recipient allow/blocklists, sliding-window rate caps, and RFC 3834 / bounce / mailing-list auto-reply blocks.
3. Implement `@mail-api/application` core pipeline:
   - 7-stage functional `composeInterceptors` chain (`WithPolicyGate` $\rightarrow$ `WithIdempotency` $\rightarrow$ `WithTelemetry` $\rightarrow$ `WithCircuitBreaker` $\rightarrow$ `WithQuotaBudget` $\rightarrow$ `WithRetryBackoff` $\rightarrow$ `WithGrantRefresh`).
   - Cross-folder `ThreadResolverService` (native `threadId` passthrough + incremental `Message-ID`/`In-Reply-To`/`References` union-find graph with phantom ancestors and zero subject-only smearing).
4. **Gate 1:** `tsc -b` boundary check (verifying `domain` has zero npm deps), 100% unit branch coverage on the 5-Layer Policy Engine & interceptor ordering, and contract tests against `FakeImapFolderAdapter` + `FakeGraphDeltaAdapter`.

---

### Phase 2 — PostgreSQL 17 Storage, Encryption Vault & SHA-256 CAS Blob Store
1. Implement `@mail-api/storage-postgres`:
   - Forward-only SQL migrations (`0001_core_schema.sql`): `accounts`, `account_policies`, `account_credentials` (HKDF + AES-256-GCM `enc:k1:...` with AAD `(account_id, purpose)`), `oauth_sessions`, `account_sync_state` (`pending_wakeup_seq`, `processed_wakeup_seq`, fenced lease), `containers`, `threads`, `messages`, `message_locators`, `message_bodies` (`COMPRESSION lz4`), `drafts`, `draft_locators`, `attachments`, `blobs`, `api_keys`, `idempotency_records`, `policy_audit_events`, `events` (`BIGSERIAL seq`), `webhook_subscriptions`, and `webhook_deliveries`.
   - Weighted `tsvector` + `pg_trgm` GIN indexes and Kysely repositories with row-value keyset pagination `(received_at, id) < ($1, $2)` and strict `account_id IN (...)` visibility filtering.
   - Hybrid `pg-boss` v12 setup + `events` `FOR UPDATE SKIP LOCKED` + `LISTEN/NOTIFY` outbox claimer.
2. Implement `@mail-api/blob-store`:
   - `LocalFilesystemCAS` (temp staging write + SHA-256 hash stream + `datasync` + atomic `rename` into `/ab/cd/<sha256>`) and `S3CompatibleCAS`, plus 24h-grace mark-and-sweep GC.
3. **Gate 2:** `@testcontainers/postgresql` suite testing concurrent worker lease fencing, zero-lost-wakeup `pending_wakeup_seq` loop, `kysely-codegen` zero-drift check, CAS deduplication/streaming memory cap, and key-rotation vault decryption.

---

### Phase 3 — DOM-First Context Parser, Machine Signals & RFC 5322 Composer
1. Implement `@mail-api/parser`:
   - **Inbound:** `Uint8Array` size guards + `iconv-lite` rare-charset shim (`UTF-7`, `ISO-2022-KR/CN`, `HZ-GB-2312`) $\rightarrow$ `postal-mime` (`maxNestingDepth: 64`, `maxPartCount: 500`, `forceRfc822Attachments: true` isolating `.eml` into `attachedMessages[]`, S/MIME `.p7m` unwrap & PGP/S/MIME encryption detection, `cid:` asset rewriting).
   - **DOM Context Slicer:** MSO/VML & `&zwnj;` preheader scrubber $\rightarrow$ single-pass `linkedom` hidden/pixel pruning + client quote tree slicer (`.gmail_quote`, `#divRplyFwdMsg`, `div.OutlookMessageHeader`, `blockquote[type="cite"]`, `.yahoo_quoted`, `.protonmail_quote`, `.moz-cite-prefix`, Fastmail, Superhuman, HEY) **preserving interleaved inline replies** + bottom-up layout-vs-data table classifier $\rightarrow$ `turndown` GFM + plain-text `email-reply-parser` fallback.
   - **Signals:** `ical.js` `.ics` `calendarEvents[]`, `multipart/report` `bounceReport`, `List-Unsubscribe` RFC 8058 parser, CFWS-safe `Authentication-Results` parser, and 8-layer `signals.autoReplySafety` evaluator.
   - **Outbound:** `nodemailer/lib/mail-composer` enforcing 4-rule reply threading (`In-Reply-To`, folded middle-truncated `References`, normalized RFC 2047 `Subject: Re: <base>`), dual `text/plain` + `text/html` alternatives, and automatic `Auto-Submitted` stamping for non-human actors.
2. **Gate 3:** Golden fixture corpus covering real-world Gmail/Outlook/Apple Mail/Thunderbird reply chains (including inline point-by-point replies), 200-char preheader spam, layout vs financial data tables, `.ics` invites, DSN bounces, UTF-7 XSS attempts, and MIME bombs.

---

### Phase 4 — Gmail Provider Adapter (`@mail-api/provider-gmail`) & Sync Engine
1. Implement `GmailAuthAdapter`:
   - `Web application` OAuth PKCE `S256` + OIDC `jose` verification (`iss`, `aud`, `sub`, `email`), capability-to-scope mapping (`gmail.readonly` default; `gmail.readonly + gmail.send` for send-only; `gmail.modify` for triage/drafts/full), actual `tokens.scope` checkbox parsing, `include_granted_scopes=true` + `prompt=consent` + `login_hint` upgrades, `/revoke` + `include_granted_scopes=false` downgrades, and single-flight refresh mutex.
2. Implement `GmailSyncAdapter` & `GmailAttachmentAdapter`:
   - HTTP/2 client (`concurrency ≤ 10`) + May 2026 quota cost table (`90 units/sec` refill, `600` burst).
   - `labels.list` + `labels.get` role/count sync (`UNREAD` $\leftrightarrow$ `$seen` polarity inversion; `[Gmail]/All Mail` marked `virtual`).
   - Pre-scan `getProfile().historyId` capture, newest-first 90-day windowed backfill, `BigInt(historyId)` comparison, full-page `history.list(maxResults=500)` drain with in-memory `messagesDeleted` vs `messagesAdded` draft-churn coalescing, and 2,000× cheaper `messages.list(labelIds=[...])` `404` cursor reconciliation.
   - Default `15–30s` adaptive polling + optional outbound GCP Pub/Sub `StreamingPull` (`users.watch` renewed every 24h + 5-min fallback poll).
3. Implement gated `GmailTriageAdapter`, `GmailDraftAdapter` (handling `drafts.update` message ID rotation + `batchModify` break-even at $N \ge 10$), and `GmailSendAdapter` (enforcing outer `threadId` + Base64URL upload).
4. **Gate 4:** Simulated crash mid-sync, draft auto-save burst coalescing (0 wasted 60-unit calls), `404` expired `historyId` reconciliation, `invalid_grant` password-change halt (`reauthorization_required`), and live homelab OAuth verification.

---

### Phase 5 — Fastify v5 OpenAPI 3.1 Server, Unified Event Feed & Generated SDK
1. Build `@mail-api/contracts` & `apps/server`:
   - Bearer `umail_...` auth, `Cache-Control: no-store`, RFC 9457 error handler, `/health/live`, `/health/ready`, and internal `:9090/metrics`.
   - All read, `GET /v1/threads/:id/context`, streaming attachment download (`nosniff`, `attachment`), OAuth start/exchange, policy admin, gated triage/draft/send, token CRUD, and webhook management routes.
   - **Unified Event Feed:** `GET /v1/events?after_seq=` (`410 Gone` if compacted) and `GET /v1/events/stream` SSE (`Last-Event-ID`, `X-Accel-Buffering: no`, 15s `: ping`).
2. Emit `openapi/openapi.v1.json` (including top-level `webhooks:` with `thin` | `context` discriminator) and generate `@mail-api/sdk` via `@hey-api/openapi-ts` with CI drift enforcement.
3. **Gate 5:** Two-account Testcontainers integration suite verifying cross-account unified search, strict `404` cross-token isolation, deduplicated thread context, SSE resume, and every 5-layer policy/idempotency/loop-guard rejection path.

---

### Phase 6 — Standard Webhooks v1 Dispatcher & `mailctl` Headless CLI
1. Implement `@mail-api/webhook-dispatcher` & `apps/worker`:
   - `whsec_` HMAC-SHA256 Standard Webhooks v1 signing, 24h dual-secret rotation (`v1,sig1 v1,sig2`), `thin` (`<500 B`) vs policy-gated `context` (`<20 KiB`), 8-attempt jittered backoff, 50-failure circuit breaker, DLQ redrive, `/ping`, and the custom `undici.Agent` `connect.lookup` + `ipaddr.js` DNS-rebinding SSRF filter (`WEBHOOK_ALLOWED_INTERNAL_CIDRS`).
2. Implement `apps/cli` (`mailctl`):
   - Bootstrap admin token command, multi-instance XDG `0600` profiles, 3-path OAuth login (`Promise.race([loopbackListener, stderrPasteUrlPrompt])`), `--json`/`--ndjson`/`--jq`/`--plain` output, shell completions, deterministic exit codes (`0..5, 130`), and strict `--token-stdin`/`--token-file`/`MAILCTL_TOKEN` handling.
3. **Gate 6:** Byte-level Standard Webhooks signature verification, simulated `TTL=0` DNS-rebinding SSRF block + LAN CIDR allowlist pass, DLQ redrive, and CLI pipe/exit-code/SSH-paste-back integration tests.

---

### Phase 7 — Hardened Homelab Docker Compose, Backup/Restore & Multi-Arch CI Release
1. Author `deploy/Dockerfile` (non-root `1000:1000`, `read_only` rootfs compatible, single image supporting `ROLE=all|server|worker`), `deploy/compose.yaml`, `deploy/.env.example` (all write/send/context-webhook policies `false` by default), encrypted `pg_dump` + CAS archive backup/restore scripts, and `docs/` (`quickstart.md`, `google-oauth-setup.md`, `security-model.md`, `backup-restore.md`).
2. Configure `.github/workflows/ci.yml` and `release.yml` (`@changesets/cli`, native `ubuntu-24.04` `amd64` + `ubuntu-24.04-arm` `arm64` GHCR builds with SLSA provenance).
3. **Gate 7:** Clean `docker compose up` smoke test (`<150 MB` idle RAM in `ROLE=all`), graceful `SIGTERM` drain rehearsal, backup + restore with webhook dispatch paused, and `mailctl doctor` validation.
