# PRD — PR-09: `drivers-cloud-mail` (Gmail REST API v1 + Native Microsoft Graph Mail Drivers)

**Status:** Implemented (`crates/drivers-cloud-mail`)  
**Crate License:** `MIT OR Apache-2.0` (strictly permissive dependency tree; zero SQL/DB imports)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), all `.rs` files `< 999` lines (`src/` modules `< 750` lines)

---

## 1. Objective & Scope

`crates/drivers-cloud-mail` implements two first-class cloud REST [`engine::MailDriver`] backends backed by `runtime-net` (`EndpointRuntime`, `SsrfSafeHttpClient`, `QuotaBucket`, `CircuitBreaker`, single-flight multi-audience `TokenBroker`):

| Driver | Module Layout | Key Capabilities |
| --- | --- | --- |
| **Gmail REST API v1** (`GmailRestDriver`) | `src/gmail/{mod,client,history,sync,mutations,watch}.rs` | May 2026 per-user quota-unit pacing (`messages.get=5`, `messages.list=5`, `history.list=2`, `messages.send=100`, `messages.modify=5`, `labels.list=1`), label-first container model (`ContainerKind::Label`, `is_exclusive = false`), incremental `history.list` sync with draft-churn coalescing, pagination cycle/cap guards & `404` reconciliation, `users.watch` (< 7d) + Pub/Sub `StreamingPull`/push wakeup decoding, `VerifiedOutbound` send (`SentCopyPolicy::AutoFiledByServer`, RFC 3834 `Auto-Submitted` stamping), and `SearchQueryAst -> q=` search translation. |
| **Native Microsoft Graph Mail** (`GraphMailDriver`) | `src/graph/{mod,client,sync,mutations,search}.rs` | Mandatory `Prefer: IdType="ImmutableId"` header on **every** Graph mail request, Entra ID `TokenBroker` (`https://graph.microsoft.com/.default`), `/me/mailFolders` + delegated `/users/{shared_mailbox}/mailFolders` routing, per-folder delta sync (`@odata.nextLink` cycle/cap guards → origin-validated `@odata.deltaLink` + `@removed` tombstones + `410 Gone` / `syncStateNotFound` recovery), `PATCH`/`POST /move`/`DELETE`, MIME `POST /sendMail` (`<= 3 MiB`) + draft upload-session send (`> 3 MiB`), RFC 3834 `Auto-Submitted` stamping, and injection-safe `$search`/`$filter` translation with `429`/`503` `Retry-After` compliance. |
| **Shared Cloud HTTP Core** (`CloudAuthClient`) | `src/{common,http_core}.rs` | Single canonical implementation of circuit-breaker gating, single-flight `401` OAuth refresh (bounded to 1 attempt), `Retry-After` compliance, dot-segment-safe RFC 3986 path encoding, strict same-origin validation (rejecting cross-origin & userinfo URLs), RFC 3834 `Auto-Submitted` header stamping, and zero-retry `AmbiguousSend` enforcement on post-dispatch transport/timeout/`5xx` errors. |

---

## 2. Gmail `history.list` Draft-Churn Coalescing & Pub/Sub Watch Flow

Rapid draft editing in Gmail produces noisy `messagesAdded` → `labelsAdded` → `messagesDeleted` sequences inside a single `history.list` batch. Coalescing per `messageId` before issuing `messages.get` eliminates wasted quota units and avoids aborting sync on vanished (`404`) or expired (`404`) history cursors.

```mermaid
flowchart TD
    Push["Cloud Pub/Sub Push / StreamingPull\n(emailAddress, historyId)"] --> Decode["decode_pubsub_notification()"]
    Decode --> Wake["SyncSupervisor::notify_wakeup\n(account_id, Mail)"]
    Wake --> Delta["GmailRestDriver::sync_delta(cursor)"]

    Delta --> Hist["GET /users/me/history?startHistoryId=...\n(2 quota units / page)"]
    Hist -- "404 Not Found\n(startHistoryId expired)" --> Reset["Full Reconciliation Cursor Reset\nusers.getProfile (1u) + messages.list (5u)"]
    Hist -- "200 OK (history[])" --> Coalesce["coalesce_history_records()\nPer-messageId net state machine"]

    Coalesce --> Churn["Added + Deleted in same batch\n(Draft Churn) -> 0 RPCs"]
    Coalesce --> Del["Existing + Deleted\n-> deleted_count += 1 (0 fetches)"]
    Coalesce --> Fetch["Net Alive (Added or N Label Changes)\n-> 1x GET /messages/{id} (5u)"]

    Fetch -- "200 OK" --> Upsert["upserted_count += 1"]
    Fetch -- "404 Not Found\n(vanished mid-batch)" --> Tol404["Tolerate gracefully\ndeleted_count += 1"]

    Upsert --> Commit["Advance GmailSyncCursor\n(history_id = latest)"]
    Tol404 --> Commit
    Del --> Commit
    Churn --> Commit
    Reset --> Commit
```

### Watch Renewal (< 7 Days)
- `watch_mailbox` calls `POST /users/{id}/watch` (`100` quota units) and clamps any returned expiration strictly to `< 7 days` from `Utc::now()`.
- `needs_watch_renewal(expiration, now, renew_before)` signals renewal well ahead of Gmail's hard 7-day watch expiry (default lead window: 24 hours).

---

## 3. Native Microsoft Graph `ImmutableId` Delta Sync & Recovery Flow

Microsoft Graph mutable message IDs change whenever a message moves between folders. `GraphClient` unconditionally attaches `Prefer: IdType="ImmutableId"` to **every** HTTP request (including pagination `@odata.nextLink`, `@odata.deltaLink`, `/$value`, `PATCH`, `POST /move`, `DELETE`, `sendMail`, and upload sessions).

```mermaid
sequenceDiagram
    autonumber
    participant Sup as SyncSupervisor
    participant Drv as GraphMailDriver
    participant Clt as GraphClient (Prefer: IdType="ImmutableId")
    participant API as Microsoft Graph (/me or /users/{shared})

    Sup->>Drv: sync_delta(checkpoint)
    Drv->>Clt: GET {prefix}/mailFolders/{id}/messages/delta (or saved @odata.deltaLink)
    Note over Clt,API: Every request carries Bearer (graph.microsoft.com/.default) + Prefer: IdType="ImmutableId"

    alt 410 Gone or syncStateNotFound
        API-->>Clt: 410 Gone / error.code = syncStateNotFound
        Clt-->>Drv: GraphRequestOutcome::DeltaSyncExpired
        Drv->>Clt: Restart GET {prefix}/mailFolders/{id}/messages/delta (fresh full folder sync)
    end

    loop Follow same-origin @odata.nextLink
        API-->>Clt: 200 OK { value: [items..., { id, @removed }], @odata.nextLink }
        Clt->>Clt: Validate same-origin URL (prevent token exfiltration)
        Clt->>API: GET @odata.nextLink + Prefer: IdType="ImmutableId"
    end

    API-->>Clt: 200 OK { value: [...], @odata.deltaLink }
    Clt-->>Drv: Upserts + @removed tombstones + new @odata.deltaLink
    Drv-->>Sup: SyncBatch { next_checkpoint: GraphDeltaCheckpoint, upserted_count, deleted_count }
```

---

## 4. Outbound Send Guardrails & `AmbiguousSend` Safety

Both `GmailRestDriver::send_raw` and `GraphMailDriver::send_raw` strictly require an unforgeable compile-time [`engine::VerifiedOutbound<RawMimePayload>`] witness minted solely inside `crates/engine/src/guardrails.rs`:

1. **Implicit Server Sent Copy (`SentCopyPolicy::AutoFiledByServer`):** Both drivers advertise `submission_auto_files_sent: true` and return `SendResult { sent_copy_filed: true, .. }`, preventing duplicate Sent folder appends by `engine`.
2. **Zero Blind Retries After Dispatch:** Neither `execute_send` implementation auto-retries once request transmission begins. Only pre-connect non-timeout errors (`reqwest::Error::is_connect() && !err.is_timeout()`) return `DriverError::Transport`; any timeout, socket drop, `5xx` server error, or unreadable/corrupt post-dispatch response returns `DriverError::AmbiguousSend`, causing `engine` to park the delivery in `AutomationState::MaybeSent` for operator inspection.
3. **RFC 3834 `Auto-Submitted` Defense-in-Depth:** Both drivers inspect `VerifiedOutbound::stamp_auto_submitted()` in `send_raw`, `send_draft`, and `send_submission` and idempotently prepend `Auto-Submitted: auto-generated\r\n` when absent.
4. **Graph > 3 MiB Payload Path:** When `raw_mime.len() > simple_send_limit_bytes` (default `3 MiB`), `GraphMailDriver` automatically creates a draft shell (`POST {prefix}/messages`), opens an upload session (`POST .../attachments/createUploadSession`), origin-validates `uploadUrl`, streams bounded `PUT` chunks with `Content-Range` (cleaning up the orphaned draft if pre-send fails), and dispatches via `POST {prefix}/messages/{draft_id}/send`.

---

## 5. Security & Verification Invariants

- **SSRF Defense, Dot-Segment Path Safety & Same-Origin Pagination:** Production constructors default to `HttpTransport::RuntimeSsrf` (`ctx.runtime.http_client()`). All path parameters are strictly validated non-empty (rejecting `"."` and `".."` dot-segments) and RFC 3986 percent-encoded (explicitly escaping `"."` -> `"%2E"` and `".."` -> `"%2E%2E"`). Server-supplied `@odata.nextLink`, `@odata.deltaLink`, and `uploadUrl` links are origin-checked (`scheme` + `host` + `port`, rejecting embedded `userinfo`) against `config.base_url` before attaching OAuth Bearer headers or persisting cursors.
- **Pagination Cycle & Page-Limit Guards:** Both Gmail `history.list` and Graph `mailFolders`/`delta` pagination track visited tokens/URLs and enforce `max_pagination_pages` (default `500`), preventing infinite loops on compromised or looping upstream responses.
- **Injection-Safe Search Translation:** Graph OData `$filter` strictly parses date/timestamp predicates with `chrono` before formatting canonical UTC RFC 3339, escapes OData strings, and escapes KQL backslashes before quotes (`\` -> `\\`, `"` -> `\"`) while quoting KQL metacharacters.
- **Single-Flight OAuth Refresh (`401`):** On `401 Unauthorized`, both clients invoke `TokenBroker::refresh_after_rejection` once; a persistent `401` trips `CircuitBreaker::record_auth_refusal()` (`5m..5h` exponential lockout).
- **Rate-Limit Compliance:** Gmail handles both `429` and `403` (`rateLimitExceeded` / `userRateLimitExceeded` / `quotaExceeded`), while Graph handles `429` and `503` using `runtime_net::compute_rate_limit_backoff`. Short waits within `RetryPolicy::max_inline_sleep` sleep cancellably; longer waits surface `DriverError::RateLimited { retry_after_secs }`.
