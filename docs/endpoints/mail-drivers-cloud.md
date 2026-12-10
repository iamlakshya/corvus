# Cloud Mail Drivers Endpoint & Operations Guide (`drivers-cloud-mail`)

This guide documents operational configuration, upstream REST endpoints, quota pacing, sync checkpoints, and error-handling contracts for the **Gmail REST API v1** and **Native Microsoft Graph Mail** drivers in `crates/drivers-cloud-mail`.

---

## 1. Gmail REST API v1 Driver (`GmailRestDriver`)

### Base Endpoint & OAuth Audience
- **Default Base URL:** `https://gmail.googleapis.com/gmail/v1`
- **Default `TokenBroker` Audience Key:** `https://gmail.googleapis.com`
- **Default User Path:** `/users/me/...` (configurable via `GmailConfig::with_user_id`)
- **Capabilities:** `multi_mailbox_per_message = true`, `server_threading = true`, `supports_push = true`, `submission_auto_files_sent = true`, `supports_server_search = true`.

### Upstream Endpoints & May 2026 Per-User Quota Units

Every Gmail call acquires its exact quota cost from `EndpointRuntime`'s per-user `QuotaBucket` (`QuotaBucketConfig::gmail_default()`: 600 burst, 90 units/sec refill, 120 foreground reserve):

| Operation | HTTP Endpoint | Quota Units | Priority |
| --- | --- | :---: | --- |
| Profile anchor (`historyId`) | `GET /users/{id}/profile` | `1` | Background |
| List labels | `GET /users/{id}/labels` | `1` | Foreground |
| Create / Patch / Delete label | `POST` / `PATCH` / `DELETE /users/{id}/labels[/{labelId}]` | `5` | Foreground |
| Incremental history delta | `GET /users/{id}/history?startHistoryId=...` | `2` | Background |
| List / Search messages | `GET /users/{id}/messages?q=...` | `5` | Background / Foreground |
| Fetch message metadata / raw MIME | `GET /users/{id}/messages/{id}?format=metadata\|raw` | `5` | Background / Foreground |
| Fetch attachment part | `GET /users/{id}/messages/{id}/attachments/{partId}` | `5` | Foreground |
| Modify message labels/keywords | `POST /users/{id}/messages/{id}/modify` | `5` | Foreground |
| Insert raw message (`append`) | `POST /users/{id}/messages` | `25` | Foreground |
| Purge message | `DELETE /users/{id}/messages/{id}` | `10` | Foreground |
| Draft create / update / delete | `POST` (`10`) / `PUT` (`15`) / `DELETE` (`10`) `/users/{id}/drafts[/{id}]` | `10` / `15` / `10` | Foreground |
| Send raw / Send draft | `POST /users/{id}/messages/send` \| `POST /users/{id}/drafts/send` | `100` | Foreground |
| Register / Stop Pub/Sub watch | `POST /users/{id}/watch` (`100`) \| `POST /users/{id}/stop` (`50`) | `100` / `50` | Foreground |

### Label-First Container & Keyword Mapping
- All Gmail containers use `ContainerKind::Label` and `is_exclusive = false`.
- System labels map to canonical roles: `INBOX`, `SENT`, `DRAFT`, `TRASH`, `SPAM`, `STARRED`, `IMPORTANT`, `CATEGORY_PERSONAL`, `CATEGORY_SOCIAL`, `CATEGORY_PROMOTIONS`, `CATEGORY_UPDATES`, `CATEGORY_FORUMS`.
- Negative flag inversion at the driver boundary:
  - Adding `Keyword::Seen` adds `"UNREAD"` to `removeLabelIds`; removing `Keyword::Seen` adds `"UNREAD"` to `addLabelIds`.
  - Adding/removing `Keyword::Flagged` toggles `"STARRED"`.

### Sync Checkpoints, `404` Reconciliation & Pub/Sub Wakeups
- **Checkpoint Format (`GmailSyncCursor`):** Compact JSON `{ "mode": "incremental" | "full_reconcile", "history_id": "...", "page_token": ..., "reset_from_expired_history": bool }` (bare numeric `historyId` strings are also accepted).
- **Expired `startHistoryId` (`404` on `history.list`):** Automatically falls back to `users.getProfile` + `messages.list` full reconciliation without manual intervention.
- **Vanished Message (`404` on `messages.get`):** Tolerated inline and counted in `SyncBatch.deleted_count` so mid-batch deletions never abort a sync pass.
- **Deleted Label (`404` on `labels.patch`):** Returns `DriverError::NotFound { resource: "label", id }` for clean stale-locator cleanup.
- **Pub/Sub Integration:** `decode_pubsub_notification` decodes standard Cloud Pub/Sub HTTP push or `StreamingPull` payloads (`emailAddress` + numeric or string `historyId`), and `dispatch_pubsub_wakeup` bumps `SyncSupervisor::notify_wakeup(account_id, ResourceDomain::Mail)`.

---

## 2. Native Microsoft Graph Mail Driver (`GraphMailDriver`)

### Base Endpoint, Entra Audience & Mandatory `ImmutableId` Header
- **Default Base URL:** `https://graph.microsoft.com/v1.0`
- **Default `TokenBroker` Audience Key:** `https://graph.microsoft.com/.default`
- **Mailbox Targets (`GraphMailboxTarget`):**
  - Primary mailbox: `/me/...` (`GraphMailboxTarget::Me`)
  - Delegated / Shared mailbox: `/users/{url_encoded_mailbox}/...` (`GraphConfig::with_shared_mailbox`)
- **Mandatory Header Invariant:** Every single Microsoft Graph request unconditionally includes:
  ```http
  Prefer: IdType="ImmutableId"
  ```
  (or `Prefer: IdType="ImmutableId", odata.maxpagesize=50` on delta pages). This guarantees message IDs never change when a message is moved across folders.

### Upstream Endpoints

| Operation | HTTP Endpoint | Notes |
| --- | --- | --- |
| List folders & child folders | `GET {prefix}/mailFolders`, `GET {prefix}/mailFolders/{id}/childFolders` | Follows `@odata.nextLink`; maps `inbox`, `sentitems`, `drafts`, `deleteditems`, `junkemail`, `archive`. |
| Folder CRUD | `POST` / `PATCH` / `DELETE {prefix}/mailFolders[/{id}]` | Supports nested `childFolders` creation. |
| Per-folder delta sync | `GET {prefix}/mailFolders/{id}/messages/delta` | Persists `@odata.deltaLink` per folder in `GraphDeltaCheckpoint`; handles `@removed` tombstones and `410 Gone` / `syncStateNotFound` full resync. |
| Raw MIME & metadata | `GET {prefix}/messages/{id}/$value`, `GET {prefix}/messages/{id}?$select=...` | Returns lossless RFC 5322 bytes or structured metadata. |
| Attachment download | `GET {prefix}/messages/{id}/attachments/{partId}/$value` | Supports raw binary response and JSON `contentBytes` fallback. |
| Mutate / Move / Purge | `PATCH {prefix}/messages/{id}`, `POST {prefix}/messages/{id}/move`, `DELETE {prefix}/messages/{id}` | Updates `isRead`, `flag.flagStatus`, `categories`; moves preserve `ImmutableId`. |
| Draft upsert / delete | `POST {prefix}/messages` (`text/plain` base64 MIME), `DELETE {prefix}/messages/{id}` | Lossless MIME draft rotation. |
| Send (`<= 3 MiB`) | `POST {prefix}/sendMail` (`Content-Type: text/plain` base64 MIME) | Requires `VerifiedOutbound`; stamps `Auto-Submitted: auto-generated` when required; `SentCopyPolicy::AutoFiledByServer`; `AmbiguousSend` on post-dispatch drop/timeout/`5xx`. |
| Send (`> 3 MiB`) | `POST {prefix}/messages` → `POST .../attachments/createUploadSession` → `PUT {uploadUrl}` (`Content-Range`) → `POST {prefix}/messages/{id}/send` | Automatic chunked upload session for large messages with same-origin `uploadUrl` validation & orphaned-draft cleanup on pre-send failure. |
| Remote search | `GET {prefix}[/mailFolders/{id}]/messages?$filter=...` or `?$search="..."` | Automatically separates OData `$filter` (strict `chrono` date parsing + quote escaping) vs KQL `$search` (with `ConsistencyLevel: eventual` and backslash-first escaping) because Graph disallows combining both. |

### Throttling & Error Mapping
- **`429 Too Many Requests` & `503 Service Unavailable`:** Parsed via `runtime_net::compute_rate_limit_backoff` honoring RFC 9110 `Retry-After` (delta-seconds or HTTP-date). Waits `<= RetryPolicy::max_inline_sleep` retry inline with cancellation support; longer waits return `DriverError::RateLimited { retry_after_secs }`.
- **`401 Unauthorized`:** Triggers one single-flight `TokenBroker::refresh_after_rejection` attempt; persistent `401` records an auth refusal on `CircuitBreaker` (`5m..5h` exponential lockout) and returns `DriverError::AuthRequired`.
- **`410 Gone` / `syncStateNotFound`:** Automatically resets the affected folder's delta cursor and restarts a full folder delta pull.
