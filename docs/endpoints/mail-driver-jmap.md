# JMAP Mail Driver (`crates/drivers-jmap`) Reference

This reference documents the public Rust API, wire protocol mappings, capability flags, and error semantics of `crates/drivers-jmap`, which implements `engine::MailDriver` for RFC 8620 (JMAP Core) and RFC 8621 (JMAP Mail) servers such as Fastmail, Stalwart, Cyrus IMAP, and Apache James.

---

## 1. Driver Construction & Authentication

```rust
use drivers_jmap::{JmapDriverConfig, JmapMailDriver};

// Static Bearer token (e.g. Fastmail API token) with automatic `/.well-known/jmap` discovery:
let driver = JmapMailDriver::new(JmapDriverConfig::bearer(
    "https://api.fastmail.com",
    api_token,
))?;

// Managed OAuth 2.0 via `runtime-net::TokenBroker` (single-flight 401 refresh):
let oauth_driver = JmapMailDriver::new(JmapDriverConfig::oauth(
    "https://jmap.example.com/.well-known/jmap",
    token_broker,
    account_id.to_string(),
    "jmap.example.com",
))?;
```

- **Discovery URL resolution (`resolve_session_url`):**
  - Bare origins (`https://api.fastmail.com` or `https://api.fastmail.com/`) automatically resolve to `/.well-known/jmap` per RFC 8620 Section 2.2.
  - Explicit paths (`https://mail.example.com/jmap/session`) are preserved verbatim.
- **Transport & Endpoint Security:** `JmapMailDriver::new` always uses `RuntimeNetTransport` (`EndpointRuntime::http_client()`), enforcing socket-level SSRF checks, connect-time DNS validation, redirect disabled, circuit breakers, quota buckets, and RFC 9110 `Retry-After` handling. Discovered session endpoints (`apiUrl`, `uploadUrl`, `downloadUrl`, `eventSourceUrl`) are validated against HTTPS->HTTP downgrades, embedded userinfo, untrusted external hosts (credential-exfiltration guard; optional CDN domains can be allowlisted via `JmapDriverConfig::with_allowed_endpoint_host`), and SSRF policy.

---

## 2. Advertised `MailDriverCapabilities`

Once the JMAP session is discovered (or with JMAP defaults prior to first network call), `JmapMailDriver::capabilities()` reports:

| Field | Value | Source |
| --- | --- | --- |
| `multi_mailbox_per_message` | `true` (unless `maxMailboxesPerEmail == 1`) | `urn:ietf:params:jmap:mail` |
| `server_threading` | `true` | Native RFC 8621 `Email.threadId` |
| `supports_push` | `!session.event_source_url.is_empty()` | RFC 8620 `eventSourceUrl` |
| `syncs_drafts_to_server` | `true` | `Email/import` + `Email/set` |
| `submission_auto_files_sent` | `true` | `EmailSubmission/set` `onSuccessUpdateEmail` |
| `supports_server_held_send` | `maxDelayedSend > 0` | `urn:ietf:params:jmap:submission` |
| `supports_server_search` | `true` | `Email/query` |
| `quirks.max_message_size_bytes` | `Some(maxSizeUpload)` | `urn:ietf:params:jmap:core` |
| `quirks.max_held_send_secs` | `Some(maxDelayedSend)` (when `> 0`) | `urn:ietf:params:jmap:submission` |

---

## 3. `MailDriver` Method-to-JMAP Mapping

| `MailDriver` Method | JMAP Wire Calls | Notes |
| --- | --- | --- |
| `sync_containers` | `Mailbox/get` | Maps RFC 8621 roles (`inbox`, `sent`, `drafts`, `trash`, `junk`, `archive`, `important`, `flagged`, `all`), hierarchy (`parentId` -> `full_path`), and message/unread counts. |
| `create_container` | `Mailbox/set { create }` + `Mailbox/get` | Sets `name`, `parentId`, and optional standard `role`. |
| `update_container` | `Mailbox/set { update }` + `Mailbox/get` | Patches `name`, `role`, and `isSubscribed`. |
| `delete_container` | `Mailbox/set { destroy }` | Sets `onDestroyRemoveEmails: false`; surfaces `mailboxHasChild` / `mailboxHasEmail` as `DriverError::Conflict`. |
| `sync_delta` / `sync_changes_detailed` | `[Mailbox/changes, Email/changes]` + chunked `Email/get` | Persists `JmapSyncCheckpoint` JSON in `SyncBatch.next_checkpoint`. Gracefully falls back to paginated `Email/query` on `cannotCalculateChanges`. Chunks `Email/get` strictly by `maxObjectsInGet` and `maxCallsInRequest`. |
| `fetch_raw_message` | `Email/get ["blobId"]` + `GET downloadUrl` | Downloads raw RFC 5322 bytes (`message/rfc822`). |
| `fetch_attachment_stream` | `Email/get ["attachments", "bodyStructure", ...]` + streaming `GET downloadUrl` | Resolves `part_id` (or direct `blobId`) and returns `BoxAsyncRead`. |
| `mutate_message` | `Email/set { update }` | Uses RFC 6901 escaped JSON Pointer patches (`keywords/$seen`, `keywords/$flagged`, `keywords/$draft`, `keywords/$answered`, `keywords/$forwarded`, `keywords/$junk`, `keywords/$notjunk`, `mailboxIds/<id>`). |
| `append_raw_message` | `POST uploadUrl` -> `Email/import` | Imports RFC 5322 blob into target mailbox with keywords. |
| `upsert_draft` | `POST uploadUrl` -> `[Email/import, Email/set { destroy }]` | Atomically creates new `$draft` in `drafts` mailbox and destroys rotated `existing_remote_id`. |
| `delete_draft` / `purge_message` | `Email/set { destroy }` | Permanently removes remote JMAP email object. |
| `send_raw` | `[Identity/get, Mailbox/get]` + `POST uploadUrl` -> `[Email/import, EmailSubmission/set]` | Honors `verified.stamp_auto_submitted()` (`Auto-Submitted: auto-generated`); matches exact or strict `*@domain` identity; clamps `hold_for_secs` to `maxDelayedSend` in `envelope.mailFrom.parameters.HOLDFOR`; atomically moves Draft -> Sent via `onSuccessUpdateEmail`; emits `DriverError::AmbiguousSend` with zero retries on any post-dispatch transport/timeout/5xx/parse failure. |
| `cancel_held_send` | `EmailSubmission/set { update: { id: { undoStatus: "canceled" } } }` | Returns `Ok(true)` if canceled, `Ok(false)` on `cannotUnsend` or `notFound`. |
| `server_search` | `Mailbox/get` + `Email/query` | Translates `SearchQueryAst` into RFC 8621 `FilterCondition` / `FilterOperator`, excluding `trash` and `junk` via `inMailboxOtherThan` when `include_spam_trash == false`. |

---

## 4. `EventSource` SSE Push API (`JmapPushStream`)

Call `driver.open_push_stream(&ctx, EventSourceConfig::default()).await?` to open an RFC 8620 Section 7.3 SSE push stream:

- Expands `eventSourceUrl` with `types=Email,Mailbox,EmailSubmission`, `closeafter=no`, `ping=60` (supporting both `{var}` and `{?types,closeafter,ping}` RFC 6570 templates).
- Emits `PushEvent::StateChange(StateChangeEvent)` with helpers `email_state(account_id)`, `mailbox_state(account_id)`, and `submission_state(account_id)` ready to trigger `SyncSupervisor::notify_wakeup`.
- Automatically reconnects on EOF/drop using exponential backoff + `0..25%` jitter (honoring server `retry:` hints and `ctx.cancel`) while transmitting `Last-Event-ID`.

---

## 5. Error Mapping Summary

| Wire Condition | `DriverError` Variant |
| --- | --- |
| SSRF policy violation / invalid URL / payload `> maxSizeUpload` | `DriverError::InvalidInput` |
| HTTP `401` (after single-flight OAuth retry) / `403` / `forbiddenFrom` | `DriverError::AuthRequired` |
| HTTP `429` / `503` (after inline short-wait threshold) / JMAP `rateLimit` | `DriverError::RateLimited { retry_after_secs }` |
| `notFound` / `accountNotFound` | `DriverError::NotFound` |
| `alreadyExists` / `mailboxHasChild` / `mailboxHasEmail` | `DriverError::Conflict` |
| `stateMismatch` | `DriverError::PreconditionFailed` |
| Missing `urn:ietf:params:jmap:submission` / `unknownMethod` | `DriverError::NotSupported` |
| Transport drop / reset / timeout / HTTP `5xx` after `EmailSubmission/set` wire send | `DriverError::AmbiguousSend` |
