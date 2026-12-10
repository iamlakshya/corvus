# PRD — PR-08: `drivers-jmap` (JMAP RFC 8620 / RFC 8621 Mail Driver)

**Status:** Implemented (`crates/drivers-jmap`)  
**Crate License:** `MIT OR Apache-2.0` (permissive dependency tree only; zero SQL/DB imports)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), every `.rs` file strictly `< 750` lines

---

## 1. Objective & Scope

`crates/drivers-jmap` implements Corvus's native RFC 8620 / RFC 8621 JMAP `MailDriver` on top of `runtime-net`'s `EndpointRuntime`. Unlike IMAP/SMTP, JMAP exposes unified JSON batched RPC with `#resultOf` back-references, native server-side threading, multi-mailbox membership (`mailboxIds`), incremental state-diff sync (`Mailbox/changes` + `Email/changes`), live `EventSource` SSE push (`StateChange`), wildcard sender identities (`*@example.com`), and atomic server-side delayed sends (`HOLDFOR` + `undoStatus: "canceled"`).

### Deliverables

| Module | Responsibilities |
| --- | --- |
| `session.rs` | RFC 8620 `/.well-known/jmap` (or explicit session URL) discovery, typed capability parsing (`core`, `mail`, `submission`, `blob`, `maxObjectsInGet`, `maxCallsInRequest`, `maxDelayedSend`), RFC 6570 URI template expansion (`downloadUrl`, `uploadUrl`, `eventSourceUrl`), and declarative `MailDriverCapabilities` projection. |
| `protocol.rs` | RFC 8620 wire types (`Invocation`, `ResultReference` `#resultOf`, `JmapBatchBuilder`, `JmapRequest`, `JmapResponse`, `JmapMethodError`, `SetError`, `BlobUploadResponse`), RFC 6901 JSON Pointer escaping, and canonical HTTP/JMAP/`NetError` -> `DriverError` mapping. |
| `client.rs` | `JmapClient` over `runtime-net` `EndpointRuntime` (default SSRF-enforced `RuntimeNetTransport`), `Bearer` / `Basic` / `TokenBroker` OAuth auth with single-flight `401` refresh, circuit breaker & quota pacing, RFC 9110 `429 Retry-After` handling, blob upload/streaming download, and crash-safe `DriverError::AmbiguousSend` guard on `EmailSubmission/set`. |
| `mailboxes.rs` | `Mailbox/get`, `Mailbox/set` CRUD (`create`, `update`, `destroy`), RFC 8621 role mapping (`inbox`, `sent`, `drafts`, `trash`, `junk`, `archive`, `important`, `flagged`, `all`), cycle-safe `parentId` hierarchy resolution, deterministic `ContainerId` derivation, and message/unread counts. |
| `sync.rs` | `Mailbox/changes` + `Email/changes` incremental sync, graceful `cannotCalculateChanges` fallback to paginated `Email/query` resync, `Email/get` chunking by `maxObjectsInGet` & `maxCallsInRequest`, RFC 8621 `bodyStructure`/`textBody`/`htmlBody`/`attachments`/`bodyValues` decoding, and raw/attachment blob streaming via `downloadUrl`. |
| `mutations.rs` | `Email/set` keyword (`$seen`, `$flagged`, `$draft`, `$answered`, `$forwarded`, `$junk`, `$notjunk`, custom) and `mailboxIds` RFC 6901 JSON Pointer patching, `Email/import` raw append, atomic draft rotation (`Email/import` + `Email/set destroy` in one batch), and permanent `purge_message`. |
| `search.rs` | `Email/query` compiler translating `SearchQueryAst` into RFC 8621 `FilterCondition` / `FilterOperator` trees (`AND`/`OR`/`NOT`), spam/trash exclusion via `inMailboxOtherThan`, and monotonic superset polarity algebra under nested `NOT`. |
| `identities.rs` | `Identity/get` discovery + strict wildcard sender identity resolution (exact case-insensitive match precedence over `*@domain` with strict domain-boundary enforcement rejecting `evil-example.com` and `sub.example.com`). |
| `submission.rs` | `send_raw(VerifiedOutbound<RawMimePayload>)`: upload RFC 5322 blob -> batched `Email/import` + `EmailSubmission/set` with atomic `onSuccessUpdateEmail` (Drafts -> Sent, clear `$draft`) + `HOLDFOR` clamped to `maxDelayedSend`, plus `cancel_held_send` via `undoStatus: "canceled"`. |
| `push.rs` | RFC 8620 Section 7.3 `EventSource` SSE push stream (`types=Email,Mailbox,EmailSubmission`, `closeafter=no`, `ping=60`), bounded chunk-safe WHATWG SSE parser emitting `StateChange` wakeups, and automatic exponential backoff + jitter reconnection with `Last-Event-ID`. |
| `lib.rs` | `JmapDriverConfig`, `JmapMailDriver`, and full `engine::MailDriver` trait implementation. |

---

## 2. JMAP `Email/changes` Delta Sync & `cannotCalculateChanges` Fallback

```mermaid
flowchart TD
    Start["sync_delta(checkpoint)"] --> HasCP{"Valid checkpoint\nfor accountId?"}
    HasCP -- "No (initial sync)" --> FullResync["Full Resync:\nMailbox/get + paginated Email/query"]
    HasCP -- "Yes" --> BatchChanges["Single HTTP POST:\n[Mailbox/changes, Email/changes]"]
    BatchChanges --> MbxErr{"Mailbox/changes\ncannotCalculateChanges?"}
    MbxErr -- "Yes" --> MbxFallback["Mailbox/get -> fresh mailbox_state"]
    MbxErr -- "No" --> MbxOk["Record new mailbox_state"]
    MbxFallback --> EmlErr
    MbxOk --> EmlErr{"Email/changes\ncannotCalculateChanges?"}
    EmlErr -- "Yes (state expired)" --> FullResync
    EmlErr -- "No" --> Dedup["Deduplicate created ∪ updated IDs\nRecord destroyed IDs"]
    FullResync --> Chunk["Chunk IDs by session.maxObjectsInGet\nGroup calls by session.maxCallsInRequest"]
    Dedup --> Chunk
    Chunk --> EmailGet["Batched Email/get\n(bodyStructure, textBody, htmlBody, attachments, bodyValues)"]
    EmailGet --> SaveCP["Return SyncBatch +\nJmapSyncCheckpoint { account_id, mailbox_state, email_state }"]
```

---

## 3. `EventSource` SSE Push & Automatic `Last-Event-ID` Reconnection

```mermaid
sequenceDiagram
    autonumber
    participant Sup as SyncSupervisor / Caller
    participant Push as JmapPushStream (push.rs)
    participant Client as JmapClient (SSRF + Auth)
    participant Srv as JMAP EventSource Server

    Sup->>Push: open_push_stream(types=[Email,Mailbox,EmailSubmission], closeafter=no, ping=60)
    Push->>Client: Expand RFC 6570 eventSourceUrl & GET (Accept: text/event-stream)
    Client->>Srv: GET /jmap/events?types=Email%2CMailbox%2CEmailSubmission&closeafter=no&ping=60
    Srv-->>Push: HTTP 200 text/event-stream
    Srv-->>Push: event: ping {"interval":60}
    Srv-->>Push: event: state / id: ev-1 / {"@type":"StateChange","changed":{"u1":{"Email":"e2"}}}
    Push->>Push: Persist last_event_id = "ev-1"
    Push-->>Sup: PushEvent::StateChange(ev-1) -> bump_wakeup_seq()
    Note over Srv,Push: Network blip / server EOF
    Push->>Push: Exponential backoff + 0..25% jitter (or server retry: hint)
    Push->>Client: Reconnect with Last-Event-ID: ev-1
    Client->>Srv: GET /jmap/events?... (Last-Event-ID: ev-1)
    Srv-->>Push: event: state / id: ev-2 / {"@type":"StateChange","changed":{"u1":{"EmailSubmission":"s4"}}}
    Push-->>Sup: PushEvent::StateChange(ev-2)
    Sup->>Push: ctx.cancel.cancel()
    Push-->>Sup: Ok(None) (clean shutdown)
```

---

## 4. `HOLDFOR` Delayed Send, Atomic Sent Filing, Cancel & Crash-Safe `AmbiguousSend`

```mermaid
sequenceDiagram
    autonumber
    participant Eng as CorvusEngine / GuardrailGate
    participant Sub as JmapMailDriver::send_raw
    participant Srv as JMAP Server

    Eng->>Sub: send_raw(VerifiedOutbound<RawMimePayload>)
    Sub->>Srv: Identity/get + Mailbox/get
    Sub->>Sub: Match From (Exact > *@domain strict boundary)\nClamp hold_for_secs <= session.maxDelayedSend
    Sub->>Srv: POST uploadUrl (message/rfc822)
    Srv-->>Sub: 201 { blobId }
    Note over Sub,Srv: Pre-submission failures are safely retryable

    Sub->>Srv: POST apiUrl [Email/import (Drafts+$draft), EmailSubmission/set (HOLDFOR + onSuccessUpdateEmail)]
    alt Transport drops / resets / times out after wire dispatch
        Sub-->>Eng: Err(DriverError::AmbiguousSend)
        Note over Eng: Transitions to AutomationState::MaybeSent (NEVER auto-retries)
    else HTTP 200 { undoStatus: "pending", sendAt }
        Srv->>Srv: Atomic onSuccessUpdateEmail:\nDrafts -> Sent, clear $draft, set $seen
        Sub-->>Eng: Ok(SendResult { remote_submission_id, held_until: Some(sendAt), sent_copy_filed: true })
        opt User / Principal cancels within hold window
            Eng->>Sub: cancel_held_send(remote_submission_id)
            Sub->>Srv: EmailSubmission/set { update: { id: { undoStatus: "canceled" } } }
            alt Still pending
                Srv-->>Sub: updated: { id: null }
                Sub-->>Eng: Ok(true)
            else Window elapsed
                Srv-->>Sub: notUpdated: { id: { type: "cannotUnsend" } }
                Sub-->>Eng: Ok(false)
            end
        end
    end
```

---

## 5. Security & Correctness Invariants

1. **SSRF-Safe by Default:** `JmapMailDriver::new` binds exclusively to `RuntimeNetTransport`, routing every discovery, API, blob upload/download, and EventSource SSE request through `ctx.runtime.http_client()` (`IpPolicy::verify_url` + connect-time `SsrfSafeResolver` + redirects disabled).
2. **Compile-Time Outbound Guardrail Enforcement:** `send_raw` requires an unforgeable `VerifiedOutbound<RawMimePayload>` minted strictly inside `engine::guardrails`.
3. **Strict Wildcard Identity Domain Boundary:** `*@example.com` matches concrete local-parts on `example.com` only, after exact case-insensitive matches take precedence, and unconditionally rejects lookalike domains (`evil-example.com`), subdomains (`sub.example.com`), and malformed local-parts.
4. **Crash-Safe Non-Idempotent Submission:** Once `EmailSubmission/set` is dispatched on the wire, any post-dispatch transport failure or mid-response drop surfaces `DriverError::AmbiguousSend` so Corvus parks the send in `AutomationState::MaybeSent` rather than risking duplicate outbound email delivery.
5. **RFC 6901 Safe Patching:** Mailbox IDs and custom keywords containing `/` or `~` are escaped (`~0` / `~1`) before emitting `Email/set` JSON Pointer patch keys.
