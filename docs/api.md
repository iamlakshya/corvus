# HTTP API & CLI Reference

Corvus exposes an OpenAPI 3.1 HTTP/SSE/WebSocket API (`corvusd`) alongside a deterministic operator and agent CLI (`mailctl`). The committed contract lives at [`openapi/openapi.v1.json`](../openapi/openapi.v1.json) and is verified byte-for-byte in CI.

## Discovery & Health Endpoints

All endpoints below are **unauthenticated** (except where noted) and available when `CORVUS_ROLE` is `all` or `server`.

| Endpoint | Format | Purpose |
| :--- | :--- | :--- |
| `GET /docs` | HTML (Scalar) | Interactive OpenAPI 3.1 explorer |
| `GET /openapi.json` | JSON | Full live OpenAPI 3.1 specification |
| `GET /llms.txt` | Plain text | Compact Markdown discovery guide for coding agents |
| `GET /v1/agent-mail/openapi.json` | JSON | Scoped Agent Mail + A2A OpenAPI 3.1 slice for Code Mode / UTCP |
| `GET /.well-known/agent-card.json` | JSON | Google A2A v1.0 hub discovery card |
| `GET /healthz` | JSON | Liveness probe (`status`, `service`, `version`, `uptime_secs`) |
| `GET /readyz` | JSON | Readiness probe checking storage health and active backend capabilities |

> [!NOTE]
> There is currently no Prometheus `/metrics` endpoint.

---

## API Conventions

### Authentication

Every `/v1/*`, `/a2a/*`, and `/mcp` route requires a Bearer token:

```http
Authorization: Bearer cvk_...
```

- Generated tokens use a 256-bit CSPRNG `cvk_<64-hex>` format (custom `CORVUS_BOOTSTRAP_TOKEN` values are also accepted without enforcing the prefix).
- Plaintext tokens are returned once on `POST /v1/principals` (or first-run bootstrap) and stored only as `sha256:<hex>` digests. Revoke principals immediately with `POST /v1/principals/{id}/revoke`.
- Duplicate `Authorization` headers are rejected with `401 Unauthorized`.
- **Browser streaming fallback:** `GET /v1/events/stream` and `GET /v1/ws` accept a single `?access_token=<token>` query parameter when no `Authorization` header is present (duplicate query tokens return `401`). `GET /v1/agent-mail/events/stream` requires the `Authorization` header. Query strings are omitted from HTTP request tracing spans.

### Error Format (RFC 9457)

Non-2xx responses return `application/problem+json` with stable machine-readable fields (`error_code`, `request_id`, `retryable`) and optional policy or rate-limit metadata (`violated_layer`, `required_capability`, `remediation`, `retry_after_secs`):

```json
{
  "type": "https://corvus.dev/problems/policy.instance_capability_disabled",
  "title": "Policy Capability Denied",
  "status": 403,
  "detail": "capability 'admin' is disabled at the instance policy layer",
  "instance": "/v1/accounts",
  "error_code": "policy.instance_capability_disabled",
  "request_id": "4794deb5-0a17-4a6c-a9df-1f0383f6b2c0",
  "retryable": false,
  "violated_layer": "instance",
  "required_capability": "admin",
  "remediation": "Enable the required capability on the instance policy layer."
}
```

See [Permissions & Guardrails](permissions.md) for diagnosing `403` denials across layers `L1..L4`.

### Cursor Pagination

Cursor pagination is supported on `GET /v1/accounts/{acc}/messages`, `GET /v1/accounts/{acc}/threads`, `GET /v1/approvals`, and `GET /v1/audit`. Pass `?limit=<1..200>` and `?cursor=<next_cursor>`. Stop paginating when `next_cursor` is absent (`total_estimate` is optional):

```json
{
  "items": [],
  "next_cursor": "eyJ...",
  "total_estimate": 42
}
```

### Idempotency Keys

Send endpoints (`POST /v1/accounts/{acc}/messages/send`, `POST /v1/accounts/{acc}/messages/{id}/reply`, `POST /v1/accounts/{acc}/drafts/{id}/send`, and `POST /v1/agent-mail/messages`) accept an `Idempotency-Key` header (`1..=128` ASCII characters matching `[A-Za-z0-9._-:]`; Agent Mail also accepts `idempotency_key` in the JSON body).

- **Default guardrail:** Principals created via `POST /v1/principals` default to `guardrails.require_idempotency_key: true` (plus 20 sends/hour, 100 sends/day, and 50 recipients/message). The bootstrap admin disables `require_idempotency_key` by default.
- **Replay semantics:** Replaying the same key with the same payload returns the cached completed outcome. Reusing a key with a different payload—or while an earlier send with that key is still in progress or failed—returns `409 Conflict`.

---

## HTTP Route Groups

### Human Mail, Accounts, Workflows & System

Every route below requires human-plane capabilities (or `admin`). Principals with the `agent_mail_only` preset receive `403 policy.human_plane_denied`. See [Permissions & Guardrails](permissions.md) for exact capability requirements.

| Group | Endpoints |
| :--- | :--- |
| **System & Policy** | `GET /v1/capabilities`, `GET/PUT /v1/policy` |
| **Accounts, Profiles & Principals** | `GET/POST /v1/accounts`, `GET/DELETE /v1/accounts/{id}`, `POST /v1/providers/discover`, `GET/POST /v1/profiles`, `GET/POST /v1/principals`, `POST /v1/principals/{id}/revoke` |
| **Containers & Labels** | `GET/POST /v1/accounts/{acc}/containers`, `GET/POST /v1/accounts/{acc}/labels`, `DELETE /v1/accounts/{acc}/labels/{id}` |
| **Threads & Messages** | `GET /v1/accounts/{acc}/threads`, `GET /v1/accounts/{acc}/threads/{id}`, `GET /v1/accounts/{acc}/threads/{id}/context`, `GET /v1/accounts/{acc}/messages`, `GET /v1/accounts/{acc}/messages/{id}`, `GET /v1/accounts/{acc}/messages/{id}/content`, `GET /v1/accounts/{acc}/attachments/{id}`, `GET /v1/search` |
| **Triage (7-day undoable)** | `POST /v1/accounts/{acc}/messages/{id}/{read,star,archive,trash,spam,labels,containers}`, `POST /v1/accounts/{acc}/messages/mark-all-read`, `DELETE /v1/accounts/{acc}/messages/{id}/purge` *(irreversible, requires `mail:purge`)* |
| **Drafts & Outbound Send** | `GET/POST /v1/accounts/{acc}/drafts`, `GET/PATCH/DELETE /v1/accounts/{acc}/drafts/{id}`, `GET/POST /v1/accounts/{acc}/drafts/{id}/attachments`, `DELETE /v1/accounts/{acc}/drafts/{id}/attachments/{attachment_id}`, `POST /v1/accounts/{acc}/messages/preflight`, `POST /v1/accounts/{acc}/messages/send`, `POST /v1/accounts/{acc}/messages/{id}/reply`, `POST /v1/accounts/{acc}/drafts/{id}/send` |
| **Workflows, Approvals & Audit** | `POST/DELETE /v1/accounts/{acc}/threads/{id}/snooze`, `POST/DELETE /v1/accounts/{acc}/messages/{id}/reminder`, `GET/POST /v1/accounts/{acc}/blocked-senders`, `DELETE /v1/accounts/{acc}/blocked-senders/{address}`, `GET /v1/approvals`, `POST /v1/approvals/{id}/{approve,reject}`, `GET /v1/audit`, `POST /v1/audit/{id}/undo` |

#### Concrete Human Mail `curl` Examples

Set your server base URL, token, and account ID:

```bash
export CORVUS_URL="http://127.0.0.1:8080"
export CORVUS_TOKEN="cvk_..."
export ACCOUNT_ID="acc_..."
```

**1. List unread threads:**

```bash
curl -fsS -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/threads?unread_only=true&limit=20"
```

**2. Fetch deduplicated thread context turns (ready for summarization or reply drafting):**

```bash
curl -fsS -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/threads/$THREAD_ID/context"
```

**3. Send an email with `Idempotency-Key` (and approve if queued under `SendMode::ApprovalQueue`):**

```bash
curl -fsS -X POST "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/messages/send" \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: send-status-2026-12-12" \
  -d '{
    "to": [{"name": "Bob", "address": "bob@example.com"}],
    "subject": "Weekly status update",
    "body_markdown": "Hi Bob,\n\nAll checks are green for release.",
    "cancel_if_replied": false
  }'

# Scheduled sends (`send_at` or `undo_send_secs`) on send, reply, and draft-send routes
# also accept `"cancel_if_replied": true` so `WorkerLoop` cancels dispatch automatically
# if another reply arrives in the thread before `run_at`. The worker syncs the account just
# before sending to look for one, and uses its local copy if the provider cannot be reached.

# If the caller uses SendMode::ApprovalQueue, the response returns:
# {"status": "approval_required", "approval_id": "apr_..."}
# A distinct human or admin principal approves dispatch:
curl -fsS -X POST "$CORVUS_URL/v1/approvals/$APPROVAL_ID/approve" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"review_note": "Approved for external send"}'
```

**4. Search, open a message, and answer it with a file, as a mail app would:**

```bash
# Gmail-style filters work: from:, to:, subject:, has:attachment, is:unread, before:, after:
curl -fsS -G -H "Authorization: Bearer $CORVUS_TOKEN" "$CORVUS_URL/v1/search" \
  --data-urlencode "q=invoice from:bob has:attachment"

curl -fsS -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/messages/$MESSAGE_ID/content"
curl -fsS -H "Authorization: Bearer $CORVUS_TOKEN" -o invoice.pdf \
  "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/attachments/$ATTACHMENT_ID"

# Files belong to a draft. Create one, attach up to 15 MiB in total, then send it.
curl -fsS -X POST -H "Authorization: Bearer $CORVUS_TOKEN" -H "Content-Type: text/csv" \
  --data-binary @figures.csv \
  "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/drafts/$DRAFT_ID/attachments?filename=figures.csv"
curl -fsS -X POST -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/v1/accounts/$ACCOUNT_ID/drafts/$DRAFT_ID/send"
```

To display `html` from `/content` safely:

- Put it in an `<iframe sandbox>`. Corvus removes scripts, tracking pixels, and CSS that could cover your page, but the sandbox still protects you if something gets through.
- Block remote images with a Content Security Policy until the reader allows them, because loading one tells the sender that the message was opened.
- Replace each `cid:` image URL with the attachment that has the same `content_id`.
- Keep the Corvus token on your app's server, not in the browser.

---

### Mail Provider Autodiscovery

`POST /v1/providers/discover` resolves an email address into recommended protocol (`gmail_rest`, `graph_rest`, `jmap`, or `imap_smtp`), TLS/STARTTLS endpoints, and authentication hints (`oauth2`, `password`, `app_password`, `bridge_password`).

| Method & Path | Required Capability | Purpose |
| :--- | :--- | :--- |
| `POST /v1/providers/discover` | `admin` | Discovers mail provider settings via well-known table, DNS MX suffix matching, RFC 8620 `/.well-known/jmap`, domain autoconfig XML, and Mozilla ISPDB (through SSRF-safe `EndpointRuntime`) |

- **Request body:** `{"email": "alice@gmail.com", "offline_only": false}` (`offline_only` defaults to `false`; setting `offline_only: true` consults only the built-in well-known table with zero DNS or HTTP probes).
- **Status codes:** `200 OK` (`ProviderDiscoveryDto`), `400 Bad Request` on invalid email or malformed/SSRF-blocked upstream discovery data, `403 Forbidden` for non-admin or `agent_mail_only` tokens, and `404 Not Found` when no provider configuration is found (including unknown domains with `offline_only: true`).

---

### Gmail OAuth 2.0 & REST API v1

Under default `RuntimeSsrf`, OAuth and Gmail endpoints are pinned to `https://` and official Google hosts (`accounts.google.com`, `oauth2.googleapis.com` / `www.googleapis.com`, `gmail.googleapis.com`).

| Method & Path | Required Capability | Purpose |
| :--- | :--- | :--- |
| `POST /v1/providers/google/oauth/start` | `admin` | Generates an RFC 7636 PKCE `S256` consent URL (`access_type=offline`, `prompt=consent`, default scope `gmail.modify`) |
| `POST /v1/accounts/{acc}/gmail/connect` | `admin` | Exchanges `auth_code` (or accepts `refresh_token`), verifies `users/me/profile`, seals binding into vault, sets L3 `grant_ceiling`, and optionally syncs the first page (the background worker imports the rest) |
| `POST /v1/accounts/{acc}/sync` | `mail:read` | Runs one pass of a fenced delta sync (`SyncSupervisor::sync_mail_account`) and flushes outbox events; the background worker continues any remaining pages |
| `POST /v1/accounts/{acc}/gmail/watch` | `admin` | Registers or renews a Gmail `users.watch` Google Cloud Pub/Sub channel. Google ends it after 7 days, and Corvus does not renew it yet |
| `POST /v1/accounts/{acc}/gmail/pubsub` | `admin` or `webhooks:manage` | Accepts a Pub/Sub push envelope and wakes the worker to sync the account. Needs a Corvus bearer token, so Pub/Sub cannot call it directly. HTTP push is deferred in favour of pull ([ADR 0004](adr/0004-gmail-change-notifications-by-pubsub-pull.md)) |
| `DELETE /v1/accounts/{acc}/gmail/disconnect` | `admin` | Removes the sealed `GmailRest` binding, unregisters the live driver, and optionally revokes the refresh token at Google (`?revoke_remote=true`) |

---

### Agent Mail (`/v1/agent-mail/*`)

Isolated workspace-scoped agent coordination plane (`L1 Instance ∩ L4 Principal`). See [Agent Mail Guide](agent-mail.md) for lifecycle workflows and `GET /v1/agent-mail/openapi.json` for full schemas.

| Method & Path | Capability | Purpose |
| :--- | :--- | :--- |
| `POST /v1/agent-mail/mailboxes` | `agent_mail:manage` | Enable a new opt-in mailbox (`201`) or reactivate an existing non-archived session mailbox (`200`) |
| `GET /v1/agent-mail/mailboxes` | `agent_mail:discover` or `read` | Discover peer mailboxes (filter by `swarm_id`, `status`, `runtime`, `role`, `capability`, `include_archived`) |
| `GET /v1/agent-mail/mailboxes/{id}` | `agent_mail:discover` or `read` | Retrieve a single agent mailbox by ID (`amx_...`) |
| `GET /v1/agent-mail/mailboxes/{id}/status` | `agent_mail:read` | Read-only liveness and unread/ack digest snapshot (`?recent_limit=1..50`) |
| `POST /v1/agent-mail/mailboxes/{id}/heartbeat` | `agent_mail:manage` | Refresh heartbeat lease, reactivate dormant mailbox, and return inbox counts |
| `POST /v1/agent-mail/mailboxes/{id}/resume` | `agent_mail:manage` | Resume a dormant or active mailbox and return its unread digest |
| `POST /v1/agent-mail/mailboxes/{id}/deactivate` | `agent_mail:manage` | Transition an active mailbox to `dormant` |
| `POST /v1/agent-mail/mailboxes/{id}/archive` | `agent_mail:manage` | Permanently archive a mailbox (subsequent mutations return `410 Gone`) |
| `GET /v1/agent-mail/mailboxes/{id}/inbox` | `agent_mail:read` | Poll inbox deliveries (`unread_only`, `requires_ack_only`, `min_priority`, `limit`, `mark_delivered`) |
| `POST /v1/agent-mail/messages` | `agent_mail:send` | Send a direct (`@handle`, `amx_...`, `role:<r>`, `cap:<c>`) or `#channel` message (supports `Idempotency-Key`) |
| `GET /v1/agent-mail/threads/{id}` | `agent_mail:read` | Read ordered messages and caller-visible delivery receipts for an agent thread (`ath_...`) |
| `POST /v1/agent-mail/deliveries/{id}/{read,ack,nack}` | `agent_mail:read` | Advance owned delivery receipt (`adl_...`) state with CAS conflict checking (`409` on expired/already-decided) |
| `GET/POST /v1/agent-mail/channels` | `discover`/`read` · `manage` | List or create named fan-out channels (`ach_...`) |
| `POST /v1/agent-mail/channels/{id}/members` | `agent_mail:manage` | Add an owned mailbox to a channel |
| `DELETE /v1/agent-mail/channels/{id}/members/{mailbox_id}` | `agent_mail:manage` | Remove an owned mailbox from a channel |
| `GET /v1/agent-mail/events/stream` | `agent_mail:read` or `admin` | Dedicated Agent Mail SSE stream (strictly `agent_mail.*` events) |

---

### Google A2A v1.0 Gateway (Inbound & Outbound)

Inbound routes project durable Agent Mail mailboxes and threads as Google A2A v1.0 HTTP+JSON/SSE tasks. Outbound routes pass through SSRF-hardened `EndpointRuntime` (HTTPS required unless allowlisted; 1 MiB card / 4 MiB send response caps).

| Direction | Method & Path | Capability | Purpose |
| :--- | :--- | :--- | :--- |
| **Inbound** | `GET /.well-known/agent-card.json` | *Unauthenticated* | Hub-level A2A v1.0 discovery card |
| **Inbound** | `GET /a2a/agents/{handle}/.well-known/agent-card.json` | `agent_mail:discover` or `read` | Per-mailbox A2A v1.0 Agent Card |
| **Inbound** | `POST /a2a/agents/{handle}/message:send` | `agent_mail:send` | Submit an A2A message (`history` & `artifacts` omitted without `agent_mail:read`) |
| **Inbound** | `POST /a2a/agents/{handle}/message:stream` | `agent_mail:send` | Submit an A2A message and stream SSE `StreamResponse` frames until terminal state |
| **Inbound** | `GET /a2a/agents/{handle}/tasks` | `agent_mail:read` | `ListTasks` filtered by `contextId`, `status`, and `pageSize` (`1..200`) |
| **Inbound** | `GET /a2a/agents/{handle}/tasks/{task_id}` | `agent_mail:read` | Retrieve task state, history, and artifacts (`atk_...`; caller must be a participant) |
| **Inbound** | `POST /a2a/agents/{handle}/tasks/{task_id}:subscribe` | `agent_mail:read` | Subscribe to live SSE `StreamResponse` task status updates |
| **Inbound** | `POST /a2a/agents/{handle}/tasks/{task_id}:cancel` | `agent_mail:send` or `manage` | Cancel an active task (`history` & `artifacts` omitted without `agent_mail:read`) |
| **Outbound** | `POST /v1/agent-mail/a2a/discover` | `agent_mail:discover` | Fetch and parse a remote A2A v1.0 Agent Card via `EndpointRuntime` |
| **Outbound** | `POST /v1/agent-mail/a2a/send` | `agent_mail:send` | Send an outbound A2A v1.0 `message:send` task request via `EndpointRuntime` |

---

### Optional MCP (`/mcp`)

Streamable HTTP MCP is mounted at `POST /mcp` on `CORVUS_ROLE=all`, `server`, and `mcp` (`CORVUS_MCP_TRANSPORT=http`), with Bearer auth, a 16 MiB body cap, live principal revocation checks, dynamic per-principal tool filtering, and CSPRNG spotlighting. Coding-agent plugins are zero-MCP by default; see [Agent Mail Guide](agent-mail.md) for opt-in MCP setup and the tool list.

---

## Real-Time Streams

All streams enforce strict plane isolation and live principal revocation: `agent_mail.*` events require `agent_mail:read` (scoped to caller-owned mailboxes) or `agent_mail:admin`, while human-plane events require human-plane capabilities plus account and fail-closed container scopes.

### Server-Sent Events (SSE)

| Endpoint | Auth & Capabilities | Query Parameters |
| :--- | :--- | :--- |
| `GET /v1/events/stream` | Bearer header or single `?access_token=`; `events:read`, `agent_mail:read`, or `agent_mail:admin` | `after_seq` (overridden by `Last-Event-ID` header), `account_id`, comma-separated exact `event_types` |
| `GET /v1/agent-mail/events/stream` | Bearer header only; `agent_mail:read` or `agent_mail:admin` (emits strictly `agent_mail.*`) | `after_seq` (overridden by `Last-Event-ID` header), `mailbox_id`, `swarm_id`, comma-separated exact `event_types` |

Each SSE frame sets `id: <seq>`, `event: <event_type>`, and `data: <OutboxEventDto JSON>`.

### WebSocket (`GET /v1/ws`)

Accepts Bearer header or single `?access_token=`, requiring `events:read`, `agent_mail:read`, or `agent_mail:admin` (64 KiB max inbound frame, 256 max filter items per connection).

**Client-to-server frames** (exact `event_types` strings):

```json
{"type": "subscribe", "account_ids": ["acc_..."], "event_types": ["message.sent", "approval.requested"], "after_seq": 0}
{"type": "unsubscribe", "account_ids": ["acc_..."], "event_types": []}
{"type": "ping"}
```

**Server-to-client frames:**

- `{"type": "subscribed", "after_seq": 0, "account_ids": [...], "event_types": [...]}`
- `{"type": "event", "event": { ... }}`
- `{"type": "pong", "timestamp": "2026-12-12T00:00:00Z"}`
- `{"type": "error", "code": "...", "detail": "..."}`

### Emitted Event Catalog

| Plane | Event Types |
| :--- | :--- |
| **Human Mail** | `message.received`, `message.sent`, `message.updated`, `message.purged`, `message.turned_away_blocked_sender`, `outbox.scheduled`, `outbox.maybe_sent`, `approval.requested`, `approval.approved`, `approval.rejected`, `thread.snoozed`, `thread.unsnoozed`, `reply_reminder.armed`, `reply_reminder.disarmed`, `reply_reminder.triggered`, `sender.blocked`, `saved_search.created`, `saved_search.deleted`, `audit.undone` |
| **Agent Mail** | `agent_mail.mailbox.enabled`, `agent_mail.mailbox.deactivated`, `agent_mail.mailbox.resumed`, `agent_mail.mailbox.archived`, `agent_mail.message.sent`, `agent_mail.delivery.read`, `agent_mail.delivery.acked`, `agent_mail.delivery.nacked`, `agent_mail.channel.created`, `agent_mail.channel.joined`, `agent_mail.channel.left` |

---

## Standard Webhooks v1

Manage subscriptions via `GET/POST /v1/webhooks`, `PATCH/DELETE /v1/webhooks/{id}`, and `POST /v1/webhooks/{id}/rotate-secret`.

- **SSRF enforcement:** Webhook destinations must use `https://` and resolve strictly to public IP addresses (loopback, RFC 1918, ULA, CGNAT, and link-local ranges are rejected; see [Security Architecture](security.md#outbound-network-and-ssrf-hardening)).
- **Payload modes & filters:** Choose `payload_mode: "thin"` (envelope + `data`) or `"context"` (requires `webhooks:write:context`; attaches `subject`, `from`, `to`, `snippet`, and `latest_markdown` on `message` events). Filter with `event_types` (exact match, `prefix.*`, or `*`), `account_ids`, and conjunctive `filter_expr` predicates (`==`, `!=`, `contains`, `&&`).
- **Plane gating:** Empty `event_types` and `*` exclude `agent_mail.*` events. Subscribing to `agent_mail.*` requires `agent_mail:admin` in addition to `webhooks:manage`.
- **Retries & DLQ:** Up to **5 attempts** with exponential backoff (`5s` base, capped at `3600s`) and a `10s` per-request HTTP timeout before transitioning to `dead_letter`.
- **Deduplication:** Because `WorkerLoop` starts its webhook event cursor at `0` on process boot and mints a fresh `webhook-id` per delivery row, deduplicate on the JSON body's stable `id` (or `seq`), not on `webhook-id` (see [Deployment & Operations](deployment.md#multi-process-scaling-and-operational-caveats)).

### Payload Envelope

```json
{
  "id": "evt_...",
  "seq": 12,
  "type": "message.sent",
  "schema_version": "1",
  "account_id": "acc_...",
  "resource_kind": "message",
  "resource_id": "msg_...",
  "occurred_at": "2026-12-12T00:00:00Z",
  "data": {}
}
```

### Signature Verification

Deliveries carry `webhook-id`, `webhook-timestamp` (Unix seconds), and `webhook-signature` (`v1,<base64-hmac-sha256>`). The signing input is `<webhook-id>.<webhook-timestamp>.<raw-body>`, keyed with the base64-decoded bytes after the `whsec_` prefix. During secret rotation, active and previous signatures appear space-separated in `webhook-signature`.

```python
import base64, hashlib, hmac, time

def verify_webhook(
    secret: str,
    msg_id: str,
    ts: str,
    body: bytes,
    sig_header: str,
    tolerance_secs: int = 300,
) -> bool:
    try:
        ts_int = int(ts)
    except ValueError:
        return False
    if abs(int(time.time()) - ts_int) > tolerance_secs:
        return False
    key = base64.b64decode(secret.removeprefix("whsec_"))
    signed = f"{msg_id}.{ts}.".encode() + body
    expected = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()
    return any(
        part.startswith("v1,") and hmac.compare_digest(part[3:], expected)
        for part in sig_header.split()
    )
```

---

## `mailctl` CLI Reference

`mailctl` is a standalone, database-agnostic CLI communicating strictly over the `corvusd` HTTP/SSE API.

### Top-Level Commands

| Command | Subcommands | Purpose |
| :--- | :--- | :--- |
| `auth` | `login`, `set-token`, `whoami` | PKCE OAuth helper, persist `0600` Bearer token, inspect caller identity & capabilities |
| `status` *(alias `health`)* | — | Probe `/healthz`, `/readyz`, and (when authenticated) `/v1/capabilities` |
| `policy` | `get`, `set` | Inspect or live-reconfigure L1 instance policy (`--preset`, `--allow-extra`, `--forbid`) |
| `accounts` | `list`, `get`, `create`, `delete`, `sync`, `discover` | Manage connected accounts, trigger immediate delta sync, and discover provider settings (`accounts discover <email> [--offline-only]`) |
| `gmail` | `auth-url`, `connect`, `disconnect`, `watch` | Configure Google OAuth 2.0 PKCE, Gmail REST v1 bindings, and Pub/Sub watches |
| `mail` | `list`, `read`, `context`, `send`, `reply`, `draft` (`list`/`create`/`update`/`delete`/`send`), `triage`, `undo` | Read, compose, draft, triage (`read`/`unread`/`star`/`unstar`/`archive`/`trash`/`spam`/`purge`), and undo 7-day mail actions (`send`, `reply`, and `draft send` accept `--cancel-if-replied`) |
| `approvals` | `list`, `approve`, `reject` | Inspect and review headless outbound send approval requests |
| `webhooks` | `list`, `create`, `delete`, `rotate-secret` | Manage Standard Webhooks v1 subscriptions (pass destination via `--target-url`) |
| `events` | `watch` | Tail real-time SSE events from `GET /v1/events/stream` (`--after-seq`, `--account`, `--event-types`, `--max-events`) |
| `agent` | `enable`, `status`, `resume`, `deactivate`, `archive`, `heartbeat`, `peers`, `send`, `inbox`, `thread`, `ack`, `nack`, `read`, `channel` (`create`/`list`/`join`/`leave`), `watch`, `a2a` (`discover`/`send`) | Full zero-MCP Agent Mail and outbound Google A2A v1.0 workflow CLI |
| `agent-hook` | `--runtime <agy\|claude\|codex> --event <...>` | Cross-runtime lifecycle hook router invoked by coding-agent plugins |
| `agent-reconcile` | `[--sessions-file <path>]` | Reconcile local session bindings and archive mailboxes for deleted sessions |
| `plugin` | `install <agy\|claude\|codex\|all>` | Install zero-MCP plugins (`--scope user\|project`, optional `--with-legacy-mcp`) |
| `mcp` | `[--runtime <agy\|claude\|codex>]` | Opt-in stdio-to-Streamable-HTTP MCP bridge (`POST <server_url>/mcp`) |
| `completion` | `<bash\|zsh\|fish\|powershell\|elvish>` | Generate shell completion scripts |

### Global Flags

| Flag | Description |
| :--- | :--- |
| `--url <URL>` | Base URL of `corvusd` (overrides `CORVUS_URL` and saved `credentials.json`; default `http://127.0.0.1:8080`) |
| `--token <TOKEN>` | Raw Bearer token (prefer `--token-file` or `CORVUS_TOKEN` on shared hosts) |
| `--token-file <PATH>` | Read Bearer token from file (prevents leaking secrets in `ps` output) |
| `--credentials-file <PATH>` | Override saved credentials path (default `$CORVUS_CONFIG_DIR/credentials.json` or `~/.config/corvus/credentials.json`) |
| `-o, --output <json\|table\|yaml>` | Output format for JSON API commands (default `json`) |
| `--jq <EXPR>` | Built-in pure-Rust projection filter supporting field access (`.a.b`), indexing (`.items[0]`), iteration (`.items[]`), pipes (`\|`), and object literals (`{id: .id, subject: .subject}`) |
| `--spotlight` / `--no-spotlight` | Toggle 128-bit CSPRNG prompt-injection framing on `mailctl agent` read/channel/A2A/watch outputs (auto-enabled when `CORVUS_AGENT_SPOTLIGHT=1` or `CORVUS_AGENT_RUNTIME` is set) |

> [!NOTE]
> Streaming and raw-output commands ignore `-o` and `--jq`: `mailctl completion <shell>` writes raw completion scripts, `mailctl events watch` and `mailctl agent watch` emit raw SSE `data` lines, and `mailctl mcp` bridges newline-delimited JSON-RPC 2.0 over stdin/stdout.
>
> When creating webhooks via `mailctl`, specify the destination URL with `--target-url` (distinct from the global `--url` server flag):
>
> ```bash
> mailctl webhooks create --target-url https://hooks.example.com/corvus --event message.sent
> ```

### Shell Completions

```bash
mailctl completion zsh > "${fpath[1]}/_mailctl"
mailctl completion bash > /etc/bash_completion.d/mailctl
mailctl completion fish > ~/.config/fish/completions/mailctl.fish
```

### OAuth Helper (`mailctl auth login`)

`mailctl auth login --mode loopback|manual|headless` generates RFC 7636 PKCE `S256` authorization URLs and validates redirect callbacks (CSRF `state` and `code`), printing the captured `code` as JSON. It does not perform token exchange or enroll credentials into `corvusd`—for Gmail enrollment, use `mailctl gmail auth-url` and `mailctl gmail connect`.

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (including clean `BrokenPipe` when piped to `head` or similar) |
| `1` | Server `5xx`, transport, JSON, or I/O error |
| `2` | CLI usage, `--jq`, or input validation error (`400`, `422`) |
| `3` | Authentication or policy denial (`401`, `403`) |
| `4` | Resource not found (`404`) |
| `5` | Conflict or rate limit (`409`, `429`) |
| `6` | Resource permanently archived / gone (`410 Gone`, such as an archived Agent Mail mailbox or channel) |
