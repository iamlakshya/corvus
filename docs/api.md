# HTTP API & CLI Reference

> **Building a mail app?** Start with [Build a Mail App](mail-client.md), which goes through it screen by screen.

Corvus exposes an OpenAPI 3.1 HTTP/SSE/WebSocket API (`corvusd`) alongside a deterministic CLI (`mailctl`). The committed contract lives at [`openapi/openapi.v1.json`](../openapi/openapi.v1.json) and is verified byte-for-byte in CI.

## Discovery & Health Endpoints

All endpoints below are **unauthenticated** (except where noted) and available when `CORVUS_ROLE` is `all` or `server`.

| Endpoint | Format | Purpose |
| :--- | :--- | :--- |
| `GET /docs` | HTML (Scalar) | Interactive OpenAPI 3.1 explorer |
| `GET /openapi.json` | JSON | Full live OpenAPI 3.1 specification |
| `GET /llms.txt` | Plain text | Short guide for AI agents |
| `GET /healthz` | JSON | Liveness probe (`status`, `service`, `version`, `uptime_secs`) |
| `GET /readyz` | JSON | Readiness probe checking storage health and active backend capabilities |

> [!NOTE]
> There is currently no Prometheus `/metrics` endpoint.

---

## API Conventions

### Authentication

Every `/v1/*` and `/mcp` route requires a Bearer token:

```http
Authorization: Bearer cvk_...
```

- Generated tokens use a 256-bit CSPRNG `cvk_<64-hex>` format (custom `CORVUS_BOOTSTRAP_TOKEN` values are also accepted without enforcing the prefix).
- Plaintext tokens are returned once on `POST /v1/principals` (or first-run bootstrap) and stored only as `sha256:<hex>` digests. Revoke principals immediately with `POST /v1/principals/{id}/revoke`.
- Duplicate `Authorization` headers are rejected with `401 Unauthorized`.
- **Browser streaming fallback:** `GET /v1/events/stream` and `GET /v1/ws` accept a single `?access_token=<token>` query parameter when no `Authorization` header is present (duplicate query tokens return `401`). Query strings are omitted from HTTP request tracing spans.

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

Lists of messages, threads, approvals, and audit entries, and search results, come in pages. Pass `?limit=<1..200>` and `?cursor=<next_cursor>`. Cursors are safe to put in a URL as they are. Stop when `next_cursor` is absent (`total_estimate` is optional):

```json
{
  "items": [],
  "next_cursor": "eyJ...",
  "total_estimate": 42
}
```

### Idempotency Keys

Send endpoints (`POST /v1/accounts/{acc}/messages/send`, `POST /v1/accounts/{acc}/messages/{id}/reply`, and `POST /v1/accounts/{acc}/drafts/{id}/send`) accept an `Idempotency-Key` header (`1..=128` ASCII characters matching `[A-Za-z0-9._-:]`).

- **Default guardrail:** Principals created via `POST /v1/principals` default to `guardrails.require_idempotency_key: true` (plus 20 sends/hour, 100 sends/day, and 50 recipients/message). The bootstrap admin disables `require_idempotency_key` by default.
- **Replay semantics:** Replaying the same key with the same payload returns the cached completed outcome. Reusing a key with a different payload—or while an earlier send with that key is still in progress or failed—returns `409 Conflict`.

---

## HTTP Route Groups

### Mail, Accounts, Workflows & System

See [Permissions & Guardrails](permissions.md) for exact capability requirements.

| Group | Endpoints |
| :--- | :--- |
| **System & Policy** | `GET /v1/capabilities`, `GET/PUT /v1/policy` |
| **Accounts, Profiles & Principals** | `GET/POST /v1/accounts`, `GET/PATCH/DELETE /v1/accounts/{id}`, `GET/POST /v1/accounts/{acc}/sync`, `POST /v1/providers/discover`, `GET/POST /v1/profiles`, `GET/POST /v1/principals`, `POST /v1/principals/{id}/revoke` |
| **Containers & Labels** | `GET/POST /v1/accounts/{acc}/containers`, `PATCH/DELETE /v1/accounts/{acc}/containers/{id}`, `GET/POST /v1/accounts/{acc}/labels`, `PATCH/DELETE /v1/accounts/{acc}/labels/{id}` |
| **Threads & Messages** | `GET /v1/threads` *(across accounts)*, `GET /v1/accounts/{acc}/threads`, `GET /v1/accounts/{acc}/threads/{id}`, `GET /v1/accounts/{acc}/threads/{id}/{messages,context}`, `GET /v1/accounts/{acc}/messages`, `GET /v1/accounts/{acc}/messages/{id}`, `GET /v1/accounts/{acc}/messages/{id}/{content,source}`, `GET /v1/accounts/{acc}/attachments/{id}` |
| **Search** | `GET /v1/search`, `GET/POST /v1/saved-searches`, `DELETE /v1/saved-searches/{id}`, `GET /v1/saved-searches/{id}/results` |
| **Triage (7-day undoable)** | `POST /v1/accounts/{acc}/messages/{id}/{read,star,archive,trash,spam,inbox,labels,containers}`, `POST /v1/accounts/{acc}/messages/bulk`, `POST /v1/accounts/{acc}/messages/mark-all-read`, `DELETE /v1/accounts/{acc}/messages/{id}/purge` *(irreversible, requires `mail:purge`)* |
| **Drafts & Outbound Send** | `GET/POST /v1/accounts/{acc}/drafts`, `GET/PATCH/DELETE /v1/accounts/{acc}/drafts/{id}`, `GET/POST /v1/accounts/{acc}/drafts/{id}/attachments`, `DELETE /v1/accounts/{acc}/drafts/{id}/attachments/{attachment_id}`, `POST /v1/accounts/{acc}/messages/preflight`, `POST /v1/accounts/{acc}/messages/send`, `POST /v1/accounts/{acc}/messages/{id}/reply`, `POST /v1/accounts/{acc}/messages/{id}/draft`, `POST /v1/accounts/{acc}/drafts/{id}/send`, `GET /v1/accounts/{acc}/scheduled-sends`, `DELETE /v1/accounts/{acc}/scheduled-sends/{id}`, `GET /v1/contacts/suggest` |
| **Compose Settings** | `GET/POST /v1/accounts/{acc}/{signatures,identities,templates}`, `PUT/DELETE /v1/accounts/{acc}/{signatures,identities,templates}/{id}` |
| **Workflows, Approvals & Audit** | `GET /v1/accounts/{acc}/{snoozes,reminders}`, `POST/DELETE /v1/accounts/{acc}/threads/{id}/snooze`, `POST/DELETE /v1/accounts/{acc}/messages/{id}/reminder`, `GET/POST /v1/accounts/{acc}/blocked-senders`, `DELETE /v1/accounts/{acc}/blocked-senders/{address}`, `GET /v1/approvals`, `POST /v1/approvals/{id}/{approve,reject}`, `GET /v1/audit`, `POST /v1/audit/{id}/undo`, `POST /v1/audit/undo` *(several at once)* |

#### `curl` Examples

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

To build a mail app, follow [Build a Mail App](mail-client.md). It covers conversations, bulk actions with undo, search, drafts, undo-send, showing HTML safely, and live updates.

---

### Mail Provider Autodiscovery

`POST /v1/providers/discover` resolves an email address into recommended protocol (`gmail_rest`, `graph_rest`, `jmap`, or `imap_smtp`), TLS/STARTTLS endpoints, and authentication hints (`oauth2`, `password`, `app_password`, `bridge_password`).

| Method & Path | Required Capability | Purpose |
| :--- | :--- | :--- |
| `POST /v1/providers/discover` | `admin` | Discovers mail provider settings via well-known table, DNS MX suffix matching, RFC 8620 `/.well-known/jmap`, domain autoconfig XML, and Mozilla ISPDB (through SSRF-safe `EndpointRuntime`) |

- **Request body:** `{"email": "alice@gmail.com", "offline_only": false}` (`offline_only` defaults to `false`; setting `offline_only: true` consults only the built-in well-known table with zero DNS or HTTP probes).
- **Status codes:** `200 OK` (`ProviderDiscoveryDto`), `400 Bad Request` on invalid email or malformed/SSRF-blocked upstream discovery data, `403 Forbidden` for non-admin tokens, and `404 Not Found` when no provider configuration is found (including unknown domains with `offline_only: true`).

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

### Optional MCP (`/mcp`)

Streamable HTTP MCP is mounted at `POST /mcp` on `CORVUS_ROLE=all`, `server`, and `mcp` (`CORVUS_MCP_TRANSPORT=http`), with Bearer auth, a 16 MiB body cap, live principal revocation checks, dynamic per-principal tool filtering, and CSPRNG spotlighting. `mailctl mcp` connects clients that start their tools as a program.

---

## Real-Time Streams

Streams show only events inside the caller's account and container scope, need a read capability, and end as soon as the token is revoked.

### Server-Sent Events (SSE)

| Endpoint | Auth & Capabilities | Query Parameters |
| :--- | :--- | :--- |
| `GET /v1/events/cursor` | Bearer header; same capabilities as the stream below | None. Returns `latest_seq`, to start the stream from now instead of replaying the whole history |
| `GET /v1/events/stream` | Bearer header or single `?access_token=`; `events:read` | `after_seq` (overridden by `Last-Event-ID` header), `account_id`, comma-separated exact `event_types` |

Each SSE frame sets `id: <seq>`, `event: <event_type>`, and `data: <OutboxEventDto JSON>`.

### WebSocket (`GET /v1/ws`)

Accepts Bearer header or single `?access_token=`, requiring `events:read` (64 KiB max inbound frame, 256 max filter items per connection).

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

| Group | Event Types |
| :--- | :--- |
| **Mail** | `message.received`, `message.sent`, `message.updated`, `message.purged`, `message.turned_away_blocked_sender`, `outbox.scheduled`, `outbox.cancelled`, `outbox.cancelled_on_reply`, `outbox.failed`, `outbox.maybe_sent`, `draft.created`, `draft.updated`, `draft.deleted`, `account.reauthorization_required`, `account.reauthorized`, `approval.requested`, `approval.approved`, `approval.rejected`, `thread.snoozed`, `thread.unsnoozed`, `reply_reminder.armed`, `reply_reminder.disarmed`, `reply_reminder.triggered`, `sender.blocked`, `saved_search.created`, `saved_search.deleted`, `audit.undone` |

---

## Standard Webhooks v1

Manage subscriptions via `GET/POST /v1/webhooks`, `PATCH/DELETE /v1/webhooks/{id}`, and `POST /v1/webhooks/{id}/rotate-secret`.

- **SSRF enforcement:** Webhook destinations must use `https://` and resolve strictly to public IP addresses (loopback, RFC 1918, ULA, CGNAT, and link-local ranges are rejected; see [Security Architecture](security.md#outbound-network-and-ssrf-hardening)).
- **Payload modes & filters:** Choose `payload_mode: "thin"` (envelope + `data`) or `"context"` (requires `webhooks:write:context`; attaches `subject`, `from`, `to`, `snippet`, and `latest_markdown` on `message` events). Filter with `event_types` (exact match, `prefix.*`, or `*`), `account_ids`, and conjunctive `filter_expr` predicates (`==`, `!=`, `contains`, `&&`).
- **Access:** Creating a webhook also needs a read capability, because it sends events out.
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
| `mcp` | — | Opt-in stdio-to-Streamable-HTTP MCP bridge (`POST <server_url>/mcp`) |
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

> [!NOTE]
> Streaming and raw-output commands ignore `-o` and `--jq`: `mailctl completion <shell>` writes raw completion scripts, `mailctl events watch` emits raw SSE `data` lines, and `mailctl mcp` bridges newline-delimited JSON-RPC 2.0 over stdin/stdout.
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
