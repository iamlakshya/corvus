# HTTP API and CLI guide

The authoritative route and schema reference is [`openapi/openapi.v1.json`](../openapi/openapi.v1.json), which is also served live by `corvusd` at `GET /openapi.json` and rendered in Scalar at `GET /docs`.

## Health probes

- `GET /healthz`: unauthenticated liveness check (`status`, `service`, `version`, `uptime_secs`).
- `GET /readyz`: unauthenticated readiness check verifying database connectivity and reporting active backend capabilities.

There is currently no `/metrics` endpoint.

## Authentication

All `/v1/*` routes require a Bearer token (generated tokens use the `cvk_` prefix by convention, though custom `CORVUS_BOOTSTRAP_TOKEN` values are accepted without enforcing that prefix):

```http
Authorization: Bearer cvk_...
```

Requests with duplicate `Authorization` headers are rejected with `401`. On browser streaming endpoints (`GET /v1/events/stream` and `GET /v1/ws`), a single `?access_token=<token>` query parameter is accepted when an `Authorization` header is not present. Query strings are omitted from HTTP request tracing spans.

Tokens are shown once on `POST /v1/principals` (or bootstrap) and stored only as SHA-256 hashes. Revoke a principal with `POST /v1/principals/{id}/revoke`.

## Error format (RFC 9457)

Errors return `application/problem+json` with `type`, `title`, `status`, `detail`, `error_code`, `request_id`, `retryable`, optional `instance`, and optional policy/rate-limit fields (`violated_layer`, `required_capability`, `remediation`, `retry_after_secs`):

```json
{
  "type": "https://corvus.dev/problems/policy.instance_capability_disabled",
  "title": "Policy Capability Denied",
  "status": 403,
  "detail": "admin capability is not enabled at the instance layer",
  "instance": "/v1/accounts",
  "error_code": "policy.instance_capability_disabled",
  "request_id": "4794deb5-0a17-4a6c-a9df-1f0383f6b2c0",
  "retryable": false,
  "violated_layer": "instance",
  "required_capability": "admin",
  "remediation": "Enable the required capability on the instance policy layer."
}
```

## Pagination

Cursor pagination is implemented on message lists (`GET /v1/accounts/{acc}/messages`), thread lists (`GET /v1/accounts/{acc}/threads`), approvals (`GET /v1/approvals`), and audit logs (`GET /v1/audit`). Pass `?limit=<n>` and `?cursor=<token>` (using the previous response's `next_cursor`). When no more pages remain, `next_cursor` is omitted from the JSON object (`total_estimate` is also optional):

```json
{
  "items": [],
  "next_cursor": "eyJ...",
  "total_estimate": 42
}
```

Stop paginating when `next_cursor` is absent.

## Send idempotency and default guardrails

Send endpoints (`POST /v1/accounts/{acc}/messages/send`, `POST /v1/accounts/{acc}/messages/{id}/reply`, `POST /v1/accounts/{acc}/drafts/{id}/send`) accept an `Idempotency-Key` header:

- **Default requirement:** Principals created via `POST /v1/principals` require `Idempotency-Key` by default (`guardrails.require_idempotency_key: true`) and inherit default limits of 20 sends/hour, 100 sends/day, and 50 recipients per message unless overridden in `guardrails`. The bootstrap admin principal disables `require_idempotency_key` by default.
- **Replay semantics:** Replaying the same key with the same payload returns the cached completed outcome. Reusing a key with a different payload, or while an earlier send with that key is still in progress or failed, returns `409 Conflict`.

## Gmail REST API v1 & Google OAuth 2.0

`corvusd` wires Google OAuth 2.0 (`https://accounts.google.com/o/oauth2/v2/auth`, `https://oauth2.googleapis.com/token`, `https://oauth2.googleapis.com/revoke`) and the Gmail REST API v1 (`https://gmail.googleapis.com/gmail/v1`) directly behind REST routes:

- `POST /v1/providers/google/oauth/start`: generates an RFC 7636 PKCE `S256` authorization URL with `access_type=offline`, `prompt=consent`, and Gmail scopes (default `https://www.googleapis.com/auth/gmail.modify`).
- `POST /v1/accounts/{acc}/gmail/connect`: exchanges an `auth_code` (+ `redirect_uri` + `code_verifier`) or accepts an existing `refresh_token`, seals credentials into `vault.key` as a persisted `EndpointBinding`, bounds the account's `grant_ceiling` from Google's granted scopes, verifies `users/me/profile`, and optionally runs an initial label + raw RFC 5322 sync.
- `POST /v1/accounts/{acc}/sync`: runs an immediate fenced mail delta sync (`SyncSupervisor::sync_mail_account`) and flushes new outbox events (`message.received`, `message.updated`, `message.purged`).
- `POST /v1/accounts/{acc}/gmail/watch`: registers/renews a Gmail `users.watch` Google Cloud Pub/Sub channel (grant `roles/pubsub.publisher` to `gmail-api-push@system.gserviceaccount.com` on your topic).
- `POST /v1/accounts/{acc}/gmail/pubsub`: accepts an authenticated Google Cloud Pub/Sub push envelope and bumps `SyncSupervisor` for immediate incremental `history.list` sync.
- `DELETE /v1/accounts/{acc}/gmail/disconnect`: removes the sealed `GmailRest` binding, unregisters the live driver, and optionally revokes the refresh token at Google (`?revoke_remote=true`).

## Agent Mail, A2A v1.0, and MCP (`/mcp`)

`corvusd` also serves an isolated agent-to-agent messaging plane alongside the human-mail API (see [Agent Mail](agent-mail.md) for full lifecycle, plugin, and isolation details):

- **Agent Mail REST (`/v1/agent-mail/*`):** Opt-in mailboxes (`/mailboxes`, `/{id}/heartbeat`, `/{id}/deactivate`, `/{id}/resume`, `/{id}/archive`, `/{id}/inbox`), messages (`POST /messages`), threads (`GET /threads/{id}`), delivery receipts (`/deliveries/{id}/read|ack|nack`), and group channels (`/channels`, `/{id}/members`). Gated on `agent_mail:*` capabilities; `agent_mail_only` principals receive `403` on all human-plane routes.
- **Google A2A v1.0 HTTP+JSON gateway:** Unauthenticated hub card at `GET /.well-known/agent-card.json`, plus authenticated per-mailbox routes at `GET /a2a/agents/{handle}/.well-known/agent-card.json`, `POST /a2a/agents/{handle}/message:send`, `GET /a2a/agents/{handle}/tasks/{task_id}`, and `POST /a2a/agents/{handle}/tasks/{task_id}:cancel`.
- **Streamable HTTP MCP (`/mcp`):** Mounted on `CORVUS_ROLE=all`, `server`, and `mcp` (`CORVUS_MCP_TRANSPORT=http`). Requires `Authorization: Bearer <token>` and dynamically filters tools per principal.

## Real-time streams

Both SSE (`GET /v1/events/stream`) and WebSocket (`GET /v1/ws`) enforce strict plane isolation: `agent_mail.*` events are delivered only to principals with `agent_mail:read` (scoped to mailboxes they own) or `agent_mail:admin`, while human-plane events require human-plane read/admin capabilities and pass account and strict container-intersection scopes.

### Server-Sent Events (`GET /v1/events/stream`)

Supports `Last-Event-ID` header (or `?after_seq=<n>`), optional `?account_id=<id>`, and comma-separated `?event_types=<type,...>`.

### WebSocket (`GET /v1/ws`)

Requires `events:read`. Send JSON frames tagged with `"type"`:

```json
{"type": "subscribe", "account_ids": ["acc_..."], "event_types": ["message.sent", "approval.*"], "after_seq": 0}
{"type": "unsubscribe", "account_ids": ["acc_..."], "event_types": []}
{"type": "ping"}
```

Server frames use the same `"type"` discriminator:

- `{"type": "subscribed", "after_seq": 0, "account_ids": [...], "event_types": [...]}`
- `{"type": "event", "event": { ... }}`
- `{"type": "pong", "timestamp": "2026-01-01T00:00:00Z"}`
- `{"type": "error", "code": "...", "detail": "..."}`

## Standard Webhooks v1

Manage subscriptions via `GET/POST /v1/webhooks`, `PATCH/DELETE /v1/webhooks/{id}`, and `POST /v1/webhooks/{id}/rotate-secret`.

- **SSRF restriction:** `corvusd` enforces strict public-IP SSRF filtering on webhook destinations by default. Loopback (`127.0.0.1`, `::1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and link-local addresses are rejected, and there is currently no environment variable override. Self-hosted local webhook receivers must be reached via a public endpoint or tested in a custom Rust host that configures `EndpointRuntimeConfig`.
- **Payload modes & filters:** Subscriptions support `payload_mode: "thin"` (envelope metadata + event `data`) or `"context"` (requires `webhooks:write:context`; attaches message `subject` and markdown body preview on `message` events), optional `event_types` patterns (exact match or `prefix.*`), `account_ids` filters, and `filter_expr`.
- **Emitted event types (`engine`):** Human-plane events: `message.sent`, `message.updated`, `message.purged`, `message.turned_away_blocked_sender`, `outbox.scheduled`, `outbox.maybe_sent`, `approval.requested`, `approval.approved`, `approval.rejected`, `thread.snoozed`, `thread.unsnoozed`, `reply_reminder.armed`, `reply_reminder.disarmed`, `reply_reminder.triggered`, `sender.blocked`, `saved_search.created`, `saved_search.deleted`, and `audit.undone`. Agent Mail events: `agent_mail.mailbox.enabled`, `agent_mail.mailbox.deactivated`, `agent_mail.mailbox.resumed`, `agent_mail.mailbox.archived`, `agent_mail.message.sent`, `agent_mail.delivery.read`, `agent_mail.delivery.acked`, `agent_mail.delivery.nacked`, `agent_mail.channel.created`, `agent_mail.channel.joined`, and `agent_mail.channel.left`.
- **Retries & DLQ:** Failed deliveries retry up to 5 attempts with exponential backoff starting at 5 seconds (capped at 3600 seconds) and a 10-second per-request HTTP timeout before transitioning to `dead_letter`.
- **Payload shape:**

```json
{
  "id": "evt_...",
  "seq": 12,
  "type": "message.sent",
  "schema_version": "1",
  "account_id": "acc_...",
  "resource_kind": "message",
  "resource_id": "msg_...",
  "occurred_at": "2026-01-01T00:00:00Z",
  "data": {}
}
```

- **Signing headers:** Deliveries include `webhook-id`, `webhook-timestamp` (Unix seconds), and `webhook-signature` (`v1,<base64-hmac-sha256>`). The signing input is `<webhook-id>.<webhook-timestamp>.<raw-body>` keyed with the base64-decoded bytes after the `whsec_` prefix. During secret rotation, both active and previous signatures appear space-separated in `webhook-signature`.
- **Deduplication:** Because `WorkerLoop` resets its delivery cursor on restart and assigns a fresh `webhook-id` on each queued delivery, deduplicate events on the JSON body's stable `id` (or `seq`), not on the `webhook-id` header.

Example verification in Python (including 300-second replay-window check):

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

## `mailctl` CLI

### Output and `--jq` filtering

JSON API commands support `-o json` (default), `-o table`, or `-o yaml`, plus a built-in `--jq` projection filter supporting field access (`.a.b`), indexing (`.items[0]`), iteration (`.items[]`), pipes (`|`), and object construction (`{id: .id, subject: .subject}`).

Two streaming/code-generation commands ignore `-o` and `--jq`: `mailctl completion <shell>` writes raw completion scripts, and `mailctl events watch` streams raw SSE `data` lines.

When creating a webhook via `mailctl`, pass the destination with `--target-url` (distinct from the global `--url` server flag):

```bash
mailctl webhooks create --target-url https://hooks.example.com/corvus --event message.sent
```

### Shell completions

```bash
mailctl completion zsh > "${fpath[1]}/_mailctl"
mailctl completion bash > /etc/bash_completion.d/mailctl
mailctl completion fish > ~/.config/fish/completions/mailctl.fish
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (including clean `BrokenPipe` when piped to `head` or similar) |
| `1` | Server `5xx`, transport, JSON, or I/O error |
| `2` | CLI usage or input validation error (`400`, `422`) |
| `3` | Authentication or policy denial (`401`, `403`) |
| `4` | Resource not found (`404`) |
| `5` | Conflict or rate limit (`409`, `429`) |

### OAuth helper note

`mailctl auth login` (`--mode loopback|manual|headless`) generates PKCE S256 authorization URLs and validates redirect callbacks (CSRF `state` and authorization `code`), outputting the captured `code` as JSON. It does not perform token exchange or enroll credentials into `corvusd`.
