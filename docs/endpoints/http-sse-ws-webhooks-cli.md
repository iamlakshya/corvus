# HTTP API v1, SSE, WebSocket, Standard Webhooks v1 & `mailctl` Reference

This document summarizes the live v1 HTTP contract served by `crates/api-http` (machine-verified against [`openapi/openapi.v1.json`](../../openapi/openapi.v1.json)), real-time streaming protocols, Standard Webhooks v1 verification rules, and `mailctl` CLI usage.

---

## 1. Interactive Documentation & Zero-Drift Contract

| Endpoint | Auth | Description |
| --- | --- | --- |
| `GET /docs` | None | Interactive **Scalar** API explorer rendered directly from live `utoipa` OpenAPI 3.1 metadata. |
| `GET /openapi.json` | None | Live OpenAPI 3.1.0 JSON schema (`api_http::openapi_spec()`). |
| `GET /healthz` | None | Liveness probe (`status`, `service`, `version`, `uptime_secs`). |
| `GET /readyz` | None | Readiness probe executing `AccountAndPrincipalStore::health_check()` (returns `503` ProblemDetails if unhealthy). |

---

## 2. Authentication, Headers & RFC 9457 Errors

- **Bearer Authentication:** Pass `Authorization: Bearer cvk_<hex>` on all `/v1/*` endpoints. Tokens are hashed with SHA-256 (`sha256:<hex>`) and resolved to an active, non-revoked, non-expired `Principal`. Browser SSE/WebSocket clients may pass `?access_token=cvk_...` exclusively on `/v1/events/stream` and `/v1/ws`.
- **Correlation IDs:** Every response sets `x-request-id` (honoring client-provided UUIDs or minting a UUIDv4).
- **Idempotency:** Pass `Idempotency-Key: <unique-key>` (`1..=128` ASCII `[A-Za-z0-9._-:]`) on `POST /v1/accounts/{acc}/messages/send`, `.../reply`, and `POST /v1/accounts/{acc}/drafts/{id}/send`. Invalid keys return `400 Bad Request`; exact retries replay the cached outcome; changed payloads with the same key return `409 Conflict`.
- **RFC 9457 `application/problem+json`:** All errors return:
  ```json
  {
    "type": "https://corvus.dev/problems/policy.instance_capability_disabled",
    "title": "Policy Capability Denied",
    "status": 403,
    "detail": "...",
    "instance": "/v1/accounts/acc_.../messages/msg_.../star",
    "error_code": "policy.instance_capability_disabled",
    "request_id": "550e8400-e29b-41d4-a716-446655440000",
    "retryable": false,
    "violated_layer": "instance",
    "required_capability": "mail:mark"
  }
  ```

---

## 3. Complete v1 REST Endpoint Catalog

### System & Live Policy
- `GET /v1/capabilities` — Caller effective permissions across visible accounts, active L1 policy, and storage backend capabilities.
- `GET /v1/policy` — Active L1 instance policy (defaults to `standard`).
- `PUT /v1/policy` — Admin-only live L1 policy reconfiguration (`preset`, `allow_extra`, `forbid`).

### Accounts, Profiles & Principals
- `GET /v1/accounts` (`?profile_id=prf_...`), `POST /v1/accounts`, `GET /v1/accounts/{id}`, `DELETE /v1/accounts/{id}`
- `GET /v1/profiles`, `POST /v1/profiles`
- `GET /v1/principals`, `POST /v1/principals` (returns one-time `bearer_token`), `POST /v1/principals/{id}/revoke`

### Mail Containers, Labels, Threads, Messages & Triage
- `GET/POST /v1/accounts/{acc}/containers`
- `GET/POST /v1/accounts/{acc}/labels`, `DELETE /v1/accounts/{acc}/labels/{id}`
- `GET /v1/accounts/{acc}/threads`, `GET /v1/accounts/{acc}/threads/{id}`, `GET /v1/accounts/{acc}/threads/{id}/context`
- `GET /v1/accounts/{acc}/messages`, `GET /v1/accounts/{acc}/messages/{id}`
- Triage mutations (7-day reversible undo except `purge`):
  - `POST /v1/accounts/{acc}/messages/{id}/read` (`{"read": true|false}`)
  - `POST /v1/accounts/{acc}/messages/{id}/star` (`{"starred": true|false}`)
  - `POST /v1/accounts/{acc}/messages/{id}/archive`
  - `POST /v1/accounts/{acc}/messages/{id}/trash`
  - `POST /v1/accounts/{acc}/messages/{id}/spam`
  - `POST /v1/accounts/{acc}/messages/{id}/labels` (`{"add":[...],"remove":[...]}`)
  - `POST /v1/accounts/{acc}/messages/{id}/containers` (`{"add":[...],"remove":[...]}`)
  - `POST /v1/accounts/{acc}/messages/mark-all-read` (`{"container_id":"mbx_...","mode":"whole"|"part","message_ids":[...]}`)
  - `DELETE /v1/accounts/{acc}/messages/{id}/purge` (opt-in `mail:purge`, irreversible)

### Drafts, Preflight & Outbound Send
- `GET/POST /v1/accounts/{acc}/drafts`, `GET/PATCH/DELETE /v1/accounts/{acc}/drafts/{id}`
- `POST /v1/accounts/{acc}/messages/preflight`
- `POST /v1/accounts/{acc}/messages/send`
- `POST /v1/accounts/{acc}/messages/{id}/reply`
- `POST /v1/accounts/{acc}/drafts/{id}/send`

### Workflows, Approvals, Audit Undo & Webhooks
- `POST/DELETE /v1/accounts/{acc}/threads/{id}/snooze`
- `POST/DELETE /v1/accounts/{acc}/messages/{id}/reminder`
- `GET/POST /v1/accounts/{acc}/blocked-senders`, `DELETE /v1/accounts/{acc}/blocked-senders/{address}`
- `GET /v1/approvals`, `POST /v1/approvals/{id}/approve`, `POST /v1/approvals/{id}/reject`
- `GET /v1/audit`, `POST /v1/audit/{id}/undo`
- `GET/POST /v1/webhooks`, `PATCH/DELETE /v1/webhooks/{id}`, `POST /v1/webhooks/{id}/rotate-secret`

---

## 4. Real-Time Streams (`SSE` & `WebSocket`)

### Server-Sent Events (`GET /v1/events/stream`)
- Honors `Last-Event-ID: <seq>` header (strict unsigned 64-bit integer; invalid headers return `400 Bad Request`) or `?after_seq=<seq>`, optional `?account_id=acc_...`, and `?event_types=a,b`.
- Replays bounded pages from `EventOutboxStore`, filters strictly by caller account & container `ResourceScope`, fans out live updates with bounded backpressure, and emits periodic `: keepalive` comments.

### Bidirectional WebSocket (`GET /v1/ws`)
- Enforces `64 KiB` inbound frame/message caps, `512 KiB` outbound write buffer caps, and bounded subscription filter cardinality.
- Client frames:
  - `{"type":"subscribe","account_ids":["acc_..."],"event_types":["message.sent"],"after_seq":0}`
  - `{"type":"unsubscribe","account_ids":[],"event_types":[]}`
  - `{"type":"ping"}`
- Server frames: `subscribed`, `event`, `pong`, `error`, plus RFC 6455 Ping heartbeats.

---

## 5. Standard Webhooks v1 Verification

Every webhook delivery carries:
- `webhook-id`: Unique delivery message ID (`msg_whd_...`)
- `webhook-timestamp`: Unix epoch seconds (verified against a default `±300s` replay tolerance window)
- `webhook-signature`: `v1,<base64(HMAC-SHA256(secret, "{webhook-id}.{webhook-timestamp}.{raw_body}"))>`

Target URLs are validated on create/patch (`https://` required unless explicitly allowlisted, SSRF IP/host policy enforced) and again on every outbound delivery through `EndpointRuntime`. During secret rotation (`POST /v1/webhooks/{id}/rotate-secret`), `webhook-signature` contains two space-delimited signatures (`v1,<primary> v1,<previous>`) so consumers can verify either secret with constant-time comparison while rolling credentials.

---

## 6. `mailctl` Quick Reference

```bash
# Persist credentials (0600) and check health
mailctl --url http://127.0.0.1:8080 auth set-token --bearer-token "$CORVUS_TOKEN"
mailctl status

# Live L1 policy inspection & reconfiguration
mailctl policy get
mailctl policy set --preset standard --allow-extra mail:purge

# Filter & format output with built-in pure-Rust --jq and table/yaml renderers
mailctl accounts list --output table
mailctl mail list --account acc_... --jq '.items[] | {id: .id, subject: .subject}' --output yaml

# Send with Idempotency-Key, triage, undo, approve, and tail SSE events
mailctl mail send -a acc_... --to bob@example.com --subject "Hello" --body "Hi!" --idempotency-key send-1
mailctl mail triage -a acc_... msg_... --action archive
mailctl mail undo aud_...
mailctl approvals list --status pending
mailctl approvals approve apr_... --note "Approved"
mailctl events watch --after-seq 0

# Shell completions & 3-path OAuth helper
mailctl completion zsh
mailctl auth login --mode manual --auth-endpoint https://accounts.example.com/oauth2/auth --client-id corvus
```
