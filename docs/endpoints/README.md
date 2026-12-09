# Corvus `/v1` API & Endpoint Conventions

All HTTP endpoints are served by `corvusd` (`crates/api-http`), documented via committed OpenAPI 3.1.0 (`openapi/openapi.v1.json`, CI zero-drift checked), and browsable interactively at `GET /docs` (Scalar UI).

---

## 1. Base URL, Versioning & Content Types

- **Prefix:** Every stable REST resource lives under `/v1/...` (operational probes live at `/health/live`, `/health/ready`, `/metrics`, and `/docs`).
- **Media types:** Requests and responses use `application/json; charset=utf-8` unless streaming raw MIME (`message/rfc822`), binary attachments/files (`application/octet-stream`), vCard exports (`text/vcard`), Server-Sent Events (`text/event-stream`), or RFC 9457 error responses (`application/problem+json`).
- **Canonical Prefixed IDs:** All public identifiers are prefixed UUIDv7 strings (`acc_`, `prf_`, `mbx_`, `thd_`, `msg_`, `dft_`, `mta_`, `cal_`, `cev_`, `inv_`, `abk_`, `ctc_`, `lct_`, `spc_`, `fil_`, `rul_`, `tok_`, `apr_`, `whk_`, `evt_`). Upstream protocol `Locator`s are never exposed as canonical IDs.

---

## 2. Authentication & Scoping

- **Bearer Token Format:** Clients authenticate with `Authorization: Bearer umail_<opaque_secret>`, resolving to a `Principal` (`tok_...`) with kind `Human`, `Automation`, or `AiAgent`.
- **Policy Evaluation:** Every request resolves a `ScopedWorkspace` whose effective capabilities equal `L1 (Instance) ∩ L2 (ConnectedAccount) ∩ L3 (ProviderGrant) ∩ L4 (Principal)` where each layer computes `(preset | allow_extra) & !forbid`.
- **Account & Profile Filtering:** List and search endpoints accept optional `?profile_id=prf_...` or `?account_ids=acc_...,acc_...` query parameters, further intersected with the acting `Principal`'s `ResourceScope`.

---

## 3. Error Format (RFC 9457 `application/problem+json`)

Every non-2xx response returns a structured RFC 9457 Problem Details object:

```json
{
  "type": "https://corvus.dev/problems/policy.capability_denied",
  "title": "Capability Denied",
  "status": 403,
  "detail": "Principal tok_019... lacks mail:send on account acc_019...",
  "code": "policy.capability_denied",
  "violated_layer": "principal",
  "required_capability": "mail:send",
  "remediation": "Grant mail:send via PATCH /v1/principals/tok_019... or switch SendMode to approval_queue."
}
```

- `violated_layer`, `required_capability`, and `remediation` are populated on `403` policy/guardrail denials so operators and automated clients can resolve permission blocks unambiguously.

---

## 4. Pagination (HMAC-Signed Keyset Cursors)

- Collection endpoints use opaque HMAC-SHA256-signed keyset cursors (`?cursor=<opaque>&limit=50`) rather than `OFFSET` pagination, preventing drift under concurrent mailbox sync.
- Tampered, expired, or cross-principal cursors return `400 cursor.invalid`.
- Responses follow `{ "items": [...], "next_cursor": "..." | null, "has_more": true | false }`.

---

## 5. Idempotency (`Idempotency-Key`)

- All state-mutating outbound, creation, and transfer endpoints (`POST /v1/messages/send`, `POST /v1/drafts/:id/send`, `POST /v1/transfers`, `POST /v1/invitations/:id/respond`, etc.) support the `Idempotency-Key: <client-unique-key>` header (mandatory when configured in a `Principal`'s `Guardrail`s).
- Replaying the same `(principal_id, route, idempotency_key)` with an identical request body returns the cached original response without duplicating upstream actions; reusing a key with a different payload returns `409 idempotency.payload_mismatch`.

---

## 6. Realtime Streams & Standard Webhooks v1

- **SSE (`GET /v1/events/stream`):** Supports `Last-Event-ID` replay from the durable event outbox (`evt_` / monotonic `seq`).
- **WebSockets (`GET /v1/ws`):** Multiplexes live event frames and ping/pong keepalives scoped to the authenticated `Principal`.
- **Standard Webhooks v1:** Outbound webhook deliveries sign payloads with `webhook-id`, `webhook-timestamp`, and `webhook-signature` (`v1,<base64-hmac-sha256>`), with optional programmable filter/transform expressions and operator redrive APIs.

---

## 7. Domain Endpoint Documentation Index

Detailed endpoint references are added alongside each implementation wave (see [SPEC.md](../../SPEC.md#61-endpoint-catalog-by-domain)):

| Domain | Planned Reference Doc | Target Wave |
| --- | --- | --- |
| System, Auth, Profiles, Principals, Audit & Approvals | `docs/endpoints/system-and-principals.md` | Wave 3 (`PR-10`) |
| Accounts, OAuth, Identities, Signatures, PGP, MTAs & Proxies | `docs/endpoints/accounts-and-mtas.md` | Wave 3 (`PR-10`) |
| Containers, Labels, Messages, Threads & Context | `docs/endpoints/mail-core.md` | Wave 3 (`PR-10`) |
| Triage, Transfers, Unsubscribe, Hygiene & Read Receipts | `docs/endpoints/mail-triage-and-hygiene.md` | Wave 3 (`PR-10`) |
| Drafts, Templates, Cloud Links, Send & Outbox | `docs/endpoints/compose-and-outbox.md` | Wave 3 (`PR-10`) |
| Search, Saved Searches & Embeddings | `docs/endpoints/search.md` | Wave 3 (`PR-12`) |
| Snooze, Reply Reminders, Rules, Sieve & Auto-Reply | `docs/endpoints/rules-and-workflows.md` | Wave 4 (`PR-13`) |
| Calendars, Invitations & Event Reminders | `docs/endpoints/calendars.md` | Wave 4 (`PR-14`) |
| Contacts, Address Books & Unified Directory | `docs/endpoints/contacts.md` | Wave 4 (`PR-15`) |
| Files, Attachment Virtual Drive & Share Links | `docs/endpoints/files.md` | Wave 4 (`PR-16`) |
| Translation, AI Assist & MCP Bridge | `docs/endpoints/ai-and-mcp.md` | Wave 4 (`PR-17`) |
| Imports, Exports, Snapshots, Events & Webhooks | `docs/endpoints/events-and-operations.md` | Wave 3–4 (`PR-10`, `PR-18`) |
