# Policy, Permissions, Guardrails & Canonical Types Reference

This document specifies the public identifier formats, 4-layer permission bitmask semantics, outbound L5 guardrails, pagination cursors, and RFC 9457 error projections defined in `crates/core-model`.

---

## 1. Prefixed UUIDv7 Identifier Registry

Every public identifier serializes as `<prefix>_<uuidv7>` and rejects wrong prefixes during parsing and JSON deserialization.

| Prefix | Rust Type | Entity |
| --- | --- | --- |
| `acc_` | `AccountId` | `ConnectedAccount` |
| `bnd_` | `BindingId` | `EndpointBinding` |
| `prf_` | `ProfileId` | `Profile` |
| `mta_` | `MtaId` | `MtaRelay` |
| `mbx_` | `ContainerId` | `Container` (folder, label, or virtual view) |
| `lbl_` | `LabelId` | `Label` |
| `thd_` | `ThreadId` | `Thread` |
| `msg_` | `MessageId` | `Message` |
| `dft_` | `DraftId` | `Draft` |
| `att_` | `AttachmentId` | `AttachmentMeta` |
| `xfr_` | `TransferId` | `TransferJob` |
| `cal_` | `CalendarId` | `Calendar` |
| `cev_` | `EventId` | `CalendarEvent` |
| `inv_` | `InvitationId` | `Invitation` |
| `abk_` | `AddressBookId` | `AddressBook` |
| `ctc_` | `ContactId` | `SavedContact` |
| `lct_` | `LearnedContactId` | `LearnedContact` |
| `spc_` | `FileSpaceId` | `FileSpace` |
| `fil_` | `FileNodeId` | `FileNode` |
| `rul_` | `RuleId` | `MailRule` |
| `tok_` | `PrincipalId` | `Principal` |
| `apr_` | `ApprovalId` | `ApprovalRequest` |
| `whk_` | `WebhookId` | `WebhookSubscription` |
| `evt_` | `EventSeqId` | `OutboxEvent` |
| `aud_` | `AuditId` | `AuditEntry` |

---

## 2. Four-Layer Permission System (`PermissionSet`)

Each policy layer (`L1 Instance`, `L2 ConnectedAccount`, `L3 Provider Grant`, `L4 Principal`) resolves as:

```text
Layer.resolve() = (Preset.permissions() | allow_extra) & !forbid
EffectivePermissions = L1.resolve() & L2.resolve() & L3_grant_ceiling & L4.resolve()
```

### 2.1 Capability Bitmask (26 Capabilities, `u128`)

| Domain | Capabilities |
| --- | --- |
| **Mail (10)** | `mail:read`, `mail:mark`, `mail:move`, `mail:label`, `mail:trash`, `mail:purge`, `mail:draft:own`, `mail:draft:any`, `mail:send`, `mail:containers:write` |
| **Calendar (2)** | `calendar:read`, `calendar:write` |
| **Contacts (2)** | `contacts:read`, `contacts:write` |
| **Files (3)** | `files:read`, `files:write`, `files:share` |
| **Rules & Workflows (4)** | `rules:read`, `rules:write`, `sieve:raw`, `workflows:write` |
| **AI, Events, Webhooks, Admin (5)** | `ai:use`, `events:read`, `webhooks:manage`, `webhooks:write:context`, `admin` |

### 2.2 Permission Presets

| Preset | Default? | Included Capabilities |
| --- | :---: | --- |
| `full` | No | All 26 capabilities (including `mail:purge`, `sieve:raw`, `admin`) |
| `standard` | **Yes** | All capabilities **except** `mail:purge`, `sieve:raw`, and `admin` |
| `triage_and_draft` | No | All `*:read` + `events:read` + `mail:mark`, `mail:move`, `mail:label`, `mail:trash`, `mail:draft:own`, `workflows:write` |
| `triage_only` | No | All `*:read` + `events:read` + `mail:mark`, `mail:move`, `mail:label` |
| `read_only` | No | `mail:read`, `calendar:read`, `contacts:read`, `files:read`, `rules:read`, `events:read` |
| `custom` | No | Empty baseline; controlled exclusively via `allow_extra` and `forbid` |

### 2.3 Strict Container Intersection (`ResourceScope`)

- Account access requires `account_id ∉ denied_accounts` and (when `allowed_accounts` is set) `account_id ∈ allowed_accounts`. Out-of-scope accounts project to `404 resource.not_found`.
- Message visibility strips virtual containers (such as `[Gmail]/All Mail`), then requires **at least one** non-virtual container AND that **every** non-virtual container is permitted by `allowed_containers` and absent from `denied_containers`.

---

## 3. Outbound `SendMode` & L5 Guardrails

`evaluate_outbound_guardrails(config, input)` evaluates every outbound send before provider dispatch:

| Check | Failure Code | HTTP Status |
| --- | --- | :---: |
| `send_mode == disabled` | `policy.send_disabled` | `403` |
| Missing `Idempotency-Key` when required | `policy.guardrail_missing_idempotency_key` | `400` |
| Empty recipient list | `policy.guardrail_empty_recipients` | `422` |
| Recipient count exceeds `max_recipients` | `policy.guardrail_too_many_recipients` | `422` |
| Malformed recipient email address | `policy.guardrail_invalid_recipient` | `422` |
| Domain matches `recipient_domain_blocklist` or misses `recipient_domain_allowlist` | `policy.guardrail_recipient_blocked` | `403` |
| Hourly or daily sliding window exceeded | `policy.guardrail_send_rate_exceeded` | `429` |
| RFC 3834 `AutoReplySafety.allowed == false` (without config + request override) | `policy.guardrail_auto_reply_blocked` | `403` |

When all checks pass:
- `SendMode::Autonomous` returns `GuardrailOutcome::Allowed { stamp_auto_submitted }`.
- `SendMode::ApprovalQueue` returns `GuardrailOutcome::RequireApproval { stamp_auto_submitted }`.
- `stamp_auto_submitted` is `true` whenever `actor_kind != ActorKind::Human` (`Automation` or `AiAgent`).

---

## 4. RFC 9457 `ProblemDetailSpec` & Pagination Envelope

All domain errors convert via `CorvusError::to_problem_detail()` into:

```json
{
  "status": 403,
  "code": "policy.guardrail_auto_reply_blocked",
  "title": "Auto-Reply Loop Prevented",
  "detail": "RFC 3834 auto-reply loop prevention blocked reply: [\"list_id_present\"]",
  "violated_layer": "guardrail",
  "required_capability": "mail:send",
  "remediation": "Message is marked unsafe for automated replies per RFC 3834."
}
```

List and search endpoints return `Page<T>`:

```json
{
  "items": [],
  "next_cursor": "cur_opaque_token",
  "has_more": false,
  "total_estimate": 0
}
```
