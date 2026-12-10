# Rules, Server-Rule Offload, ManageSieve, 5-Backend OOO & Cloud Share Links Reference

This document maps `crates/rules-engine` domain services and protocol drivers to Corvus's headless HTTP (`/v1/rules`, `/v1/accounts/:id/{server-rules,sieve-scripts,auto-reply}`, `/v1/cloud-links/*`), MCP (`manage_rules_and_ooo`), and CLI surfaces.

---

## 1. Canonical 2-Phase Sync Sorter (`TwoPhaseSorter`)

### Phase 1 — Immutable Rule Evaluation
- `TwoPhaseSorter::evaluate_phase1(rules: &[MailRule], ctx: &SortMessageContext) -> Result<NetSortPlan, SortError>`
- `TwoPhaseSorter::evaluate_expr_rules(rules: &[SortRule], ctx: &SortMessageContext) -> Result<NetSortPlan, SortError>`
- Supported predicates: `From`, `To`, `Cc`, `Subject`, `Header(name)`, `SizeGreater`/`SizeLess` (`SizeBytes`), `HasAttachment`, `BodyContains` (`Body`), `ListId`, `SpamScoreGreater`/`SpamScoreLess` (explicit or `X-Spam-Score`), `AuthVerdict`, `Category`, `AllOf`/`AnyOf`/`Not` (bounded depth `32`, bounded `1 MiB` regex).
- Actions: `MarkRead`, `MarkUnread`, `Star`, `AddKeyword`/`RemoveKeyword`, `AddLabel`/`RemoveLabel`, `SetImportance`, `CopyToContainer`, `MoveToContainer`, `Archive`, `Trash`, `MarkSpam`, `Discard`, `Delete`, `Forward`, `StopProcessing`.
- Emits deterministic per-rule `RuleHereWhy` records without mutating message state mid-evaluation.

### Phase 2 — Coalesced Dispatch & 7-Day Reversible Audit
- `TwoPhaseSorter::apply_phase2(storage, mail_driver, ctx, principal, message, plan) -> Result<SortApplyReceipt, CorvusError>`
- Computes minimal container/keyword diffs against current message state (skipping no-op RPCs).
- Dispatches upstream `MailDriver::mutate_message` / `purge_message` **before** updating `MailStore`, records a 7-day reversible `AuditEntry` + `AuditUndoOp` (`op_kind = "restore_message_state"`), and emits `rule.applied` to `EventOutboxStore`.

---

## 2. Longest-Prefix Server-Rule Offload (`compile_longest_prefix`)

- Signature: `compile_longest_prefix(rules: &[MailRule], capabilities: ServerRulesCapabilities, target: &OffloadTarget, names: &OffloadNameMap) -> Result<OffloadPartition, CompilerError>`
- Stops offloading at the **first** enabled rule that opts out (`offload_to_server == false`) or requires an unsupported predicate/operator/action, placing that rule and all lower-priority rules into `local_suffix` so server execution never inverts priority order.
- Targets:
  - **`OffloadTarget::Sieve(SieveExtensionProfile)`** -> RFC 5228 Sieve (`require [...]`, injection-safe `escape_sieve_string` & `validate_sieve_header_name`, optional `include :personal :optional` user script chaining).
  - **`OffloadTarget::GmailFilters`** -> Gmail `users/me/settings/filters` JSON (`criteria` + `action`; halts offload after a `stop_processing` rule because Gmail lacks filter short-circuiting).
  - **`OffloadTarget::GraphMessageRules`** -> MS Graph `messageRule` JSON (`displayName`, 1-based `sequence`, `conditions`, `actions`, `stopProcessingRules`).

---

## 3. Four `ServerRulesDriver` Implementations & Local Sieve Evaluator

| Driver / Module | Upstream Protocol / Endpoints | Capabilities |
| --- | --- | --- |
| `ManageSieveDriver` | RFC 5804 TCP / Implicit TLS / `STARTTLS` (CVE-2021-3618 pre-TLS empty-buffer guard), `AUTHENTICATE PLAIN`/`XOAUTH2`, `LISTSCRIPTS`, `GETSCRIPT`, `PUTSCRIPT`, `SETACTIVE`, `DELETESCRIPT`, `HAVESPACE`, `CHECKSCRIPT`, RFC 5230 `vacation` synthesis | `rule_offload`, `raw_sieve`, `auto_reply` |
| `JmapSieveDriver` | RFC 9661 `SieveScript/get`, `SieveScript/set` (`onSuccessActivateScript`), `SieveScript/validate`, Blob upload/download; RFC 8621 `VacationResponse/{get,set}` | `rule_offload`, `raw_sieve`, `auto_reply` |
| `GmailFiltersDriver` | `GET`/`POST`/`DELETE /gmail/v1/users/me/settings/filters`, `GET`/`PUT /gmail/v1/users/me/settings/vacation` | `rule_offload`, `auto_reply` |
| `GraphRulesDriver` | `GET`/`POST`/`PATCH`/`DELETE /v1.0/me/mailFolders/inbox/messageRules`, `GET /v1.0/me/mailboxSettings/automaticRepliesSetting`, `PATCH /v1.0/me/mailboxSettings` | `rule_offload`, `auto_reply` |
| `sieve_eval` | Pure-Rust local evaluator (`parse_sieve`, `evaluate_sieve_script`, `evaluate_sieve_program`) — `if`/`elsif`/`else`, `allof`/`anyof`/`not`, `address`, `header`, `size`, `exists`, `fileinto`, `addflag`/`setflag`/`removeflag`, `discard`, `keep`, `stop` | Bounded depth (`32`), zero panic |

---

## 4. 5-Backend Vacation / Out-of-Office (`OooService`)

Maps `GET/PUT /v1/accounts/:id/auto-reply` across 5 backends via `OooBackend`:
1. `OooBackend::JmapVacation` — RFC 8621 `VacationResponse/get` & `VacationResponse/set`
2. `OooBackend::GmailVacation` — `users/me/settings/vacation`
3. `OooBackend::GraphAutomaticReplies` — `/me/mailboxSettings` `automaticRepliesSetting`
4. `OooBackend::ManageSieveVacation` — RFC 5230 `vacation` Sieve script (`corvus-vacation`)
5. `OooBackend::LocalFallback` — Local Corvus responder (`handle_inbound_local_fallback`):
   - Persists configuration via optimistic `WorkflowAndLeaseStore::compare_and_swap_auto_reply`.
   - Enforces strict RFC 3834 loop prevention (`evaluate_rfc3834_safety`).
   - Enforces per-sender deduplication window (`min_interval_days`) + CAS fence.
   - Mints an unforgeable `VerifiedOutbound<OutboundSubmission>` via `GuardrailGate::verify_mail_outbound` carrying `Auto-Submitted: auto-replied`.

---

## 5. SSRF-Safe Cloud Share Links (`CloudLinkProvider`)

Maps `POST /v1/cloud-links/upload` and revocation endpoints; every provider consumes `VerifiedOutbound<ShareLinkRequest>` minted by `GuardrailGate::verify_share_link_outbound`:

| Provider | Upload Flow | Share Link Creation | Revocation |
| --- | --- | --- | --- |
| `GoogleDriveLinkProvider` | `POST /upload/drive/v3/files?uploadType=resumable` -> chunked `PUT <Location>` (`308` -> `200`) | `POST /drive/v3/files/{id}/permissions` (`role: "reader", type: "anyone"`) | `DELETE /drive/v3/files/{id}/permissions/{perm_id}` |
| `OneDriveLinkProvider` | `POST /{drive_prefix}/root:/{path}:/createUploadSession` -> chunked `PUT <uploadUrl>` (`202` -> `201`) | `POST /{drive_prefix}/items/{id}/createLink` (`type: "view", scope: "anonymous"`, optional `expirationDateTime`/`password`) | `DELETE /{drive_prefix}/items/{id}/permissions/{perm_id}` |
| `NextcloudLinkProvider` | WebDAV `PUT /remote.php/dav/files/{username}/{path}` | `POST /ocs/v2.php/apps/files_sharing/api/v1/shares?format=json` with mandatory **`OCS-APIRequest: true`** (`shareType=3`, `permissions=1`, optional `password`/`expireDate`) | `DELETE /ocs/v2.php/apps/files_sharing/api/v1/shares/{share_id}?format=json` (`OCS-APIRequest: true`) |
