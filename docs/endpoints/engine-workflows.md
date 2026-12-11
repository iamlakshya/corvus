# Engine Core, Permissions, Mail Operations & Workflows Reference

This document maps the `crates/engine` domain API (`CorvusEngine`, `ScopedWorkspace`, `ScopedMail`, `ScopedWorkflows`, `ScopedApprovals`, `ScopedAudit`, `ScopedAccounts`, `ThreadResolver`, and `SyncSupervisor`) to downstream Corvus HTTP (`/v1/*`), MCP, and CLI (`mailctl`) endpoints.

---

## 1. Entry Point & Permission Resolution (`CorvusEngine` / `ScopedWorkspace`)

- `CorvusEngine::new(storage, drivers, runtime)`
  - Initializes the L1 instance policy to `PermissionPreset::Standard` (full read, triage, drafts, autonomous send, PIM/Files/Rules/Workflows/AI enabled; irreversible `mail:purge`, `sieve:raw`, and `admin` opt-in).
  - Live-reconfigurable at runtime without restart via `engine.set_instance_policy(PolicyLayer)`.
- `engine.scope(&principal) -> ScopedWorkspace`
  - `ws.resolve_account_permissions(account_id)` — verifies `principal.is_active(now)`, enforces `principal.scope.is_account_visible(account_id)` (returning `404 resource.not_found` if out of scope), and computes `EffectivePermissions = L1 ∩ L2 ∩ L3 ∩ L4`.
  - `ws.effective_capabilities(account_id) -> AccountCapabilitySummary` — backs capability introspection and dynamic MCP tool projection.
  - Domain handles: `ws.mail(acc_id).await?`, `ws.workflows(acc_id).await?`, `ws.approvals()`, `ws.audit()`, `ws.accounts()`.

---

## 2. Mail Reading, Context & Triage (`ScopedMail`)

### Containers, Labels & Visibility
- `list_containers`, `create_container`, `update_container`, `delete_container` (`mail:read` / `mail:containers:write`).
- `list_labels`, `create_label`, `delete_label` (`mail:read` / `mail:label`).
- `list_messages`, `get_message`, `list_threads`, `get_thread` (`mail:read`):
  - Enforces strict `ResourceScope::is_message_visible` ignoring virtual containers (`ContainerKind::Virtual`, e.g. `[Gmail]/All Mail`). Any message carrying a denied or unallowed non-virtual container returns `404 NotFound`.
- `build_thread_context(thread_id) -> ThreadContext` (`GET /v1/threads/:id/context`):
  - Returns chronologically ordered `turns[]` using `MessageBody::latest_markdown` (no $O(N^2)$ quoted-chain duplication), case-insensitively deduplicated `participants[]`, `attachments[]`, per-turn `signals`, and `latest_verification_code`.

### Reversible Triage & 7-Day Undo (`POST /v1/messages/:id/triage`, `POST /v1/audit/:id/undo`)
- `mark_read`, `star`, `set_importance` (`mail:mark`)
- `archive`, `mark_spam`, `modify_containers` (`mail:move`)
- `trash` (`mail:trash`)
- `add_label`, `remove_label` (`mail:label`)
- `mark_all_read(container_id, MarkAllReadScope::Whole | Part { message_ids })` (`mail:mark`)
- `purge_message(message_id)` (`mail:purge`, irreversible, `undoable = false`)
- Every reversible mutation stores an `AuditUndoOp` (`expires_at = now + 7 days`) reversed via `ws.audit().undo_audit(audit_id)`.

---

## 3. Drafts, Preflight, Outbound Guardrails & Cross-Account Transfers

### Drafts with CAS Ownership Handoff (`CRUD /v1/drafts`)
- `create_draft`, `get_draft`, `list_drafts`, `update_draft`, `delete_draft`:
  - Creators become `owner_principal`. Editing a draft owned by another principal requires `mail:draft:any` and atomically transfers ownership via `MailStore::compare_and_swap_draft_owner`, preventing subsequent edits by a `mail:draft:own`-only AI agent.

### Preflight, Guardrails & Outbound Dispatch (`POST /v1/messages/{preflight,send}`, `POST /v1/messages/:id/reply`, `POST /v1/drafts/:id/send`)
- `preflight_message(&PreflightInput) -> PreflightReport` — surfaces `empty_subject`, `unfilled_placeholders`, and multilingual `forgotten_attachment` warnings.
- `send_message`, `reply_to_message`, `send_draft`:
  1. Applies `AutomaticCopies` (`auto_cc`, `auto_bcc`) from the matching `SenderIdentity`.
  2. Composes RFC 5322 MIME via `mime_context::outbound::build_outbound_mime` (4-rule reply threading, `Bcc` wire stripping, non-human `Auto-Submitted`).
  3. Evaluates `GuardrailGate::verify_mail_outbound`:
     - `SendMode::Disabled` -> `403 policy.send_disabled`.
     - `SendMode::ApprovalQueue` -> stores tamper-evident payload in `BlobCasStore`, creates `ApprovalRequest` (`apr_...`), emits `approval.requested`, returns `SendMailOutcome::ApprovalRequired` without calling `MailDriver::send_raw`.
     - `SendMode::Autonomous` -> enforces `Idempotency-Key` dedup/conflict, sliding hourly/daily send caps, domain allow/blocklists, and RFC 3834 loop safety; mints unforgeable `VerifiedOutbound<T>`.
  4. Dispatches via JMAP `HOLDFOR` (`HeldOnServer`), local Undo-Send / Send-Later `ScheduledAutomation` (`Scheduled`), or immediate `MailDriver::send_raw` (`Sent`).
  5. On `DriverError::AmbiguousSend` (e.g. post-dot SMTP drop), transitions to `AutomationState::MaybeSent` and never auto-retries.

### 3-Stage Cross-Account Transfers (`POST /v1/transfers`)
- `transfer_message` / `resume_transfer`: executes checkpointed `Fetch` (source driver -> `BlobCasStore`) -> `Upload` (`BlobCasStore` -> target driver) -> optional `Remove` (when `delete_source == true`).

---

## 4. Threading, Workflows, Headless Approvals & Sync Supervisor

- **Cross-Folder JWZ-Lite Threading (`ThreadResolver`):**
  - Uses native `server_thread_id` when `MailDriverCapabilities::server_threading == true`.
  - Otherwise links across Inbox/Sent/Archive via normalized `Message-ID`/`In-Reply-To`/`References` (including out-of-order parent/sibling arrivals), with a strict 14-day subject fallback enabled **only** when explicit reply/forward prefixes (`Re:`, `Aw:`, `Sv:`, `Fwd:`, etc.) are present.
- **Snooze (`ScopedWorkflows`):** `snooze_thread`, `unsnooze_thread`, `wake_due_snoozes`, `auto_unsnooze_on_incoming_reply`.
- **Reply Reminders (`ScopedWorkflows`):** `arm_reply_reminder`, `cancel_reply_reminder`, `disarm_on_human_reply` (explicitly ignores `AutoReplyVacation`, `BounceDsn`, `ReadReceiptMdn`, `AbuseFeedbackReport`, `BulkMarketing`, and RFC 3834 auto-submitted replies), `check_due_reminders`.
- **Blocked Senders (`ScopedWorkflows`):** `block_sender` (with 7-day undo), `unblock_sender`, `list_blocked_senders`, `turn_away_if_blocked`.
- **Headless Approvals (`ScopedApprovals`):** `list_approvals`, `get_approval`, `approve_send` (human/admin only; verifies `payload_sha256`, mints `VerifiedOutbound`, dispatches immediately), `reject_send`.
- **Fenced Coalescing Sync (`SyncSupervisor`):** `notify_wakeup`, `run_coalesced_sync`, `sync_mail_account` — loops immediately whenever `pending_wakeup_seq > processed_wakeup_seq`.
