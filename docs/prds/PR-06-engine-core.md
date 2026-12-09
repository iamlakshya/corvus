# PRD — PR-06: `engine` Core Seam (`ScopedWorkspace`, `VerifiedOutbound<T>`, 5 Coarse Driver Traits, Threading & Workflows)

**Status:** Implemented (`crates/engine`)  
**Crate License:** `MIT OR Apache-2.0` (strictly permissive dependency tree; zero SQL/DB driver imports; zero `match provider` logic)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), all `.rs` files `< 800` lines

---

## 1. Objective & Scope

`crates/engine` is the Wave 2 integration seam of Corvus. It connects `core-model`, the 10 segregated database-agnostic persistence ports in `storage-core` (`StorageBundle`), the shared `runtime-net` `EndpointRuntime`, `mime-context`, and five coarse domain-slice driver traits behind a single pre-resolved policy boundary (`ScopedWorkspace`) and an unforgeable compile-time outbound witness (`VerifiedOutbound<T>`).

### Deliverables

| Module | Responsibilities |
| --- | --- |
| `drivers.rs` | `BoxAsyncRead`, `DriverError` (incl. pre-dot `AmbiguousSend`), `DriverCtx`, declarative `MailDriverCapabilities` (`ServerQuirkProfile`), `CalendarCapabilities`, `ContactsCapabilities`, `FilesCapabilities`, `ServerRulesCapabilities`, the 5 coarse traits (`MailDriver`, `CalendarDriver`, `ContactsDriver`, `FilesDriver`, `ServerRulesDriver`) + `MtaRelayDriver`, `AccountDrivers`, and thread-safe `DriverRegistry`. |
| `guardrails.rs` | Unforgeable `VerifiedOutbound<T>` (private fields + private constructor strictly inside `guardrails.rs`), `OutboundSubmission`, `OutboundDecision<T>`, and `GuardrailGate` enforcing `MAIL_SEND`, `Idempotency-Key` reservation/replay/conflict, hourly/daily sliding-window rate caps, domain allow/blocklists, RFC 3834 auto-reply loop safety, `SendMode::{Disabled, ApprovalQueue, Autonomous}`, and non-human `Auto-Submitted` stamping. |
| `workspace.rs` | `CorvusEngine` (live-reconfigurable L1 `instance_policy` defaulting to `PermissionPreset::Standard`), `ScopedWorkspace` (4-layer `EffectivePermissions` intersection + strict account scoping returning `NotFound` on out-of-scope access), `AccountCapabilitySummary`, `ScopedAccounts`, and `ScopedAudit` (7-day reversible `undo_audit`). |
| `threading.rs` | Cross-folder JWZ-Lite `ThreadResolver`: native `server_thread_id` when `server_threading == true`; otherwise `Message-ID`/`In-Reply-To`/`References` graph linking across Inbox/Sent/Archive (handling out-of-order parent/sibling arrivals and split-thread merging), plus strict 14-day subject fallback **only** when explicit reply/forward markers exist (refusing subject-only smearing of standalone `"Invoice"` emails). |
| `mail/{mod,containers,drafts,triage,undo,compose,dispatch,transfers}.rs` | `ScopedMail`: Container & label CRUD, strict `ResourceScope::is_message_visible` filtering (ignoring virtual containers such as `[Gmail]/All Mail`), deduplicated `build_thread_context` (`latest_markdown` turns + participants + signals/OTP + attachments without $O(N^2)$ quote bloat), reversible 7-day triage (`mark_read`, `star`, `set_importance`, `archive`, `trash`, `mark_spam`, `modify_containers`, `add_label`, `remove_label`, `mark_all_read` `Whole` vs `Part`, irreversible `purge_message`), Draft CRUD with atomic `compare_and_swap_draft_owner` handoff, `preflight_message`, `AutomaticCopies`, `send_message`/`reply_to_message`/`send_draft` (Undo-Send, Send-Later `ScheduledAutomation`, JMAP `HOLDFOR`, pre-dot `MaybeSent`), and crash-resumable 3-stage cross-account `TransferJob` (`Fetch -> Upload -> Remove`). |
| `workflows/{mod,snooze,reminders,approvals}.rs` | `ScopedWorkflows` (Snooze + `wake_due_snoozes` + `auto_unsnooze_on_incoming_reply`; Reply Reminders + `disarm_on_human_reply` ignoring automated/OOO replies + `check_due_reminders`; Blocked Senders + `turn_away_if_blocked` + undo) and `ScopedApprovals` (headless approval queue review & verified dispatch). |
| `sync_supervisor.rs` | `SyncSupervisor`: two-tier concurrency permit + fenced `SyncLease` coalescing loop checking `pending_wakeup_seq > processed_wakeup_seq` so mid-sync push notifications are never dropped. |

---

## 2. Compile-Time `VerifiedOutbound<T>` & Send / Approval / Undo Flow

Because `VerifiedOutbound<T>` has private fields and a private constructor accessible strictly inside `crates/engine/src/guardrails.rs`, **no HTTP handler, MCP tool, background worker, or workflow** can call `MailDriver::send_raw`, `MtaRelayDriver::send_raw`, `CalendarDriver::send_scheduling`, or `FilesDriver::create_share_link` without passing through `GuardrailGate`.

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Principal (Human / Automation / AiAgent)
    participant Mail as ScopedMail
    participant Gate as GuardrailGate (guardrails.rs)
    participant Store as StorageBundle (Accounts + Blobs + Workflows)
    participant Rev as Human / Admin Reviewer (ScopedApprovals)
    participant Drv as MailDriver::send_raw

    Caller->>Mail: send_message / reply_to_message / send_draft
    Mail->>Mail: Merge AutomaticCopies + mime_context::build_outbound_mime
    Mail->>Gate: verify_mail_outbound(principal, effective, submission)
    Gate->>Gate: Check L1∩L2∩L3∩L4 MAIL_SEND
    Gate->>Store: reserve_idempotency + count_recent_sends(1h, 24h)
    Gate->>Gate: evaluate_outbound_guardrails (SendMode, domains, caps, RFC 3834)

    alt SendMode::ApprovalQueue
        Gate->>Store: blobs.put_bytes(PendingApprovalPayload) -> payload_sha256
        Gate->>Store: create_approval(Pending) + emit "approval.requested"
        Gate-->>Caller: SendMailOutcome::ApprovalRequired(apr_...)
        Note over Drv: MailDriver::send_raw is NEVER called
        Rev->>Store: approve_send(apr_...) -> verify SHA-256 + CAS Pending->Approved
        Rev->>Gate: mint_approved_mail_outbound -> VerifiedOutbound<RawMimePayload>
        Rev->>Drv: send_raw(VerifiedOutbound)
        Rev->>Store: CAS Approved->Dispatched + emit "approval.approved"
    else SendMode::Autonomous + Undo-Send / Send-Later
        Gate-->>Mail: VerifiedOutbound<OutboundSubmission>
        alt supports_server_held_send (JMAP HOLDFOR)
            Mail->>Drv: send_raw(VerifiedOutbound { hold_for_secs })
            Drv-->>Caller: SendMailOutcome::HeldOnServer
        else Local Delay
            Mail->>Store: enqueue_automation(SendMessage, run_at)
            Mail-->>Caller: SendMailOutcome::Scheduled (cancellable before run_at)
        end
    else SendMode::Autonomous (Immediate)
        Gate-->>Mail: VerifiedOutbound<OutboundSubmission>
        Mail->>Drv: send_raw(VerifiedOutbound)
        alt DriverError::AmbiguousSend (Pre-Dot Timeout)
            Mail->>Store: mark_automation_maybe_sent (NEVER auto-retry)
            Mail-->>Caller: SendMailOutcome::MaybeSent
        else Ok(SendResult)
            Mail->>Store: complete_idempotency + emit "message.sent"
            Mail-->>Caller: SendMailOutcome::Sent
        end
    end
```

---

## 3. Fenced Coalescing `SyncSupervisor` Lease Loop

Push notifications (IMAP `IDLE`, JMAP `EventSource`, Gmail Pub/Sub, Graph webhooks) can arrive while a delta sync pass is already in flight. Instead of dropping wakeups or spawning overlapping sync loops, `SyncSupervisor` uses a fenced `SyncLease` with monotonic `pending_wakeup_seq` and `processed_wakeup_seq` counters:

```mermaid
flowchart TD
    Push["Push / Manual Wakeup"] --> Bump["bump_wakeup_seq(account, domain)\npending_wakeup_seq += 1"]
    Start["SyncSupervisor::run_coalesced_sync"] --> Permit["runtime.acquire_sync_permit(account)"]
    Permit --> Acq{"acquire_sync_lease\n(holder_id, ttl)"}
    Acq -- "None (active peer holds lease)" --> ExitBusy["Return Ok(None)\n(Peer will observe bumped seq)"]
    Acq -- "Some(lease, lease_epoch)" --> Snap["Snapshot target_seq = lease.pending_wakeup_seq\nLoad SyncCheckpoint"]
    Snap --> Delta["Execute sync_pass(lease_epoch, checkpoint)"]
    Delta --> SaveCP["Verify lease_epoch & Persist SyncCheckpoint"]
    SaveCP --> Ack["ack_wakeup_seq(lease_epoch, target_seq)"]
    Ack --> Renew["renew_sync_lease(holder_id, lease_epoch)\nReads fresh pending_wakeup_seq"]
    Renew --> Check{"pending_wakeup_seq > processed_wakeup_seq\nOR batch.has_more?"}
    Check -- "Yes (mid-sync wakeup arrived!)" --> Snap
    Check -- "No (caught up)" --> Release["release_sync_lease (preserves seq counters)\nruntime.staleness().record_progress()"]
```

---

## 4. Security & SOLID Architectural Invariants

1. **Zero SQL / DB-Driver Imports:** `crates/engine` depends solely on `storage-core` trait objects inside `StorageBundle`. Every test runs in `< 50 ms` against `InMemoryStorage`, and `corvusd` can swap `storage-sqlite` and `storage-postgres` with zero engine code changes.
2. **Zero `match provider` Branching:** Provider differences are expressed purely via `MailDriverCapabilities` (`server_threading`, `supports_server_held_send`, `submission_auto_files_sent`, `syncs_drafts_to_server`, `multi_mailbox_per_message`, `ServerQuirkProfile`).
3. **Strict Container & Account Isolation:** Out-of-scope accounts and messages belonging to any denied/unallowed non-virtual container always return `CorvusError::NotFound` (`404`) rather than leaking resource existence. Virtual aggregate containers (e.g. `[Gmail]/All Mail`) are excluded from visibility membership checks.
4. **Atomic Draft Ownership Handoff:** Draft edits by a `MAIL_DRAFT_ANY` principal (e.g. a human) execute `compare_and_swap_draft_owner`, revoking edit rights from an `AiAgent` holding only `MAIL_DRAFT_OWN`.
5. **7-Day Reversible Triage & Blocked Senders:** Every non-destructive triage mutation and `block_sender` call persists a typed `AuditUndoOp` expiring in 7 days. Irreversible `purge_message` requires explicit opt-in `MAIL_PURGE` and sets `undoable = false`.
