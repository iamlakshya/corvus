//! Outbound transmission, Undo-Send / Send-Later scheduling, JMAP `HOLDFOR`
//! handling, `Sent` container filing, and post-dot `MaybeSent` crash recovery.

use std::collections::HashSet;
use std::sync::Arc;

use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, AuditId, CorvusError, DraftId, Keyword, MessageId, PermissionSet,
    ReplyReminderState, SnoozeState, StandardContainerRole, ThreadId,
};
use serde::{Deserialize, Serialize};
use storage_core::{
    AutomationKind, AutomationState, LocatorKind, MessageListFilter, ScheduledAutomation,
    StorageBundle,
};
use tokio::time::{Instant, sleep, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::warn;
use uuid::Uuid;

use crate::audit::emit_outbox_event;
use crate::drivers::{DriverCtx, DriverError, MailDriver, RawMimePayload, SentCopyPolicy};
use crate::guardrails::{GuardrailGate, VerifiedOutbound, sha256_hex};
use crate::mail::ScopedMail;
use crate::mail::compose::SendMailOutcome;
use crate::mail::drafts::discard_sent_draft;
use crate::sync_supervisor::SyncSupervisor;
use crate::workflows::reminders::is_human_reply;
use crate::workspace::CorvusEngine;

/// Default lease TTL in seconds used when claiming due scheduled send automations.
const SCHEDULED_SEND_LEASE_TTL_SECS: u64 = 120;

/// Time allowed per batch for fetching new replies before reply-aware sends. Well under
/// [`SCHEDULED_SEND_LEASE_TTL_SECS`], so claimed sends cannot expire while waiting.
const REPLY_CHECK_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// Wait before a reply check tries again while another worker is syncing the account.
const REPLY_CHECK_RETRY: std::time::Duration = std::time::Duration::from_millis(250);

/// Base exponential retry backoff for retryable scheduled send failures (30 seconds).
const RETRY_BACKOFF_BASE_SECS: i64 = 30;

/// Upper bound on scheduled send retry backoff (15 minutes).
const RETRY_BACKOFF_MAX_SECS: i64 = 15 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ScheduledSendPayload {
    pub blob_sha256: String,
    pub audit_id: AuditId,
    pub stamp_auto_submitted: bool,
    pub draft_id: Option<DraftId>,
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub cancel_if_replied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<ThreadId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_at: Option<DateTime<Utc>>,
}

/// Counters emitted by [`process_due_scheduled_sends`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScheduledSendReport {
    pub claimed: usize,
    pub dispatched: usize,
    pub cancelled_on_reply: usize,
    pub maybe_sent: usize,
    pub retried: usize,
    pub failed: usize,
}

impl ScopedMail {
    /// Cancels a pending Undo-Send or Send-Later [`ScheduledAutomation`].
    pub async fn cancel_scheduled_send(&self, automation_id: &str) -> Result<bool, CorvusError> {
        self.require(
            PermissionSet::MAIL_SEND,
            "mail.outbox.cancel",
            "automation",
            Some(automation_id),
        )
        .await?;

        let wf = &self.engine.storage().workflows;
        let exists = wf
            .get_automation(automation_id)
            .await?
            .is_some_and(|j| j.account_id == self.account.id);
        if !exists {
            return Err(CorvusError::NotFound {
                resource: "automation",
                id: automation_id.to_owned(),
            });
        }
        Ok(wf.cancel_automation(automation_id).await?)
    }

    /// Executes a due claimed scheduled send job (Undo-Send / Send-Later) through the driver,
    /// refusing cancelled/completed/unclaimed jobs and handling post-dot `AmbiguousSend` ->
    /// `AutomationState::MaybeSent` safely.
    pub async fn dispatch_scheduled_send(
        &self,
        automation_id: &str,
        claim_token: &str,
    ) -> Result<SendMailOutcome, CorvusError> {
        self.require(
            PermissionSet::MAIL_SEND,
            "mail.outbox.dispatch",
            "automation",
            Some(automation_id),
        )
        .await?;

        let storage = self.engine.storage();
        let job = storage
            .workflows
            .get_automation(automation_id)
            .await?
            .filter(|j| j.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "automation",
                id: automation_id.to_owned(),
            })?;

        if !matches!(
            job.kind,
            AutomationKind::SendMessage | AutomationKind::SendDraft
        ) {
            return Err(CorvusError::Conflict {
                code: "automation.invalid_kind".to_owned(),
                detail: format!("automation '{automation_id}' is not an outbound send job"),
            });
        }

        if job.state != AutomationState::Claimed || job.claim_token.as_deref() != Some(claim_token)
        {
            return Err(CorvusError::Conflict {
                code: "automation.not_claimed".to_owned(),
                detail: format!(
                    "automation '{automation_id}' is in state {:?} or claim token does not match",
                    job.state
                ),
            });
        }

        let payload: ScheduledSendPayload =
            serde_json::from_value(job.payload_json).map_err(|err| CorvusError::Internal {
                detail: format!("invalid scheduled send payload: {err}"),
            })?;

        let raw_bytes = storage
            .blobs
            .get_bytes(&payload.blob_sha256)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "blob",
                id: payload.blob_sha256.clone(),
            })?;
        if sha256_hex(&raw_bytes) != payload.blob_sha256 {
            return Err(CorvusError::Conflict {
                code: "automation.payload_integrity_mismatch".to_owned(),
                detail: "scheduled send blob digest does not match payload record".to_owned(),
            });
        }

        let raw_mime: RawMimePayload =
            serde_json::from_slice(&raw_bytes).map_err(|err| CorvusError::Internal {
                detail: format!("corrupted scheduled send blob: {err}"),
            })?;

        let witness = GuardrailGate::mint_scheduled_mail_outbound(
            storage,
            self.account.id,
            payload.audit_id,
            raw_mime,
            payload.stamp_auto_submitted,
        )
        .await?;

        let outcome = self
            .dispatch_verified_raw(
                witness,
                payload.draft_id,
                payload.idempotency_key.as_deref(),
                Some((automation_id, claim_token)),
            )
            .await?;

        if !matches!(outcome, SendMailOutcome::MaybeSent { .. }) {
            let _ = storage
                .workflows
                .complete_automation(automation_id, claim_token)
                .await?;
        }

        Ok(outcome)
    }

    pub(crate) async fn dispatch_verified_raw(
        &self,
        witness: VerifiedOutbound<RawMimePayload>,
        draft_id: Option<DraftId>,
        idempotency_key: Option<&str>,
        existing_automation: Option<(&str, &str)>,
    ) -> Result<SendMailOutcome, CorvusError> {
        let Some(driver) = self.mail_driver() else {
            self.fail_idempotency_if_present(idempotency_key).await;
            return Err(CorvusError::NotFound {
                resource: "mail_driver",
                id: self.account.id.to_string(),
            });
        };

        let audit_id = witness.audit_id();
        let message_id = witness.payload().message_id.clone();
        let raw_mime_copy = witness.payload().raw_mime.clone();
        let sent_copy_policy = witness.payload().sent_copy_policy;
        let held_requested = witness.payload().hold_for_secs;

        match driver.send_raw(&self.driver_ctx(), witness).await {
            Ok(result) => {
                let mut sent_copy_filed = result.sent_copy_filed;
                if !sent_copy_filed
                    && sent_copy_policy == SentCopyPolicy::AppendToSent
                    && !driver.capabilities().submission_auto_files_sent
                {
                    sent_copy_filed = append_to_sent_container(
                        self.engine.storage(),
                        driver.as_ref(),
                        &self.driver_ctx(),
                        self.account.id,
                        raw_mime_copy,
                    )
                    .await?;
                }

                if let Some(did) = draft_id {
                    discard_sent_draft(&self.engine, self.account.id, did).await;
                }

                let outcome = if let Some(held_until) = result.held_until {
                    SendMailOutcome::HeldOnServer {
                        message_id: message_id.clone(),
                        remote_submission_id: result.remote_submission_id,
                        held_until,
                        audit_id,
                    }
                } else if let Some(hold_secs) = held_requested
                    && driver.capabilities().supports_server_held_send
                {
                    SendMailOutcome::HeldOnServer {
                        message_id: message_id.clone(),
                        remote_submission_id: result.remote_submission_id,
                        held_until: Utc::now() + Duration::seconds(i64::from(hold_secs)),
                        audit_id,
                    }
                } else {
                    SendMailOutcome::Sent {
                        message_id: message_id.clone(),
                        remote_message_id: result.remote_message_id,
                        remote_submission_id: result.remote_submission_id,
                        audit_id,
                        sent_copy_filed,
                    }
                };

                self.complete_idempotency_if_present(idempotency_key, &outcome)
                    .await?;
                self.emit_event(
                    "message.sent",
                    "message",
                    &message_id,
                    serde_json::json!({ "message_id": message_id, "audit_id": audit_id }),
                )
                .await?;
                Ok(outcome)
            }
            Err(DriverError::AmbiguousSend { reason }) => {
                let wf = &self.engine.storage().workflows;
                let automation_id = if let Some((aut_id, claim_token)) = existing_automation {
                    let _ = wf
                        .mark_automation_maybe_sent(aut_id, claim_token, &reason)
                        .await?;
                    aut_id.to_owned()
                } else {
                    park_new_maybe_sent_automation(
                        self.engine.storage(),
                        self.account.id,
                        &message_id,
                        audit_id,
                        &reason,
                    )
                    .await?
                };

                self.emit_event(
                    "outbox.maybe_sent",
                    "automation",
                    &automation_id,
                    serde_json::json!({
                        "automation_id": automation_id,
                        "message_id": message_id,
                        "reason": reason,
                        "audit_id": audit_id,
                    }),
                )
                .await?;

                let outcome = SendMailOutcome::MaybeSent {
                    automation_id,
                    message_id,
                    reason,
                    audit_id,
                };
                self.complete_idempotency_if_present(idempotency_key, &outcome)
                    .await?;
                Ok(outcome)
            }
            Err(err) => {
                self.fail_idempotency_if_present(idempotency_key).await;
                Err(CorvusError::from(err))
            }
        }
    }

    pub(crate) async fn complete_idempotency_if_present(
        &self,
        key: Option<&str>,
        outcome: &SendMailOutcome,
    ) -> Result<(), CorvusError> {
        if let Some(k) = key.map(str::trim).filter(|k| !k.is_empty()) {
            let val = serde_json::to_value(outcome).map_err(|err| CorvusError::Internal {
                detail: format!("failed to serialize idempotency response: {err}"),
            })?;
            self.engine
                .storage()
                .accounts
                .complete_idempotency(self.principal.id, "mail.send", k, &val)
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn fail_idempotency_if_present(&self, key: Option<&str>) {
        if let Some(k) = key.map(str::trim).filter(|k| !k.is_empty()) {
            let _ = self
                .engine
                .storage()
                .accounts
                .fail_idempotency(self.principal.id, "mail.send", k)
                .await;
        }
    }
}

/// Persists an ambiguous outbound send in `AutomationState::MaybeSent` so workers
/// never auto-retry it without operator review.
pub(crate) async fn park_new_maybe_sent_automation(
    storage: &StorageBundle,
    account_id: AccountId,
    message_id: &str,
    audit_id: AuditId,
    reason: &str,
) -> Result<String, CorvusError> {
    let now = Utc::now();
    let automation_id = format!("aut_{}", Uuid::now_v7());
    let claim_token = format!("claim_{}", Uuid::now_v7());
    let job = ScheduledAutomation {
        id: automation_id.clone(),
        account_id,
        kind: AutomationKind::SendMessage,
        state: AutomationState::Claimed,
        run_at: now,
        payload_json: serde_json::json!({
            "message_id": message_id,
            "audit_id": audit_id,
        }),
        attempt: 1,
        max_attempts: 1,
        claim_token: Some(claim_token.clone()),
        claim_expires_at: Some(now + Duration::minutes(5)),
        last_error: Some(reason.to_owned()),
        created_at: now,
        updated_at: now,
    };
    storage.workflows.enqueue_automation(&job).await?;
    let _ = storage
        .workflows
        .mark_automation_maybe_sent(&automation_id, &claim_token, reason)
        .await?;
    Ok(automation_id)
}

/// Appends a copy of a transmitted RFC 5322 message into the account's `Sent` container.
pub(crate) async fn append_to_sent_container(
    storage: &StorageBundle,
    driver: &dyn MailDriver,
    ctx: &DriverCtx,
    account_id: AccountId,
    raw_mime: Bytes,
) -> Result<bool, CorvusError> {
    let containers = storage.mail.list_containers(account_id).await?;
    let Some(sent_container) = containers
        .iter()
        .find(|c| c.effective_role() == Some(StandardContainerRole::Sent))
    else {
        return Ok(false);
    };
    let remote_container_id = storage
        .mail
        .get_locator_by_entity(
            account_id,
            LocatorKind::Container,
            &sent_container.id.to_string(),
        )
        .await?
        .map(|l| l.remote_id)
        .unwrap_or_else(|| sent_container.full_path.clone());

    let _ = driver
        .append_raw_message(ctx, &remote_container_id, raw_mime, &[Keyword::Seen])
        .await?;
    Ok(true)
}

/// Claims and processes due Undo-Send / Send-Later [`ScheduledAutomation`] jobs,
/// honoring reply-aware cancellation (`cancel_if_replied`), CAS SHA-256 integrity,
/// [`GuardrailGate`] witness minting, bounded exponential retry backoff,
/// permanent rejection handling, and post-dot `MaybeSent` safety.
///
/// Any non-send automations returned by [`storage_core::WorkflowAndLeaseStore::claim_due_automations`]
/// (such as `UnsnoozeThread` or `FireReplyReminder` mirror rows) are cleanly retired if
/// their underlying workflow record is already finished or released back to `Pending`
/// without consuming retry attempts.
pub async fn process_due_scheduled_sends(
    engine: &CorvusEngine,
    worker_id: &str,
    now: DateTime<Utc>,
    limit: u32,
) -> Result<ScheduledSendReport, CorvusError> {
    if limit == 0 {
        return Ok(ScheduledSendReport::default());
    }

    let storage = engine.storage();
    let jobs = storage
        .workflows
        .claim_due_automations(worker_id, now, SCHEDULED_SEND_LEASE_TTL_SECS, limit)
        .await?;

    let mut report = ScheduledSendReport::default();
    let reply_check_deadline = Instant::now() + REPLY_CHECK_BUDGET;
    let mut reply_checked = HashSet::new();
    for job in jobs {
        let Some(claim_token) = job.claim_token.clone() else {
            continue;
        };

        if !matches!(
            job.kind,
            AutomationKind::SendMessage | AutomationKind::SendDraft
        ) {
            handle_non_send_automation(storage, job, &claim_token, now).await?;
            continue;
        }

        report.claimed += 1;

        let payload: ScheduledSendPayload = match serde_json::from_value(job.payload_json.clone()) {
            Ok(p) => p,
            Err(err) => {
                let detail = format!("invalid scheduled send payload: {err}");
                fail_permanent_and_emit(storage, &job, &claim_token, None, &detail, now).await?;
                report.failed += 1;
                continue;
            }
        };

        if payload.cancel_if_replied
            && let Some(thread_id) = payload.thread_id
        {
            if reply_checked.insert(job.account_id) {
                fetch_new_replies(engine, worker_id, job.account_id, reply_check_deadline).await;
            }
            let scheduled_at = payload.scheduled_at.unwrap_or(job.created_at);
            if let Some(reply_message_id) =
                find_cancelling_human_reply(storage, job.account_id, thread_id, scheduled_at)
                    .await?
            {
                if cancel_claimed_automation(storage, &job, &claim_token, now).await? {
                    emit_outbox_event(
                        storage,
                        Some(job.account_id),
                        "outbox.cancelled_on_reply",
                        "automation",
                        &job.id,
                        serde_json::json!({
                            "automation_id": job.id,
                            "thread_id": thread_id,
                            "reply_message_id": reply_message_id,
                            "draft_id": payload.draft_id,
                        }),
                        now,
                    )
                    .await?;
                    report.cancelled_on_reply += 1;
                }
                continue;
            }
        }

        let Some(raw_bytes) = storage.blobs.get_bytes(&payload.blob_sha256).await? else {
            let detail = format!("scheduled send blob '{}' not found", payload.blob_sha256);
            fail_permanent_and_emit(storage, &job, &claim_token, None, &detail, now).await?;
            report.failed += 1;
            continue;
        };
        if sha256_hex(&raw_bytes) != payload.blob_sha256 {
            let detail = "scheduled send blob digest does not match payload record";
            fail_permanent_and_emit(storage, &job, &claim_token, None, detail, now).await?;
            report.failed += 1;
            continue;
        }

        let raw_mime: RawMimePayload = match serde_json::from_slice(&raw_bytes) {
            Ok(parsed) => parsed,
            Err(err) => {
                let detail = format!("corrupted scheduled send blob: {err}");
                fail_permanent_and_emit(storage, &job, &claim_token, None, &detail, now).await?;
                report.failed += 1;
                continue;
            }
        };

        let message_id = raw_mime.message_id.clone();
        let raw_mime_copy = raw_mime.raw_mime.clone();
        let sent_copy_policy = raw_mime.sent_copy_policy;

        let Some(driver) = engine.drivers().mail_driver(job.account_id) else {
            let detail = format!("mail_driver '{}' not registered", job.account_id);
            fail_permanent_and_emit(storage, &job, &claim_token, Some(&message_id), &detail, now)
                .await?;
            report.failed += 1;
            continue;
        };

        let witness = match GuardrailGate::mint_scheduled_mail_outbound(
            storage,
            job.account_id,
            payload.audit_id,
            raw_mime,
            payload.stamp_auto_submitted,
        )
        .await
        {
            Ok(w) => w,
            Err(err) => {
                fail_permanent_and_emit(
                    storage,
                    &job,
                    &claim_token,
                    Some(&message_id),
                    &err.to_string(),
                    now,
                )
                .await?;
                report.failed += 1;
                continue;
            }
        };

        let ctx = DriverCtx::new(job.account_id, Arc::clone(engine.runtime()));
        match driver.send_raw(&ctx, witness).await {
            Ok(res) => {
                if !res.sent_copy_filed
                    && sent_copy_policy == SentCopyPolicy::AppendToSent
                    && !driver.capabilities().submission_auto_files_sent
                    && let Err(err) = append_to_sent_container(
                        storage,
                        driver.as_ref(),
                        &ctx,
                        job.account_id,
                        raw_mime_copy,
                    )
                    .await
                {
                    warn!(
                        automation_id = %job.id,
                        account_id = %job.account_id,
                        %err,
                        "scheduled send transmitted but filing Sent copy failed"
                    );
                }

                if let Some(did) = payload.draft_id {
                    discard_sent_draft(engine, job.account_id, did).await;
                }

                let _ = storage
                    .workflows
                    .complete_automation(&job.id, &claim_token)
                    .await?;
                emit_outbox_event(
                    storage,
                    Some(job.account_id),
                    "message.sent",
                    "message",
                    &message_id,
                    serde_json::json!({
                        "message_id": message_id,
                        "audit_id": payload.audit_id,
                        "automation_id": job.id,
                    }),
                    now,
                )
                .await?;
                report.dispatched += 1;
            }
            Err(DriverError::AmbiguousSend { reason }) => {
                let _ = storage
                    .workflows
                    .mark_automation_maybe_sent(&job.id, &claim_token, &reason)
                    .await?;
                emit_outbox_event(
                    storage,
                    Some(job.account_id),
                    "outbox.maybe_sent",
                    "automation",
                    &job.id,
                    serde_json::json!({
                        "automation_id": job.id,
                        "message_id": message_id,
                        "reason": reason,
                        "audit_id": payload.audit_id,
                    }),
                    now,
                )
                .await?;
                report.maybe_sent += 1;
            }
            Err(err) if err.is_retryable() || matches!(err, DriverError::AuthRequired { .. }) => {
                if job.attempt < job.max_attempts {
                    let backoff_secs = compute_retry_backoff_secs(job.attempt, &err);
                    let retry_at = now + Duration::seconds(backoff_secs);
                    let _ = storage
                        .workflows
                        .fail_automation(&job.id, &claim_token, &err.to_string(), Some(retry_at))
                        .await?;
                    report.retried += 1;
                } else {
                    fail_permanent_and_emit(
                        storage,
                        &job,
                        &claim_token,
                        Some(&message_id),
                        &err.to_string(),
                        now,
                    )
                    .await?;
                    report.failed += 1;
                }
            }
            Err(err) => {
                fail_permanent_and_emit(
                    storage,
                    &job,
                    &claim_token,
                    Some(&message_id),
                    &err.to_string(),
                    now,
                )
                .await?;
                report.failed += 1;
            }
        }
    }

    Ok(report)
}

async fn handle_non_send_automation(
    storage: &StorageBundle,
    job: ScheduledAutomation,
    claim_token: &str,
    now: DateTime<Utc>,
) -> Result<(), CorvusError> {
    match job.kind {
        AutomationKind::UnsnoozeThread => {
            if let Some(snooze_id) = job
                .payload_json
                .get("snooze_id")
                .and_then(serde_json::Value::as_str)
            {
                let still_active = storage
                    .workflows
                    .get_snooze(snooze_id)
                    .await?
                    .is_some_and(|s| s.state == SnoozeState::Active);
                if !still_active {
                    let _ = storage
                        .workflows
                        .complete_automation(&job.id, claim_token)
                        .await?;
                    return Ok(());
                }
            }
            restore_automation_to_pending(storage, job, now).await
        }
        AutomationKind::FireReplyReminder => {
            if let Some(reminder_id) = job
                .payload_json
                .get("reminder_id")
                .and_then(serde_json::Value::as_str)
            {
                let still_armed = storage
                    .workflows
                    .get_reply_reminder(reminder_id)
                    .await?
                    .is_some_and(|r| r.state == ReplyReminderState::Armed);
                if !still_armed {
                    let _ = storage
                        .workflows
                        .complete_automation(&job.id, claim_token)
                        .await?;
                    return Ok(());
                }
            }
            restore_automation_to_pending(storage, job, now).await
        }
        _ => restore_automation_to_pending(storage, job, now).await,
    }
}

async fn restore_automation_to_pending(
    storage: &StorageBundle,
    mut job: ScheduledAutomation,
    now: DateTime<Utc>,
) -> Result<(), CorvusError> {
    job.state = AutomationState::Pending;
    job.attempt = job.attempt.saturating_sub(1);
    job.claim_token = None;
    job.claim_expires_at = None;
    job.updated_at = now;
    storage.workflows.enqueue_automation(&job).await?;
    Ok(())
}

/// Syncs `account_id` so a reply that arrived since the last scheduled sync can cancel a send.
///
/// Falls back to the local copy when the provider is unreachable or slow, because a send must not
/// wait on it indefinitely.
async fn fetch_new_replies(
    engine: &CorvusEngine,
    worker_id: &str,
    account_id: AccountId,
    deadline: Instant,
) {
    let cancel = CancellationToken::new();
    let supervisor = SyncSupervisor::new(
        engine.storage().clone(),
        Arc::clone(engine.drivers()),
        Arc::clone(engine.runtime()),
        format!("{worker_id}-reply-check"),
    )
    .with_cancellation(cancel.clone());

    // Runs as a task so that, past the deadline, it still stops cleanly and releases its lease.
    // Dropping it mid-sync would block the account until the lease expired.
    let _stop_on_return = cancel.clone().drop_guard();
    let sync = tokio::spawn(async move {
        loop {
            // `None` means another worker is syncing, perhaps from before the reply arrived.
            let result = supervisor.sync_mail_account(account_id).await;
            if !matches!(result, Ok(None)) || cancel.is_cancelled() {
                return result;
            }
            sleep(REPLY_CHECK_RETRY).await;
        }
    });
    match timeout_at(deadline, sync).await {
        Ok(Ok(Ok(_))) => {}
        Ok(Ok(Err(err))) => {
            warn!(%account_id, %err, "reply check could not sync; using local copy");
        }
        Ok(Err(err)) => warn!(%account_id, %err, "reply check failed; using local copy"),
        Err(_) => warn!(%account_id, "reply check timed out; using local copy"),
    }
}

async fn find_cancelling_human_reply(
    storage: &StorageBundle,
    account_id: AccountId,
    thread_id: ThreadId,
    scheduled_at: DateTime<Utc>,
) -> Result<Option<MessageId>, CorvusError> {
    let self_email = storage
        .accounts
        .get_account(account_id)
        .await?
        .map(|acc| acc.primary_email.trim().to_ascii_lowercase());

    let mut cursor = None;
    for _ in 0..10 {
        let page = storage
            .mail
            .list_messages(&MessageListFilter {
                account_ids: vec![account_id],
                thread_id: Some(thread_id),
                include_virtual: true,
                limit: 500,
                cursor: cursor.clone(),
                ..MessageListFilter::default()
            })
            .await?;

        for msg in page.items {
            if msg.received_at <= scheduled_at || !is_human_reply(&msg) {
                continue;
            }
            let is_self_sent = self_email.as_deref().is_some_and(|self_addr| {
                !msg.from.is_empty()
                    && msg
                        .from
                        .iter()
                        .all(|addr| addr.address.trim().to_ascii_lowercase() == self_addr)
            });
            if !is_self_sent {
                return Ok(Some(msg.id));
            }
        }

        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }

    Ok(None)
}

async fn cancel_claimed_automation(
    storage: &StorageBundle,
    job: &ScheduledAutomation,
    claim_token: &str,
    now: DateTime<Utc>,
) -> Result<bool, CorvusError> {
    if storage.workflows.cancel_automation(&job.id).await? {
        return Ok(true);
    }
    if let Some(mut current) = storage.workflows.get_automation(&job.id).await?
        && current.state == AutomationState::Claimed
        && current.claim_token.as_deref() == Some(claim_token)
    {
        current.state = AutomationState::Cancelled;
        current.claim_token = None;
        current.claim_expires_at = None;
        current.updated_at = now;
        storage.workflows.enqueue_automation(&current).await?;
        return Ok(true);
    }
    Ok(false)
}

fn compute_retry_backoff_secs(attempt: u32, err: &DriverError) -> i64 {
    let shift = attempt.saturating_sub(1).min(10);
    let exp_secs = RETRY_BACKOFF_BASE_SECS.saturating_mul(1i64 << shift);
    let retry_after_secs = match err {
        DriverError::RateLimited {
            retry_after_secs: Some(secs),
            ..
        } => i64::try_from(*secs).unwrap_or(RETRY_BACKOFF_MAX_SECS),
        _ => 0,
    };
    exp_secs.max(retry_after_secs).min(RETRY_BACKOFF_MAX_SECS)
}

async fn fail_permanent_and_emit(
    storage: &StorageBundle,
    job: &ScheduledAutomation,
    claim_token: &str,
    message_id: Option<&str>,
    error: &str,
    now: DateTime<Utc>,
) -> Result<(), CorvusError> {
    let _ = storage
        .workflows
        .fail_automation(&job.id, claim_token, error, None)
        .await?;
    emit_outbox_event(
        storage,
        Some(job.account_id),
        "outbox.failed",
        "automation",
        &job.id,
        serde_json::json!({
            "automation_id": job.id,
            "message_id": message_id,
            "error": error,
            "attempt": job.attempt,
            "max_attempts": job.max_attempts,
        }),
        now,
    )
    .await
}
