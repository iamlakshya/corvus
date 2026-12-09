//! Outbound transmission, Undo-Send / Send-Later scheduling, JMAP `HOLDFOR`
//! handling, `Sent` container filing, and pre-dot `MaybeSent` crash recovery.

use bytes::Bytes;
use chrono::{Duration, Utc};
use core_model::{
    AccountId, AuditId, CorvusError, DraftId, Keyword, PermissionSet, StandardContainerRole,
};
use serde::{Deserialize, Serialize};
use storage_core::{
    AutomationKind, AutomationState, LocatorKind, ScheduledAutomation, StorageBundle,
};
use uuid::Uuid;

use crate::drivers::{DriverCtx, DriverError, MailDriver, RawMimePayload, SentCopyPolicy};
use crate::guardrails::{GuardrailGate, VerifiedOutbound, sha256_hex};
use crate::mail::ScopedMail;
use crate::mail::compose::SendMailOutcome;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ScheduledSendPayload {
    pub blob_sha256: String,
    pub audit_id: AuditId,
    pub stamp_auto_submitted: bool,
    pub draft_id: Option<DraftId>,
    pub idempotency_key: Option<String>,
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
        let Some(job) = wf.get_automation(automation_id).await? else {
            return Err(CorvusError::NotFound {
                resource: "automation",
                id: automation_id.to_owned(),
            });
        };
        if job.account_id != self.account.id {
            return Err(CorvusError::NotFound {
                resource: "automation",
                id: automation_id.to_owned(),
            });
        }
        Ok(wf.cancel_automation(automation_id).await?)
    }

    /// Executes a due claimed scheduled send job (Undo-Send / Send-Later) through the driver,
    /// refusing cancelled/completed/unclaimed jobs and handling pre-dot `AmbiguousSend` ->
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
                    let _ = self.engine.storage().mail.delete_draft(did).await;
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
