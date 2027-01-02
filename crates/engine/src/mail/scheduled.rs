//! Mail waiting to go out: undo-send delays, send-later times, and sends that went wrong.

use chrono::{DateTime, Utc};
use core_model::{CorvusError, DraftId, PermissionSet, ThreadId};
use storage_core::{AutomationKind, AutomationState, ScheduledAutomation};

use crate::drivers::RawMimePayload;
use crate::mail::ScopedMail;
use crate::mail::dispatch::ScheduledSendPayload;

/// States of a send that still needs to go out, or needs a decision.
const OPEN_SEND_STATES: [AutomationState; 4] = [
    AutomationState::Pending,
    AutomationState::Claimed,
    AutomationState::Failed,
    AutomationState::MaybeSent,
];

/// An outgoing message that has not been delivered yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledSend {
    pub id: String,
    pub state: AutomationState,
    pub run_at: DateTime<Utc>,
    pub subject: Option<String>,
    pub recipients: Vec<String>,
    pub draft_id: Option<DraftId>,
    pub thread_id: Option<ThreadId>,
    pub cancel_if_replied: bool,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl ScopedMail {
    /// Lists outgoing mail that is waiting, failed, or may have been sent, soonest first.
    pub async fn list_scheduled_sends(&self) -> Result<Vec<ScheduledSend>, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.outbox.list",
            "automation",
            None,
        )
        .await?;
        let jobs = self
            .engine
            .storage()
            .workflows
            .list_automations(self.account.id, &OPEN_SEND_STATES)
            .await?;
        let mut sends = Vec::with_capacity(jobs.len());
        for job in jobs.into_iter().filter(is_send) {
            sends.push(self.describe_send(job).await?);
        }
        Ok(sends)
    }

    /// Stops an outgoing message before it is sent, or dismisses one that failed. Returns `false`
    /// if it has already been sent or cancelled.
    pub async fn cancel_scheduled_send(&self, automation_id: &str) -> Result<bool, CorvusError> {
        self.require(
            PermissionSet::MAIL_SEND,
            "mail.outbox.cancel",
            "automation",
            Some(automation_id),
        )
        .await?;

        let workflows = &self.engine.storage().workflows;
        let job = workflows
            .get_automation(automation_id)
            .await?
            .filter(|job| job.account_id == self.account.id && is_send(job))
            .ok_or_else(|| CorvusError::NotFound {
                resource: "automation",
                id: automation_id.to_owned(),
            })?;
        let is_sending_now = job.state == AutomationState::Claimed
            && job.claim_expires_at.is_some_and(|at| at > Utc::now());
        if is_sending_now {
            return Err(CorvusError::Conflict {
                code: "scheduled_send.in_progress".to_owned(),
                detail: format!("'{automation_id}' is being sent right now"),
            });
        }
        let cancelled = workflows.cancel_automation(automation_id).await?;
        if cancelled {
            self.emit_event(
                "outbox.cancelled",
                "automation",
                automation_id,
                serde_json::json!({ "automation_id": automation_id }),
            )
            .await?;
        }
        Ok(cancelled)
    }

    async fn describe_send(&self, job: ScheduledAutomation) -> Result<ScheduledSend, CorvusError> {
        // A send that went wrong while being delivered directly has no queued message.
        let payload: Option<ScheduledSendPayload> = serde_json::from_value(job.payload_json).ok();
        let queued = match &payload {
            Some(payload) => {
                self.engine
                    .storage()
                    .blobs
                    .get_bytes(&payload.blob_sha256)
                    .await?
            }
            None => None,
        };
        let message: Option<RawMimePayload> =
            queued.and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let (subject, recipients) = message.map_or((None, Vec::new()), |m| {
            (Some(m.subject), m.envelope_recipients)
        });
        Ok(ScheduledSend {
            id: job.id,
            state: job.state,
            run_at: job.run_at,
            subject,
            recipients,
            draft_id: payload.as_ref().and_then(|p| p.draft_id),
            thread_id: payload.as_ref().and_then(|p| p.thread_id),
            cancel_if_replied: payload.is_some_and(|p| p.cancel_if_replied),
            last_error: job.last_error,
            created_at: job.created_at,
        })
    }
}

const fn is_send(job: &ScheduledAutomation) -> bool {
    matches!(
        job.kind,
        AutomationKind::SendMessage | AutomationKind::SendDraft
    )
}
