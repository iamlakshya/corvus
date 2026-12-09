//! "Remind me if no reply" workflows (`arm_reply_reminder`, `cancel_reply_reminder`,
//! `disarm_on_human_reply` ignoring automated/OOO replies, and `check_due_reminders`).

use chrono::{DateTime, Duration, Utc};
use core_model::{
    CorvusError, EventSeqId, Message, MessageCategory, MessageId, PermissionSet, ReplyReminder,
    ReplyReminderState,
};
use storage_core::{AutomationKind, AutomationState, NewOutboxEvent, ScheduledAutomation};
use uuid::Uuid;

use crate::workflows::ScopedWorkflows;
use crate::workspace::CorvusEngine;

/// Horizon used to locate armed reminders across a thread via `list_due_reply_reminders`.
const ARMED_REMINDER_SCAN_HORIZON_DAYS: i64 = 36_500;

/// Returns `true` iff `msg` looks like a genuine human reply rather than an automated
/// out-of-office/vacation reply, bounce DSN, read receipt, feedback report, or
/// RFC 3834 auto-submitted message.
#[must_use]
pub fn is_human_reply(msg: &Message) -> bool {
    if matches!(
        msg.signals.category,
        MessageCategory::AutoReplyVacation
            | MessageCategory::BounceDsn
            | MessageCategory::ReadReceiptMdn
            | MessageCategory::AbuseFeedbackReport
            | MessageCategory::BulkMarketing
    ) {
        return false;
    }

    if !msg.signals.auto_reply_safety.allowed {
        return false;
    }

    true
}

impl ScopedWorkflows {
    /// Arms a follow-up reminder on a sent message so the user is notified at `remind_at`
    /// if no human reply arrives in the thread beforehand.
    pub async fn arm_reply_reminder(
        &self,
        message_id: MessageId,
        remind_at: DateTime<Utc>,
    ) -> Result<ReplyReminder, CorvusError> {
        self.require(
            PermissionSet::WORKFLOWS_WRITE,
            "workflows.reply_reminder.arm",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let now = Utc::now();
        if remind_at <= now {
            return Err(CorvusError::Validation {
                code: "reply_reminder.invalid_time".to_owned(),
                detail: "remind_at must be in the future".to_owned(),
            });
        }

        let msg = self
            .engine
            .storage()
            .mail
            .get_message(message_id)
            .await?
            .filter(|m| m.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "message",
                id: message_id.to_string(),
            })?;

        let reminder_id = format!("rem_{}", Uuid::now_v7());
        let reminder = ReplyReminder {
            id: reminder_id.clone(),
            account_id: self.account.id,
            message_id,
            thread_id: msg.thread_id,
            remind_at,
            state: ReplyReminderState::Armed,
            created_at: now,
            updated_at: now,
        };
        self.engine
            .storage()
            .workflows
            .upsert_reply_reminder(&reminder)
            .await?;

        let automation = ScheduledAutomation {
            id: format!("aut_rem_{}", Uuid::now_v7()),
            account_id: self.account.id,
            kind: AutomationKind::FireReplyReminder,
            state: AutomationState::Pending,
            run_at: remind_at,
            payload_json: serde_json::json!({
                "reminder_id": reminder_id,
                "message_id": message_id,
                "thread_id": msg.thread_id,
            }),
            attempt: 0,
            max_attempts: 3,
            claim_token: None,
            claim_expires_at: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        self.engine
            .storage()
            .workflows
            .enqueue_automation(&automation)
            .await?;

        self.emit_event(
            "reply_reminder.armed",
            "reply_reminder",
            &reminder.id,
            serde_json::json!({
                "reminder_id": reminder.id,
                "message_id": message_id,
                "thread_id": msg.thread_id,
                "remind_at": remind_at,
            }),
        )
        .await?;

        Ok(reminder)
    }

    /// Cancels an armed reply reminder.
    pub async fn cancel_reply_reminder(&self, reminder_id: &str) -> Result<bool, CorvusError> {
        self.require(
            PermissionSet::WORKFLOWS_WRITE,
            "workflows.reply_reminder.cancel",
            "reply_reminder",
            Some(reminder_id),
        )
        .await?;

        let Some(reminder) = self
            .engine
            .storage()
            .workflows
            .get_reply_reminder(reminder_id)
            .await?
        else {
            return Err(CorvusError::NotFound {
                resource: "reply_reminder",
                id: reminder_id.to_owned(),
            });
        };
        if reminder.account_id != self.account.id {
            return Err(CorvusError::NotFound {
                resource: "reply_reminder",
                id: reminder_id.to_owned(),
            });
        }

        let updated = self
            .engine
            .storage()
            .workflows
            .update_reply_reminder_state(reminder_id, ReplyReminderState::Cancelled, Utc::now())
            .await?;
        Ok(updated)
    }
}

/// Disarms any `Armed` reply reminders on `(incoming.account_id, incoming.thread_id)`
/// when a **human** reply arrives. Automated / out-of-office / bounce messages are
/// ignored so the reminder stays armed until a real person responds.
pub async fn disarm_on_human_reply(
    engine: &CorvusEngine,
    incoming: &Message,
) -> Result<Vec<ReplyReminder>, CorvusError> {
    if !is_human_reply(incoming) {
        return Ok(Vec::new());
    }

    let now = Utc::now();
    let horizon = now + Duration::days(ARMED_REMINDER_SCAN_HORIZON_DAYS);
    let armed = engine
        .storage()
        .workflows
        .list_due_reply_reminders(horizon, 500)
        .await?;

    let mut disarmed = Vec::new();
    for mut reminder in armed {
        if reminder.state != ReplyReminderState::Armed
            || reminder.account_id != incoming.account_id
            || reminder.thread_id != incoming.thread_id
            || reminder.message_id == incoming.id
        {
            continue;
        }

        let _ = engine
            .storage()
            .workflows
            .update_reply_reminder_state(&reminder.id, ReplyReminderState::Replied, now)
            .await?;
        reminder.state = ReplyReminderState::Replied;
        reminder.updated_at = now;

        let _ = engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "reply_reminder.disarmed".to_owned(),
                schema_version: "1".to_owned(),
                account_id: Some(reminder.account_id),
                resource_kind: "reply_reminder".to_owned(),
                resource_id: reminder.id.clone(),
                payload_json: serde_json::json!({
                    "reminder_id": reminder.id,
                    "thread_id": reminder.thread_id,
                    "reply_message_id": incoming.id,
                }),
                occurred_at: now,
            })
            .await?;
        disarmed.push(reminder);
    }

    Ok(disarmed)
}

/// Fires all `Armed` reply reminders whose `remind_at <= as_of`, emitting
/// `"reply_reminder.triggered"` events.
pub async fn check_due_reminders(
    engine: &CorvusEngine,
    as_of: DateTime<Utc>,
    limit: u32,
) -> Result<Vec<ReplyReminder>, CorvusError> {
    let due = engine
        .storage()
        .workflows
        .list_due_reply_reminders(as_of, limit)
        .await?;

    let mut triggered = Vec::with_capacity(due.len());
    for mut reminder in due {
        if reminder.state != ReplyReminderState::Armed {
            continue;
        }

        let _ = engine
            .storage()
            .workflows
            .update_reply_reminder_state(&reminder.id, ReplyReminderState::Triggered, as_of)
            .await?;
        reminder.state = ReplyReminderState::Triggered;
        reminder.updated_at = as_of;

        let _ = engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "reply_reminder.triggered".to_owned(),
                schema_version: "1".to_owned(),
                account_id: Some(reminder.account_id),
                resource_kind: "reply_reminder".to_owned(),
                resource_id: reminder.id.clone(),
                payload_json: serde_json::json!({
                    "reminder_id": reminder.id,
                    "message_id": reminder.message_id,
                    "thread_id": reminder.thread_id,
                }),
                occurred_at: as_of,
            })
            .await?;
        triggered.push(reminder);
    }

    Ok(triggered)
}
