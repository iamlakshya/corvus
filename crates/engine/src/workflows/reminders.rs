//! "Remind me if no reply" workflows (`arm_reply_reminder`, `cancel_reply_reminder`,
//! `disarm_on_human_reply` ignoring automated/OOO replies, and `check_due_reminders`).

use chrono::{DateTime, Duration, Utc};
use core_model::{
    CorvusError, Message, MessageCategory, MessageId, PermissionSet, ReplyReminder,
    ReplyReminderState,
};
use storage_core::{AutomationKind, AutomationState, ScheduledAutomation, StorageBundle};
use uuid::Uuid;

use crate::audit::emit_outbox_event;
use crate::workflows::ScopedWorkflows;
use crate::workspace::CorvusEngine;

/// Horizon used to locate armed reminders across a thread via `list_due_reply_reminders`.
const ARMED_REMINDER_SCAN_HORIZON_DAYS: i64 = 36_500;

/// Returns `true` if a person seems to have written `msg`, also through a mailing list. Automatic
/// answers, bounces, receipts, reports, newsletters, and notifications do not count.
#[must_use]
pub fn is_human_reply(msg: &Message) -> bool {
    let safety = &msg.signals.auto_reply_safety;
    match msg.signals.category {
        MessageCategory::PersonalOrDirect => safety.allowed,
        MessageCategory::MailingList => !safety.block_reasons.iter().any(|reason| {
            matches!(
                reason.as_str(),
                "auto_submitted" | "automated_sender" | "null_return_path"
            )
        }),
        _ => false,
    }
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

        let msg = self.load_visible_message(message_id).await?;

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

    /// Lists the reminders still waiting for an answer, those due soonest first.
    pub async fn list_reply_reminders(&self) -> Result<Vec<ReplyReminder>, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "workflows.reply_reminder.list",
            "reply_reminder",
            None,
        )
        .await?;
        let mut visible = Vec::new();
        for reminder in armed_reminders(self.engine.storage()).await? {
            if reminder.account_id != self.account.id {
                continue;
            }
            match self.load_visible_message(reminder.message_id).await {
                Ok(_) => visible.push(reminder),
                Err(CorvusError::NotFound { .. }) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(visible)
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

        let reminder = self
            .engine
            .storage()
            .workflows
            .get_reply_reminder(reminder_id)
            .await?
            .filter(|r| r.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "reply_reminder",
                id: reminder_id.to_owned(),
            })?;

        if let Some(msg) = self
            .engine
            .storage()
            .mail
            .get_message(reminder.message_id)
            .await?
        {
            let virtual_ids = self.virtual_container_ids().await?;
            if msg.account_id != self.account.id
                || !self
                    .principal
                    .scope
                    .is_message_visible(&msg.container_ids, &virtual_ids)
            {
                return Err(CorvusError::NotFound {
                    resource: "reply_reminder",
                    id: reminder_id.to_owned(),
                });
            }
        }

        if reminder.state != ReplyReminderState::Armed {
            return Ok(false);
        }

        Ok(self
            .engine
            .storage()
            .workflows
            .update_reply_reminder_state(reminder_id, ReplyReminderState::Cancelled, Utc::now())
            .await?)
    }
}

async fn armed_reminders(storage: &StorageBundle) -> Result<Vec<ReplyReminder>, CorvusError> {
    let horizon = Utc::now() + Duration::days(ARMED_REMINDER_SCAN_HORIZON_DAYS);
    Ok(storage
        .workflows
        .list_due_reply_reminders(horizon, u32::MAX)
        .await?)
}

/// Disarms any `Armed` reply reminders on `(incoming.account_id, incoming.thread_id)`
/// when a **human** reply from another party arrives. Automated / out-of-office /
/// bounce messages and self-sent follow-ups are ignored so the reminder stays armed
/// until a real recipient responds.
pub async fn disarm_on_human_reply(
    engine: &CorvusEngine,
    incoming: &Message,
) -> Result<Vec<ReplyReminder>, CorvusError> {
    if !is_human_reply(incoming) {
        return Ok(Vec::new());
    }

    if let Some(account) = engine
        .storage()
        .accounts
        .get_account(incoming.account_id)
        .await?
        && incoming.is_from(&account.primary_email)
    {
        return Ok(Vec::new());
    }

    let now = Utc::now();
    let mut disarmed = Vec::new();
    for mut reminder in armed_reminders(engine.storage()).await? {
        if reminder.state != ReplyReminderState::Armed
            || reminder.account_id != incoming.account_id
            || reminder.thread_id != incoming.thread_id
            || reminder.message_id == incoming.id
            // Mail older than the reminder, as an import brings in, is not the awaited answer.
            || incoming.received_at < reminder.created_at
        {
            continue;
        }

        let updated = engine
            .storage()
            .workflows
            .update_reply_reminder_state(&reminder.id, ReplyReminderState::Replied, now)
            .await?;
        if !updated {
            continue;
        }
        reminder.state = ReplyReminderState::Replied;
        reminder.updated_at = now;

        emit_outbox_event(
            engine.storage(),
            Some(reminder.account_id),
            "reply_reminder.disarmed",
            "reply_reminder",
            &reminder.id,
            serde_json::json!({
                "reminder_id": reminder.id,
                "thread_id": reminder.thread_id,
                "reply_message_id": incoming.id,
            }),
            now,
        )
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

        let updated = engine
            .storage()
            .workflows
            .update_reply_reminder_state(&reminder.id, ReplyReminderState::Triggered, as_of)
            .await?;
        if !updated {
            continue;
        }
        reminder.state = ReplyReminderState::Triggered;
        reminder.updated_at = as_of;

        emit_outbox_event(
            engine.storage(),
            Some(reminder.account_id),
            "reply_reminder.triggered",
            "reply_reminder",
            &reminder.id,
            serde_json::json!({
                "reminder_id": reminder.id,
                "message_id": reminder.message_id,
                "thread_id": reminder.thread_id,
            }),
            as_of,
        )
        .await?;
        triggered.push(reminder);
    }

    Ok(triggered)
}
