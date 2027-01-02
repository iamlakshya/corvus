//! Thread snooze lifecycle: `snooze_thread`, `unsnooze_thread`, scheduled
//! `wake_due_snoozes`, and `auto_unsnooze_on_incoming_reply`.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use core_model::{
    ContainerId, CorvusError, Keyword, Message, PermissionSet, SnoozeRecord, SnoozeState,
    StandardContainerRole, ThreadId,
};
use storage_core::{AutomationKind, AutomationState, MessageListFilter, ScheduledAutomation};
use uuid::Uuid;

use crate::audit::emit_outbox_event;
use crate::threading::refresh_thread;
use crate::workflows::ScopedWorkflows;
use crate::workspace::CorvusEngine;

/// Horizon used to scan active future snoozes via `list_due_snoozes`.
const ACTIVE_SNOOZE_SCAN_HORIZON_DAYS: i64 = 36_500;

impl ScopedWorkflows {
    /// Snoozes a thread until `snooze_until`, recording its original non-virtual containers
    /// (typically `Inbox`), temporarily hiding it from `Inbox`, and scheduling wake-up.
    pub async fn snooze_thread(
        &self,
        thread_id: ThreadId,
        snooze_until: DateTime<Utc>,
        unsnooze_on_reply: bool,
    ) -> Result<SnoozeRecord, CorvusError> {
        self.require(
            PermissionSet::WORKFLOWS_WRITE,
            "workflows.snooze.create",
            "thread",
            Some(&thread_id.to_string()),
        )
        .await?;

        let now = Utc::now();
        if snooze_until <= now {
            return Err(CorvusError::Validation {
                code: "snooze.invalid_time".to_owned(),
                detail: "snooze_until must be in the future".to_owned(),
            });
        }

        let containers = self
            .engine
            .storage()
            .mail
            .list_containers(self.account.id)
            .await?;
        let virtual_ids: BTreeSet<ContainerId> = containers
            .iter()
            .filter(|c| c.is_virtual())
            .map(|c| c.id)
            .collect();
        let inbox_ids: BTreeSet<ContainerId> = containers
            .iter()
            .filter(|c| c.effective_role() == Some(StandardContainerRole::Inbox))
            .map(|c| c.id)
            .collect();
        let archive_id = containers
            .iter()
            .find(|c| {
                c.effective_role() == Some(StandardContainerRole::Archive)
                    && self.principal.scope.is_container_visible(c.id)
            })
            .map(|c| c.id);

        let msgs_page = self
            .engine
            .storage()
            .mail
            .list_messages(&MessageListFilter {
                account_ids: vec![self.account.id],
                thread_id: Some(thread_id),
                include_virtual: true,
                limit: 500,
                ..MessageListFilter::default()
            })
            .await?;

        let visible_msgs: Vec<Message> = msgs_page
            .items
            .into_iter()
            .filter(|m| {
                self.principal
                    .scope
                    .is_message_visible(&m.container_ids, &virtual_ids)
            })
            .collect();

        if visible_msgs.is_empty() {
            return Err(CorvusError::NotFound {
                resource: "thread",
                id: thread_id.to_string(),
            });
        }

        let mut original_containers = BTreeSet::new();
        for mut msg in visible_msgs {
            for &cid in &msg.container_ids {
                if !virtual_ids.contains(&cid) {
                    original_containers.insert(cid);
                }
            }
            msg.container_ids.retain(|cid| !inbox_ids.contains(cid));
            if let Some(arch) = archive_id
                && !msg.container_ids.contains(&arch)
            {
                msg.container_ids.push(arch);
            }
            msg.version = msg.version.saturating_add(1);
            self.engine.storage().mail.upsert_message(&msg).await?;
        }
        let mail_store = self.engine.storage().mail.as_ref();
        refresh_thread(mail_store, self.account.id, thread_id).await?;

        let snooze_id = format!("snz_{}", Uuid::now_v7());
        let record = SnoozeRecord {
            id: snooze_id.clone(),
            account_id: self.account.id,
            thread_id,
            original_container_ids: original_containers.into_iter().collect(),
            snooze_until,
            unsnooze_on_reply,
            state: SnoozeState::Active,
            created_at: now,
            updated_at: now,
        };
        self.engine
            .storage()
            .workflows
            .upsert_snooze(&record)
            .await?;

        let automation = ScheduledAutomation {
            id: format!("aut_snz_{}", Uuid::now_v7()),
            account_id: self.account.id,
            kind: AutomationKind::UnsnoozeThread,
            state: AutomationState::Pending,
            run_at: snooze_until,
            payload_json: serde_json::json!({
                "snooze_id": snooze_id,
                "thread_id": thread_id,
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
            "thread.snoozed",
            "thread",
            &thread_id.to_string(),
            serde_json::json!({
                "snooze_id": record.id,
                "thread_id": thread_id,
                "snooze_until": snooze_until,
            }),
        )
        .await?;

        Ok(record)
    }

    /// Lists the threads that are snoozed now, those returning soonest first.
    pub async fn list_snoozes(&self) -> Result<Vec<SnoozeRecord>, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "workflows.snooze.list",
            "snooze",
            None,
        )
        .await?;
        let virtual_ids = self.virtual_container_ids().await?;
        let mut snoozes = active_snoozes(self.engine.storage()).await?;
        snoozes.retain(|snooze| {
            snooze.account_id == self.account.id
                && (snooze.original_container_ids.is_empty()
                    || self
                        .principal
                        .scope
                        .is_message_visible(&snooze.original_container_ids, &virtual_ids))
        });
        Ok(snoozes)
    }

    /// Manually unsnoozes an active snooze, restoring the thread's original containers.
    pub async fn unsnooze_thread(&self, snooze_id: &str) -> Result<SnoozeRecord, CorvusError> {
        self.require(
            PermissionSet::WORKFLOWS_WRITE,
            "workflows.snooze.unsnooze",
            "snooze",
            Some(snooze_id),
        )
        .await?;

        let mut record = self
            .engine
            .storage()
            .workflows
            .get_snooze(snooze_id)
            .await?
            .filter(|s| s.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "snooze",
                id: snooze_id.to_owned(),
            })?;

        let virtual_ids = self.virtual_container_ids().await?;
        if !record.original_container_ids.is_empty()
            && !self
                .principal
                .scope
                .is_message_visible(&record.original_container_ids, &virtual_ids)
        {
            return Err(CorvusError::NotFound {
                resource: "snooze",
                id: snooze_id.to_owned(),
            });
        }

        if record.state != SnoozeState::Active {
            return Ok(record);
        }

        restore_snoozed_thread(self.engine.storage(), &record, false).await?;
        let now = Utc::now();
        let updated = self
            .engine
            .storage()
            .workflows
            .update_snooze_state(&record.id, SnoozeState::UnsnoozedManual, now)
            .await?;
        if updated {
            record.state = SnoozeState::UnsnoozedManual;
            record.updated_at = now;
            self.emit_event(
                "thread.unsnoozed",
                "thread",
                &record.thread_id.to_string(),
                serde_json::json!({
                    "snooze_id": record.id,
                    "reason": "manual",
                }),
            )
            .await?;
        }

        Ok(record)
    }
}

/// Wakes all active snoozes whose `snooze_until <= as_of`, restoring their original
/// containers and marking the latest message unread so the thread resurfaces cleanly.
pub async fn wake_due_snoozes(
    engine: &CorvusEngine,
    as_of: DateTime<Utc>,
    limit: u32,
) -> Result<Vec<SnoozeRecord>, CorvusError> {
    let due = engine
        .storage()
        .workflows
        .list_due_snoozes(as_of, limit)
        .await?;

    let mut woken = Vec::with_capacity(due.len());
    for mut record in due {
        if record.state != SnoozeState::Active {
            continue;
        }
        let updated = engine
            .storage()
            .workflows
            .update_snooze_state(&record.id, SnoozeState::UnsnoozedDue, as_of)
            .await?;
        if !updated {
            continue;
        }
        restore_snoozed_thread(engine.storage(), &record, true).await?;
        record.state = SnoozeState::UnsnoozedDue;
        record.updated_at = as_of;

        emit_outbox_event(
            engine.storage(),
            Some(record.account_id),
            "thread.unsnoozed",
            "thread",
            &record.thread_id.to_string(),
            serde_json::json!({
                "snooze_id": record.id,
                "reason": "due",
            }),
            as_of,
        )
        .await?;
        woken.push(record);
    }

    Ok(woken)
}

/// Automatically unsnoozes any active snooze on `(incoming.account_id, incoming.thread_id)`
/// whose `unsnooze_on_reply == true` when a new reply arrives in that thread.
pub async fn auto_unsnooze_on_incoming_reply(
    engine: &CorvusEngine,
    incoming_message: &Message,
) -> Result<Vec<SnoozeRecord>, CorvusError> {
    let now = Utc::now();
    let mut woken = Vec::new();
    for mut record in active_snoozes(engine.storage()).await? {
        if record.state != SnoozeState::Active
            || !record.unsnooze_on_reply
            || record.account_id != incoming_message.account_id
            || record.thread_id != incoming_message.thread_id
            // Mail older than the snooze, as an import brings in, is not an answer to it.
            || incoming_message.received_at < record.created_at
        {
            continue;
        }

        let updated = engine
            .storage()
            .workflows
            .update_snooze_state(&record.id, SnoozeState::UnsnoozedReply, now)
            .await?;
        if !updated {
            continue;
        }
        restore_snoozed_thread(engine.storage(), &record, false).await?;
        record.state = SnoozeState::UnsnoozedReply;
        record.updated_at = now;

        emit_outbox_event(
            engine.storage(),
            Some(record.account_id),
            "thread.unsnoozed",
            "thread",
            &record.thread_id.to_string(),
            serde_json::json!({
                "snooze_id": record.id,
                "reason": "incoming_reply",
                "incoming_message_id": incoming_message.id,
            }),
            now,
        )
        .await?;
        woken.push(record);
    }

    Ok(woken)
}

async fn restore_snoozed_thread(
    storage: &storage_core::StorageBundle,
    record: &SnoozeRecord,
    mark_latest_unread: bool,
) -> Result<(), CorvusError> {
    let containers = storage.mail.list_containers(record.account_id).await?;
    let archive_ids: BTreeSet<ContainerId> = containers
        .iter()
        .filter(|c| {
            c.effective_role() == Some(StandardContainerRole::Archive)
                && !record.original_container_ids.contains(&c.id)
        })
        .map(|c| c.id)
        .collect();

    let page = storage
        .mail
        .list_messages(&MessageListFilter {
            account_ids: vec![record.account_id],
            thread_id: Some(record.thread_id),
            include_virtual: true,
            limit: 500,
            ..MessageListFilter::default()
        })
        .await?;

    let mut msgs = page.items;
    msgs.sort_by(|a, b| {
        a.sent_at
            .unwrap_or(a.received_at)
            .cmp(&b.sent_at.unwrap_or(b.received_at))
            .then_with(|| a.id.cmp(&b.id))
    });

    let last_idx = msgs.len().saturating_sub(1);
    for (idx, mut msg) in msgs.into_iter().enumerate() {
        if !archive_ids.is_empty() && !record.original_container_ids.is_empty() {
            msg.container_ids.retain(|cid| !archive_ids.contains(cid));
        }
        for &cid in &record.original_container_ids {
            if !msg.container_ids.contains(&cid) {
                msg.container_ids.push(cid);
            }
        }
        if mark_latest_unread && idx == last_idx {
            msg.keywords.retain(|k| *k != Keyword::Seen);
        }
        msg.version = msg.version.saturating_add(1);
        storage.mail.upsert_message(&msg).await?;
    }
    refresh_thread(storage.mail.as_ref(), record.account_id, record.thread_id).await
}

async fn active_snoozes(
    storage: &storage_core::StorageBundle,
) -> Result<Vec<SnoozeRecord>, CorvusError> {
    let horizon = Utc::now() + Duration::days(ACTIVE_SNOOZE_SCAN_HORIZON_DAYS);
    Ok(storage
        .workflows
        .list_due_snoozes(horizon, u32::MAX)
        .await?)
}
