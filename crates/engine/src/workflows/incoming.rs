//! What happens when new mail arrives: blocked senders are turned away, snoozed threads come back
//! when someone answers, and reminders waiting for an answer stop.

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use core_model::{ContainerId, CorvusError, Keyword, Message, StandardContainerRole};
use storage_core::LocatorKind;

use crate::audit::emit_outbox_event;
use crate::drivers::{DriverCtx, MessageMutation};
use crate::mail::undo::resolve_remote_container_ids;
use crate::threading::save_message;
use crate::workflows::{auto_unsnooze_on_incoming_reply, disarm_on_human_reply};
use crate::workspace::CorvusEngine;

/// Mail older than this when it was synced came from an import, so blocking its sender now
/// leaves it where it is.
const FRESH_MAIL_DAYS: i64 = 7;

/// Result of [`handle_incoming_message`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IncomingMailReport {
    /// The sender is blocked, so the message went to the trash.
    pub turned_away: bool,
    pub threads_unsnoozed: usize,
    pub reminders_stopped: usize,
}

/// Applies blocked senders, snoozes, and reply reminders to a message that was just synced.
/// Messages the account owner sent change nothing.
pub async fn handle_incoming_message(
    engine: &CorvusEngine,
    message: &Message,
    synced_at: DateTime<Utc>,
) -> Result<IncomingMailReport, CorvusError> {
    if sent_by_account_owner(engine, message).await? {
        return Ok(IncomingMailReport::default());
    }
    let is_fresh = synced_at - message.received_at < Duration::days(FRESH_MAIL_DAYS);
    if is_fresh && is_sender_blocked(engine, message).await? {
        turn_away(engine, message.clone()).await?;
        return Ok(IncomingMailReport {
            turned_away: true,
            ..IncomingMailReport::default()
        });
    }
    Ok(IncomingMailReport {
        turned_away: false,
        threads_unsnoozed: auto_unsnooze_on_incoming_reply(engine, message)
            .await?
            .len(),
        reminders_stopped: disarm_on_human_reply(engine, message).await?.len(),
    })
}

async fn sent_by_account_owner(
    engine: &CorvusEngine,
    message: &Message,
) -> Result<bool, CorvusError> {
    let account = engine
        .storage()
        .accounts
        .get_account(message.account_id)
        .await?;
    Ok(account.is_some_and(|account| message.is_from(&account.primary_email)))
}

pub(crate) async fn is_sender_blocked(
    engine: &CorvusEngine,
    message: &Message,
) -> Result<bool, CorvusError> {
    let blocked = engine
        .storage()
        .mail
        .list_blocked_senders(message.account_id)
        .await?;
    Ok(message.from.iter().any(|sender| {
        let address = sender.address.trim();
        blocked.iter().any(|b| b.eq_ignore_ascii_case(address))
    }))
}

/// Moves a message to the trash, or to spam if the account has no trash, and marks it read.
pub(crate) async fn turn_away(
    engine: &CorvusEngine,
    mut message: Message,
) -> Result<(), CorvusError> {
    let storage = engine.storage();
    let account_id = message.account_id;
    let message_id = message.id;
    let containers = storage.mail.list_containers(account_id).await?;
    let with_role = |role| {
        containers
            .iter()
            .find(|c| c.effective_role() == Some(role))
            .map(|c| c.id)
    };
    let sink_id =
        with_role(StandardContainerRole::Trash).or_else(|| with_role(StandardContainerRole::Junk));
    let virtual_ids: BTreeSet<ContainerId> = containers
        .iter()
        .filter(|c| c.is_virtual())
        .map(|c| c.id)
        .collect();

    let removed: Vec<ContainerId> = message
        .container_ids
        .iter()
        .copied()
        .filter(|cid| !virtual_ids.contains(cid) && Some(*cid) != sink_id)
        .collect();
    let added: Vec<ContainerId> = sink_id
        .into_iter()
        .filter(|cid| !message.container_ids.contains(cid))
        .collect();
    let is_unread = !message.keywords.contains(&Keyword::Seen);

    if let Some(driver) = engine.drivers().mail_driver(account_id)
        && let Some(locator) = storage
            .mail
            .get_locator_by_entity(account_id, LocatorKind::Message, &message_id.to_string())
            .await?
    {
        let mutation = MessageMutation {
            add_remote_containers: resolve_remote_container_ids(storage, account_id, &added)
                .await?,
            remove_remote_containers: resolve_remote_container_ids(storage, account_id, &removed)
                .await?,
            add_keywords: is_unread.then_some(Keyword::Seen).into_iter().collect(),
            remove_keywords: Vec::new(),
        };
        let ctx = DriverCtx::new(account_id, Arc::clone(engine.runtime()));
        driver
            .mutate_message(&ctx, &locator.remote_id, &mutation)
            .await?;
    }

    message
        .container_ids
        .retain(|cid| virtual_ids.contains(cid));
    message.container_ids.extend(sink_id);
    if is_unread {
        message.keywords.push(Keyword::Seen);
    }
    message.version = message.version.saturating_add(1);
    save_message(storage.mail.as_ref(), &message).await?;

    emit_outbox_event(
        storage,
        Some(account_id),
        "message.turned_away_blocked_sender",
        "message",
        &message_id.to_string(),
        serde_json::json!({ "message_id": message_id }),
        Utc::now(),
    )
    .await
}
