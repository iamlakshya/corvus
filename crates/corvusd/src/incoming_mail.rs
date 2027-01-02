//! Follows the event log for newly synced mail, applies what should happen when it arrives, and
//! learns who the account writes to and hears from.
//!
//! Each account keeps its position in the log, so a restart continues where it stopped. The first
//! run starts at the oldest event, which also learns contacts from mail imported earlier.

use std::collections::HashSet;

use chrono::Utc;
use contacts_engine::ingest_mail_interactions;
use core_model::{
    AccountId, ConnectedAccount, ContainerId, CorvusError, Message, MessageId, ResourceDomain,
    StandardContainerRole,
};
use engine::{CorvusEngine, handle_incoming_message};
use storage_core::{OutboxEvent, SyncCheckpoint};
use tracing::warn;

/// Key of an account's position among its sync checkpoints.
const POSITION_SCOPE: &str = "incoming_mail";

/// Most events read per account in one run.
const BATCH_SIZE: u32 = 256;

const NEW_MAIL_EVENT: &str = "message.received";

/// Handles the next batch of newly synced mail of every account, and returns how many messages
/// that was. A message that fails is skipped, so that it cannot hold up the ones after it.
pub(crate) async fn process_incoming_mail(engine: &CorvusEngine) -> Result<usize, CorvusError> {
    let mut handled = 0;
    for account in engine.storage().accounts.list_accounts(None).await? {
        handled += process_account(engine, &account).await?;
    }
    Ok(handled)
}

async fn process_account(
    engine: &CorvusEngine,
    account: &ConnectedAccount,
) -> Result<usize, CorvusError> {
    let storage = engine.storage();
    let position = load_position(engine, account.id).await?;
    let events = storage
        .outbox
        .list_events_after(position, BATCH_SIZE)
        .await?;
    let Some(last) = events.last() else {
        return Ok(0);
    };
    let last_seq = last.seq;

    let ignored_folders = spam_and_drafts(engine, account.id).await?;
    let mut handled = 0;
    let new_mail = events
        .iter()
        .filter(|e| e.event_type == NEW_MAIL_EVENT && e.account_id == Some(account.id));
    for event in new_mail {
        match process_event(engine, account, &ignored_folders, event).await {
            Ok(()) => handled += 1,
            Err(err) => {
                warn!(account_id = %account.id, seq = event.seq, %err, "could not handle new mail");
            }
        }
    }

    storage
        .workflows
        .upsert_sync_checkpoint(&SyncCheckpoint {
            account_id: account.id,
            domain: ResourceDomain::Mail,
            scope_key: POSITION_SCOPE.to_owned(),
            cursor: last_seq.to_string(),
            updated_at: Utc::now(),
        })
        .await?;
    Ok(handled)
}

async fn process_event(
    engine: &CorvusEngine,
    account: &ConnectedAccount,
    ignored_folders: &HashSet<ContainerId>,
    event: &OutboxEvent,
) -> Result<(), CorvusError> {
    let message_id: MessageId = event.resource_id.parse()?;
    // The message may have been deleted since.
    let Some(message) = engine.storage().mail.get_message(message_id).await? else {
        return Ok(());
    };
    let is_ignored = message
        .container_ids
        .iter()
        .any(|folder| ignored_folders.contains(folder));
    if is_ignored {
        return Ok(());
    }
    let report = handle_incoming_message(engine, &message, event.occurred_at).await?;
    if !report.turned_away {
        learn_contacts(engine, account, &message).await?;
    }
    Ok(())
}

async fn learn_contacts(
    engine: &CorvusEngine,
    account: &ConnectedAccount,
    message: &Message,
) -> Result<(), CorvusError> {
    let is_outbound = message.is_from(&account.primary_email);
    let mut people = if is_outbound {
        [message.to.as_slice(), &message.cc, &message.bcc].concat()
    } else {
        message.from.clone()
    };
    people.retain(|person| !person.address.eq_ignore_ascii_case(&account.primary_email));
    ingest_mail_interactions(
        engine.storage().contacts.as_ref(),
        account.id,
        &people,
        is_outbound,
        message
            .sent_at
            .unwrap_or(message.received_at)
            .min(Utc::now()),
    )
    .await?;
    Ok(())
}

async fn load_position(engine: &CorvusEngine, account_id: AccountId) -> Result<u64, CorvusError> {
    let checkpoint = engine
        .storage()
        .workflows
        .get_sync_checkpoint(account_id, ResourceDomain::Mail, POSITION_SCOPE)
        .await?;
    Ok(checkpoint.and_then(|c| c.cursor.parse().ok()).unwrap_or(0))
}

async fn spam_and_drafts(
    engine: &CorvusEngine,
    account_id: AccountId,
) -> Result<HashSet<ContainerId>, CorvusError> {
    let containers = engine.storage().mail.list_containers(account_id).await?;
    Ok(containers
        .iter()
        .filter(|c| {
            matches!(
                c.effective_role(),
                Some(StandardContainerRole::Junk | StandardContainerRole::Drafts)
            )
        })
        .map(|c| c.id)
        .collect())
}
