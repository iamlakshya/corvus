//! Typed inverse payloads and 7-day reversible undo executor for mail & workflow mutations.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use core_model::{AccountId, ContainerId, CorvusError, Keyword, MessageId};
use runtime_net::EndpointRuntime;
use serde::{Deserialize, Serialize};
use storage_core::{AuditUndoOp, LocatorKind, StorageBundle};

use crate::drivers::{DriverCtx, DriverRegistry, MessageMutation};
use crate::threading::{refresh_thread, save_message};

/// Reversible undo retention window (7 days).
pub const UNDO_TTL_DAYS: i64 = 7;

/// Typed inverse payload stored inside [`AuditUndoOp::inverse_payload_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum UndoPayload {
    RestoreMessageState {
        account_id: AccountId,
        message_id: MessageId,
        previous_container_ids: Vec<ContainerId>,
        previous_keywords: Vec<Keyword>,
    },
    RevertMarkAllRead {
        account_id: AccountId,
        message_ids: Vec<MessageId>,
    },
    UnblockSender {
        account_id: AccountId,
        address: String,
    },
}

impl UndoPayload {
    pub(crate) fn parse(undo_op: &AuditUndoOp) -> Result<Self, CorvusError> {
        serde_json::from_value(undo_op.inverse_payload_json.clone()).map_err(|err| {
            CorvusError::Internal {
                detail: format!("invalid undo payload: {err}"),
            }
        })
    }

    #[must_use]
    pub(crate) const fn account_id(&self) -> AccountId {
        match *self {
            Self::RestoreMessageState { account_id, .. }
            | Self::RevertMarkAllRead { account_id, .. }
            | Self::UnblockSender { account_id, .. } => account_id,
        }
    }
}

/// Resolves canonical [`ContainerId`]s into upstream remote container IDs for driver mutations.
pub(crate) async fn resolve_remote_container_ids(
    storage: &StorageBundle,
    account_id: AccountId,
    ids: &[ContainerId],
) -> Result<Vec<String>, CorvusError> {
    let mut out = Vec::with_capacity(ids.len());
    for &cid in ids {
        if let Some(loc) = storage
            .mail
            .get_locator_by_entity(account_id, LocatorKind::Container, &cid.to_string())
            .await?
        {
            out.push(loc.remote_id);
        }
    }
    Ok(out)
}

/// Executes a parsed [`UndoPayload`] on behalf of `ScopedAudit::undo_audit`.
///
/// Upstream driver mutations execute before local storage writes so upstream
/// failures cannot leave local state diverged.
pub(crate) async fn execute_undo_payload(
    storage: &StorageBundle,
    drivers: &DriverRegistry,
    runtime: &Arc<EndpointRuntime>,
    payload: UndoPayload,
) -> Result<(), CorvusError> {
    match payload {
        UndoPayload::RestoreMessageState {
            account_id,
            message_id,
            previous_container_ids,
            previous_keywords,
        } => {
            let mut msg = storage
                .mail
                .get_message(message_id)
                .await?
                .filter(|m| m.account_id == account_id)
                .ok_or_else(|| CorvusError::NotFound {
                    resource: "message",
                    id: message_id.to_string(),
                })?;

            let old_containers: HashSet<ContainerId> = msg.container_ids.iter().copied().collect();
            let target_containers: HashSet<ContainerId> =
                previous_container_ids.iter().copied().collect();
            let add_c: Vec<ContainerId> = target_containers
                .difference(&old_containers)
                .copied()
                .collect();
            let rem_c: Vec<ContainerId> = old_containers
                .difference(&target_containers)
                .copied()
                .collect();

            let old_kw: HashSet<Keyword> = msg.keywords.iter().cloned().collect();
            let target_kw: HashSet<Keyword> = previous_keywords.iter().cloned().collect();
            let add_kw: Vec<Keyword> = target_kw.difference(&old_kw).cloned().collect();
            let rem_kw: Vec<Keyword> = old_kw.difference(&target_kw).cloned().collect();

            if let Some(driver) = drivers.mail_driver(account_id)
                && let Some(msg_loc) = storage
                    .mail
                    .get_locator_by_entity(
                        account_id,
                        LocatorKind::Message,
                        &message_id.to_string(),
                    )
                    .await?
            {
                let add_remote = resolve_remote_container_ids(storage, account_id, &add_c).await?;
                let rem_remote = resolve_remote_container_ids(storage, account_id, &rem_c).await?;
                let ctx = DriverCtx::new(account_id, Arc::clone(runtime));
                driver
                    .mutate_message(
                        &ctx,
                        &msg_loc.remote_id,
                        &MessageMutation {
                            add_remote_containers: add_remote,
                            remove_remote_containers: rem_remote,
                            add_keywords: add_kw,
                            remove_keywords: rem_kw,
                        },
                    )
                    .await?;
            }

            msg.container_ids = previous_container_ids;
            msg.keywords = previous_keywords;
            msg.version = msg.version.saturating_add(1);
            save_message(storage.mail.as_ref(), &msg).await?;
        }
        UndoPayload::RevertMarkAllRead {
            account_id,
            message_ids,
        } => {
            let mut changed_threads = BTreeSet::new();
            for message_id in message_ids {
                let Some(mut msg) = storage
                    .mail
                    .get_message(message_id)
                    .await?
                    .filter(|m| m.account_id == account_id)
                else {
                    continue;
                };
                if let Some(driver) = drivers.mail_driver(account_id)
                    && let Some(loc) = storage
                        .mail
                        .get_locator_by_entity(
                            account_id,
                            LocatorKind::Message,
                            &message_id.to_string(),
                        )
                        .await?
                {
                    let ctx = DriverCtx::new(account_id, Arc::clone(runtime));
                    driver
                        .mutate_message(
                            &ctx,
                            &loc.remote_id,
                            &MessageMutation {
                                remove_keywords: vec![Keyword::Seen],
                                ..MessageMutation::default()
                            },
                        )
                        .await?;
                }

                msg.keywords.retain(|k| *k != Keyword::Seen);
                msg.version = msg.version.saturating_add(1);
                storage.mail.upsert_message(&msg).await?;
                changed_threads.insert(msg.thread_id);
            }
            for thread_id in changed_threads {
                refresh_thread(storage.mail.as_ref(), account_id, thread_id).await?;
            }
        }
        UndoPayload::UnblockSender {
            account_id,
            address,
        } => {
            let _ = storage
                .mail
                .remove_blocked_sender(account_id, &address)
                .await?;
        }
    }

    Ok(())
}
