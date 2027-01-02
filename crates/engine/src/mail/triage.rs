//! Reversible 7-day mail triage operations (`mark_read`, `star`, `set_importance`,
//! `archive`, `trash`, `mark_spam`, `modify_containers`, `add_label`, `remove_label`,
//! `mark_all_read` Whole vs Part, and irreversible `purge_message`).

use std::collections::{BTreeSet, HashSet};

use chrono::{Duration, Utc};
use core_model::{
    AuditId, ContainerId, CorvusError, Keyword, LabelId, Message, MessageId, PermissionSet,
    StandardContainerRole,
};
use serde::{Deserialize, Serialize};
use storage_core::{AuditUndoOp, LocatorKind, MessageListFilter};

use crate::drivers::MessageMutation;
use crate::mail::ScopedMail;
use crate::mail::undo::resolve_remote_container_ids;
pub(crate) use crate::mail::undo::{UNDO_TTL_DAYS, UndoPayload};
use crate::threading::{refresh_thread, save_message};

/// Custom keyword storing operator-toggled message importance.
const KEYWORD_IMPORTANT: &str = "$important";

/// Scope selector for [`ScopedMail::mark_all_read`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum MarkAllReadScope {
    /// Marks every visible unread message inside the container as read.
    Whole,
    /// Marks only the specified subset of visible messages inside the container as read.
    Part { message_ids: Vec<MessageId> },
}

/// Result returned by a single-message triage mutation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageReceipt {
    pub audit_id: AuditId,
    pub message: Message,
    pub undoable: bool,
}

/// Result returned by [`ScopedMail::mark_all_read`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkAllReadReceipt {
    pub audit_id: AuditId,
    pub container_id: ContainerId,
    pub updated_count: usize,
    pub updated_message_ids: Vec<MessageId>,
    /// More unread messages are left, because one call marks at most 1,000. Call again.
    pub has_more: bool,
}

#[derive(Default)]
struct MessageDelta<'a> {
    add_containers: &'a [ContainerId],
    remove_containers: &'a [ContainerId],
    add_keywords: &'a [Keyword],
    remove_keywords: &'a [Keyword],
}

impl ScopedMail {
    /// Marks a message read (`true`) or unread (`false`) with 7-day reversible undo.
    pub async fn mark_read(
        &self,
        message_id: MessageId,
        read: bool,
    ) -> Result<TriageReceipt, CorvusError> {
        let op = if read {
            "mail.triage.mark_read"
        } else {
            "mail.triage.mark_unread"
        };
        self.require(
            PermissionSet::MAIL_MARK,
            op,
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let (add_kw, rem_kw) = if read {
            (vec![Keyword::Seen], Vec::new())
        } else {
            (Vec::new(), vec![Keyword::Seen])
        };
        self.apply_message_delta(
            message_id,
            op,
            "mail:mark",
            MessageDelta {
                add_keywords: &add_kw,
                remove_keywords: &rem_kw,
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Stars (`true`) or unstars (`false`) a message (`$flagged`) with 7-day undo.
    pub async fn star(
        &self,
        message_id: MessageId,
        starred: bool,
    ) -> Result<TriageReceipt, CorvusError> {
        self.require(
            PermissionSet::MAIL_MARK,
            "mail.triage.star",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let (add_kw, rem_kw) = if starred {
            (vec![Keyword::Flagged], Vec::new())
        } else {
            (Vec::new(), vec![Keyword::Flagged])
        };
        self.apply_message_delta(
            message_id,
            "mail.triage.star",
            "mail:mark",
            MessageDelta {
                add_keywords: &add_kw,
                remove_keywords: &rem_kw,
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Toggles `$important` keyword on a message with 7-day undo.
    pub async fn set_importance(
        &self,
        message_id: MessageId,
        important: bool,
    ) -> Result<TriageReceipt, CorvusError> {
        self.require(
            PermissionSet::MAIL_MARK,
            "mail.triage.set_importance",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let kw = Keyword::Custom(KEYWORD_IMPORTANT.to_owned());
        let (add_kw, rem_kw) = if important {
            (vec![kw], Vec::new())
        } else {
            (Vec::new(), vec![kw])
        };
        self.apply_message_delta(
            message_id,
            "mail.triage.set_importance",
            "mail:mark",
            MessageDelta {
                add_keywords: &add_kw,
                remove_keywords: &rem_kw,
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Archives a message (removes `Inbox`, adds `Archive` container when present) with 7-day undo.
    pub async fn archive(&self, message_id: MessageId) -> Result<TriageReceipt, CorvusError> {
        self.require(
            PermissionSet::MAIL_MOVE,
            "mail.triage.archive",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let containers = self
            .engine
            .storage()
            .mail
            .list_containers(self.account.id)
            .await?;
        let inbox_ids: Vec<ContainerId> = containers
            .iter()
            .filter(|c| c.effective_role() == Some(StandardContainerRole::Inbox))
            .map(|c| c.id)
            .collect();
        let archive_ids: Vec<ContainerId> = containers
            .iter()
            .filter(|c| c.effective_role() == Some(StandardContainerRole::Archive))
            .map(|c| c.id)
            .take(1)
            .collect();
        self.assert_containers_visible(&archive_ids)?;

        self.apply_message_delta(
            message_id,
            "mail.triage.archive",
            "mail:move",
            MessageDelta {
                add_containers: &archive_ids,
                remove_containers: &inbox_ids,
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Moves a message into the account's `Trash` container with 7-day reversible undo.
    pub async fn trash(&self, message_id: MessageId) -> Result<TriageReceipt, CorvusError> {
        self.require(
            PermissionSet::MAIL_TRASH,
            "mail.triage.trash",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let containers = self
            .engine
            .storage()
            .mail
            .list_containers(self.account.id)
            .await?;
        let trash_id = containers
            .iter()
            .find(|c| c.effective_role() == Some(StandardContainerRole::Trash))
            .map(|c| c.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "trash_container",
                id: self.account.id.to_string(),
            })?;
        self.assert_containers_visible(&[trash_id])?;

        let virtual_ids = self.virtual_container_ids().await?;
        let msg = self.get_message(message_id).await?;
        let remove: Vec<ContainerId> = msg
            .container_ids
            .iter()
            .copied()
            .filter(|cid| *cid != trash_id && !virtual_ids.contains(cid))
            .collect();

        self.apply_message_delta(
            message_id,
            "mail.triage.trash",
            "mail:trash",
            MessageDelta {
                add_containers: &[trash_id],
                remove_containers: &remove,
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Marks a message as spam/junk (`$junk` + moves to `Junk` container if present) with 7-day undo.
    pub async fn mark_spam(&self, message_id: MessageId) -> Result<TriageReceipt, CorvusError> {
        self.require(
            PermissionSet::MAIL_MOVE,
            "mail.triage.mark_spam",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let containers = self
            .engine
            .storage()
            .mail
            .list_containers(self.account.id)
            .await?;
        let junk_id = containers
            .iter()
            .find(|c| c.effective_role() == Some(StandardContainerRole::Junk))
            .map(|c| c.id);
        let inbox_ids: Vec<ContainerId> = containers
            .iter()
            .filter(|c| c.effective_role() == Some(StandardContainerRole::Inbox))
            .map(|c| c.id)
            .collect();

        let add: Vec<ContainerId> = junk_id.into_iter().collect();
        self.assert_containers_visible(&add)?;
        self.apply_message_delta(
            message_id,
            "mail.triage.mark_spam",
            "mail:move",
            MessageDelta {
                add_containers: &add,
                remove_containers: &inbox_ids,
                add_keywords: &[Keyword::Junk],
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Moves a message back to the inbox, out of the archive, trash, spam, or any folder that
    /// holds a message exclusively, with 7-day reversible undo.
    pub async fn move_to_inbox(&self, message_id: MessageId) -> Result<TriageReceipt, CorvusError> {
        let operation = "mail.triage.move_to_inbox";
        self.require(
            PermissionSet::MAIL_MOVE,
            operation,
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let containers = self
            .engine
            .storage()
            .mail
            .list_containers(self.account.id)
            .await?;
        let inbox_id = containers
            .iter()
            .find(|c| c.effective_role() == Some(StandardContainerRole::Inbox))
            .map(|c| c.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "inbox_container",
                id: self.account.id.to_string(),
            })?;
        self.assert_containers_visible(&[inbox_id])?;

        let message = self.get_message(message_id).await?;
        let leave: Vec<ContainerId> = containers
            .iter()
            .filter(|c| {
                c.id != inbox_id
                    && message.container_ids.contains(&c.id)
                    && (c.is_exclusive
                        || matches!(
                            c.effective_role(),
                            Some(
                                StandardContainerRole::Archive
                                    | StandardContainerRole::Trash
                                    | StandardContainerRole::Junk
                            )
                        ))
            })
            .map(|c| c.id)
            .collect();

        self.apply_message_delta(
            message_id,
            operation,
            "mail:move",
            MessageDelta {
                add_containers: &[inbox_id],
                remove_containers: &leave,
                remove_keywords: &[Keyword::Junk],
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Permanently deletes a message (requires opt-in `MAIL_PURGE`, NOT undoable).
    pub async fn purge_message(&self, message_id: MessageId) -> Result<AuditId, CorvusError> {
        self.require(
            PermissionSet::MAIL_PURGE,
            "mail.triage.purge",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let message = self.get_message(message_id).await?;
        let storage = self.engine.storage();

        if let Some(driver) = self.mail_driver()
            && let Some(loc) = storage
                .mail
                .get_locator_by_entity(
                    self.account.id,
                    LocatorKind::Message,
                    &message_id.to_string(),
                )
                .await?
        {
            driver
                .purge_message(&self.driver_ctx(), &loc.remote_id)
                .await?;
        }

        let _ = storage.mail.delete_message(message_id).await?;
        let _ = storage.search.remove_message_index(message_id).await;
        refresh_thread(storage.mail.as_ref(), self.account.id, message.thread_id).await?;

        let audit_id = self
            .record_allowed_audit(
                "mail.triage.purge",
                "message",
                Some(&message_id.to_string()),
                Some("mail:purge"),
                None,
            )
            .await?;
        self.emit_event(
            "message.purged",
            "message",
            &message_id.to_string(),
            serde_json::json!({ "message_id": message_id, "audit_id": audit_id }),
        )
        .await?;
        Ok(audit_id)
    }

    /// Adds and/or removes explicit containers on a message with 7-day reversible undo.
    pub async fn modify_containers(
        &self,
        message_id: MessageId,
        add: &[ContainerId],
        remove: &[ContainerId],
    ) -> Result<TriageReceipt, CorvusError> {
        self.require(
            PermissionSet::MAIL_MOVE,
            "mail.triage.modify_containers",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        self.assert_containers_visible(add)?;
        self.assert_containers_visible(remove)?;

        self.apply_message_delta(
            message_id,
            "mail.triage.modify_containers",
            "mail:move",
            MessageDelta {
                add_containers: add,
                remove_containers: remove,
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Attaches a user label with 7-day reversible undo.
    pub async fn add_label(
        &self,
        message_id: MessageId,
        label_id: LabelId,
    ) -> Result<TriageReceipt, CorvusError> {
        self.require(
            PermissionSet::MAIL_LABEL,
            "mail.triage.add_label",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let (add_c, add_k) = self.resolve_label_target(label_id).await?;
        self.apply_message_delta(
            message_id,
            "mail.triage.add_label",
            "mail:label",
            MessageDelta {
                add_containers: &add_c,
                add_keywords: &add_k,
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Removes a user label from a message with 7-day reversible undo.
    pub async fn remove_label(
        &self,
        message_id: MessageId,
        label_id: LabelId,
    ) -> Result<TriageReceipt, CorvusError> {
        self.require(
            PermissionSet::MAIL_LABEL,
            "mail.triage.remove_label",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let (rem_c, rem_k) = self.resolve_label_target(label_id).await?;
        self.apply_message_delta(
            message_id,
            "mail.triage.remove_label",
            "mail:label",
            MessageDelta {
                remove_containers: &rem_c,
                remove_keywords: &rem_k,
                ..MessageDelta::default()
            },
        )
        .await
    }

    /// Marks messages in `container_id` as read (`Whole` container or explicit `Part` subset),
    /// recording a 7-day reversible undo entry for only the messages whose `$seen` bit changed.
    pub async fn mark_all_read(
        &self,
        container_id: ContainerId,
        scope: MarkAllReadScope,
    ) -> Result<MarkAllReadReceipt, CorvusError> {
        self.require(
            PermissionSet::MAIL_MARK,
            "mail.containers.mark_all_read",
            "container",
            Some(&container_id.to_string()),
        )
        .await?;

        if !self.principal.scope.is_container_visible(container_id) {
            return Err(CorvusError::NotFound {
                resource: "container",
                id: container_id.to_string(),
            });
        }

        let mail_store = &self.engine.storage().mail;
        let container_exists = mail_store
            .get_container(container_id)
            .await?
            .is_some_and(|c| c.account_id == self.account.id);
        if !container_exists {
            return Err(CorvusError::NotFound {
                resource: "container",
                id: container_id.to_string(),
            });
        }

        let virtual_ids = self.virtual_container_ids().await?;
        let part_filter: Option<HashSet<MessageId>> = match &scope {
            MarkAllReadScope::Whole => None,
            MarkAllReadScope::Part { message_ids } => Some(message_ids.iter().copied().collect()),
        };

        let page = mail_store
            .list_messages(&MessageListFilter {
                account_ids: vec![self.account.id],
                container_ids: vec![container_id],
                excluded_keywords: vec![Keyword::Seen],
                limit: 1_000,
                ..MessageListFilter::default()
            })
            .await?;

        let mut updated_ids = Vec::new();
        let mut changed_threads = BTreeSet::new();
        for mut msg in page.items {
            if !self
                .principal
                .scope
                .is_message_visible(&msg.container_ids, &virtual_ids)
                || part_filter
                    .as_ref()
                    .is_some_and(|allowed| !allowed.contains(&msg.id))
                || msg.keywords.contains(&Keyword::Seen)
            {
                continue;
            }
            self.push_driver_mutation(
                msg.id,
                &MessageMutation {
                    add_keywords: vec![Keyword::Seen],
                    ..MessageMutation::default()
                },
            )
            .await?;
            msg.keywords.push(Keyword::Seen);
            msg.version = msg.version.saturating_add(1);
            mail_store.upsert_message(&msg).await?;
            updated_ids.push(msg.id);
            changed_threads.insert(msg.thread_id);
        }
        for thread_id in changed_threads {
            refresh_thread(mail_store.as_ref(), self.account.id, thread_id).await?;
        }

        let audit_id = AuditId::new_v7();
        let undo_op = if updated_ids.is_empty() {
            None
        } else {
            let inverse_payload_json = serde_json::to_value(UndoPayload::RevertMarkAllRead {
                account_id: self.account.id,
                message_ids: updated_ids.clone(),
            })
            .map_err(|err| CorvusError::Internal {
                detail: format!("failed to serialize mark_all_read undo payload: {err}"),
            })?;
            Some(AuditUndoOp {
                audit_id,
                op_kind: "mail.containers.mark_all_read".to_owned(),
                inverse_payload_json,
                expires_at: Utc::now() + Duration::days(UNDO_TTL_DAYS),
            })
        };

        let recorded_id = self
            .record_allowed_audit(
                "mail.containers.mark_all_read",
                "container",
                Some(&container_id.to_string()),
                Some("mail:mark"),
                undo_op,
            )
            .await?;

        for message_id in &updated_ids {
            self.emit_message_updated(*message_id, "mail.containers.mark_all_read", recorded_id)
                .await?;
        }

        Ok(MarkAllReadReceipt {
            audit_id: recorded_id,
            container_id,
            updated_count: updated_ids.len(),
            updated_message_ids: updated_ids,
            has_more: scope == MarkAllReadScope::Whole && page.next_cursor.is_some(),
        })
    }

    fn assert_containers_visible(&self, ids: &[ContainerId]) -> Result<(), CorvusError> {
        for &cid in ids {
            if !self.principal.scope.is_container_visible(cid) {
                return Err(CorvusError::NotFound {
                    resource: "container",
                    id: cid.to_string(),
                });
            }
        }
        Ok(())
    }

    async fn resolve_label_target(
        &self,
        label_id: LabelId,
    ) -> Result<(Vec<ContainerId>, Vec<Keyword>), CorvusError> {
        let label = self
            .engine
            .storage()
            .mail
            .list_labels(self.account.id)
            .await?
            .into_iter()
            .find(|l| l.id == label_id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "label",
                id: label_id.to_string(),
            })?;
        match label.container_id {
            Some(cid) => {
                if !self.principal.scope.is_container_visible(cid) {
                    return Err(CorvusError::NotFound {
                        resource: "label",
                        id: label_id.to_string(),
                    });
                }
                Ok((vec![cid], Vec::new()))
            }
            None => Ok((
                Vec::new(),
                vec![Keyword::Custom(format!("$label:{label_id}"))],
            )),
        }
    }

    async fn apply_message_delta(
        &self,
        message_id: MessageId,
        operation: &str,
        required_capability: &str,
        delta: MessageDelta<'_>,
    ) -> Result<TriageReceipt, CorvusError> {
        let mut msg = self.get_message(message_id).await?;
        let previous_container_ids = msg.container_ids.clone();
        let previous_keywords = msg.keywords.clone();

        let storage = self.engine.storage();
        let mutation = MessageMutation {
            add_remote_containers: resolve_remote_container_ids(
                storage,
                self.account.id,
                delta.add_containers,
            )
            .await?,
            remove_remote_containers: resolve_remote_container_ids(
                storage,
                self.account.id,
                delta.remove_containers,
            )
            .await?,
            add_keywords: delta.add_keywords.to_vec(),
            remove_keywords: delta.remove_keywords.to_vec(),
        };
        self.push_driver_mutation(message_id, &mutation).await?;

        for cid in delta.remove_containers {
            msg.container_ids.retain(|c| c != cid);
        }
        for &cid in delta.add_containers {
            if !msg.container_ids.contains(&cid) {
                msg.container_ids.push(cid);
            }
        }
        for kw in delta.remove_keywords {
            msg.keywords.retain(|k| k != kw);
        }
        for kw in delta.add_keywords {
            if !msg.keywords.contains(kw) {
                msg.keywords.push(kw.clone());
            }
        }

        msg.version = msg.version.saturating_add(1);
        save_message(storage.mail.as_ref(), &msg).await?;

        let audit_id = AuditId::new_v7();
        let undo_op = AuditUndoOp {
            audit_id,
            op_kind: operation.to_owned(),
            inverse_payload_json: serde_json::to_value(UndoPayload::RestoreMessageState {
                account_id: self.account.id,
                message_id,
                previous_container_ids,
                previous_keywords,
            })
            .map_err(|err| CorvusError::Internal {
                detail: format!("failed to serialize undo payload: {err}"),
            })?,
            expires_at: Utc::now() + Duration::days(UNDO_TTL_DAYS),
        };

        let recorded_id = self
            .record_allowed_audit(
                operation,
                "message",
                Some(&message_id.to_string()),
                Some(required_capability),
                Some(undo_op),
            )
            .await?;

        self.emit_message_updated(message_id, operation, recorded_id)
            .await?;

        Ok(TriageReceipt {
            audit_id: recorded_id,
            message: msg,
            undoable: true,
        })
    }

    async fn emit_message_updated(
        &self,
        message_id: MessageId,
        operation: &str,
        audit_id: AuditId,
    ) -> Result<(), CorvusError> {
        self.emit_event(
            "message.updated",
            "message",
            &message_id.to_string(),
            serde_json::json!({
                "message_id": message_id,
                "operation": operation,
                "audit_id": audit_id,
            }),
        )
        .await
    }

    async fn push_driver_mutation(
        &self,
        message_id: MessageId,
        mutation: &MessageMutation,
    ) -> Result<(), CorvusError> {
        if let Some(driver) = self.mail_driver()
            && let Some(loc) = self
                .engine
                .storage()
                .mail
                .get_locator_by_entity(
                    self.account.id,
                    LocatorKind::Message,
                    &message_id.to_string(),
                )
                .await?
        {
            driver
                .mutate_message(&self.driver_ctx(), &loc.remote_id, mutation)
                .await?;
        }
        Ok(())
    }
}
