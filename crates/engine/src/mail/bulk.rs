//! One triage action applied to many messages, or to whole threads.

use std::collections::HashSet;

use core_model::{ContainerId, CorvusError, Keyword, Message, MessageId, ThreadId};

use crate::mail::{ScopedMail, TriageReceipt};

/// Most messages one [`ScopedMail::triage_many`] call may change.
pub const MAX_BULK_MESSAGES: usize = 200;

/// A change that can be undone for 7 days.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriageAction {
    MarkRead(bool),
    Star(bool),
    Archive,
    Trash,
    Spam,
    MoveToInbox,
    ModifyContainers {
        add: Vec<ContainerId>,
        remove: Vec<ContainerId>,
    },
}

impl TriageAction {
    /// Returns `true` if `message` already looks the way this action would leave it.
    fn is_done(&self, message: &Message) -> bool {
        match *self {
            Self::MarkRead(read) => message.keywords.contains(&Keyword::Seen) == read,
            Self::Star(starred) => message.keywords.contains(&Keyword::Flagged) == starred,
            _ => false,
        }
    }
}

/// A message that [`ScopedMail::triage_many`] could not change.
#[derive(Debug, Clone, PartialEq)]
pub struct TriageFailure {
    pub message_id: MessageId,
    pub error: CorvusError,
}

/// Result of [`ScopedMail::triage_many`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BulkTriageReceipt {
    pub changed: Vec<TriageReceipt>,
    pub failed: Vec<TriageFailure>,
}

impl ScopedMail {
    /// Applies `action` to the listed messages and to every message of the listed threads,
    /// skipping thread messages that need no change. Fails only if nothing could be changed.
    pub async fn triage_many(
        &self,
        action: &TriageAction,
        message_ids: &[MessageId],
        thread_ids: &[ThreadId],
    ) -> Result<BulkTriageReceipt, CorvusError> {
        let mut targets = message_ids.to_vec();
        for &thread_id in thread_ids {
            let messages = self.thread_messages(thread_id).await?;
            targets.extend(messages.iter().filter(|m| !action.is_done(m)).map(|m| m.id));
        }
        let mut seen = HashSet::new();
        targets.retain(|id| seen.insert(*id));
        if targets.len() > MAX_BULK_MESSAGES {
            return Err(CorvusError::Validation {
                code: "mail.bulk.too_many_messages".to_owned(),
                detail: format!(
                    "the request covers {} messages; the limit is {MAX_BULK_MESSAGES}",
                    targets.len()
                ),
            });
        }

        let mut receipt = BulkTriageReceipt::default();
        for message_id in targets {
            match self.triage(action, message_id).await {
                Ok(changed) => receipt.changed.push(changed),
                // The same permission applies to every message.
                Err(err @ CorvusError::PolicyDenied { .. }) => return Err(err),
                Err(error) => receipt.failed.push(TriageFailure { message_id, error }),
            }
        }
        match receipt.failed.first() {
            Some(first) if receipt.changed.is_empty() => Err(first.error.clone()),
            _ => Ok(receipt),
        }
    }

    async fn triage(
        &self,
        action: &TriageAction,
        message_id: MessageId,
    ) -> Result<TriageReceipt, CorvusError> {
        match action {
            TriageAction::MarkRead(read) => self.mark_read(message_id, *read).await,
            TriageAction::Star(starred) => self.star(message_id, *starred).await,
            TriageAction::Archive => self.archive(message_id).await,
            TriageAction::Trash => self.trash(message_id).await,
            TriageAction::Spam => self.mark_spam(message_id).await,
            TriageAction::MoveToInbox => self.move_to_inbox(message_id).await,
            TriageAction::ModifyContainers { add, remove } => {
                self.modify_containers(message_id, add, remove).await
            }
        }
    }
}
