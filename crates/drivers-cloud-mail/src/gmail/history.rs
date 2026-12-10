//! Gmail sync checkpoint cursor and pure per-message `history.list` draft-churn
//! coalescing state machine.

use std::collections::BTreeMap;

use engine::{DriverError, DriverResult};
use serde::{Deserialize, Serialize};

/// Execution mode encoded inside [`GmailSyncCursor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GmailSyncMode {
    /// Initial or reset full mailbox reconciliation paginated via `messages.list`.
    FullReconcile,
    /// Steady-state incremental sync anchored at `history_id` via `history.list`.
    Incremental,
}

/// Serializable sync checkpoint stored in `SyncCheckpoint.cursor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailSyncCursor {
    pub mode: GmailSyncMode,
    pub history_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
    /// Set to `true` when the previous incremental cursor expired (`404`) and triggered a reset.
    #[serde(default)]
    pub reset_from_expired_history: bool,
}

impl GmailSyncCursor {
    /// Parses a serialized JSON [`GmailSyncCursor`] or a bare numeric `historyId` string.
    pub fn parse(raw: &str) -> DriverResult<Self> {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            serde_json::from_str(trimmed).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid Gmail sync cursor JSON: {err}"),
            })
        } else if !trimmed.is_empty() {
            Ok(Self {
                mode: GmailSyncMode::Incremental,
                history_id: trimmed.to_owned(),
                page_token: None,
                reset_from_expired_history: false,
            })
        } else {
            Err(DriverError::InvalidInput {
                detail: "Gmail sync cursor must not be empty".to_owned(),
            })
        }
    }

    /// Serializes the cursor into compact JSON for persistence in `SyncCheckpoint`.
    pub fn encode(&self) -> DriverResult<String> {
        serde_json::to_string(self).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to encode Gmail sync cursor: {err}"),
        })
    }
}

/// Minimal Gmail message reference embedded inside `history.list` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailMessageRef {
    pub id: String,
    #[serde(rename = "threadId", default)]
    pub thread_id: Option<String>,
    #[serde(rename = "labelIds", default)]
    pub label_ids: Vec<String>,
}

/// Wrapper for `messagesAdded` / `messagesDeleted` entries in `history.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailHistoryMessageEvent {
    pub message: GmailMessageRef,
}

/// Wrapper for `labelsAdded` / `labelsRemoved` entries in `history.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailHistoryLabelEvent {
    pub message: GmailMessageRef,
    #[serde(rename = "labelIds", default)]
    pub label_ids: Vec<String>,
}

/// Single history record returned by Gmail `users.history.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailHistoryRecord {
    pub id: String,
    #[serde(rename = "messagesAdded", default)]
    pub messages_added: Vec<GmailHistoryMessageEvent>,
    #[serde(rename = "messagesDeleted", default)]
    pub messages_deleted: Vec<GmailHistoryMessageEvent>,
    #[serde(rename = "labelsAdded", default)]
    pub labels_added: Vec<GmailHistoryLabelEvent>,
    #[serde(rename = "labelsRemoved", default)]
    pub labels_removed: Vec<GmailHistoryLabelEvent>,
}

/// Coalesced per-message net operations derived from a batch of Gmail history records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoalescedHistoryDelta {
    /// Deduplicated remote message IDs that require a single `messages.get` fetch.
    pub fetch_ids: Vec<String>,
    /// Deduplicated remote message IDs that were deleted (and NOT created within the same batch).
    pub delete_ids: Vec<String>,
    /// Count of ephemeral messages created and deleted within the same batch (draft churn)
    /// that required zero `messages.get` RPCs.
    pub coalesced_draft_churn_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoalescedOp {
    /// Added during this batch and still alive (requires 1 fetch).
    AddedAlive,
    /// Existed prior to this batch and had label/state updates (requires 1 fetch).
    ModifiedAlive,
    /// Added and then deleted within this exact same batch (0 fetches, 0 external deletes).
    EphemeralChurn,
    /// Existed prior to this batch and was deleted (0 fetches, 1 delete).
    DeletedExisting,
}

/// Coalesces an ordered slice of [`GmailHistoryRecord`]s per `messageId` so rapid draft
/// save/update/delete churn never wastes quota on redundant or doomed `messages.get` RPCs.
#[must_use]
pub fn coalesce_history_records(records: &[GmailHistoryRecord]) -> CoalescedHistoryDelta {
    let mut state: BTreeMap<String, CoalescedOp> = BTreeMap::new();

    for record in records {
        for added in &record.messages_added {
            let id = added.message.id.trim();
            if id.is_empty() {
                continue;
            }
            state
                .entry(id.to_owned())
                .and_modify(|op| {
                    *op = match *op {
                        CoalescedOp::DeletedExisting | CoalescedOp::ModifiedAlive => {
                            CoalescedOp::ModifiedAlive
                        }
                        CoalescedOp::EphemeralChurn | CoalescedOp::AddedAlive => {
                            CoalescedOp::AddedAlive
                        }
                    };
                })
                .or_insert(CoalescedOp::AddedAlive);
        }

        for label_ev in record
            .labels_added
            .iter()
            .chain(record.labels_removed.iter())
        {
            let id = label_ev.message.id.trim();
            if id.is_empty() {
                continue;
            }
            state
                .entry(id.to_owned())
                .and_modify(|op| {
                    if matches!(*op, CoalescedOp::DeletedExisting) {
                        *op = CoalescedOp::ModifiedAlive;
                    }
                })
                .or_insert(CoalescedOp::ModifiedAlive);
        }

        for deleted in &record.messages_deleted {
            let id = deleted.message.id.trim();
            if id.is_empty() {
                continue;
            }
            state
                .entry(id.to_owned())
                .and_modify(|op| {
                    *op = match *op {
                        CoalescedOp::AddedAlive | CoalescedOp::EphemeralChurn => {
                            CoalescedOp::EphemeralChurn
                        }
                        CoalescedOp::ModifiedAlive | CoalescedOp::DeletedExisting => {
                            CoalescedOp::DeletedExisting
                        }
                    };
                })
                .or_insert(CoalescedOp::DeletedExisting);
        }
    }

    let mut delta = CoalescedHistoryDelta::default();
    for (id, op) in state {
        match op {
            CoalescedOp::AddedAlive | CoalescedOp::ModifiedAlive => delta.fetch_ids.push(id),
            CoalescedOp::DeletedExisting => delta.delete_ids.push(id),
            CoalescedOp::EphemeralChurn => {
                delta.coalesced_draft_churn_count =
                    delta.coalesced_draft_churn_count.saturating_add(1);
            }
        }
    }
    delta
}
