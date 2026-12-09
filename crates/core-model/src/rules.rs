use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ids::{AccountId, ContainerId, LabelId, MessageId, RuleId, ThreadId};
use crate::mail::Keyword;

/// Error returned when a rule's action list violates canonical execution invariants.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RuleCanonicalizeError {
    #[error("mail rule may contain at most 1 terminal move/disposition action, found {count}")]
    MultipleTerminalMoves { count: usize },
}

/// Message attribute inspected by a [`RuleCondition`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleField {
    From,
    To,
    Cc,
    Subject,
    Body,
    Header(String),
    ListId,
    HasAttachment,
    SizeBytes,
    AuthVerdict,
    Category,
}

/// Comparison operator applied by a [`RuleCondition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOp {
    Contains,
    NotContains,
    Equals,
    NotEquals,
    StartsWith,
    EndsWith,
    MatchesRegex,
    GreaterThan,
    LessThan,
    Exists,
}

/// Single predicate evaluated against an inbound [`crate::Message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCondition {
    pub field: RuleField,
    pub op: RuleOp,
    pub value: String,
    pub case_sensitive: bool,
}

/// Boolean combinator across a [`MailRule`]'s conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatchMode {
    #[default]
    All,
    Any,
}

/// Action executed when a [`MailRule`] matches a message.
///
/// Canonical execution order is strictly 3-phase:
/// - **Phase 0 (Metadata):** keyword, label, star, read/unread, importance mutations
/// - **Phase 1 (Copy):** non-destructive copy to another container
/// - **Phase 2 (Terminal Move):** at most one move/archive/trash/spam/discard disposition
/// - **Phase 3 (Control):** explicit `StopProcessing`
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    // Phase 0: metadata
    MarkRead,
    MarkUnread,
    Star,
    AddKeyword(Keyword),
    RemoveKeyword(Keyword),
    AddLabel(LabelId),
    RemoveLabel(LabelId),
    SetImportance(bool),

    // Phase 1: copy
    CopyToContainer(ContainerId),

    // Phase 2: terminal move / disposition
    MoveToContainer(ContainerId),
    Archive,
    Trash,
    MarkSpam,
    Discard,

    // Phase 3: explicit stop
    StopProcessing,
}

/// Canonical execution phase for a [`RuleAction`], ordered from earliest to latest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleActionPhase {
    Metadata = 0,
    Copy = 1,
    TerminalMove = 2,
    Control = 3,
}

impl RuleAction {
    /// Returns the canonical execution phase (`Metadata` -> `Copy` -> `TerminalMove` -> `Control`).
    #[must_use]
    pub const fn phase(&self) -> RuleActionPhase {
        match self {
            Self::MarkRead
            | Self::MarkUnread
            | Self::Star
            | Self::AddKeyword(_)
            | Self::RemoveKeyword(_)
            | Self::AddLabel(_)
            | Self::RemoveLabel(_)
            | Self::SetImportance(_) => RuleActionPhase::Metadata,
            Self::CopyToContainer(_) => RuleActionPhase::Copy,
            Self::MoveToContainer(_)
            | Self::Archive
            | Self::Trash
            | Self::MarkSpam
            | Self::Discard => RuleActionPhase::TerminalMove,
            Self::StopProcessing => RuleActionPhase::Control,
        }
    }

    /// Returns `true` if this action is a terminal move or disposition (Phase 2).
    #[must_use]
    pub const fn is_terminal_move(&self) -> bool {
        matches!(self.phase(), RuleActionPhase::TerminalMove)
    }

    /// Returns `true` if executing this action halts subsequent rule evaluation.
    #[must_use]
    pub const fn stops_processing(&self) -> bool {
        matches!(
            self.phase(),
            RuleActionPhase::TerminalMove | RuleActionPhase::Control
        )
    }
}

/// Validates and stably sorts a list of [`RuleAction`]s into canonical execution order:
/// Phase 0 (metadata) -> Phase 1 (copy) -> Phase 2 (terminal move) -> Phase 3 (stop).
///
/// Rejects any action list containing more than one Phase 2 terminal move.
pub fn canonicalize_actions(
    actions: &[RuleAction],
) -> Result<Vec<RuleAction>, RuleCanonicalizeError> {
    let terminal_count = actions.iter().filter(|a| a.is_terminal_move()).count();
    if terminal_count > 1 {
        return Err(RuleCanonicalizeError::MultipleTerminalMoves {
            count: terminal_count,
        });
    }

    let mut sorted = actions.to_vec();
    sorted.sort_by_key(RuleAction::phase);
    Ok(sorted)
}

/// Ordered inbox filter rule executed authoritatively during sync and optionally
/// offloaded as a server-side Sieve/Gmail/Graph rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailRule {
    pub id: RuleId,
    pub account_id: AccountId,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub match_mode: RuleMatchMode,
    pub conditions: Vec<RuleCondition>,
    pub actions: Vec<RuleAction>,
    pub stop_processing: bool,
    pub offload_to_server: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl MailRule {
    /// Returns `true` if matching this rule stops further rule evaluation.
    #[must_use]
    pub fn stops_processing(&self) -> bool {
        self.stop_processing || self.actions.iter().any(RuleAction::stops_processing)
    }

    /// Validates and sorts this rule's actions into canonical Phase 0 -> 1 -> 2 order.
    pub fn canonicalize(&mut self) -> Result<(), RuleCanonicalizeError> {
        self.actions = canonicalize_actions(&self.actions)?;
        Ok(())
    }
}

/// Explainability record showing why a [`MailRule`] matched or skipped a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHereWhy {
    pub rule_id: RuleId,
    pub rule_name: String,
    pub matched: bool,
    pub matched_conditions: Vec<usize>,
    pub applied_actions: Vec<RuleAction>,
    pub stopped_chain: bool,
    pub reason: String,
}

/// Server-backed vacation / out-of-office auto-reply configuration with `saved_at` CAS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoReplyConfig {
    pub account_id: AccountId,
    pub enabled: bool,
    pub subject: String,
    pub body_text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_html: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<DateTime<Utc>>,
    pub contacts_only: bool,
    pub internal_only: bool,
    pub min_interval_days: u32,
    pub saved_at: DateTime<Utc>,
}

/// Lifecycle state of a thread snooze.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnoozeState {
    Active,
    UnsnoozedManual,
    UnsnoozedDue,
    UnsnoozedReply,
}

/// Durable thread snooze workflow record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnoozeRecord {
    pub id: String,
    pub account_id: AccountId,
    pub thread_id: ThreadId,
    pub original_container_ids: Vec<ContainerId>,
    pub snooze_until: DateTime<Utc>,
    pub unsnooze_on_reply: bool,
    pub state: SnoozeState,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Lifecycle state of a "remind me if no reply" workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyReminderState {
    Armed,
    Triggered,
    Cancelled,
    Replied,
}

/// Durable follow-up reminder armed on a sent message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyReminder {
    pub id: String,
    pub account_id: AccountId,
    pub message_id: MessageId,
    pub thread_id: ThreadId,
    pub remind_at: DateTime<Utc>,
    pub state: ReplyReminderState,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_actions_sorts_phases_stably() {
        let dest = ContainerId::new_v7();
        let copy_dest = ContainerId::new_v7();
        let label = LabelId::new_v7();

        let raw = vec![
            RuleAction::StopProcessing,
            RuleAction::MoveToContainer(dest),
            RuleAction::CopyToContainer(copy_dest),
            RuleAction::MarkRead,
            RuleAction::AddLabel(label),
        ];

        let sorted = canonicalize_actions(&raw).unwrap();
        assert_eq!(
            sorted,
            vec![
                RuleAction::MarkRead,
                RuleAction::AddLabel(label),
                RuleAction::CopyToContainer(copy_dest),
                RuleAction::MoveToContainer(dest),
                RuleAction::StopProcessing,
            ]
        );
    }

    #[test]
    fn canonicalize_actions_rejects_multiple_terminal_moves() {
        let err = canonicalize_actions(&[RuleAction::Archive, RuleAction::Trash]).unwrap_err();
        assert_eq!(
            err,
            RuleCanonicalizeError::MultipleTerminalMoves { count: 2 }
        );
    }

    #[test]
    fn rule_stops_processing_when_terminal_or_explicit_stop() {
        let now = Utc::now();
        let mut rule = MailRule {
            id: RuleId::new_v7(),
            account_id: AccountId::new_v7(),
            name: "Tag receipts".to_owned(),
            enabled: true,
            priority: 10,
            match_mode: RuleMatchMode::All,
            conditions: Vec::new(),
            actions: vec![RuleAction::MarkRead, RuleAction::Star],
            stop_processing: false,
            offload_to_server: true,
            created_at: now,
            updated_at: now,
        };
        assert!(!rule.stops_processing());

        rule.actions.push(RuleAction::Archive);
        assert!(rule.stops_processing());

        rule.actions.pop();
        rule.stop_processing = true;
        assert!(rule.stops_processing());
    }
}
