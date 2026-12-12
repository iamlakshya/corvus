use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::{
    AgentChannelId, AgentDeliveryId, AgentMailboxId, AgentMessageId, AgentTaskId, AgentThreadId,
    PrincipalId,
};

/// Agent runtime harness backing an [`AgentMailbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRuntimeKind {
    Codex,
    Claude,
    Agy,
    A2aRemote,
    #[default]
    Custom,
}

impl AgentRuntimeKind {
    /// Returns the canonical snake_case identifier for this runtime kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::Agy => "agy",
            Self::A2aRemote => "a2a_remote",
            Self::Custom => "custom",
        }
    }
}

/// Persisted lifecycle status of an [`AgentMailbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMailboxStatus {
    #[default]
    Active,
    Dormant,
    Archived,
}

impl AgentMailboxStatus {
    /// Returns the canonical snake_case identifier for this mailbox status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Dormant => "dormant",
            Self::Archived => "archived",
        }
    }
}

/// Ephemeral heartbeat-derived liveness state of an [`AgentMailbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentLivenessState {
    Online,
    Stale,
    Offline,
}

/// First-class address and session identity for an AI agent participating in Corvus Agent Mail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMailbox {
    pub id: AgentMailboxId,
    pub handle: String,
    pub display_name: String,
    pub owner_principal_id: PrincipalId,
    pub runtime: AgentRuntimeKind,
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_mailbox_id: Option<AgentMailboxId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub status: AgentMailboxStatus,
    pub lease_generation: u64,
    pub last_heartbeat_at: DateTime<Utc>,
    pub heartbeat_ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub metadata: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
}

impl AgentMailbox {
    /// Computes heartbeat-derived liveness at `now`.
    ///
    /// - Non-active (`Dormant` / `Archived`) mailboxes are always [`AgentLivenessState::Offline`].
    /// - `Active` mailboxes within `heartbeat_ttl_secs` of `last_heartbeat_at` are [`AgentLivenessState::Online`].
    /// - `Active` mailboxes between `heartbeat_ttl_secs` and `2 * heartbeat_ttl_secs` are [`AgentLivenessState::Stale`].
    /// - `Active` mailboxes strictly past `2 * heartbeat_ttl_secs` are [`AgentLivenessState::Offline`].
    #[must_use]
    pub fn liveness_at(&self, now: DateTime<Utc>) -> AgentLivenessState {
        if self.status != AgentMailboxStatus::Active {
            return AgentLivenessState::Offline;
        }
        let elapsed = now.signed_duration_since(self.last_heartbeat_at);
        if elapsed <= Duration::zero() {
            return AgentLivenessState::Online;
        }
        let elapsed_secs = elapsed.num_seconds().unsigned_abs();
        let is_strictly_over = |limit: u64| {
            elapsed_secs > limit || (elapsed_secs == limit && elapsed.subsec_nanos() > 0)
        };
        if !is_strictly_over(self.heartbeat_ttl_secs) {
            AgentLivenessState::Online
        } else if !is_strictly_over(self.heartbeat_ttl_secs.saturating_mul(2)) {
            AgentLivenessState::Stale
        } else {
            AgentLivenessState::Offline
        }
    }
}

/// Named fan-out channel grouping a set of [`AgentMailbox`] members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentChannel {
    pub id: AgentChannelId,
    pub slug: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub member_mailbox_ids: Vec<AgentMailboxId>,
    pub archived: bool,
    pub created_by: PrincipalId,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Semantic intent classification for an [`AgentMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMessageKind {
    #[default]
    Chat,
    Request,
    Response,
    Handoff,
    Status,
    Question,
    Decision,
    Artifact,
    A2aTask,
    System,
}

impl AgentMessageKind {
    /// Returns the canonical snake_case identifier for this message kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Request => "request",
            Self::Response => "response",
            Self::Handoff => "handoff",
            Self::Status => "status",
            Self::Question => "question",
            Self::Decision => "decision",
            Self::Artifact => "artifact",
            Self::A2aTask => "a2a_task",
            Self::System => "system",
        }
    }
}

/// Delivery urgency of an [`AgentMessage`], ordered from lowest to highest severity.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AgentMessagePriority {
    Low,
    #[default]
    Normal,
    High,
    Interrupt,
}

impl AgentMessagePriority {
    /// Returns the canonical snake_case identifier for this priority level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Interrupt => "interrupt",
        }
    }
}

/// Structured content part carried inside an [`AgentMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessagePart {
    Text {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
    Data {
        data: Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
    BlobRef {
        blob_sha256: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        filename: Option<String>,
        media_type: String,
        size_bytes: u64,
    },
    Url {
        url: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        filename: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
    CodeRef {
        #[serde(skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        commit: Option<String>,
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        start_line: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        end_line: Option<u32>,
    },
}

/// Immutable snapshot of the sender's runtime and repository context captured at send time.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SenderContextSnapshot {
    pub runtime: AgentRuntimeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
}

impl SenderContextSnapshot {
    /// Captures a [`SenderContextSnapshot`] from an [`AgentMailbox`].
    #[must_use]
    pub fn from_mailbox(mailbox: &AgentMailbox) -> Self {
        Self {
            runtime: mailbox.runtime,
            machine_id: mailbox.machine_id.clone(),
            git_branch: mailbox.git_branch.clone(),
            role: mailbox.role.clone(),
            swarm_id: mailbox.swarm_id.clone(),
        }
    }
}

/// Immutable canonical message exchanged between AI agent mailboxes or channels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMessage {
    pub id: AgentMessageId,
    pub thread_id: AgentThreadId,
    pub sender_mailbox_id: AgentMailboxId,
    pub sender_handle: String,
    pub sender_context: SenderContextSnapshot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<AgentChannelId>,
    #[serde(default)]
    pub to_mailbox_ids: Vec<AgentMailboxId>,
    #[serde(default)]
    pub cc_mailbox_ids: Vec<AgentMailboxId>,
    pub kind: AgentMessageKind,
    pub priority: AgentMessagePriority,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default)]
    pub parts: Vec<AgentMessagePart>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<AgentMessageId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<AgentTaskId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub requires_ack: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ack_deadline_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub metadata: Value,
    pub created_at: DateTime<Utc>,
}

/// Per-recipient delivery lifecycle state of an [`AgentDelivery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentDeliveryState {
    #[default]
    Queued,
    Delivered,
    Read,
    Acked,
    Nacked,
    Expired,
}

impl AgentDeliveryState {
    /// Returns the canonical snake_case identifier for this delivery state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Delivered => "delivered",
            Self::Read => "read",
            Self::Acked => "acked",
            Self::Nacked => "nacked",
            Self::Expired => "expired",
        }
    }
}

/// Per-recipient delivery receipt tracking queue, read, ack/nack, and expiry state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDelivery {
    pub id: AgentDeliveryId,
    pub message_id: AgentMessageId,
    pub thread_id: AgentThreadId,
    pub recipient_mailbox_id: AgentMailboxId,
    pub state: AgentDeliveryState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nack_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Joined inbox entry pairing a recipient's [`AgentDelivery`] with its [`AgentMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInboxItem {
    pub delivery: AgentDelivery,
    pub message: AgentMessage,
}

/// Compact session-resumption summary returned when an agent mailbox checks in or resumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentResumeDigest {
    pub mailbox: AgentMailbox,
    pub unread_count: u64,
    pub pending_ack_count: u64,
    pub overdue_ack_count: u64,
    pub interrupt_count: u64,
    #[serde(default)]
    pub recent_unread: Vec<AgentInboxItem>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_mailbox(now: DateTime<Utc>) -> AgentMailbox {
        AgentMailbox {
            id: AgentMailboxId::new_v7(),
            handle: "coder-1".to_owned(),
            display_name: "Coder Worker 1".to_owned(),
            owner_principal_id: PrincipalId::new_v7(),
            runtime: AgentRuntimeKind::Codex,
            session_id: "sess-123".to_owned(),
            machine_id: Some("mbp-local".to_owned()),
            workspace_root: Some("/workspace/repo".to_owned()),
            git_repo: Some("corvus".to_owned()),
            git_branch: Some("main".to_owned()),
            swarm_id: Some("swarm-a".to_owned()),
            parent_mailbox_id: None,
            role: Some("implementer".to_owned()),
            capabilities: vec!["rust".to_owned()],
            tags: vec!["backend".to_owned()],
            status: AgentMailboxStatus::Active,
            lease_generation: 1,
            last_heartbeat_at: now,
            heartbeat_ttl_secs: 60,
            transcript_path: None,
            metadata: json!({"version": 1}),
            created_at: now,
            updated_at: now,
            archived_at: None,
        }
    }

    #[test]
    fn mailbox_liveness_tracks_heartbeat_ttl_and_status() {
        let base = Utc::now();
        let mut mbx = sample_mailbox(base);

        assert_eq!(mbx.liveness_at(base), AgentLivenessState::Online);
        assert_eq!(
            mbx.liveness_at(base - Duration::seconds(5)),
            AgentLivenessState::Online
        );
        assert_eq!(
            mbx.liveness_at(base + Duration::seconds(60)),
            AgentLivenessState::Online
        );
        assert_eq!(
            mbx.liveness_at(base + Duration::seconds(60) + Duration::milliseconds(1)),
            AgentLivenessState::Stale
        );
        assert_eq!(
            mbx.liveness_at(base + Duration::seconds(120)),
            AgentLivenessState::Stale
        );
        assert_eq!(
            mbx.liveness_at(base + Duration::seconds(121)),
            AgentLivenessState::Offline
        );

        mbx.status = AgentMailboxStatus::Dormant;
        assert_eq!(mbx.liveness_at(base), AgentLivenessState::Offline);

        mbx.status = AgentMailboxStatus::Archived;
        assert_eq!(mbx.liveness_at(base), AgentLivenessState::Offline);
    }

    #[test]
    fn message_parts_serialize_with_snake_case_type_tag() {
        let parts = vec![
            AgentMessagePart::Text {
                text: "hello".to_owned(),
                media_type: Some("text/plain".to_owned()),
            },
            AgentMessagePart::Data {
                data: json!({"ok": true}),
                media_type: None,
            },
            AgentMessagePart::BlobRef {
                blob_sha256: "abc123".to_owned(),
                filename: Some("diff.patch".to_owned()),
                media_type: "text/x-diff".to_owned(),
                size_bytes: 512,
            },
            AgentMessagePart::Url {
                url: "https://example.com/pr/1".to_owned(),
                filename: None,
                media_type: None,
            },
            AgentMessagePart::CodeRef {
                repo: Some("corvus".to_owned()),
                branch: Some("main".to_owned()),
                commit: None,
                path: "crates/core-model/src/lib.rs".to_owned(),
                start_line: Some(1),
                end_line: Some(25),
            },
        ];

        let encoded = serde_json::to_value(&parts).unwrap();
        assert_eq!(encoded[0]["type"], "text");
        assert_eq!(encoded[1]["type"], "data");
        assert_eq!(encoded[2]["type"], "blob_ref");
        assert_eq!(encoded[3]["type"], "url");
        assert_eq!(encoded[4]["type"], "code_ref");

        let decoded: Vec<AgentMessagePart> = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, parts);
    }

    #[test]
    fn resume_digest_and_priority_ordering_roundtrip() {
        assert!(AgentMessagePriority::Low < AgentMessagePriority::Normal);
        assert!(AgentMessagePriority::Normal < AgentMessagePriority::High);
        assert!(AgentMessagePriority::High < AgentMessagePriority::Interrupt);

        let now = Utc::now();
        let mbx = sample_mailbox(now);
        let thread_id = AgentThreadId::new_v7();
        let msg_id = AgentMessageId::new_v7();
        let msg = AgentMessage {
            id: msg_id,
            thread_id,
            sender_mailbox_id: mbx.id,
            sender_handle: mbx.handle.clone(),
            sender_context: SenderContextSnapshot::from_mailbox(&mbx),
            channel_id: None,
            to_mailbox_ids: vec![mbx.id],
            cc_mailbox_ids: Vec::new(),
            kind: AgentMessageKind::Request,
            priority: AgentMessagePriority::Interrupt,
            subject: Some("Need review".to_owned()),
            parts: vec![AgentMessagePart::Text {
                text: "Please check".to_owned(),
                media_type: None,
            }],
            in_reply_to: None,
            task_id: Some(AgentTaskId::new_v7()),
            correlation_id: Some("corr-1".to_owned()),
            idempotency_key: Some("idem-1".to_owned()),
            requires_ack: true,
            ack_deadline_at: Some(now + Duration::minutes(5)),
            expires_at: None,
            metadata: json!({}),
            created_at: now,
        };
        let delivery = AgentDelivery {
            id: AgentDeliveryId::new_v7(),
            message_id: msg_id,
            thread_id,
            recipient_mailbox_id: mbx.id,
            state: AgentDeliveryState::Queued,
            delivered_at: None,
            read_at: None,
            acked_at: None,
            nack_reason: None,
            expires_at: None,
            created_at: now,
            updated_at: now,
        };
        let digest = AgentResumeDigest {
            mailbox: mbx,
            unread_count: 1,
            pending_ack_count: 1,
            overdue_ack_count: 0,
            interrupt_count: 1,
            recent_unread: vec![AgentInboxItem {
                delivery,
                message: msg,
            }],
        };

        let raw = serde_json::to_string(&digest).unwrap();
        let parsed: AgentResumeDigest = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed, digest);
    }
}
