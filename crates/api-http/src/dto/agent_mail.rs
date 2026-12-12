//! Wire-level DTOs and parser helpers for the native Corvus Agent Mail REST API (`/v1/agent-mail/*`).

use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentDelivery, AgentDeliveryState, AgentInboxItem, AgentLivenessState,
    AgentMailbox, AgentMailboxStatus, AgentMessage, AgentMessageKind, AgentMessagePart,
    AgentMessagePriority, AgentResumeDigest, AgentRuntimeKind, SenderContextSnapshot,
};
use engine::{AgentThreadDetail, HeartbeatResult, SendAgentMessageResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::problem::ApiError;

/// Request payload for `POST /v1/agent-mail/mailboxes`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct EnableMailboxRequest {
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Agent runtime harness (`codex`, `claude`, `agy`, `a2a_remote`, `custom`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_mailbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub metadata: Value,
}

/// Wire representation of an [`AgentMailbox`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentMailboxDto {
    pub id: String,
    pub handle: String,
    pub display_name: String,
    pub owner_principal_id: String,
    pub runtime: String,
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
    pub parent_mailbox_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub status: String,
    pub liveness: String,
    pub lease_generation: u64,
    pub last_heartbeat_at: DateTime<Utc>,
    pub heartbeat_ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<String>,
    pub metadata: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
}

impl From<AgentMailbox> for AgentMailboxDto {
    fn from(m: AgentMailbox) -> Self {
        let liveness = agent_liveness_to_str(m.liveness_at(Utc::now())).to_owned();
        Self {
            id: m.id.to_string(),
            handle: m.handle,
            display_name: m.display_name,
            owner_principal_id: m.owner_principal_id.to_string(),
            runtime: m.runtime.as_str().to_owned(),
            session_id: m.session_id,
            machine_id: m.machine_id,
            workspace_root: m.workspace_root,
            git_repo: m.git_repo,
            git_branch: m.git_branch,
            swarm_id: m.swarm_id,
            parent_mailbox_id: m.parent_mailbox_id.map(|id| id.to_string()),
            role: m.role,
            capabilities: m.capabilities,
            tags: m.tags,
            status: m.status.as_str().to_owned(),
            liveness,
            lease_generation: m.lease_generation,
            last_heartbeat_at: m.last_heartbeat_at,
            heartbeat_ttl_secs: m.heartbeat_ttl_secs,
            transcript_path: m.transcript_path,
            metadata: m.metadata,
            created_at: m.created_at,
            updated_at: m.updated_at,
            archived_at: m.archived_at,
        }
    }
}

/// Optional request body for `POST /v1/agent-mail/mailboxes/{id}/heartbeat`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct HeartbeatMailboxRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
}

/// Liveness and inbox counter snapshot returned by `POST /v1/agent-mail/mailboxes/{id}/heartbeat`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HeartbeatResultDto {
    pub mailbox: AgentMailboxDto,
    pub unread_count: u64,
    pub pending_ack_count: u64,
    pub overdue_ack_count: u64,
    pub interrupt_count: u64,
}

impl From<HeartbeatResult> for HeartbeatResultDto {
    fn from(r: HeartbeatResult) -> Self {
        Self {
            mailbox: AgentMailboxDto::from(r.mailbox),
            unread_count: r.unread_count,
            pending_ack_count: r.pending_ack_count,
            overdue_ack_count: r.overdue_ack_count,
            interrupt_count: r.interrupt_count,
        }
    }
}

/// Compact session-resumption digest returned by `POST /v1/agent-mail/mailboxes/{id}/resume`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentResumeDigestDto {
    pub mailbox: AgentMailboxDto,
    pub unread_count: u64,
    pub pending_ack_count: u64,
    pub overdue_ack_count: u64,
    pub interrupt_count: u64,
    #[serde(default)]
    pub recent_unread: Vec<AgentInboxItemDto>,
}

impl From<AgentResumeDigest> for AgentResumeDigestDto {
    fn from(d: AgentResumeDigest) -> Self {
        Self {
            mailbox: AgentMailboxDto::from(d.mailbox),
            unread_count: d.unread_count,
            pending_ack_count: d.pending_ack_count,
            overdue_ack_count: d.overdue_ack_count,
            interrupt_count: d.interrupt_count,
            recent_unread: d
                .recent_unread
                .into_iter()
                .map(AgentInboxItemDto::from)
                .collect(),
        }
    }
}

/// Request payload for `POST /v1/agent-mail/channels`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct CreateAgentChannelRequest {
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub member_mailbox_ids: Vec<String>,
}

/// Request payload for `POST /v1/agent-mail/channels/{id}/members`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AddChannelMemberRequest {
    pub mailbox_id: String,
}

/// Wire representation of an [`AgentChannel`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentChannelDto {
    pub id: String,
    pub slug: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub member_mailbox_ids: Vec<String>,
    pub archived: bool,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<AgentChannel> for AgentChannelDto {
    fn from(c: AgentChannel) -> Self {
        Self {
            id: c.id.to_string(),
            slug: c.slug,
            name: c.name,
            description: c.description,
            swarm_id: c.swarm_id,
            member_mailbox_ids: c
                .member_mailbox_ids
                .into_iter()
                .map(|id| id.to_string())
                .collect(),
            archived: c.archived,
            created_by: c.created_by.to_string(),
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

/// Structured content part carried inside an agent message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMessagePartDto {
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
    Data {
        data: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
    BlobRef {
        blob_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filename: Option<String>,
        media_type: String,
        size_bytes: u64,
    },
    Url {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filename: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
    CodeRef {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit: Option<String>,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_line: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end_line: Option<u32>,
    },
}

impl From<AgentMessagePart> for AgentMessagePartDto {
    fn from(p: AgentMessagePart) -> Self {
        match p {
            AgentMessagePart::Text { text, media_type } => Self::Text { text, media_type },
            AgentMessagePart::Data { data, media_type } => Self::Data { data, media_type },
            AgentMessagePart::BlobRef {
                blob_sha256,
                filename,
                media_type,
                size_bytes,
            } => Self::BlobRef {
                blob_sha256,
                filename,
                media_type,
                size_bytes,
            },
            AgentMessagePart::Url {
                url,
                filename,
                media_type,
            } => Self::Url {
                url,
                filename,
                media_type,
            },
            AgentMessagePart::CodeRef {
                repo,
                branch,
                commit,
                path,
                start_line,
                end_line,
            } => Self::CodeRef {
                repo,
                branch,
                commit,
                path,
                start_line,
                end_line,
            },
        }
    }
}

impl From<AgentMessagePartDto> for AgentMessagePart {
    fn from(p: AgentMessagePartDto) -> Self {
        match p {
            AgentMessagePartDto::Text { text, media_type } => Self::Text { text, media_type },
            AgentMessagePartDto::Data { data, media_type } => Self::Data { data, media_type },
            AgentMessagePartDto::BlobRef {
                blob_sha256,
                filename,
                media_type,
                size_bytes,
            } => Self::BlobRef {
                blob_sha256,
                filename,
                media_type,
                size_bytes,
            },
            AgentMessagePartDto::Url {
                url,
                filename,
                media_type,
            } => Self::Url {
                url,
                filename,
                media_type,
            },
            AgentMessagePartDto::CodeRef {
                repo,
                branch,
                commit,
                path,
                start_line,
                end_line,
            } => Self::CodeRef {
                repo,
                branch,
                commit,
                path,
                start_line,
                end_line,
            },
        }
    }
}

/// Immutable snapshot of sender runtime and repo context captured at send time.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SenderContextSnapshotDto {
    pub runtime: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
}

impl From<SenderContextSnapshot> for SenderContextSnapshotDto {
    fn from(s: SenderContextSnapshot) -> Self {
        Self {
            runtime: s.runtime.as_str().to_owned(),
            machine_id: s.machine_id,
            git_branch: s.git_branch,
            role: s.role,
            swarm_id: s.swarm_id,
        }
    }
}

/// Request payload for `POST /v1/agent-mail/messages`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SendAgentMessageRequest {
    pub sender_mailbox_id: String,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    /// Semantic intent (`chat`, `request`, `response`, `handoff`, `status`, `question`, `decision`, `artifact`, `a2a_task`, `system`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Delivery urgency (`low`, `normal`, `high`, `interrupt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default)]
    pub parts: Vec<AgentMessagePartDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub requires_ack: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_deadline_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub metadata: Value,
}

/// Wire representation of an [`AgentMessage`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentMessageDto {
    pub id: String,
    pub thread_id: String,
    pub sender_mailbox_id: String,
    pub sender_handle: String,
    pub sender_context: SenderContextSnapshotDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default)]
    pub to_mailbox_ids: Vec<String>,
    #[serde(default)]
    pub cc_mailbox_ids: Vec<String>,
    pub kind: String,
    pub priority: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default)]
    pub parts: Vec<AgentMessagePartDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub requires_ack: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ack_deadline_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub metadata: Value,
    pub created_at: DateTime<Utc>,
}

impl From<AgentMessage> for AgentMessageDto {
    fn from(m: AgentMessage) -> Self {
        Self {
            id: m.id.to_string(),
            thread_id: m.thread_id.to_string(),
            sender_mailbox_id: m.sender_mailbox_id.to_string(),
            sender_handle: m.sender_handle,
            sender_context: SenderContextSnapshotDto::from(m.sender_context),
            channel_id: m.channel_id.map(|id| id.to_string()),
            to_mailbox_ids: m
                .to_mailbox_ids
                .into_iter()
                .map(|id| id.to_string())
                .collect(),
            cc_mailbox_ids: m
                .cc_mailbox_ids
                .into_iter()
                .map(|id| id.to_string())
                .collect(),
            kind: m.kind.as_str().to_owned(),
            priority: m.priority.as_str().to_owned(),
            subject: m.subject,
            parts: m.parts.into_iter().map(AgentMessagePartDto::from).collect(),
            in_reply_to: m.in_reply_to.map(|id| id.to_string()),
            task_id: m.task_id.map(|id| id.to_string()),
            correlation_id: m.correlation_id,
            idempotency_key: m.idempotency_key,
            requires_ack: m.requires_ack,
            ack_deadline_at: m.ack_deadline_at,
            expires_at: m.expires_at,
            metadata: m.metadata,
            created_at: m.created_at,
        }
    }
}

/// Wire representation of an [`AgentDelivery`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentDeliveryDto {
    pub id: String,
    pub message_id: String,
    pub thread_id: String,
    pub recipient_mailbox_id: String,
    pub state: String,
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

impl From<AgentDelivery> for AgentDeliveryDto {
    fn from(d: AgentDelivery) -> Self {
        Self {
            id: d.id.to_string(),
            message_id: d.message_id.to_string(),
            thread_id: d.thread_id.to_string(),
            recipient_mailbox_id: d.recipient_mailbox_id.to_string(),
            state: d.state.as_str().to_owned(),
            delivered_at: d.delivered_at,
            read_at: d.read_at,
            acked_at: d.acked_at,
            nack_reason: d.nack_reason,
            expires_at: d.expires_at,
            created_at: d.created_at,
            updated_at: d.updated_at,
        }
    }
}

/// Response returned by `POST /v1/agent-mail/messages`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SendAgentMessageResponseDto {
    pub message: AgentMessageDto,
    pub deliveries: Vec<AgentDeliveryDto>,
    pub idempotent_replay: bool,
}

impl From<SendAgentMessageResult> for SendAgentMessageResponseDto {
    fn from(r: SendAgentMessageResult) -> Self {
        Self {
            message: AgentMessageDto::from(r.message),
            deliveries: r
                .deliveries
                .into_iter()
                .map(AgentDeliveryDto::from)
                .collect(),
            idempotent_replay: r.idempotent_replay,
        }
    }
}

/// Joined inbox item pairing a recipient delivery receipt with its message.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentInboxItemDto {
    pub delivery: AgentDeliveryDto,
    pub message: AgentMessageDto,
}

impl From<AgentInboxItem> for AgentInboxItemDto {
    fn from(item: AgentInboxItem) -> Self {
        Self {
            delivery: AgentDeliveryDto::from(item.delivery),
            message: AgentMessageDto::from(item.message),
        }
    }
}

/// Ordered conversation view returned by `GET /v1/agent-mail/threads/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentThreadDetailDto {
    pub thread_id: String,
    pub messages: Vec<AgentMessageDto>,
    #[serde(default)]
    pub deliveries: Vec<AgentDeliveryDto>,
}

impl From<AgentThreadDetail> for AgentThreadDetailDto {
    fn from(t: AgentThreadDetail) -> Self {
        Self {
            thread_id: t.thread_id.to_string(),
            messages: t.messages.into_iter().map(AgentMessageDto::from).collect(),
            deliveries: t
                .deliveries
                .into_iter()
                .map(AgentDeliveryDto::from)
                .collect(),
        }
    }
}

/// Request body for `POST /v1/agent-mail/deliveries/{id}/nack`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct NackDeliveryRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Converts [`AgentLivenessState`] to its canonical snake_case wire representation.
#[must_use]
pub const fn agent_liveness_to_str(state: AgentLivenessState) -> &'static str {
    match state {
        AgentLivenessState::Online => "online",
        AgentLivenessState::Stale => "stale",
        AgentLivenessState::Offline => "offline",
    }
}

/// Converts [`AgentDeliveryState`] to its canonical snake_case wire representation.
#[must_use]
pub const fn agent_delivery_state_to_str(state: AgentDeliveryState) -> &'static str {
    state.as_str()
}

/// Parses an [`AgentRuntimeKind`] from its canonical snake_case wire string.
pub fn parse_agent_runtime(raw: &str) -> Result<AgentRuntimeKind, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "codex" => Ok(AgentRuntimeKind::Codex),
        "claude" => Ok(AgentRuntimeKind::Claude),
        "agy" => Ok(AgentRuntimeKind::Agy),
        "a2a_remote" => Ok(AgentRuntimeKind::A2aRemote),
        "custom" => Ok(AgentRuntimeKind::Custom),
        other => Err(ApiError::bad_request(
            "agent_mailbox.invalid_runtime",
            format!(
                "unknown agent runtime '{other}'; expected one of codex, claude, agy, a2a_remote, custom"
            ),
        )),
    }
}

/// Parses an [`AgentMailboxStatus`] from its canonical snake_case wire string.
pub fn parse_agent_mailbox_status(raw: &str) -> Result<AgentMailboxStatus, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "active" => Ok(AgentMailboxStatus::Active),
        "dormant" => Ok(AgentMailboxStatus::Dormant),
        "archived" => Ok(AgentMailboxStatus::Archived),
        other => Err(ApiError::bad_request(
            "agent_mailbox.invalid_status",
            format!("unknown mailbox status '{other}'; expected one of active, dormant, archived"),
        )),
    }
}

/// Parses an [`AgentMessageKind`] from its canonical snake_case wire string.
pub fn parse_agent_message_kind(raw: &str) -> Result<AgentMessageKind, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "chat" => Ok(AgentMessageKind::Chat),
        "request" => Ok(AgentMessageKind::Request),
        "response" => Ok(AgentMessageKind::Response),
        "handoff" => Ok(AgentMessageKind::Handoff),
        "status" => Ok(AgentMessageKind::Status),
        "question" => Ok(AgentMessageKind::Question),
        "decision" => Ok(AgentMessageKind::Decision),
        "artifact" => Ok(AgentMessageKind::Artifact),
        "a2a_task" => Ok(AgentMessageKind::A2aTask),
        "system" => Ok(AgentMessageKind::System),
        other => Err(ApiError::bad_request(
            "agent_message.invalid_kind",
            format!(
                "unknown message kind '{other}'; expected one of chat, request, response, handoff, status, question, decision, artifact, a2a_task, system"
            ),
        )),
    }
}

/// Parses an [`AgentMessagePriority`] from its canonical snake_case wire string.
pub fn parse_agent_message_priority(raw: &str) -> Result<AgentMessagePriority, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => Ok(AgentMessagePriority::Low),
        "normal" => Ok(AgentMessagePriority::Normal),
        "high" => Ok(AgentMessagePriority::High),
        "interrupt" => Ok(AgentMessagePriority::Interrupt),
        other => Err(ApiError::bad_request(
            "agent_message.invalid_priority",
            format!(
                "unknown message priority '{other}'; expected one of low, normal, high, interrupt"
            ),
        )),
    }
}
