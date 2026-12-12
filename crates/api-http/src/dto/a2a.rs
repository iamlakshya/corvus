//! Google Agent2Agent (A2A) v1.0 HTTP+JSON interoperability DTOs.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

/// Corvus Agent Mail extension URI advertised in A2A v1.0 Agent Cards and task metadata.
pub const A2A_MAILBOX_EXTENSION_URI: &str = "https://corvus.dev/a2a/extensions/agent-mailbox/v1";

/// Protocol binding entry advertised inside an A2A v1.0 Agent Card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgentInterfaceDto {
    pub url: String,
    pub protocol_binding: String,
    pub protocol_version: String,
}

/// Extension descriptor advertised inside an A2A v1.0 Agent Card's capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgentExtensionDto {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// Capability flags advertised in an A2A v1.0 Agent Card.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgentCapabilitiesDto {
    #[serde(default)]
    pub streaming: bool,
    #[serde(default)]
    pub push_notifications: bool,
    #[serde(default)]
    pub state_transition_history: bool,
    #[serde(default)]
    pub extensions: Vec<A2aAgentExtensionDto>,
}

/// Security scheme entry advertised in an A2A v1.0 Agent Card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aSecuritySchemeDto {
    #[serde(rename = "type")]
    pub scheme_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Skill entry advertised in an A2A v1.0 Agent Card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgentSkillDto {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_modes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_modes: Vec<String>,
}

/// A2A v1.0 Agent Card returned by `/.well-known/agent-card.json` and
/// `/a2a/agents/{handle}/.well-known/agent-card.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aAgentCardDto {
    pub name: String,
    pub description: String,
    pub version: String,
    #[serde(default)]
    pub supported_interfaces: Vec<A2aAgentInterfaceDto>,
    pub capabilities: A2aAgentCapabilitiesDto,
    #[serde(default)]
    pub default_input_modes: Vec<String>,
    #[serde(default)]
    pub default_output_modes: Vec<String>,
    #[serde(default)]
    pub security_schemes: BTreeMap<String, A2aSecuritySchemeDto>,
    #[serde(default)]
    pub skills: Vec<A2aAgentSkillDto>,
}

/// A2A v1.0 message content part carrying exactly one of `text`, `data`, `raw` (base64), or `url`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aPartDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// A2A v1.0 message envelope inside send requests and task history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aMessageDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default = "default_a2a_role")]
    pub role: String,
    #[serde(default)]
    pub parts: Vec<A2aPartDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

fn default_a2a_role() -> String {
    "ROLE_USER".to_owned()
}

/// Optional execution configuration inside an A2A v1.0 `message:send` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aSendMessageConfigurationDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_immediately: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_output_modes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_length: Option<u32>,
}

/// A2A v1.0 HTTP+JSON request payload for `POST /a2a/agents/{handle}/message:send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aSendMessageRequest {
    pub message: A2aMessageDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<A2aSendMessageConfigurationDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Lifecycle status of an A2A v1.0 task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aTaskStatusDto {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<A2aMessageDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<DateTime<Utc>>,
}

/// Structured output artifact attached to an A2A v1.0 task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aArtifactDto {
    pub artifact_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub parts: Vec<A2aPartDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// A2A v1.0 Task resource returned by `message:send`, `tasks/{task_id}`, and `tasks/{task_id}:cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aTaskDto {
    pub id: String,
    pub context_id: String,
    pub status: A2aTaskStatusDto,
    #[serde(default)]
    pub history: Vec<A2aMessageDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<A2aArtifactDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Paginated response returned by A2A v1.0 `ListTasks` (`GET /a2a/agents/{handle}/tasks`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aListTasksResponse {
    pub tasks: Vec<A2aTaskDto>,
    pub total_size: usize,
}

/// Incremental status update emitted inside an A2A v1.0 SSE `StreamResponse` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aTaskStatusUpdateEventDto {
    pub task_id: String,
    pub context_id: String,
    pub status: A2aTaskStatusDto,
    #[serde(rename = "final")]
    pub is_final: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// A2A v1.0 SSE `StreamResponse` frame emitted by `message:stream` and `tasks/{task_id}:subscribe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct A2aStreamResponseDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<A2aTaskDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_update: Option<A2aTaskStatusUpdateEventDto>,
}

/// Outbound A2A v1.0 discovery request payload for `POST /v1/agent-mail/a2a/discover`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct A2aDiscoverRequest {
    /// Base URL of the remote A2A agent (or exact URL ending in `.json`).
    pub agent_url: String,
    /// Optional Bearer token forwarded to authenticated remote Agent Card endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
}

impl std::fmt::Debug for A2aDiscoverRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("A2aDiscoverRequest")
            .field("agent_url", &self.agent_url)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Outbound A2A v1.0 send request payload for `POST /v1/agent-mail/a2a/send`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct A2aOutboundSendRequest {
    /// Base URL of the remote A2A agent (e.g. `https://peer.example/a2a/agents/worker`).
    pub agent_url: String,
    /// Optional local sender mailbox ID (`amx_...`) whose handle is attached in extension metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_mailbox_id: Option<String>,
    /// Optional text content part to send to the remote A2A agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Optional structured JSON data part to send to the remote A2A agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    /// Optional A2A conversation context identifier (`contextId`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// Optional existing A2A task identifier (`taskId`) to continue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Optional Bearer token sent to the remote A2A endpoint (`Authorization: Bearer ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    /// Optional A2A v1.0 `configuration.returnImmediately` flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_immediately: Option<bool>,
}

impl std::fmt::Debug for A2aOutboundSendRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("A2aOutboundSendRequest")
            .field("agent_url", &self.agent_url)
            .field("sender_mailbox_id", &self.sender_mailbox_id)
            .field("text", &self.text)
            .field("data", &self.data)
            .field("context_id", &self.context_id)
            .field("task_id", &self.task_id)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("return_immediately", &self.return_immediately)
            .finish()
    }
}
