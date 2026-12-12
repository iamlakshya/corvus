//! JSON Schema definitions, argument structs, and tool annotations for Corvus Agent Mail
//! and outbound A2A MCP tools.
//!
//! All Agent Mail tools operate strictly on the workspace-scoped agent coordination plane
//! (`account_id: None`) and accept explicit `mailbox_id` and/or `(runtime, session_id)`
//! identity parameters so a single shared MCP server process can safely serve multiple
//! concurrent agent sessions (e.g., Codex `mcp_connection_sharing` + `PreToolUse` hooks).

use core_model::{
    AgentMailboxStatus, AgentMessageKind, AgentMessagePart, AgentMessagePriority, AgentRuntimeKind,
};
use rmcp::ErrorData as McpError;
use rmcp::model::Tool;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::agent_a2a::{TOOL_AGENT_A2A_DISCOVER, TOOL_AGENT_A2A_SEND};
use crate::agent_tools::{
    TOOL_AGENT_CHANNEL_CREATE, TOOL_AGENT_CHANNEL_JOIN, TOOL_AGENT_MAIL_ACK, TOOL_AGENT_MAIL_INBOX,
    TOOL_AGENT_MAIL_NACK, TOOL_AGENT_MAIL_READ_THREAD, TOOL_AGENT_MAIL_SEND,
    TOOL_AGENT_MAILBOX_ARCHIVE, TOOL_AGENT_MAILBOX_DEACTIVATE, TOOL_AGENT_MAILBOX_ENABLE,
    TOOL_AGENT_MAILBOX_PEERS, TOOL_AGENT_MAILBOX_STATUS,
};
use crate::schemas::{build_open_world_tool, build_tool};

const RUNTIME_ENUM: [&str; 5] = ["codex", "claude", "agy", "a2a_remote", "custom"];
const STATUS_ENUM: [&str; 3] = ["active", "dormant", "archived"];
const SEND_KIND_ENUM: [&str; 9] = [
    "chat", "request", "response", "handoff", "status", "question", "decision", "artifact",
    "a2a_task",
];
const FILTER_KIND_ENUM: [&str; 10] = [
    "chat", "request", "response", "handoff", "status", "question", "decision", "artifact",
    "a2a_task", "system",
];
const PRIORITY_ENUM: [&str; 4] = ["low", "normal", "high", "interrupt"];

/// Injects standard multi-session mailbox identity properties (`mailbox_id`, `runtime`,
/// `session_id`) into a tool's JSON Schema `properties` object without overriding custom entries.
fn with_mailbox_identity(mut props: Value) -> Value {
    if let Some(map) = props.as_object_mut() {
        map.entry("mailbox_id")
            .or_insert_with(|| json!({ "type": "string" }));
        map.entry("runtime")
            .or_insert_with(|| json!({ "type": "string", "enum": RUNTIME_ENUM }));
        map.entry("session_id")
            .or_insert_with(|| json!({ "type": "string" }));
    }
    props
}

/// Returns the catalog of Corvus Agent Mail and outbound A2A MCP tool definitions prior to
/// dynamic workspace-permission (`L1 ∩ L4`) filtering.
#[must_use]
pub(crate) fn agent_tool_definitions() -> Vec<Tool> {
    vec![
        build_tool(
            TOOL_AGENT_MAILBOX_ENABLE,
            "Opt-in create or reactivate an agent mailbox for (runtime, session_id) with handle, role, capabilities, tags, swarm, and git/workspace context.",
            json!({
                "type": "object",
                "required": ["handle", "session_id"],
                "properties": {
                    "handle": { "type": "string", "description": "Unique agent handle ([a-z0-9._-], 1..=128 chars)." },
                    "display_name": { "type": "string" },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string", "description": "Harness session identifier (commonly injected by PreToolUse hooks)." },
                    "role": { "type": "string" },
                    "capabilities": { "type": "array", "items": { "type": "string" } },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "swarm_id": { "type": "string" },
                    "parent_mailbox_id": { "type": "string" },
                    "workspace_root": { "type": "string" },
                    "git_repo": { "type": "string" },
                    "git_branch": { "type": "string" },
                    "machine_id": { "type": "string" },
                    "transcript_path": { "type": "string" },
                    "heartbeat_ttl_secs": { "type": "integer", "minimum": 1 },
                    "metadata": { "type": "object" }
                }
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAILBOX_STATUS,
            "Inspect an owned agent mailbox's status, liveness, unread/pending-ack counters, and CSPRNG-spotlighted recent unread digest (by mailbox_id or runtime+session_id).",
            json!({
                "type": "object",
                "properties": with_mailbox_identity(json!({
                    "recent_limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }))
            }),
            true,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAILBOX_DEACTIVATE,
            "Transition an owned agent mailbox from Active to Dormant. Dormant mailboxes remain addressable and continue queueing incoming messages.",
            json!({
                "type": "object",
                "properties": with_mailbox_identity(json!({}))
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAILBOX_ARCHIVE,
            "Permanently archive an owned agent mailbox (terminal state; future direct messages to this mailbox are rejected with 410 Gone).",
            json!({
                "type": "object",
                "properties": with_mailbox_identity(json!({}))
            }),
            false,
            true,
        ),
        build_tool(
            TOOL_AGENT_MAILBOX_PEERS,
            "Discover peer agent mailboxes (filtered by swarm_id, status, runtime, role, capability, tag, or repo/branch) and named group channels.",
            json!({
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" },
                    "status": { "type": "string", "enum": STATUS_ENUM },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "role": { "type": "string" },
                    "capability": { "type": "string" },
                    "tag": { "type": "string" },
                    "git_repo": { "type": "string" },
                    "git_branch": { "type": "string" },
                    "include_archived": { "type": "boolean" },
                    "include_channels": { "type": "boolean" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }),
            true,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAIL_SEND,
            "Send an agent-to-agent message from sender_mailbox_id (or runtime+session_id) to @handle, amx_..., role:<role>, cap:<capability>, cc, or #channel / ach_....",
            json!({
                "type": "object",
                "properties": with_mailbox_identity(json!({
                    "sender_mailbox_id": { "type": "string" },
                    "mailbox_id": { "type": "string", "description": "Optional alias for sender_mailbox_id when injected by hooks." },
                    "to": { "type": "array", "items": { "type": "string" } },
                    "cc": { "type": "array", "items": { "type": "string" } },
                    "channel": { "type": "string", "description": "Target channel selector (#slug, slug, or ach_...)." },
                    "subject": { "type": "string" },
                    "text": { "type": "string" },
                    "data": { "description": "Optional structured JSON payload attached as a Data part." },
                    "code_ref": {
                        "type": "object",
                        "required": ["path"],
                        "properties": {
                            "repo": { "type": "string" },
                            "branch": { "type": "string" },
                            "commit": { "type": "string" },
                            "path": { "type": "string" },
                            "start_line": { "type": "integer", "minimum": 1 },
                            "end_line": { "type": "integer", "minimum": 1 }
                        }
                    },
                    "parts": { "type": "array", "items": { "type": "object" } },
                    "kind": { "type": "string", "enum": SEND_KIND_ENUM },
                    "priority": { "type": "string", "enum": PRIORITY_ENUM },
                    "requires_ack": { "type": "boolean" },
                    "ack_deadline_secs": { "type": "integer", "minimum": 1 },
                    "ttl_secs": { "type": "integer", "minimum": 1 },
                    "in_reply_to": { "type": "string" },
                    "thread_id": { "type": "string" },
                    "task_id": { "type": "string" },
                    "correlation_id": { "type": "string" },
                    "idempotency_key": { "type": "string" },
                    "metadata": { "type": "object" }
                }))
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAIL_INBOX,
            "Poll an owned agent mailbox's inbox with optional filters. Untrusted peer message subjects, text, and structured payloads are wrapped in CSPRNG spotlighting delimiters.",
            json!({
                "type": "object",
                "properties": with_mailbox_identity(json!({
                    "unread_only": { "type": "boolean" },
                    "requires_ack_only": { "type": "boolean" },
                    "min_priority": { "type": "string", "enum": PRIORITY_ENUM },
                    "kind": { "type": "string", "enum": FILTER_KIND_ENUM },
                    "channel_id": { "type": "string" },
                    "thread_id": { "type": "string" },
                    "include_expired": { "type": "boolean" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "mark_delivered": { "type": "boolean" }
                }))
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAIL_READ_THREAD,
            "Read all messages and per-recipient delivery receipts in an agent mail thread, with untrusted peer content wrapped in CSPRNG spotlighting delimiters.",
            json!({
                "type": "object",
                "required": ["thread_id"],
                "properties": with_mailbox_identity(json!({
                    "thread_id": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                }))
            }),
            true,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAIL_ACK,
            "Acknowledge a received agent mail delivery by delivery_id (transitions delivery state to Acked).",
            json!({
                "type": "object",
                "required": ["delivery_id"],
                "properties": with_mailbox_identity(json!({
                    "delivery_id": { "type": "string" }
                }))
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAIL_NACK,
            "Negatively acknowledge a received agent mail delivery by delivery_id with an optional reason (transitions delivery state to Nacked).",
            json!({
                "type": "object",
                "required": ["delivery_id"],
                "properties": with_mailbox_identity(json!({
                    "delivery_id": { "type": "string" },
                    "reason": { "type": "string" }
                }))
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_AGENT_CHANNEL_CREATE,
            "Create a named group #channel for fan-out agent messaging.",
            json!({
                "type": "object",
                "required": ["slug"],
                "properties": {
                    "slug": { "type": "string" },
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "swarm_id": { "type": "string" },
                    "member_mailbox_ids": { "type": "array", "items": { "type": "string" } }
                }
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_AGENT_CHANNEL_JOIN,
            "Join an owned agent mailbox (by mailbox_id or runtime+session_id) to a named group #channel (by #slug or ach_...).",
            json!({
                "type": "object",
                "properties": with_mailbox_identity(json!({
                    "channel": { "type": "string", "description": "Target channel (#slug, slug, or ach_...)." },
                    "channel_id": { "type": "string" },
                    "channel_slug": { "type": "string" }
                }))
            }),
            false,
            false,
        ),
        build_open_world_tool(
            TOOL_AGENT_A2A_DISCOVER,
            "Fetch an external Google A2A v1.0 Agent Card (<agent_url>/.well-known/agent-card.json or an explicit .json card URL) through the SSRF-safe HTTP client. Untrusted remote card fields are wrapped in CSPRNG spotlighting delimiters.",
            json!({
                "type": "object",
                "required": ["agent_url"],
                "properties": {
                    "agent_url": {
                        "type": "string",
                        "description": "Base URL of a remote Google A2A v1.0 agent (fetches /.well-known/agent-card.json) or an explicit .json Agent Card URL."
                    }
                }
            }),
            true,
            false,
        ),
        build_open_world_tool(
            TOOL_AGENT_A2A_SEND,
            "Send an outbound Google A2A v1.0 HTTP+JSON message (POST <agent_url>/message:send) with text and/or structured JSON data through the SSRF-safe HTTP client. Untrusted remote task and message outputs are wrapped in CSPRNG spotlighting delimiters.",
            json!({
                "type": "object",
                "required": ["agent_url"],
                "properties": {
                    "agent_url": {
                        "type": "string",
                        "description": "Base URL of a remote Google A2A v1.0 agent endpoint (POSTs to <agent_url>/message:send)."
                    },
                    "text": {
                        "type": "string",
                        "description": "Optional text content part (at least one of text or data is required)."
                    },
                    "data": {
                        "description": "Optional structured JSON data content part (at least one of text or data is required)."
                    },
                    "context_id": {
                        "type": "string",
                        "description": "Optional A2A contextId for multi-turn conversation continuity."
                    },
                    "task_id": {
                        "type": "string",
                        "description": "Optional A2A taskId to continue an existing remote task."
                    },
                    "return_immediately": {
                        "type": "boolean",
                        "description": "Optional A2A configuration.returnImmediately flag requesting non-blocking submission."
                    }
                }
            }),
            false,
            false,
        ),
    ]
}

const fn default_limit() -> u32 {
    25
}

const fn default_thread_limit() -> u32 {
    50
}

const fn default_true() -> bool {
    true
}

/// Multi-session mailbox identity selector accepting either `mailbox_id` or `(runtime, session_id)`.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct MailboxIdentityArgs {
    pub mailbox_id: Option<String>,
    pub runtime: Option<AgentRuntimeKind>,
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MailboxEnableArgs {
    pub handle: String,
    pub display_name: Option<String>,
    #[serde(default)]
    pub runtime: AgentRuntimeKind,
    pub session_id: String,
    pub role: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub swarm_id: Option<String>,
    pub parent_mailbox_id: Option<String>,
    pub workspace_root: Option<String>,
    pub git_repo: Option<String>,
    pub git_branch: Option<String>,
    pub machine_id: Option<String>,
    pub transcript_path: Option<String>,
    pub heartbeat_ttl_secs: Option<u64>,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MailboxStatusArgs {
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
    pub recent_limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MailboxPeersArgs {
    pub swarm_id: Option<String>,
    pub status: Option<AgentMailboxStatus>,
    pub runtime: Option<AgentRuntimeKind>,
    pub role: Option<String>,
    pub capability: Option<String>,
    pub tag: Option<String>,
    pub git_repo: Option<String>,
    pub git_branch: Option<String>,
    #[serde(default)]
    pub include_archived: bool,
    #[serde(default = "default_true")]
    pub include_channels: bool,
    #[serde(default = "default_limit")]
    pub limit: u32,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CodeRefArg {
    pub repo: Option<String>,
    pub branch: Option<String>,
    pub commit: Option<String>,
    pub path: String,
    pub start_line: Option<u32>,
    pub end_line: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AgentMailSendParts {
    pub text: Option<String>,
    pub data: Option<Value>,
    pub code_ref: Option<CodeRefArg>,
    #[serde(default)]
    pub parts: Vec<AgentMessagePart>,
}

impl AgentMailSendParts {
    pub(crate) fn into_parts(self) -> Result<Vec<AgentMessagePart>, McpError> {
        let mut parts = Vec::new();
        if let Some(text) = self.text
            && !text.is_empty()
        {
            parts.push(AgentMessagePart::Text {
                text,
                media_type: None,
            });
        }
        if let Some(data) = self.data
            && !data.is_null()
        {
            parts.push(AgentMessagePart::Data {
                data,
                media_type: Some("application/json".to_owned()),
            });
        }
        if let Some(code_ref) = self.code_ref {
            let path = code_ref.path.trim().to_owned();
            if path.is_empty() {
                return Err(McpError::invalid_params(
                    "code_ref.path must not be empty",
                    None,
                ));
            }
            parts.push(AgentMessagePart::CodeRef {
                repo: trim_opt(code_ref.repo),
                branch: trim_opt(code_ref.branch),
                commit: trim_opt(code_ref.commit),
                path,
                start_line: code_ref.start_line,
                end_line: code_ref.end_line,
            });
        }
        parts.extend(self.parts);
        Ok(parts)
    }
}

fn trim_opt(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

#[derive(Debug, Deserialize)]
pub(crate) struct AgentMailSendArgs {
    pub sender_mailbox_id: Option<String>,
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    pub channel: Option<String>,
    pub subject: Option<String>,
    #[serde(flatten)]
    pub content: AgentMailSendParts,
    #[serde(default)]
    pub kind: AgentMessageKind,
    #[serde(default)]
    pub priority: AgentMessagePriority,
    #[serde(default)]
    pub requires_ack: bool,
    pub ack_deadline_secs: Option<u64>,
    pub ttl_secs: Option<u64>,
    pub in_reply_to: Option<String>,
    pub thread_id: Option<String>,
    pub task_id: Option<String>,
    pub correlation_id: Option<String>,
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AgentMailInboxArgs {
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
    #[serde(default)]
    pub unread_only: bool,
    #[serde(default)]
    pub requires_ack_only: bool,
    pub min_priority: Option<AgentMessagePriority>,
    pub kind: Option<AgentMessageKind>,
    pub channel_id: Option<String>,
    pub thread_id: Option<String>,
    #[serde(default)]
    pub include_expired: bool,
    #[serde(default = "default_limit")]
    pub limit: u32,
    #[serde(default = "default_true")]
    pub mark_delivered: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AgentMailReadThreadArgs {
    pub thread_id: String,
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
    #[serde(default = "default_thread_limit")]
    pub limit: u32,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AgentMailAckArgs {
    pub delivery_id: String,
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AgentMailNackArgs {
    pub delivery_id: String,
    pub reason: Option<String>,
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ChannelCreateArgs {
    pub slug: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub member_mailbox_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ChannelJoinArgs {
    pub channel: Option<String>,
    pub channel_id: Option<String>,
    pub channel_slug: Option<String>,
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AgentA2aDiscoverArgs {
    pub agent_url: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AgentA2aSendArgs {
    pub agent_url: String,
    pub text: Option<String>,
    pub data: Option<Value>,
    pub context_id: Option<String>,
    pub task_id: Option<String>,
    pub return_immediately: Option<bool>,
}
