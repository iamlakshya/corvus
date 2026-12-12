//! JSON Schema definitions and tool annotations for Corvus Agent Mail MCP tools.
//!
//! All tools operate strictly on the workspace-scoped agent coordination plane
//! (`account_id: None`) and accept explicit `mailbox_id` and/or `(runtime, session_id)`
//! identity parameters so a single shared MCP server process can safely serve multiple
//! concurrent agent sessions (e.g., Codex `mcp_connection_sharing` + `PreToolUse` hooks).

use core_model::{
    AgentMailboxStatus, AgentMessageKind, AgentMessagePart, AgentMessagePriority, AgentRuntimeKind,
};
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
use crate::schemas::build_tool;

const RUNTIME_ENUM: [&str; 5] = ["codex", "claude", "agy", "a2a_remote", "custom"];
const STATUS_ENUM: [&str; 3] = ["active", "dormant", "archived"];
const KIND_ENUM: [&str; 10] = [
    "chat", "request", "response", "handoff", "status", "question", "decision", "artifact",
    "a2a_task", "system",
];
const PRIORITY_ENUM: [&str; 4] = ["low", "normal", "high", "interrupt"];

/// Returns the catalog of Corvus Agent Mail MCP tool definitions prior to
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
                "properties": {
                    "mailbox_id": { "type": "string" },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string" },
                    "recent_limit": { "type": "integer", "minimum": 0, "maximum": 50 }
                }
            }),
            true,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAILBOX_DEACTIVATE,
            "Transition an owned agent mailbox from Active to Dormant. Dormant mailboxes remain addressable and continue queueing incoming messages.",
            json!({
                "type": "object",
                "properties": {
                    "mailbox_id": { "type": "string" },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string" }
                }
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAILBOX_ARCHIVE,
            "Permanently archive an owned agent mailbox (terminal state; future direct messages to this mailbox are rejected with 410 Gone).",
            json!({
                "type": "object",
                "properties": {
                    "mailbox_id": { "type": "string" },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string" }
                }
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
                "properties": {
                    "sender_mailbox_id": { "type": "string" },
                    "mailbox_id": { "type": "string", "description": "Optional alias for sender_mailbox_id when injected by hooks." },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string" },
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
                    "kind": { "type": "string", "enum": KIND_ENUM },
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
                }
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_AGENT_MAIL_INBOX,
            "Poll an owned agent mailbox's inbox with optional filters. Untrusted peer message subjects, text, and structured payloads are wrapped in CSPRNG spotlighting delimiters.",
            json!({
                "type": "object",
                "properties": {
                    "mailbox_id": { "type": "string" },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string" },
                    "unread_only": { "type": "boolean" },
                    "requires_ack_only": { "type": "boolean" },
                    "min_priority": { "type": "string", "enum": PRIORITY_ENUM },
                    "kind": { "type": "string", "enum": KIND_ENUM },
                    "channel_id": { "type": "string" },
                    "thread_id": { "type": "string" },
                    "include_expired": { "type": "boolean" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "mark_delivered": { "type": "boolean" }
                }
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
                "properties": {
                    "thread_id": { "type": "string" },
                    "mailbox_id": { "type": "string" },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                }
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
                "properties": {
                    "delivery_id": { "type": "string" },
                    "mailbox_id": { "type": "string" },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string" }
                }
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
                "properties": {
                    "delivery_id": { "type": "string" },
                    "reason": { "type": "string" },
                    "mailbox_id": { "type": "string" },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string" }
                }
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
                "properties": {
                    "channel": { "type": "string", "description": "Target channel (#slug, slug, or ach_...)." },
                    "channel_id": { "type": "string" },
                    "channel_slug": { "type": "string" },
                    "mailbox_id": { "type": "string" },
                    "runtime": { "type": "string", "enum": RUNTIME_ENUM },
                    "session_id": { "type": "string" }
                }
            }),
            false,
            false,
        ),
        build_tool(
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
        build_tool(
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
    #[serde(default)]
    pub mailbox_id: Option<String>,
    #[serde(default)]
    pub runtime: Option<AgentRuntimeKind>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MailboxEnableArgs {
    pub handle: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub runtime: AgentRuntimeKind,
    pub session_id: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub parent_mailbox_id: Option<String>,
    #[serde(default)]
    pub workspace_root: Option<String>,
    #[serde(default)]
    pub git_repo: Option<String>,
    #[serde(default)]
    pub git_branch: Option<String>,
    #[serde(default)]
    pub machine_id: Option<String>,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub heartbeat_ttl_secs: Option<u64>,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MailboxStatusArgs {
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
    #[serde(default)]
    pub recent_limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MailboxPeersArgs {
    #[serde(default)]
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub status: Option<AgentMailboxStatus>,
    #[serde(default)]
    pub runtime: Option<AgentRuntimeKind>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub capability: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub git_repo: Option<String>,
    #[serde(default)]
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
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub commit: Option<String>,
    pub path: String,
    #[serde(default)]
    pub start_line: Option<u32>,
    #[serde(default)]
    pub end_line: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AgentMailSendArgs {
    #[serde(default)]
    pub sender_mailbox_id: Option<String>,
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub data: Option<Value>,
    #[serde(default)]
    pub code_ref: Option<CodeRefArg>,
    #[serde(default)]
    pub parts: Vec<AgentMessagePart>,
    #[serde(default)]
    pub kind: AgentMessageKind,
    #[serde(default)]
    pub priority: AgentMessagePriority,
    #[serde(default)]
    pub requires_ack: bool,
    #[serde(default)]
    pub ack_deadline_secs: Option<u64>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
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
    #[serde(default)]
    pub min_priority: Option<AgentMessagePriority>,
    #[serde(default)]
    pub kind: Option<AgentMessageKind>,
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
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
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(flatten)]
    pub identity: MailboxIdentityArgs,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ChannelCreateArgs {
    pub slug: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub member_mailbox_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ChannelJoinArgs {
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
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
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub data: Option<Value>,
    #[serde(default)]
    pub context_id: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub return_immediately: Option<bool>,
}
