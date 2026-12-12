//! JSON Schema definitions and tool annotations for all Corvus MCP tools.

use std::sync::Arc;

use rmcp::model::{Tool, ToolAnnotations};
use serde_json::{Map, Value, json};

use crate::agent_schemas::agent_tool_definitions;
use crate::tools::{
    TOOL_APPROVALS_DECIDE, TOOL_APPROVALS_LIST, TOOL_MAIL_DRAFT_CREATE, TOOL_MAIL_LIST_THREADS,
    TOOL_MAIL_READ_THREAD_CONTEXT, TOOL_MAIL_SEARCH, TOOL_MAIL_SEND, TOOL_MAIL_TRIAGE,
    TOOL_WORKSPACE_CAPABILITIES,
};

/// Returns the complete catalog of Corvus MCP tool definitions prior to
/// dynamic `EffectivePermissions` filtering.
#[must_use]
pub(crate) fn all_tool_definitions() -> Vec<Tool> {
    let mut tools = vec![
        build_tool(
            TOOL_WORKSPACE_CAPABILITIES,
            "Inspect caller principal identity, send mode, permitted MCP tools, and per-account EffectivePermissions.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
            false,
        ),
        build_tool(
            TOOL_MAIL_LIST_THREADS,
            "List visible email threads for an account. Untrusted subjects and snippets are CSPRNG-spotlighted.",
            json!({
                "type": "object",
                "required": ["account_id"],
                "properties": {
                    "account_id": { "type": "string" },
                    "unread_only": { "type": "boolean" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }),
            true,
            false,
        ),
        build_tool(
            TOOL_MAIL_READ_THREAD_CONTEXT,
            "Read deduplicated thread context turns and attachment metadata wrapped in CSPRNG prompt-injection spotlighting delimiters.",
            json!({
                "type": "object",
                "required": ["account_id", "thread_id"],
                "properties": {
                    "account_id": { "type": "string" },
                    "thread_id": { "type": "string" }
                }
            }),
            true,
            false,
        ),
        build_tool(
            TOOL_MAIL_SEARCH,
            "Execute hybrid/lexical search across permitted accounts and containers with CSPRNG-spotlighted hits.",
            json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "account_ids": { "type": "array", "items": { "type": "string" } },
                    "mode": { "type": "string", "enum": ["lexical", "semantic", "hybrid", "remote"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }),
            true,
            false,
        ),
        build_tool(
            TOOL_MAIL_DRAFT_CREATE,
            "Create a mutable email draft owned by the caller principal.",
            json!({
                "type": "object",
                "required": ["account_id", "subject", "body_markdown"],
                "properties": {
                    "account_id": { "type": "string" },
                    "to": { "type": "array", "items": { "type": "string" } },
                    "cc": { "type": "array", "items": { "type": "string" } },
                    "subject": { "type": "string" },
                    "body_markdown": { "type": "string" },
                    "thread_id": { "type": "string" },
                    "in_reply_to_message_id": { "type": "string" }
                }
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_MAIL_TRIAGE,
            "Apply a reversible 7-day triage action (mark_read, mark_unread, star, unstar, archive, trash, mark_spam).",
            json!({
                "type": "object",
                "required": ["account_id", "message_id", "action"],
                "properties": {
                    "account_id": { "type": "string" },
                    "message_id": { "type": "string" },
                    "action": {
                        "type": "string",
                        "enum": ["mark_read", "mark_unread", "star", "unstar", "archive", "trash", "mark_spam"]
                    }
                }
            }),
            false,
            false,
        ),
        build_tool(
            TOOL_MAIL_SEND,
            "Send an email strictly through GuardrailGate (VerifiedOutbound witness or headless ApprovalQueue depending on SendMode).",
            json!({
                "type": "object",
                "required": ["account_id", "to", "subject", "body_markdown"],
                "properties": {
                    "account_id": { "type": "string" },
                    "to": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "cc": { "type": "array", "items": { "type": "string" } },
                    "subject": { "type": "string" },
                    "body_markdown": { "type": "string" },
                    "idempotency_key": { "type": "string" }
                }
            }),
            false,
            true,
        ),
        build_tool(
            TOOL_APPROVALS_LIST,
            "List outbound send approval requests visible to the caller principal.",
            json!({
                "type": "object",
                "properties": {
                    "status": { "type": "string", "enum": ["pending", "approved", "rejected", "expired", "dispatched"] },
                    "account_id": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }),
            true,
            false,
        ),
        build_tool(
            TOOL_APPROVALS_DECIDE,
            "Approve (dispatch via VerifiedOutbound) or reject a pending outbound send approval request.",
            json!({
                "type": "object",
                "required": ["approval_id", "decision"],
                "properties": {
                    "approval_id": { "type": "string" },
                    "decision": { "type": "string", "enum": ["approve", "reject"] },
                    "review_note": { "type": "string" }
                }
            }),
            false,
            true,
        ),
    ];
    tools.extend(agent_tool_definitions());
    tools
}

pub(crate) fn build_tool(
    name: &'static str,
    description: &'static str,
    schema: Value,
    read_only: bool,
    destructive: bool,
) -> Tool {
    build_tool_with_hints(name, description, schema, read_only, destructive, false)
}

pub(crate) fn build_open_world_tool(
    name: &'static str,
    description: &'static str,
    schema: Value,
    read_only: bool,
    destructive: bool,
) -> Tool {
    build_tool_with_hints(name, description, schema, read_only, destructive, true)
}

fn build_tool_with_hints(
    name: &'static str,
    description: &'static str,
    schema: Value,
    read_only: bool,
    destructive: bool,
    open_world: bool,
) -> Tool {
    let schema_obj = match schema {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    let mut tool = Tool::new(name, description, Arc::new(schema_obj));
    tool.annotations = Some(ToolAnnotations::from_raw(
        None,
        Some(read_only),
        Some(destructive),
        Some(read_only),
        Some(open_world),
    ));
    tool
}
