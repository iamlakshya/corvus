//! Outbound Google Agent2Agent (A2A) v1.0 discovery and message-send MCP tools.
//!
//! Both tools (`agent_a2a_discover` and `agent_a2a_send`) delegate directly to
//! [`engine::ScopedAgentMail::discover_remote_a2a`] and
//! [`engine::ScopedAgentMail::send_remote_a2a`] for permission checks, HTTPS-by-default
//! SSRF enforcement, bounded response reading, and audit logging, then wrap all untrusted
//! remote JSON keys and strings through [`ResponseSpotlighter`].

use engine::{RemoteA2aDiscoverInput, RemoteA2aSendInput, ScopedWorkspace};
use rmcp::ErrorData as McpError;
use rmcp::model::CallToolResult;
use serde_json::{Value, json};

use crate::agent_schemas::{AgentA2aDiscoverArgs, AgentA2aSendArgs};
use crate::spotlighting::{ResponseSpotlighter, spotlight_json_value};
use crate::tools::{corvus_err_to_mcp, parse_args, spotlighted_tool_result};

/// Canonical MCP tool name for outbound Google A2A v1.0 Agent Card discovery.
pub const TOOL_AGENT_A2A_DISCOVER: &str = "agent_a2a_discover";
/// Canonical MCP tool name for outbound Google A2A v1.0 `message:send`.
pub const TOOL_AGENT_A2A_SEND: &str = "agent_a2a_send";

pub use engine::{MAX_A2A_DISCOVER_BYTES as MAX_A2A_AGENT_CARD_BYTES, MAX_A2A_SEND_RESPONSE_BYTES};

/// Handles `agent_a2a_discover`: fetches a remote Google A2A v1.0 Agent Card via the
/// engine's SSRF-hardened outbound gateway and spotlights all untrusted remote fields.
pub(crate) async fn handle_a2a_discover(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: AgentA2aDiscoverArgs = parse_args(args)?;
    let response = workspace
        .agent_mail()
        .discover_remote_a2a(
            RemoteA2aDiscoverInput {
                agent_url: req.agent_url,
                bearer_token: None,
            },
            None,
        )
        .await
        .map_err(corvus_err_to_mcp)?;

    let mut spotlight = ResponseSpotlighter::new();
    let spotlighted_card = spotlight_json_value(&mut spotlight, &response.payload, 0);

    spotlighted_tool_result(
        json!({
            "card_url": response.endpoint_url,
            "http_status": response.status_code,
            "card": spotlighted_card,
        }),
        spotlight.metadata(),
    )
}

/// Handles `agent_a2a_send`: sends a compliant Google A2A v1.0 HTTP+JSON `message:send`
/// request via the engine's SSRF-hardened outbound gateway and spotlights all untrusted
/// remote task and message outputs.
pub(crate) async fn handle_a2a_send(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: AgentA2aSendArgs = parse_args(args)?;
    let response = workspace
        .agent_mail()
        .send_remote_a2a(
            RemoteA2aSendInput {
                agent_url: req.agent_url,
                sender_mailbox_id: None,
                text: req.text,
                data: req.data,
                context_id: req.context_id,
                task_id: req.task_id,
                return_immediately: req.return_immediately,
                bearer_token: None,
            },
            None,
        )
        .await
        .map_err(corvus_err_to_mcp)?;

    let mut spotlight = ResponseSpotlighter::new();
    let spotlighted_response = spotlight_json_value(&mut spotlight, &response.payload, 0);

    spotlighted_tool_result(
        json!({
            "endpoint_url": response.endpoint_url,
            "http_status": response.status_code,
            "response": spotlighted_response,
        }),
        spotlight.metadata(),
    )
}
