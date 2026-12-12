#![forbid(unsafe_code)]

//! `crates/api-mcp` — Corvus Model Context Protocol (MCP) server built on `rmcp`,
//! supporting both **stdio** (`run_stdio_server`) and **Streamable HTTP**
//! (`mcp_http_router` at `/mcp`), with dynamic `EffectivePermissions` tool
//! filtering and per-response CSPRNG prompt-injection spotlighting.
//!
//! Strictly database-agnostic: imports **zero** `sqlx`, `storage-sqlite`, or
//! `storage-postgres` dependencies.

pub mod agent_a2a;
pub mod agent_schemas;
pub mod agent_tools;
pub mod schemas;
pub mod server;
pub mod spotlighting;
pub mod tools;

use thiserror::Error;

pub use agent_a2a::{TOOL_AGENT_A2A_DISCOVER, TOOL_AGENT_A2A_SEND};
pub use agent_tools::{
    TOOL_AGENT_CHANNEL_CREATE, TOOL_AGENT_CHANNEL_JOIN, TOOL_AGENT_MAIL_ACK, TOOL_AGENT_MAIL_INBOX,
    TOOL_AGENT_MAIL_NACK, TOOL_AGENT_MAIL_READ_THREAD, TOOL_AGENT_MAIL_SEND,
    TOOL_AGENT_MAILBOX_ARCHIVE, TOOL_AGENT_MAILBOX_DEACTIVATE, TOOL_AGENT_MAILBOX_ENABLE,
    TOOL_AGENT_MAILBOX_PEERS, TOOL_AGENT_MAILBOX_STATUS,
};
pub use server::{
    CorvusMcpHandler, DEFAULT_MAX_BODY_BYTES, McpHttpConfig, PrincipalSource, hash_bearer_token,
    mcp_http_router, mcp_http_router_with_config, run_stdio_server, run_stdio_server_on_io,
};
pub use spotlighting::{
    ANTI_INJECTION_BOUNDARY_NOTICE, ResponseSpotlighter, SPOTLIGHT_CLOSE_PREFIX,
    SPOTLIGHT_OPEN_PREFIX, SpotlightingMetadata, neutralize_spoofed_delimiters,
};
pub use tools::{
    CallerEffectiveSummary, TOOL_APPROVALS_DECIDE, TOOL_APPROVALS_LIST, TOOL_MAIL_DRAFT_CREATE,
    TOOL_MAIL_LIST_THREADS, TOOL_MAIL_READ_THREAD_CONTEXT, TOOL_MAIL_SEARCH, TOOL_MAIL_SEND,
    TOOL_MAIL_TRIAGE, TOOL_WORKSPACE_CAPABILITIES, invoke_tool, list_permitted_tools,
};

/// Top-level error returned by `api-mcp` server transports.
#[derive(Debug, Error)]
pub enum McpServerError {
    #[error("MCP transport error: {0}")]
    Transport(String),
}
