#![forbid(unsafe_code)]

//! `crates/api-mcp` — Corvus Model Context Protocol (MCP) server built on `rmcp`,
//! supporting both **stdio** (`run_stdio_server`) and **Streamable HTTP**
//! (`mcp_http_router` at `/mcp`), with dynamic `EffectivePermissions` tool
//! filtering and per-response CSPRNG prompt-injection spotlighting.
//!
//! Strictly database-agnostic: imports **zero** `sqlx`, `storage-sqlite`, or
//! `storage-postgres` dependencies.

pub mod schemas;
pub mod server;
pub mod spotlighting;
pub mod tools;

use thiserror::Error;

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
