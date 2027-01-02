//! Integration tests for `corvusd` MCP transports:
//! - Streamable HTTP `/mcp` mounted alongside REST routes in `CorvusRole::All | Server`
//! - Dedicated `CorvusRole::Mcp` with `McpTransport::Http` and `McpTransport::Stdio` auth resolution

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use core_model::{ActorKind, PermissionPreset, PolicyLayer, ResourceScope, SendMode};
use corvusd::{CorvusDaemon, CorvusRole, CorvusdError, McpTransport};
use serde_json::json;

use common::{RunningDaemon, base_config, make_principal, pick_ephemeral_addr, post_mcp};

const ADMIN_TOKEN: &str = "cvk_mcp_worker_admin_token";
const WORKER_ID: &str = "mcp-e2e-worker";

#[test]
fn mcp_transport_parsing_and_config_debug_redaction() {
    assert_eq!(McpTransport::default(), McpTransport::Http);
    assert_eq!(McpTransport::parse("").unwrap(), McpTransport::Http);
    assert_eq!(McpTransport::parse("HTTP").unwrap(), McpTransport::Http);
    assert_eq!(McpTransport::parse(" stdio ").unwrap(), McpTransport::Stdio);
    assert!(McpTransport::parse("websocket").is_err());

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = base_config(
        tmp.path(),
        CorvusRole::Mcp,
        pick_ephemeral_addr(),
        ADMIN_TOKEN,
        WORKER_ID,
    );
    cfg.mcp_transport = McpTransport::Stdio;
    cfg.mcp_token = Some("cvk_super_secret_mcp_tok".to_owned());

    let rendered = format!("{cfg:?}");
    assert!(!rendered.contains("cvk_super_secret_mcp_tok"));
    assert!(!rendered.contains(ADMIN_TOKEN));
    assert!(rendered.contains("mcp_transport: Stdio"));
}

#[tokio::test]
async fn daemon_all_role_mounts_streamable_http_mcp_alongside_rest() {
    let daemon = RunningDaemon::spawn(CorvusRole::All, ADMIN_TOKEN, WORKER_ID).await;
    let client = reqwest::Client::new();

    // REST /healthz remains unauthenticated and healthy.
    let health = client
        .get(format!("{}/healthz", daemon.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), reqwest::StatusCode::OK);

    // /mcp rejects unauthenticated calls with 401 Unauthorized.
    let (status, _, _) = post_mcp(
        &client,
        &daemon.base_url,
        None,
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);

    // /mcp serves tools/list to an authenticated principal.
    let (status, _, payload) = post_mcp(
        &client,
        &daemon.base_url,
        Some(ADMIN_TOKEN),
        None,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "unexpected /mcp response: {payload:?}"
    );
    let tools = payload["result"]["tools"]
        .as_array()
        .expect("tools array in tools/list result");
    assert!(
        !tools.is_empty(),
        "expected non-empty MCP tools list for admin principal"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn daemon_mcp_http_role_serves_mcp_and_shuts_down_gracefully() {
    let daemon = RunningDaemon::spawn(CorvusRole::Mcp, ADMIN_TOKEN, WORKER_ID).await;
    let client = reqwest::Client::new();

    // Dedicated MCP HTTP server serves /mcp with Bearer auth.
    let (unauth_status, _, _) = post_mcp(
        &client,
        &daemon.base_url,
        None,
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(unauth_status, reqwest::StatusCode::UNAUTHORIZED);

    let (ok_status, _, payload) = post_mcp(
        &client,
        &daemon.base_url,
        Some(ADMIN_TOKEN),
        None,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(
        ok_status,
        reqwest::StatusCode::OK,
        "unexpected /mcp response: {payload:?}"
    );
    assert!(payload["result"]["tools"].is_array());

    daemon.shutdown().await;
}

#[tokio::test]
async fn daemon_mcp_stdio_principal_resolution_handles_valid_and_invalid_tokens() {
    let tmp = tempfile::tempdir().unwrap();
    let stdio_cfg = |mcp_token: Option<&str>, mcp_token_file| {
        let mut cfg = base_config(
            tmp.path(),
            CorvusRole::Mcp,
            pick_ephemeral_addr(),
            ADMIN_TOKEN,
            WORKER_ID,
        );
        cfg.mcp_transport = McpTransport::Stdio;
        cfg.mcp_token = mcp_token.map(ToOwned::to_owned);
        cfg.mcp_token_file = mcp_token_file;
        cfg
    };

    // Missing token returns CorvusdError::McpAuth.
    let missing_daemon = CorvusDaemon::init(stdio_cfg(None, None)).await.unwrap();
    let missing_err = missing_daemon
        .resolve_mcp_stdio_principal()
        .await
        .unwrap_err();
    assert!(matches!(missing_err, CorvusdError::McpAuth(_)));

    // Unrecognized token returns CorvusdError::McpAuth.
    let bad_daemon = CorvusDaemon::init(stdio_cfg(Some("cvk_not_a_real_token"), None))
        .await
        .unwrap();
    let bad_err = bad_daemon.resolve_mcp_stdio_principal().await.unwrap_err();
    assert!(matches!(bad_err, CorvusdError::McpAuth(_)));

    // Valid token via CORVUS_MCP_TOKEN succeeds.
    let env_daemon = CorvusDaemon::init(stdio_cfg(Some(ADMIN_TOKEN), None))
        .await
        .unwrap();
    let principal = env_daemon.resolve_mcp_stdio_principal().await.unwrap();
    assert_eq!(principal.name, "bootstrap-admin");

    // Valid token via CORVUS_MCP_TOKEN_FILE succeeds.
    let token_path = tmp.path().join("mcp.token");
    tokio::fs::write(&token_path, format!("{ADMIN_TOKEN}\n"))
        .await
        .unwrap();
    let file_daemon = CorvusDaemon::init(stdio_cfg(None, Some(token_path)))
        .await
        .unwrap();
    let from_file = file_daemon.resolve_mcp_stdio_principal().await.unwrap();
    assert_eq!(from_file.id, principal.id);

    // Revoked principal is rejected.
    let revoked_tok = "cvk_revoked_stdio_tok";
    let mut revoked = make_principal(
        "revoked-agent",
        ActorKind::AiAgent,
        PolicyLayer::from_preset(PermissionPreset::ReadOnly),
        ResourceScope::default(),
        revoked_tok,
    );
    revoked.send_mode = SendMode::Disabled;
    revoked.revoked = true;
    file_daemon
        .engine
        .storage()
        .accounts
        .upsert_principal(&revoked)
        .await
        .unwrap();

    let revoked_daemon = CorvusDaemon::init(stdio_cfg(Some(revoked_tok), None))
        .await
        .unwrap();
    let revoked_err = revoked_daemon
        .run(std::future::pending())
        .await
        .unwrap_err();
    assert!(matches!(revoked_err, CorvusdError::McpAuth(_)));
}
