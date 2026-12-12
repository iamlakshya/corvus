//! Integration tests for Wave 2 `corvusd` capabilities:
//! - Streamable HTTP `/mcp` mounted alongside REST routes in `CorvusRole::All | Server`
//! - Dedicated `CorvusRole::Mcp` with `McpTransport::Http` and `McpTransport::Stdio` auth resolution
//! - `WorkerLoop::tick_once` sweeping stale agent-mail heartbeats (`-> Dormant`) and
//!   expired deliveries (`-> Expired`)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use api_http::EventBroadcaster;
use chrono::{Duration as ChronoDuration, Utc};
use core_model::{
    ActorKind, AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentMailboxStatus,
    AgentMessage, AgentMessageId, AgentMessageKind, AgentMessagePart, AgentMessagePriority,
    AgentThreadId, ContentFraming, E2eePolicy, GuardrailConfig, PermissionPreset, PolicyLayer,
    Principal, PrincipalId, ResourceScope, SendMode, SenderContextSnapshot,
};
use corvusd::{
    CasBackendConfig, CorvusConfig, CorvusDaemon, CorvusRole, CorvusdError, McpTransport,
    WorkerLoop,
};
use engine::{EnableMailboxInput, hash_bearer_token};
use serde_json::{Value, json};
use tokio::sync::oneshot;

fn pick_ephemeral_addr() -> SocketAddr {
    let listener = StdTcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind ephemeral port");
    listener.local_addr().expect("ephemeral local_addr")
}

fn base_config(dir: &Path, role: CorvusRole, bind_addr: SocketAddr) -> CorvusConfig {
    let db_path = dir.join("corvus.db");
    CorvusConfig {
        bind_addr,
        database_url: format!("sqlite://{}?mode=rwc", db_path.display()),
        data_dir: dir.to_path_buf(),
        role,
        cas: CasBackendConfig::Local {
            root: dir.join("blobs"),
        },
        vault_key_id: "k1".to_owned(),
        vault_key_hex: None,
        vault_key_base64: None,
        vault_key_file: None,
        initial_policy: PolicyLayer::from_preset(PermissionPreset::Full),
        bootstrap_token: Some("cvk_wave2_admin_token".to_owned()),
        bootstrap_token_file: None,
        print_bootstrap_token: false,
        worker_interval: Duration::from_secs(60),
        worker_id: "wave2-worker".to_owned(),
        cors_allowed_origins: Vec::new(),
        mcp_transport: McpTransport::Http,
        mcp_token: None,
        mcp_token_file: None,
    }
}

async fn wait_for_tcp_ready(addr: SocketAddr) {
    for _ in 0..80 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("server did not start listening on {addr} in time");
}

async fn post_mcp(
    client: &reqwest::Client,
    addr: SocketAddr,
    token: Option<&str>,
    body: Value,
) -> (reqwest::StatusCode, Value) {
    let mut req = client
        .post(format!("http://{addr}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-03-26")
        .json(&body);
    if let Some(tok) = token {
        req = req.header("authorization", format!("Bearer {tok}"));
    }
    let resp = req.send().await.expect("send /mcp request");
    let status = resp.status();
    let bytes = resp.bytes().await.expect("read /mcp response body");
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, parsed)
}

#[test]
fn mcp_transport_parsing_and_config_debug_redaction() {
    assert_eq!(McpTransport::default(), McpTransport::Http);
    assert_eq!(McpTransport::parse("").unwrap(), McpTransport::Http);
    assert_eq!(McpTransport::parse("HTTP").unwrap(), McpTransport::Http);
    assert_eq!(McpTransport::parse(" stdio ").unwrap(), McpTransport::Stdio);
    assert!(McpTransport::parse("websocket").is_err());

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = base_config(tmp.path(), CorvusRole::Mcp, pick_ephemeral_addr());
    cfg.mcp_transport = McpTransport::Stdio;
    cfg.mcp_token = Some("cvk_super_secret_mcp_tok".to_owned());

    let rendered = format!("{cfg:?}");
    assert!(!rendered.contains("cvk_super_secret_mcp_tok"));
    assert!(!rendered.contains("cvk_wave2_admin_token"));
    assert!(rendered.contains("mcp_transport: Stdio"));
}

#[tokio::test]
async fn daemon_all_role_mounts_streamable_http_mcp_alongside_rest() {
    let tmp = tempfile::tempdir().unwrap();
    let addr = pick_ephemeral_addr();
    let cfg = base_config(tmp.path(), CorvusRole::All, addr);
    let daemon = CorvusDaemon::init(cfg).await.unwrap();

    let (tx, rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        daemon
            .run(async move {
                let _ = rx.await;
            })
            .await
    });

    wait_for_tcp_ready(addr).await;
    let client = reqwest::Client::new();

    // REST /healthz remains unauthenticated and healthy.
    let health = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), reqwest::StatusCode::OK);

    // /mcp rejects unauthenticated calls with 401 Unauthorized.
    let (status, _) = post_mcp(
        &client,
        addr,
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);

    // /mcp serves tools/list to an authenticated principal.
    let (status, payload) = post_mcp(
        &client,
        addr,
        Some("cvk_wave2_admin_token"),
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

    let _ = tx.send(());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn daemon_mcp_http_role_serves_mcp_and_shuts_down_gracefully() {
    let tmp = tempfile::tempdir().unwrap();
    let addr = pick_ephemeral_addr();
    let mut cfg = base_config(tmp.path(), CorvusRole::Mcp, addr);
    cfg.mcp_transport = McpTransport::Http;
    let daemon = CorvusDaemon::init(cfg).await.unwrap();

    let (tx, rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        daemon
            .run(async move {
                let _ = rx.await;
            })
            .await
    });

    wait_for_tcp_ready(addr).await;
    let client = reqwest::Client::new();

    // Dedicated MCP HTTP server serves /mcp with Bearer auth.
    let (unauth_status, _) = post_mcp(
        &client,
        addr,
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(unauth_status, reqwest::StatusCode::UNAUTHORIZED);

    let (ok_status, payload) = post_mcp(
        &client,
        addr,
        Some("cvk_wave2_admin_token"),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(
        ok_status,
        reqwest::StatusCode::OK,
        "unexpected /mcp response: {payload:?}"
    );
    assert!(payload["result"]["tools"].is_array());

    let _ = tx.send(());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn daemon_mcp_stdio_principal_resolution_handles_valid_and_invalid_tokens() {
    let tmp = tempfile::tempdir().unwrap();

    // Missing token returns CorvusdError::McpAuth.
    let mut missing_cfg = base_config(tmp.path(), CorvusRole::Mcp, pick_ephemeral_addr());
    missing_cfg.mcp_transport = McpTransport::Stdio;
    let missing_daemon = CorvusDaemon::init(missing_cfg).await.unwrap();
    let missing_err = missing_daemon
        .resolve_mcp_stdio_principal()
        .await
        .unwrap_err();
    assert!(
        matches!(missing_err, CorvusdError::McpAuth(_)),
        "expected McpAuth, got {missing_err:?}"
    );

    // Unrecognized token returns CorvusdError::McpAuth.
    let mut bad_cfg = base_config(tmp.path(), CorvusRole::Mcp, pick_ephemeral_addr());
    bad_cfg.mcp_transport = McpTransport::Stdio;
    bad_cfg.mcp_token = Some("cvk_not_a_real_token".to_owned());
    let bad_daemon = CorvusDaemon::init(bad_cfg).await.unwrap();
    let bad_err = bad_daemon.resolve_mcp_stdio_principal().await.unwrap_err();
    assert!(matches!(bad_err, CorvusdError::McpAuth(_)));

    // Valid token via CORVUS_MCP_TOKEN succeeds.
    let mut env_tok_cfg = base_config(tmp.path(), CorvusRole::Mcp, pick_ephemeral_addr());
    env_tok_cfg.mcp_transport = McpTransport::Stdio;
    env_tok_cfg.mcp_token = Some("cvk_wave2_admin_token".to_owned());
    let env_daemon = CorvusDaemon::init(env_tok_cfg).await.unwrap();
    let principal = env_daemon.resolve_mcp_stdio_principal().await.unwrap();
    assert_eq!(principal.name, "bootstrap-admin");

    // Valid token via CORVUS_MCP_TOKEN_FILE succeeds.
    let token_path = tmp.path().join("mcp.token");
    tokio::fs::write(&token_path, "cvk_wave2_admin_token\n")
        .await
        .unwrap();
    let mut file_cfg = base_config(tmp.path(), CorvusRole::Mcp, pick_ephemeral_addr());
    file_cfg.mcp_transport = McpTransport::Stdio;
    file_cfg.mcp_token_file = Some(token_path);
    let file_daemon = CorvusDaemon::init(file_cfg).await.unwrap();
    let from_file = file_daemon.resolve_mcp_stdio_principal().await.unwrap();
    assert_eq!(from_file.id, principal.id);

    // Revoked principal is rejected.
    let now = Utc::now();
    let revoked_tok = "cvk_revoked_stdio_tok";
    let revoked = Principal {
        id: PrincipalId::new_v7(),
        name: "revoked-agent".to_owned(),
        actor_kind: ActorKind::AiAgent,
        policy: PolicyLayer::from_preset(PermissionPreset::ReadOnly),
        scope: ResourceScope::default(),
        send_mode: SendMode::Disabled,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::StructuredJson,
        guardrails: GuardrailConfig::default(),
        token_hash: hash_bearer_token(revoked_tok),
        revoked: true,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    file_daemon
        .engine
        .storage()
        .accounts
        .upsert_principal(&revoked)
        .await
        .unwrap();

    let mut revoked_cfg = base_config(tmp.path(), CorvusRole::Mcp, pick_ephemeral_addr());
    revoked_cfg.mcp_transport = McpTransport::Stdio;
    revoked_cfg.mcp_token = Some(revoked_tok.to_owned());
    let revoked_daemon = CorvusDaemon::init(revoked_cfg).await.unwrap();
    let revoked_err = revoked_daemon
        .run(std::future::pending())
        .await
        .unwrap_err();
    assert!(matches!(revoked_err, CorvusdError::McpAuth(_)));
}

#[tokio::test]
async fn worker_loop_sweeps_stale_agent_mail_heartbeats_and_expired_deliveries() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = base_config(tmp.path(), CorvusRole::Worker, pick_ephemeral_addr());
    let daemon = CorvusDaemon::init(cfg).await.unwrap();
    let admin = daemon.bootstrap_admin.as_ref().unwrap().principal.clone();
    let workspace = daemon.engine.scope(&admin);

    // Enable an agent mailbox and backdate its heartbeat_expires_at into the past.
    let mut mailbox = workspace
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "stale-worker".to_owned(),
            session_id: "sess-stale-1".to_owned(),
            heartbeat_ttl_secs: Some(60),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    assert_eq!(mailbox.status, AgentMailboxStatus::Active);

    let past = Utc::now() - ChronoDuration::minutes(5);
    mailbox.last_heartbeat_at = past;
    daemon
        .engine
        .storage()
        .agent_mail
        .upsert_mailbox(&mailbox)
        .await
        .unwrap();

    // Persist an agent message and a queued delivery whose expires_at is already in the past.
    let message_id = AgentMessageId::new_v7();
    let thread_id = AgentThreadId::new_v7();
    let delivery_id = AgentDeliveryId::new_v7();
    let message = AgentMessage {
        id: message_id,
        thread_id,
        sender_mailbox_id: mailbox.id,
        sender_handle: mailbox.handle.clone(),
        sender_context: SenderContextSnapshot::from_mailbox(&mailbox),
        channel_id: None,
        to_mailbox_ids: vec![mailbox.id],
        cc_mailbox_ids: Vec::new(),
        kind: AgentMessageKind::Chat,
        priority: AgentMessagePriority::Normal,
        subject: Some("Expiring check".to_owned()),
        parts: vec![AgentMessagePart::Text {
            text: "This delivery should expire on worker tick.".to_owned(),
            media_type: None,
        }],
        in_reply_to: None,
        task_id: None,
        correlation_id: None,
        idempotency_key: None,
        requires_ack: false,
        ack_deadline_at: None,
        expires_at: Some(past),
        metadata: Value::Null,
        created_at: past,
    };
    let delivery = AgentDelivery {
        id: delivery_id,
        message_id,
        thread_id,
        recipient_mailbox_id: mailbox.id,
        state: AgentDeliveryState::Queued,
        delivered_at: None,
        read_at: None,
        acked_at: None,
        nack_reason: None,
        expires_at: Some(past),
        created_at: past,
        updated_at: past,
    };
    daemon
        .engine
        .storage()
        .agent_mail
        .insert_message_with_deliveries(&message, &[delivery])
        .await
        .unwrap();

    let worker = WorkerLoop::new(
        daemon.engine.clone(),
        Arc::new(EventBroadcaster::default()),
        "maintenance-worker",
        Duration::from_secs(60),
    );
    let report = worker.tick_once().await;
    assert_eq!(report.agent_heartbeats_expired, 1);
    assert_eq!(report.agent_deliveries_expired, 1);

    let updated_mailbox = daemon
        .engine
        .storage()
        .agent_mail
        .get_mailbox(mailbox.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_mailbox.status, AgentMailboxStatus::Dormant);

    let updated_delivery = daemon
        .engine
        .storage()
        .agent_mail
        .get_delivery(delivery_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_delivery.state, AgentDeliveryState::Expired);
}
