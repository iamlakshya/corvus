//! End-to-end integration test suite for Corvus Agent Mail, strict human-mail isolation,
//! Google A2A v1.0 interoperability gateway, and Streamable HTTP `/mcp` tool isolation.
//!
//! Boots a real [`CorvusDaemon`] (`CorvusRole::All`: SQLite + `vault.key` + `LocalPosixCas` +
//! REST API + A2A v1.0 + `/mcp` Streamable HTTP merged via `CorvusDaemon::run`) and asserts
//! every contract over real TCP HTTP:
//!
//! 1. Strict Human-Mail Isolation (`agent_mail_only` principal + empty `allowed_accounts`)
//! 2. Opt-in Default OFF & Full Mailbox Lifecycle (`Active -> Dormant -> Resume -> Archived`)
//!    plus direct-send `410 Gone` and `#backend` channel fan-out skipping archived members
//! 3. Google A2A v1.0 Interoperability Gateway (hub & per-mailbox cards, `message:send` with
//!    base64 `raw` part -> CAS `blob_ref`, task state transitions `SUBMITTED -> COMPLETED`,
//!    and `410 Gone` to archived mailboxes)
//! 4. Streamable HTTP `/mcp` Isolation (`initialize` + `notifications/initialized` + `tools/list`)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::time::Duration;

use api_http::dto::A2A_MAILBOX_EXTENSION_URI;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use core_model::{PermissionPreset, PolicyLayer};
use corvusd::{CasBackendConfig, CorvusConfig, CorvusDaemon, CorvusRole, McpTransport};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::sync::oneshot;

const ADMIN_TOKEN: &str = "cvk_test_agent_mail_e2e_admin_token";

fn pick_ephemeral_addr() -> SocketAddr {
    let listener = StdTcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind ephemeral port");
    listener.local_addr().expect("ephemeral local_addr")
}

fn make_config(dir: &Path, bind_addr: SocketAddr) -> CorvusConfig {
    let db_path = dir.join("corvus.db");
    CorvusConfig {
        bind_addr,
        database_url: format!("sqlite://{}?mode=rwc", db_path.display()),
        data_dir: dir.to_path_buf(),
        role: CorvusRole::All,
        cas: CasBackendConfig::Local {
            root: dir.join("blobs"),
        },
        vault_key_id: "k1".to_owned(),
        vault_key_hex: None,
        vault_key_base64: None,
        vault_key_file: None,
        initial_policy: PolicyLayer::from_preset(PermissionPreset::Full),
        bootstrap_token: Some(ADMIN_TOKEN.to_owned()),
        bootstrap_token_file: None,
        print_bootstrap_token: false,
        worker_interval: Duration::from_secs(60),
        worker_id: "agent-mail-e2e-worker".to_owned(),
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
    panic!("corvusd did not start listening on {addr} in time");
}

async fn post_mcp(
    client: &reqwest::Client,
    base_url: &str,
    token: &str,
    session_id: Option<&str>,
    body: Value,
) -> (StatusCode, Option<String>, Value) {
    let mut req = client
        .post(format!("{base_url}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-03-26")
        .header("authorization", format!("Bearer {token}"))
        .json(&body);
    if let Some(sid) = session_id {
        req = req.header("mcp-session-id", sid);
    }

    let resp = req.send().await.expect("send /mcp request");
    let status = resp.status();
    let returned_session = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let bytes = resp.bytes().await.expect("read /mcp response body");
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, returned_session, parsed)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn agent_mail_isolation_lifecycle_a2a_and_mcp_e2e() {
    let tmp = tempfile::tempdir().unwrap();
    let addr = pick_ephemeral_addr();
    let base_url = format!("http://{addr}");

    let daemon = CorvusDaemon::init(make_config(tmp.path(), addr))
        .await
        .unwrap();
    // Verify real vault.key and SQLite persistence were initialized on disk.
    assert!(tmp.path().join("vault.key").exists());
    assert!(tmp.path().join("corvus.db").exists());

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        daemon
            .run(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    wait_for_tcp_ready(addr).await;

    let http = reqwest::Client::new();
    let admin_auth = format!("Bearer {ADMIN_TOKEN}");

    // =========================================================================
    // 1. Strict Human-Mail Isolation
    // =========================================================================
    let create_account_resp = http
        .post(format!("{base_url}/v1/accounts"))
        .header("Authorization", &admin_auth)
        .json(&json!({
            "display_name": "Alice Human",
            "primary_email": "alice@example.com",
            "provider_hint": "imap"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_account_resp.status(), StatusCode::CREATED);
    let human_account: Value = create_account_resp.json().await.unwrap();
    assert_eq!(human_account["primary_email"], "alice@example.com");

    let create_principal_resp = http
        .post(format!("{base_url}/v1/principals"))
        .header("Authorization", &admin_auth)
        .json(&json!({
            "name": "isolated-agent-swarm",
            "actor_kind": "ai_agent",
            "policy": { "preset": "agent_mail_only" },
            "scope": { "allowed_accounts": [] },
            "send_mode": "disabled"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_principal_resp.status(), StatusCode::CREATED);
    let created_principal: Value = create_principal_resp.json().await.unwrap();
    let agent_token = created_principal["bearer_token"]
        .as_str()
        .expect("plaintext agent bearer token")
        .to_owned();
    let agent_auth = format!("Bearer {agent_token}");

    // Agent token is strictly forbidden from human account & profile endpoints.
    let accounts_resp = http
        .get(format!("{base_url}/v1/accounts"))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(accounts_resp.status(), StatusCode::FORBIDDEN);

    let profiles_resp = http
        .get(format!("{base_url}/v1/profiles"))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(profiles_resp.status(), StatusCode::FORBIDDEN);

    // Capabilities endpoint succeeds with zero visible human accounts.
    let caps_resp = http
        .get(format!("{base_url}/v1/capabilities"))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(caps_resp.status(), StatusCode::OK);
    let caps: Value = caps_resp.json().await.unwrap();
    assert_eq!(caps["accounts"].as_array().unwrap().len(), 0);
    let principal_caps: BTreeSet<&str> = caps["principal_capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(principal_caps.contains("agent_mail:manage"));
    assert!(principal_caps.contains("agent_mail:send"));
    assert!(!principal_caps.contains("mail:read"));

    // =========================================================================
    // 2. Opt-in Default OFF & Full Mailbox Lifecycle
    //    (Active -> Dormant -> Resume -> Archived)
    // =========================================================================
    let initial_mailboxes_resp = http
        .get(format!("{base_url}/v1/agent-mail/mailboxes"))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(initial_mailboxes_resp.status(), StatusCode::OK);
    let initial_mailboxes: Vec<Value> = initial_mailboxes_resp.json().await.unwrap();
    assert!(
        initial_mailboxes.is_empty(),
        "agent mailboxes must be opt-in default OFF, got {initial_mailboxes:?}"
    );

    // Enable @codex-auth (codex), @claude-ui (claude), and @agy-coord (agy) in swarm-alpha.
    let codex_resp = http
        .post(format!("{base_url}/v1/agent-mail/mailboxes"))
        .header("Authorization", &agent_auth)
        .json(&json!({
            "handle": "codex-auth",
            "display_name": "Codex Auth Worker",
            "runtime": "codex",
            "session_id": "sess-codex-auth-1",
            "swarm_id": "swarm-alpha",
            "role": "backend-auth",
            "capabilities": ["rust-auth", "oauth-pkce"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(codex_resp.status(), StatusCode::CREATED);
    let codex_mbx: Value = codex_resp.json().await.unwrap();
    let codex_id = codex_mbx["id"].as_str().unwrap().to_owned();
    assert_eq!(codex_mbx["handle"], "codex-auth");
    assert_eq!(codex_mbx["runtime"], "codex");
    assert_eq!(codex_mbx["status"], "active");

    let claude_resp = http
        .post(format!("{base_url}/v1/agent-mail/mailboxes"))
        .header("Authorization", &agent_auth)
        .json(&json!({
            "handle": "claude-ui",
            "display_name": "Claude UI Engineer",
            "runtime": "claude",
            "session_id": "sess-claude-ui-1",
            "swarm_id": "swarm-alpha",
            "role": "frontend-ui",
            "capabilities": ["react-ui", "a11y-review"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(claude_resp.status(), StatusCode::CREATED);
    let claude_mbx: Value = claude_resp.json().await.unwrap();
    let claude_id = claude_mbx["id"].as_str().unwrap().to_owned();
    assert_eq!(claude_mbx["handle"], "claude-ui");
    assert_eq!(claude_mbx["runtime"], "claude");
    assert_eq!(claude_mbx["status"], "active");

    let agy_resp = http
        .post(format!("{base_url}/v1/agent-mail/mailboxes"))
        .header("Authorization", &agent_auth)
        .json(&json!({
            "handle": "agy-coord",
            "display_name": "AGY Coordinator",
            "runtime": "agy",
            "session_id": "sess-agy-coord-1",
            "swarm_id": "swarm-alpha",
            "role": "coordinator",
            "capabilities": ["planning", "triage"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(agy_resp.status(), StatusCode::CREATED);
    let agy_mbx: Value = agy_resp.json().await.unwrap();
    let agy_id = agy_mbx["id"].as_str().unwrap().to_owned();
    assert_eq!(agy_mbx["handle"], "agy-coord");
    assert_eq!(agy_mbx["runtime"], "agy");
    assert_eq!(agy_mbx["status"], "active");

    // Create #backend channel with all 3 members.
    let chan_resp = http
        .post(format!("{base_url}/v1/agent-mail/channels"))
        .header("Authorization", &agent_auth)
        .json(&json!({
            "slug": "#backend",
            "name": "Backend Swarm",
            "swarm_id": "swarm-alpha",
            "member_mailbox_ids": [&codex_id, &claude_id, &agy_id]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(chan_resp.status(), StatusCode::CREATED);
    let backend_chan: Value = chan_resp.json().await.unwrap();
    assert_eq!(backend_chan["slug"], "backend");
    assert_eq!(
        backend_chan["member_mailbox_ids"].as_array().unwrap().len(),
        3
    );

    // Deactivate @claude-ui -> dormant.
    let deact_resp = http
        .post(format!(
            "{base_url}/v1/agent-mail/mailboxes/{claude_id}/deactivate"
        ))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(deact_resp.status(), StatusCode::OK);
    let deact_mbx: Value = deact_resp.json().await.unwrap();
    assert_eq!(deact_mbx["status"], "dormant");

    // @codex-auth sends high-priority requires_ack message with text, data, and code_ref parts
    // to @claude-ui while @claude-ui is dormant -> 201 Created, delivery is queued.
    let send_dormant_resp = http
        .post(format!("{base_url}/v1/agent-mail/messages"))
        .header("Authorization", &agent_auth)
        .json(&json!({
            "sender_mailbox_id": &codex_id,
            "to": ["@claude-ui"],
            "kind": "handoff",
            "priority": "high",
            "subject": "Auth API contract ready",
            "requires_ack": true,
            "parts": [
                {
                    "type": "text",
                    "text": "PKCE endpoint is live; please wire the login form.",
                    "media_type": "text/plain"
                },
                {
                    "type": "data",
                    "data": { "endpoint": "/v1/auth/pkce", "version": 2 },
                    "media_type": "application/json"
                },
                {
                    "type": "code_ref",
                    "repo": "corvus/mail-client",
                    "branch": "feat/auth-pkce",
                    "path": "crates/api-http/src/routes/gmail.rs",
                    "start_line": 10,
                    "end_line": 42
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(send_dormant_resp.status(), StatusCode::CREATED);
    let sent_dormant: Value = send_dormant_resp.json().await.unwrap();
    let queued_msg_id = sent_dormant["message"]["id"].as_str().unwrap().to_owned();
    assert_eq!(sent_dormant["message"]["priority"], "high");
    assert_eq!(sent_dormant["message"]["requires_ack"], true);
    assert_eq!(
        sent_dormant["message"]["parts"].as_array().unwrap().len(),
        3
    );
    let sent_deliveries = sent_dormant["deliveries"].as_array().unwrap();
    assert_eq!(sent_deliveries.len(), 1);
    assert_eq!(sent_deliveries[0]["recipient_mailbox_id"], claude_id);
    assert_eq!(sent_deliveries[0]["state"], "queued");
    let first_delivery_id = sent_deliveries[0]["id"].as_str().unwrap().to_owned();

    // Resume @claude-ui -> 200 OK AgentResumeDigest with active status, counts == 1,
    // and queued message in recent_unread.
    let resume_resp = http
        .post(format!(
            "{base_url}/v1/agent-mail/mailboxes/{claude_id}/resume"
        ))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(resume_resp.status(), StatusCode::OK);
    let digest: Value = resume_resp.json().await.unwrap();
    assert_eq!(digest["mailbox"]["status"], "active");
    assert_eq!(digest["unread_count"], 1);
    assert_eq!(digest["pending_ack_count"], 1);
    let recent_unread = digest["recent_unread"].as_array().unwrap();
    assert_eq!(recent_unread.len(), 1);
    assert_eq!(recent_unread[0]["message"]["id"], queued_msg_id);
    assert_eq!(recent_unread[0]["delivery"]["id"], first_delivery_id);

    // @claude-ui marks delivery read and acks it -> state == "acked".
    let read_resp = http
        .post(format!(
            "{base_url}/v1/agent-mail/deliveries/{first_delivery_id}/read"
        ))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(read_resp.status(), StatusCode::OK);
    let read_delivery: Value = read_resp.json().await.unwrap();
    assert_eq!(read_delivery["state"], "read");
    assert!(read_delivery["read_at"].is_string());

    let ack_resp = http
        .post(format!(
            "{base_url}/v1/agent-mail/deliveries/{first_delivery_id}/ack"
        ))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(ack_resp.status(), StatusCode::OK);
    let acked_delivery: Value = ack_resp.json().await.unwrap();
    assert_eq!(acked_delivery["state"], "acked");
    assert!(acked_delivery["acked_at"].is_string());

    // Archive @agy-coord -> status == "archived".
    let archive_resp = http
        .post(format!(
            "{base_url}/v1/agent-mail/mailboxes/{agy_id}/archive"
        ))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(archive_resp.status(), StatusCode::OK);
    let archived_agy: Value = archive_resp.json().await.unwrap();
    assert_eq!(archived_agy["status"], "archived");
    assert!(archived_agy["archived_at"].is_string());

    // Direct send from @codex-auth to archived @agy-coord returns 410 Gone with agent_mailbox.archived.
    let send_archived_resp = http
        .post(format!("{base_url}/v1/agent-mail/messages"))
        .header("Authorization", &agent_auth)
        .json(&json!({
            "sender_mailbox_id": &codex_id,
            "to": ["@agy-coord"],
            "parts": [{ "type": "text", "text": "Are you still there?" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(send_archived_resp.status(), StatusCode::GONE);
    let archived_problem: Value = send_archived_resp.json().await.unwrap();
    assert_eq!(archived_problem["error_code"], "agent_mailbox.archived");

    // Sending to #backend channel succeeds (201) and delivers ONLY to non-archived members
    // (skipping sender @codex-auth and archived @agy-coord).
    let send_channel_resp = http
        .post(format!("{base_url}/v1/agent-mail/messages"))
        .header("Authorization", &agent_auth)
        .json(&json!({
            "sender_mailbox_id": &codex_id,
            "channel_slug": "backend",
            "subject": "Weekly sync",
            "parts": [{ "type": "text", "text": "Deploy window opens at 16:00 UTC." }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(send_channel_resp.status(), StatusCode::CREATED);
    let channel_sent: Value = send_channel_resp.json().await.unwrap();
    let chan_deliveries = channel_sent["deliveries"].as_array().unwrap();
    assert_eq!(chan_deliveries.len(), 1);
    assert_eq!(chan_deliveries[0]["recipient_mailbox_id"], claude_id);
    assert!(
        chan_deliveries
            .iter()
            .all(|d| d["recipient_mailbox_id"] != agy_id),
        "archived @agy-coord must not receive #backend fan-out deliveries"
    );

    // Read-only GET /v1/agent-mail/mailboxes/{agy_id} still succeeds with status == "archived".
    let get_agy_resp = http
        .get(format!("{base_url}/v1/agent-mail/mailboxes/{agy_id}"))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(get_agy_resp.status(), StatusCode::OK);
    let agy_readonly: Value = get_agy_resp.json().await.unwrap();
    assert_eq!(agy_readonly["id"], agy_id);
    assert_eq!(agy_readonly["status"], "archived");

    // =========================================================================
    // 3. Google A2A v1.0 Interoperability Gateway
    // =========================================================================
    // Unauthenticated Hub Agent Card advertises the Corvus Agent Mail extension URI.
    let hub_card_resp = http
        .get(format!("{base_url}/.well-known/agent-card.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(hub_card_resp.status(), StatusCode::OK);
    let hub_card: Value = hub_card_resp.json().await.unwrap();
    let hub_extensions = hub_card["capabilities"]["extensions"].as_array().unwrap();
    assert!(
        hub_extensions
            .iter()
            .any(|ext| ext["uri"] == A2A_MAILBOX_EXTENSION_URI),
        "Hub Agent Card must advertise {A2A_MAILBOX_EXTENSION_URI}, got {hub_card:?}"
    );

    // Authenticated per-mailbox Agent Card for @claude-ui exposes skills & mailbox extension metadata.
    let claude_card_resp = http
        .get(format!(
            "{base_url}/a2a/agents/claude-ui/.well-known/agent-card.json"
        ))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(claude_card_resp.status(), StatusCode::OK);
    let claude_card: Value = claude_card_resp.json().await.unwrap();
    assert_eq!(claude_card["name"], "Claude UI Engineer");
    let skill_ids: BTreeSet<&str> = claude_card["skills"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["id"].as_str())
        .collect();
    assert!(skill_ids.contains("react-ui"));
    assert!(skill_ids.contains("a11y-review"));
    let claude_ext = claude_card["capabilities"]["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ext| ext["uri"] == A2A_MAILBOX_EXTENSION_URI)
        .expect("mailbox extension on per-agent card");
    assert_eq!(claude_ext["params"]["handle"], "claude-ui");
    assert_eq!(claude_ext["params"]["mailbox_id"], claude_id);
    assert_eq!(claude_ext["params"]["runtime"], "claude");

    // Deactivate @claude-ui -> dormant before sending an A2A message.
    let deact_again_resp = http
        .post(format!(
            "{base_url}/v1/agent-mail/mailboxes/{claude_id}/deactivate"
        ))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(deact_again_resp.status(), StatusCode::OK);
    assert_eq!(
        deact_again_resp.json::<Value>().await.unwrap()["status"],
        "dormant"
    );

    // Send A2A v1.0 message:send with text part + base64 raw file part.
    let raw_file_bytes = b"diff --git a/ui.tsx b/ui.tsx\n+export const Login = () => null;\n";
    let raw_file_b64 = BASE64_STANDARD.encode(raw_file_bytes);
    let a2a_send_resp = http
        .post(format!("{base_url}/a2a/agents/claude-ui/message:send"))
        .header("Authorization", &agent_auth)
        .json(&json!({
            "message": {
                "messageId": "a2a-msg-001",
                "role": "ROLE_USER",
                "parts": [
                    {
                        "text": "Please review the attached UI patch.",
                        "mediaType": "text/plain"
                    },
                    {
                        "raw": raw_file_b64,
                        "filename": "login.patch",
                        "mediaType": "text/x-diff"
                    }
                ]
            },
            "metadata": {
                A2A_MAILBOX_EXTENSION_URI: {
                    "sender_mailbox_id": &codex_id
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(a2a_send_resp.status(), StatusCode::OK);
    let a2a_task: Value = a2a_send_resp.json().await.unwrap();
    let task_id = a2a_task["id"].as_str().unwrap().to_owned();
    assert!(
        task_id.starts_with("atk_"),
        "expected A2A task id prefixed with 'atk_', got '{task_id}'"
    );
    assert_eq!(a2a_task["status"]["state"], "TASK_STATE_SUBMITTED");

    // Verify the A2A message arrived in @claude-ui's inbox with a CAS blob_ref part.
    let inbox_resp = http
        .get(format!(
            "{base_url}/v1/agent-mail/mailboxes/{claude_id}/inbox?unread_only=true"
        ))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(inbox_resp.status(), StatusCode::OK);
    let inbox_items: Vec<Value> = inbox_resp.json().await.unwrap();
    let a2a_inbox_item = inbox_items
        .iter()
        .find(|item| item["message"]["task_id"].as_str() == Some(task_id.as_str()))
        .expect("A2A task message present in @claude-ui inbox");
    let a2a_delivery_id = a2a_inbox_item["delivery"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let parts = a2a_inbox_item["message"]["parts"].as_array().unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0]["type"], "text");
    assert_eq!(parts[0]["text"], "Please review the attached UI patch.");
    let blob_part = parts
        .iter()
        .find(|p| p["type"] == "blob_ref")
        .expect("CAS blob_ref part translated from A2A raw file part");
    assert!(
        !blob_part["blob_sha256"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
    assert_eq!(blob_part["filename"], "login.patch");
    assert_eq!(blob_part["media_type"], "text/x-diff");
    assert_eq!(
        blob_part["size_bytes"].as_u64(),
        Some(raw_file_bytes.len() as u64)
    );

    // Ack that delivery and verify GET /a2a/agents/claude-ui/tasks/{task_id} -> TASK_STATE_COMPLETED.
    let ack_a2a_resp = http
        .post(format!(
            "{base_url}/v1/agent-mail/deliveries/{a2a_delivery_id}/ack"
        ))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(ack_a2a_resp.status(), StatusCode::OK);
    assert_eq!(
        ack_a2a_resp.json::<Value>().await.unwrap()["state"],
        "acked"
    );

    let get_task_resp = http
        .get(format!("{base_url}/a2a/agents/claude-ui/tasks/{task_id}"))
        .header("Authorization", &agent_auth)
        .send()
        .await
        .unwrap();
    assert_eq!(get_task_resp.status(), StatusCode::OK);
    let completed_task: Value = get_task_resp.json().await.unwrap();
    assert_eq!(completed_task["id"], task_id);
    assert_eq!(completed_task["status"]["state"], "TASK_STATE_COMPLETED");

    // Sending an A2A message to archived @agy-coord returns 410 Gone.
    let a2a_archived_resp = http
        .post(format!("{base_url}/a2a/agents/agy-coord/message:send"))
        .header("Authorization", &agent_auth)
        .json(&json!({
            "message": {
                "messageId": "a2a-msg-archived",
                "role": "ROLE_USER",
                "parts": [{ "text": "Ping archived coordinator" }]
            },
            "metadata": {
                A2A_MAILBOX_EXTENSION_URI: {
                    "sender_mailbox_id": &codex_id
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(a2a_archived_resp.status(), StatusCode::GONE);
    let a2a_archived_problem: Value = a2a_archived_resp.json().await.unwrap();
    assert_eq!(a2a_archived_problem["error_code"], "agent_mailbox.archived");

    // =========================================================================
    // 4. Streamable HTTP `/mcp` Isolation
    // =========================================================================
    let (init_status, mcp_session_id, init_payload) = post_mcp(
        &http,
        &base_url,
        &agent_token,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {
                    "name": "corvus-agent-mail-e2e",
                    "version": "0.1.0"
                }
            }
        }),
    )
    .await;
    assert_eq!(
        init_status,
        StatusCode::OK,
        "unexpected /mcp initialize response: {init_payload:?}"
    );
    assert_eq!(init_payload["result"]["serverInfo"]["name"], "corvus-mcp");

    let (notif_status, _, notif_payload) = post_mcp(
        &http,
        &base_url,
        &agent_token,
        mcp_session_id.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;
    assert!(
        notif_status.is_success(),
        "unexpected /mcp notifications/initialized status {notif_status}: {notif_payload:?}"
    );

    let (list_status, _, tools_payload) = post_mcp(
        &http,
        &base_url,
        &agent_token,
        mcp_session_id.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    )
    .await;
    assert_eq!(
        list_status,
        StatusCode::OK,
        "unexpected /mcp tools/list response: {tools_payload:?}"
    );
    let tool_names: BTreeSet<&str> = tools_payload["result"]["tools"]
        .as_array()
        .expect("tools array in tools/list response")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();

    assert!(
        tool_names.contains("agent_mailbox_enable"),
        "expected agent_mailbox_enable in {tool_names:?}"
    );
    assert!(
        tool_names.contains("agent_mail_send"),
        "expected agent_mail_send in {tool_names:?}"
    );
    assert!(
        !tool_names.iter().any(|name| name.starts_with("mail_")),
        "agent_mail_only principal must see ZERO mail_* tools, got {tool_names:?}"
    );
    assert!(
        !tool_names.iter().any(|name| name.starts_with("approvals_")),
        "agent_mail_only principal must see ZERO approvals_* tools, got {tool_names:?}"
    );

    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
}
