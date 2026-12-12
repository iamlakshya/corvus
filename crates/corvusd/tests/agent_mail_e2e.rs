//! End-to-end integration test suite for Corvus Agent Mail, strict human-mail isolation,
//! Google A2A v1.0 interoperability gateway, and Streamable HTTP `/mcp` tool isolation
//! over real TCP HTTP against [`corvusd::CorvusDaemon`] (`CorvusRole::All`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;

use api_http::dto::A2A_MAILBOX_EXTENSION_URI;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use corvusd::CorvusRole;
use reqwest::StatusCode;
use serde_json::{Value, json};

use common::{RunningDaemon, create_agent_principal, get_json, post_json, post_mcp};

const ADMIN_TOKEN: &str = "cvk_test_agent_mail_e2e_admin_token";

struct MailboxSpec<'a> {
    handle: &'a str,
    display_name: &'a str,
    runtime: &'a str,
    role: &'a str,
    capabilities: &'a [&'a str],
}

async fn enable_full_mailbox(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    spec: MailboxSpec<'_>,
) -> String {
    let (status, body) = post_json(
        http,
        &format!("{base_url}/v1/agent-mail/mailboxes"),
        token,
        json!({
            "handle": spec.handle,
            "display_name": spec.display_name,
            "runtime": spec.runtime,
            "session_id": format!("sess-{}-1", spec.handle),
            "swarm_id": "swarm-alpha",
            "role": spec.role,
            "capabilities": spec.capabilities
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["handle"], spec.handle);
    assert_eq!(body["runtime"], spec.runtime);
    assert_eq!(body["status"], "active");
    body["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn agent_mail_only_principal_is_strictly_isolated_from_human_mail() {
    let daemon = RunningDaemon::spawn(CorvusRole::All, ADMIN_TOKEN, "agent-mail-iso-worker").await;
    assert!(daemon.tmp.path().join("vault.key").exists());
    assert!(daemon.tmp.path().join("corvus.db").exists());

    let http = reqwest::Client::new();
    let base = &daemon.base_url;

    let (st, human_account) = post_json(
        &http,
        &format!("{base}/v1/accounts"),
        ADMIN_TOKEN,
        json!({
            "display_name": "Alice Human",
            "primary_email": "alice@example.com",
            "provider_hint": "imap"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(human_account["primary_email"], "alice@example.com");

    let agent_token =
        create_agent_principal(&http, base, ADMIN_TOKEN, "isolated-agent-swarm").await;

    // Agent token is strictly forbidden from human account & profile endpoints.
    let (acc_st, _) = get_json(&http, &format!("{base}/v1/accounts"), &agent_token).await;
    assert_eq!(acc_st, StatusCode::FORBIDDEN);
    let (prof_st, _) = get_json(&http, &format!("{base}/v1/profiles"), &agent_token).await;
    assert_eq!(prof_st, StatusCode::FORBIDDEN);

    // Capabilities endpoint succeeds with zero visible human accounts.
    let (cap_st, caps) = get_json(&http, &format!("{base}/v1/capabilities"), &agent_token).await;
    assert_eq!(cap_st, StatusCode::OK);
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

    // Agent mailboxes are opt-in default OFF.
    let (list_st, initial) = get_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes"),
        &agent_token,
    )
    .await;
    assert_eq!(list_st, StatusCode::OK);
    assert!(initial.as_array().unwrap().is_empty());

    daemon.shutdown().await;
}

#[tokio::test]
async fn agent_mailbox_lifecycle_and_channel_fanout_skip_archived_members() {
    let daemon = RunningDaemon::spawn(CorvusRole::All, ADMIN_TOKEN, "agent-mail-lc-worker").await;
    let http = reqwest::Client::new();
    let base = &daemon.base_url;
    let agent_token = create_agent_principal(&http, base, ADMIN_TOKEN, "lifecycle-swarm").await;

    let codex_id = enable_full_mailbox(
        &http,
        base,
        &agent_token,
        MailboxSpec {
            handle: "codex-auth",
            display_name: "Codex Auth Worker",
            runtime: "codex",
            role: "backend-auth",
            capabilities: &["rust-auth", "oauth-pkce"],
        },
    )
    .await;
    let claude_id = enable_full_mailbox(
        &http,
        base,
        &agent_token,
        MailboxSpec {
            handle: "claude-ui",
            display_name: "Claude UI Engineer",
            runtime: "claude",
            role: "frontend-ui",
            capabilities: &["react-ui", "a11y-review"],
        },
    )
    .await;
    let agy_id = enable_full_mailbox(
        &http,
        base,
        &agent_token,
        MailboxSpec {
            handle: "agy-coord",
            display_name: "AGY Coordinator",
            runtime: "agy",
            role: "coordinator",
            capabilities: &["planning", "triage"],
        },
    )
    .await;

    // Create #backend channel with all 3 members.
    let (ch_st, backend_chan) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/channels"),
        &agent_token,
        json!({
            "slug": "#backend",
            "name": "Backend Swarm",
            "swarm_id": "swarm-alpha",
            "member_mailbox_ids": [&codex_id, &claude_id, &agy_id]
        }),
    )
    .await;
    assert_eq!(ch_st, StatusCode::CREATED);
    assert_eq!(backend_chan["slug"], "backend");
    assert_eq!(
        backend_chan["member_mailbox_ids"].as_array().unwrap().len(),
        3
    );

    // Deactivate @claude-ui -> dormant, then send a high-priority requires_ack message.
    let (deact_st, deact_mbx) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes/{claude_id}/deactivate"),
        &agent_token,
        json!({}),
    )
    .await;
    assert_eq!(deact_st, StatusCode::OK);
    assert_eq!(deact_mbx["status"], "dormant");

    let (send_st, sent_dormant) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/messages"),
        &agent_token,
        json!({
            "sender_mailbox_id": &codex_id,
            "to": ["@claude-ui"],
            "kind": "handoff",
            "priority": "high",
            "subject": "Auth API contract ready",
            "requires_ack": true,
            "parts": [
                { "type": "text", "text": "PKCE endpoint is live; please wire the login form.", "media_type": "text/plain" },
                { "type": "data", "data": { "endpoint": "/v1/auth/pkce", "version": 2 }, "media_type": "application/json" },
                {
                    "type": "code_ref",
                    "repo": "corvus/mail-client",
                    "branch": "feat/auth-pkce",
                    "path": "crates/api-http/src/routes/gmail.rs",
                    "start_line": 10,
                    "end_line": 42
                }
            ]
        }),
    )
    .await;
    assert_eq!(send_st, StatusCode::CREATED);
    let queued_msg_id = sent_dormant["message"]["id"].as_str().unwrap().to_owned();
    let first_delivery_id = sent_dormant["deliveries"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(sent_dormant["message"]["priority"], "high");
    assert_eq!(
        sent_dormant["message"]["parts"].as_array().unwrap().len(),
        3
    );
    assert_eq!(sent_dormant["deliveries"][0]["state"], "queued");

    // Resume @claude-ui -> AgentResumeDigest surfaces the queued unread message, then read + ack.
    let (res_st, digest) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes/{claude_id}/resume"),
        &agent_token,
        json!({}),
    )
    .await;
    assert_eq!(res_st, StatusCode::OK);
    assert_eq!(digest["mailbox"]["status"], "active");
    assert_eq!(digest["unread_count"], 1);
    assert_eq!(digest["pending_ack_count"], 1);
    assert_eq!(digest["recent_unread"][0]["message"]["id"], queued_msg_id);

    let (read_st, read_d) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/deliveries/{first_delivery_id}/read"),
        &agent_token,
        json!({}),
    )
    .await;
    assert_eq!(read_st, StatusCode::OK);
    assert_eq!(read_d["state"], "read");
    assert!(read_d["read_at"].is_string());

    let (ack_st, acked_d) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/deliveries/{first_delivery_id}/ack"),
        &agent_token,
        json!({}),
    )
    .await;
    assert_eq!(ack_st, StatusCode::OK);
    assert_eq!(acked_d["state"], "acked");
    assert!(acked_d["acked_at"].is_string());

    // Archive @agy-coord: direct sends return 410 Gone; channel fan-out skips archived members.
    let (arch_st, archived_agy) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes/{agy_id}/archive"),
        &agent_token,
        json!({}),
    )
    .await;
    assert_eq!(arch_st, StatusCode::OK);
    assert_eq!(archived_agy["status"], "archived");
    assert!(archived_agy["archived_at"].is_string());

    let (gone_st, gone_problem) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/messages"),
        &agent_token,
        json!({
            "sender_mailbox_id": &codex_id,
            "to": ["@agy-coord"],
            "parts": [{ "type": "text", "text": "Are you still there?" }]
        }),
    )
    .await;
    assert_eq!(gone_st, StatusCode::GONE);
    assert_eq!(gone_problem["error_code"], "agent_mailbox.archived");

    let (ch_send_st, channel_sent) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/messages"),
        &agent_token,
        json!({
            "sender_mailbox_id": &codex_id,
            "channel_slug": "backend",
            "subject": "Weekly sync",
            "parts": [{ "type": "text", "text": "Deploy window opens at 16:00 UTC." }]
        }),
    )
    .await;
    assert_eq!(ch_send_st, StatusCode::CREATED);
    let chan_deliveries = channel_sent["deliveries"].as_array().unwrap();
    assert_eq!(chan_deliveries.len(), 1);
    assert_eq!(chan_deliveries[0]["recipient_mailbox_id"], claude_id);

    let (get_st, agy_readonly) = get_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes/{agy_id}"),
        &agent_token,
    )
    .await;
    assert_eq!(get_st, StatusCode::OK);
    assert_eq!(agy_readonly["status"], "archived");

    daemon.shutdown().await;
}

#[tokio::test]
async fn a2a_gateway_cards_blob_ingestion_task_completion_and_archived_rejection() {
    let daemon = RunningDaemon::spawn(CorvusRole::All, ADMIN_TOKEN, "agent-mail-a2a-worker").await;
    let http = reqwest::Client::new();
    let base = &daemon.base_url;
    let agent_token = create_agent_principal(&http, base, ADMIN_TOKEN, "a2a-gateway-swarm").await;

    let codex_id = enable_full_mailbox(
        &http,
        base,
        &agent_token,
        MailboxSpec {
            handle: "codex-auth",
            display_name: "Codex Auth Worker",
            runtime: "codex",
            role: "backend-auth",
            capabilities: &["rust-auth"],
        },
    )
    .await;
    let claude_id = enable_full_mailbox(
        &http,
        base,
        &agent_token,
        MailboxSpec {
            handle: "claude-ui",
            display_name: "Claude UI Engineer",
            runtime: "claude",
            role: "frontend-ui",
            capabilities: &["react-ui", "a11y-review"],
        },
    )
    .await;
    let agy_id = enable_full_mailbox(
        &http,
        base,
        &agent_token,
        MailboxSpec {
            handle: "agy-coord",
            display_name: "AGY Coordinator",
            runtime: "agy",
            role: "coordinator",
            capabilities: &[],
        },
    )
    .await;

    // 1. Unauthenticated Hub Agent Card and authenticated per-mailbox Agent Card.
    let hub_resp = http
        .get(format!("{base}/.well-known/agent-card.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(hub_resp.status(), StatusCode::OK);
    let hub_card: Value = hub_resp.json().await.unwrap();
    assert!(
        hub_card["capabilities"]["extensions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ext| ext["uri"] == A2A_MAILBOX_EXTENSION_URI)
    );

    let (card_st, claude_card) = get_json(
        &http,
        &format!("{base}/a2a/agents/claude-ui/.well-known/agent-card.json"),
        &agent_token,
    )
    .await;
    assert_eq!(card_st, StatusCode::OK);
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
    assert_eq!(claude_ext["params"]["mailbox_id"], claude_id);

    // 2. Deactivate @claude-ui, send A2A message with raw patch part, verify CAS blob_ref, and ack.
    let (deact_st, _) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes/{claude_id}/deactivate"),
        &agent_token,
        json!({}),
    )
    .await;
    assert_eq!(deact_st, StatusCode::OK);

    let raw_file_bytes = b"diff --git a/ui.tsx b/ui.tsx\n+export const Login = () => null;\n";
    let (send_st, a2a_task) = post_json(
        &http,
        &format!("{base}/a2a/agents/claude-ui/message:send"),
        &agent_token,
        json!({
            "message": {
                "messageId": "a2a-msg-001",
                "role": "ROLE_USER",
                "parts": [
                    { "text": "Please review the attached UI patch.", "mediaType": "text/plain" },
                    { "raw": BASE64_STANDARD.encode(raw_file_bytes), "filename": "login.patch", "mediaType": "text/x-diff" }
                ]
            },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": &codex_id } }
        }),
    )
    .await;
    assert_eq!(send_st, StatusCode::OK);
    let task_id = a2a_task["id"].as_str().unwrap().to_owned();
    assert!(task_id.starts_with("atk_"));
    assert_eq!(a2a_task["status"]["state"], "TASK_STATE_SUBMITTED");

    let (inbox_st, inbox_items) = get_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes/{claude_id}/inbox?unread_only=true"),
        &agent_token,
    )
    .await;
    assert_eq!(inbox_st, StatusCode::OK);
    let a2a_item = inbox_items
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["message"]["task_id"].as_str() == Some(task_id.as_str()))
        .expect("A2A task message present in @claude-ui inbox");
    let blob_part = a2a_item["message"]["parts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["type"] == "blob_ref")
        .expect("CAS blob_ref part translated from A2A raw file part");
    assert_eq!(blob_part["filename"], "login.patch");
    assert_eq!(blob_part["media_type"], "text/x-diff");
    assert_eq!(
        blob_part["size_bytes"].as_u64(),
        Some(raw_file_bytes.len() as u64)
    );

    let did = a2a_item["delivery"]["id"].as_str().unwrap();
    let (ack_st, _) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/deliveries/{did}/ack"),
        &agent_token,
        json!({}),
    )
    .await;
    assert_eq!(ack_st, StatusCode::OK);

    let (task_st, completed_task) = get_json(
        &http,
        &format!("{base}/a2a/agents/claude-ui/tasks/{task_id}"),
        &agent_token,
    )
    .await;
    assert_eq!(task_st, StatusCode::OK);
    assert_eq!(completed_task["status"]["state"], "TASK_STATE_COMPLETED");

    // 3. Archive @agy-coord and verify A2A message:send returns 410 Gone.
    let (arch_st, _) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes/{agy_id}/archive"),
        &agent_token,
        json!({}),
    )
    .await;
    assert_eq!(arch_st, StatusCode::OK);

    let (gone_st, gone_problem) = post_json(
        &http,
        &format!("{base}/a2a/agents/agy-coord/message:send"),
        &agent_token,
        json!({
            "message": { "messageId": "a2a-msg-archived", "role": "ROLE_USER", "parts": [{ "text": "Ping" }] },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": &codex_id } }
        }),
    )
    .await;
    assert_eq!(gone_st, StatusCode::GONE);
    assert_eq!(gone_problem["error_code"], "agent_mailbox.archived");

    daemon.shutdown().await;
}

#[tokio::test]
async fn streamable_http_mcp_isolates_agent_mail_only_tool_catalog() {
    let daemon = RunningDaemon::spawn(CorvusRole::All, ADMIN_TOKEN, "agent-mail-mcp-worker").await;
    let http = reqwest::Client::new();
    let base = &daemon.base_url;
    let agent_token = create_agent_principal(&http, base, ADMIN_TOKEN, "mcp-isolated-swarm").await;

    let (init_st, session_id, init_payload) = post_mcp(
        &http,
        base,
        Some(&agent_token),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "corvus-agent-mail-e2e", "version": "0.1.0" }
            }
        }),
    )
    .await;
    assert_eq!(init_st, StatusCode::OK, "unexpected init: {init_payload:?}");
    assert_eq!(init_payload["result"]["serverInfo"]["name"], "corvus-mcp");

    let (notif_st, _, notif_payload) = post_mcp(
        &http,
        base,
        Some(&agent_token),
        session_id.as_deref(),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;
    assert!(notif_st.is_success(), "unexpected notif: {notif_payload:?}");

    let (list_st, _, tools_payload) = post_mcp(
        &http,
        base,
        Some(&agent_token),
        session_id.as_deref(),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(
        list_st,
        StatusCode::OK,
        "unexpected list: {tools_payload:?}"
    );

    let tool_names: BTreeSet<&str> = tools_payload["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains("agent_mailbox_enable"));
    assert!(tool_names.contains("agent_mail_send"));
    assert!(!tool_names.iter().any(|name| name.starts_with("mail_")));
    assert!(!tool_names.iter().any(|name| name.starts_with("approvals_")));

    daemon.shutdown().await;
}
