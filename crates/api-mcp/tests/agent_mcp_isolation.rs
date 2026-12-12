#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;

use api_mcp::{
    TOOL_AGENT_A2A_DISCOVER, TOOL_AGENT_A2A_SEND, TOOL_AGENT_CHANNEL_CREATE,
    TOOL_AGENT_CHANNEL_JOIN, TOOL_AGENT_MAIL_ACK, TOOL_AGENT_MAIL_INBOX, TOOL_AGENT_MAIL_NACK,
    TOOL_AGENT_MAIL_READ_THREAD, TOOL_AGENT_MAIL_SEND, TOOL_AGENT_MAILBOX_ARCHIVE,
    TOOL_AGENT_MAILBOX_DEACTIVATE, TOOL_AGENT_MAILBOX_ENABLE, TOOL_AGENT_MAILBOX_PEERS,
    TOOL_AGENT_MAILBOX_STATUS, TOOL_APPROVALS_LIST, TOOL_MAIL_LIST_THREADS, TOOL_MAIL_SEND,
    TOOL_WORKSPACE_CAPABILITIES, mcp_http_router,
};
use core_model::{
    AccountId, ActorKind, EmailAddress, PermissionPreset, PermissionSet, PolicyLayer, SendMode,
};
use serde_json::json;

use common::{McpTestFixture, call_tool_err, call_tool_ok, list_tool_names, list_tools_raw};

const ALL_AGENT_TOOLS: [&str; 14] = [
    TOOL_AGENT_MAILBOX_ENABLE,
    TOOL_AGENT_MAILBOX_STATUS,
    TOOL_AGENT_MAILBOX_DEACTIVATE,
    TOOL_AGENT_MAILBOX_ARCHIVE,
    TOOL_AGENT_MAILBOX_PEERS,
    TOOL_AGENT_MAIL_SEND,
    TOOL_AGENT_MAIL_INBOX,
    TOOL_AGENT_MAIL_READ_THREAD,
    TOOL_AGENT_MAIL_ACK,
    TOOL_AGENT_MAIL_NACK,
    TOOL_AGENT_CHANNEL_CREATE,
    TOOL_AGENT_CHANNEL_JOIN,
    TOOL_AGENT_A2A_DISCOVER,
    TOOL_AGENT_A2A_SEND,
];

async fn setup_with_human_mail() -> (McpTestFixture, AccountId) {
    let fx = McpTestFixture::new().await;
    let human_account_id = fx
        .seed_account(
            "Human Inbox",
            "human@example.com",
            PermissionPreset::Standard,
        )
        .await;
    let _ = fx
        .seed_inbox_message(
            human_account_id,
            EmailAddress::new("ceo@example.com"),
            "human@example.com",
            "Confidential Human Thread",
            "Top secret",
            "Top secret",
        )
        .await;
    (fx, human_account_id)
}

#[tokio::test]
async fn agent_mail_only_principal_is_strictly_isolated_from_human_mail_plane() {
    let (fx, human_account_id) = setup_with_human_mail().await;

    let agent_tok = "cvk_agent_mail_only_ai";
    let human_agent_only_tok = "cvk_agent_mail_only_human";
    let readonly_tok = "cvk_human_readonly_only";
    let discover_only_tok = "cvk_agent_discover_only";

    fx.create_principal(
        "agent-only-ai",
        ActorKind::AiAgent,
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        SendMode::Disabled,
        agent_tok,
    )
    .await;
    fx.create_principal(
        "agent-only-human",
        ActorKind::Human,
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        SendMode::Disabled,
        human_agent_only_tok,
    )
    .await;
    fx.create_principal(
        "human-readonly",
        ActorKind::AiAgent,
        PolicyLayer::from_preset(PermissionPreset::ReadOnly),
        SendMode::Disabled,
        readonly_tok,
    )
    .await;
    fx.create_principal(
        "discover-only",
        ActorKind::AiAgent,
        PolicyLayer {
            preset: PermissionPreset::Custom,
            allow_extra: PermissionSet::AGENT_MAIL_DISCOVER,
            forbid: PermissionSet::empty(),
        },
        SendMode::Disabled,
        discover_only_tok,
    )
    .await;

    let router = mcp_http_router(fx.engine.clone());

    let mut expected_agent_set: BTreeSet<String> =
        ALL_AGENT_TOOLS.iter().map(|s| (*s).to_owned()).collect();
    expected_agent_set.insert(TOOL_WORKSPACE_CAPABILITIES.to_owned());

    for tok in [agent_tok, human_agent_only_tok] {
        let names = list_tool_names(&router, tok, 1).await;
        assert_eq!(names, expected_agent_set);
        assert!(!names.iter().any(|n| n.starts_with("mail_")));
        assert!(!names.iter().any(|n| n.starts_with("approvals_")));
    }

    let caps = call_tool_ok(
        &router,
        agent_tok,
        2,
        TOOL_WORKSPACE_CAPABILITIES,
        json!({}),
    )
    .await;
    assert_eq!(caps["accounts"].as_array().unwrap().len(), 0);
    let ws_caps: BTreeSet<&str> = caps["workspace_capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        ws_caps,
        BTreeSet::from([
            "agent_mail:read",
            "agent_mail:send",
            "agent_mail:manage",
            "agent_mail:discover",
        ])
    );

    let denied_list = call_tool_err(
        &router,
        agent_tok,
        3,
        TOOL_MAIL_LIST_THREADS,
        json!({ "account_id": human_account_id.to_string() }),
    )
    .await;
    assert_eq!(denied_list["data"]["status"], 403);
    assert_eq!(denied_list["data"]["code"], "policy.tool_not_permitted");

    let denied_send = call_tool_err(
        &router,
        agent_tok,
        4,
        TOOL_MAIL_SEND,
        json!({
            "account_id": human_account_id.to_string(),
            "to": ["victim@example.com"],
            "subject": "Exfil",
            "body_markdown": "Blocked"
        }),
    )
    .await;
    assert_eq!(denied_send["data"]["status"], 403);

    let denied_approvals =
        call_tool_err(&router, agent_tok, 5, TOOL_APPROVALS_LIST, json!({})).await;
    assert_eq!(denied_approvals["data"]["status"], 403);

    // ReadOnly human-plane principal sees zero agent_* tools and cannot invoke them.
    let ro_names = list_tool_names(&router, readonly_tok, 6).await;
    assert!(!ro_names.iter().any(|n| n.starts_with("agent_")));
    let ro_denied = call_tool_err(
        &router,
        readonly_tok,
        7,
        TOOL_AGENT_MAILBOX_ENABLE,
        json!({ "handle": "nope", "runtime": "codex", "session_id": "s-ro" }),
    )
    .await;
    assert_eq!(ro_denied["data"]["status"], 403);

    // Narrow custom principal with only AGENT_MAIL_DISCOVER sees only discovery tools.
    let disc_names = list_tool_names(&router, discover_only_tok, 8).await;
    assert_eq!(
        disc_names,
        BTreeSet::from([
            TOOL_WORKSPACE_CAPABILITIES.to_owned(),
            TOOL_AGENT_MAILBOX_PEERS.to_owned(),
            TOOL_AGENT_A2A_DISCOVER.to_owned(),
        ])
    );
    let disc_send_denied = call_tool_err(
        &router,
        discover_only_tok,
        9,
        TOOL_AGENT_A2A_SEND,
        json!({ "agent_url": "https://agent.example.com", "text": "blocked" }),
    )
    .await;
    assert_eq!(disc_send_denied["data"]["status"], 403);
    assert_eq!(
        disc_send_denied["data"]["code"],
        "policy.tool_not_permitted"
    );
}

#[tokio::test]
async fn outbound_a2a_tools_enforce_https_ssrf_permissions_and_schema_hints() {
    let fx = McpTestFixture::new().await;
    let agent_tok = "cvk_agent_a2a_checks";
    let readonly_tok = "cvk_human_readonly_a2a_checks";

    fx.create_principal(
        "agent-a2a",
        ActorKind::AiAgent,
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        SendMode::Disabled,
        agent_tok,
    )
    .await;
    fx.create_principal(
        "human-readonly-a2a",
        ActorKind::Human,
        PolicyLayer::from_preset(PermissionPreset::ReadOnly),
        SendMode::Disabled,
        readonly_tok,
    )
    .await;

    let router = mcp_http_router(fx.engine.clone());

    // Verify tool schema annotations: openWorldHint on A2A tools & kind enums on send vs inbox.
    let tools = list_tools_raw(&router, agent_tok, 1).await;
    for a2a_name in [TOOL_AGENT_A2A_DISCOVER, TOOL_AGENT_A2A_SEND] {
        let tool = tools.iter().find(|t| t["name"] == a2a_name).unwrap();
        assert_eq!(tool["annotations"]["openWorldHint"], json!(true));
    }
    let send_tool = tools
        .iter()
        .find(|t| t["name"] == TOOL_AGENT_MAIL_SEND)
        .unwrap();
    let send_kinds: Vec<&str> = send_tool["inputSchema"]["properties"]["kind"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!send_kinds.contains(&"system"));

    let inbox_tool = tools
        .iter()
        .find(|t| t["name"] == TOOL_AGENT_MAIL_INBOX)
        .unwrap();
    let inbox_kinds: Vec<&str> = inbox_tool["inputSchema"]["properties"]["kind"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(inbox_kinds.contains(&"system"));

    // ReadOnly human principal cannot invoke outbound A2A tools.
    for (id, tool, args) in [
        (
            2,
            TOOL_AGENT_A2A_DISCOVER,
            json!({ "agent_url": "https://agent.example.com" }),
        ),
        (
            3,
            TOOL_AGENT_A2A_SEND,
            json!({ "agent_url": "https://agent.example.com", "text": "hi" }),
        ),
    ] {
        let denied = call_tool_err(&router, readonly_tok, id, tool, args).await;
        assert_eq!(denied["data"]["status"], 403);
        assert_eq!(denied["data"]["code"], "policy.tool_not_permitted");
    }

    // Plaintext http:// to a public peer is rejected with 422 a2a.https_required.
    let disc_http = call_tool_err(
        &router,
        agent_tok,
        4,
        TOOL_AGENT_A2A_DISCOVER,
        json!({ "agent_url": "http://agent.example.com" }),
    )
    .await;
    assert_eq!(disc_http["data"]["status"], 422);
    assert_eq!(disc_http["data"]["code"], "a2a.https_required");

    let send_http = call_tool_err(
        &router,
        agent_tok,
        5,
        TOOL_AGENT_A2A_SEND,
        json!({ "agent_url": "http://agent.example.com", "text": "ping" }),
    )
    .await;
    assert_eq!(send_http["data"]["status"], 422);
    assert_eq!(send_http["data"]["code"], "a2a.https_required");

    // Loopback & RFC 1918 / link-local IPs are rejected with 422 a2a.ssrf_blocked.
    for (id, url) in [
        (20, "http://127.0.0.1:9999"),
        (21, "https://127.0.0.1:9999"),
        (22, "https://10.0.0.1:8080"),
        (23, "https://169.254.169.254/latest/meta-data"),
    ] {
        let disc_err = call_tool_err(
            &router,
            agent_tok,
            id,
            TOOL_AGENT_A2A_DISCOVER,
            json!({ "agent_url": url }),
        )
        .await;
        assert_eq!(disc_err["data"]["status"], 422);
        assert_eq!(disc_err["data"]["code"], "a2a.ssrf_blocked");

        let send_err = call_tool_err(
            &router,
            agent_tok,
            id + 10,
            TOOL_AGENT_A2A_SEND,
            json!({ "agent_url": url, "text": "ping", "return_immediately": true }),
        )
        .await;
        assert_eq!(send_err["data"]["status"], 422);
        assert_eq!(send_err["data"]["code"], "a2a.ssrf_blocked");
    }

    // Missing both `text` and `data` is rejected with 422 a2a.empty_parts.
    let empty_err = call_tool_err(
        &router,
        agent_tok,
        40,
        TOOL_AGENT_A2A_SEND,
        json!({ "agent_url": "https://agent.example.com" }),
    )
    .await;
    assert_eq!(empty_err["data"]["status"], 422);
    assert_eq!(empty_err["data"]["code"], "a2a.empty_parts");
}
