//! Integration tests for `mailctl agent`, `mailctl agent-reconcile`, and `mailctl plugin install`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use clap::Parser;
use mailctl::{
    BoundSession, Cli, EXIT_OK, load_session_store, run_cli, save_session_store,
    session_binding_key,
};
use serde_json::Value;

use common::start_agent_mock_server;

#[tokio::test]
async fn agent_reconcile_archives_deleted_sessions_and_preserves_live_ones() {
    let (base_url, state) = start_agent_mock_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("agent-sessions.json");
    let creds = tmp.path().join("creds.json");
    let agy_home = tmp.path().join("agy-home");
    std::fs::create_dir_all(agy_home.join("conversations")).unwrap();

    // Live Claude transcript file on disk.
    let live_claude = tmp.path().join("live-claude.jsonl");
    std::fs::write(&live_claude, "{}\n").unwrap();

    // Missing Claude transcript file (simulates `claude purge`).
    let deleted_claude = tmp.path().join("deleted-claude.jsonl");

    // Missing AGY transcript + missing conversation DB (simulates `agy conversations clean`).
    let deleted_agy = tmp.path().join("deleted-agy.jsonl");

    let mut store = std::collections::BTreeMap::new();
    store.insert(
        session_binding_key("claude", "live-1"),
        BoundSession {
            runtime: "claude".to_owned(),
            session_id: "live-1".to_owned(),
            mailbox_id: "amx_live".to_owned(),
            handle: "live".to_owned(),
            transcript_path: Some(live_claude.display().to_string()),
            cwd: None,
            server_url: Some(base_url.clone()),
        },
    );
    store.insert(
        session_binding_key("claude", "gone-1"),
        BoundSession {
            runtime: "claude".to_owned(),
            session_id: "gone-1".to_owned(),
            mailbox_id: "amx_gone_claude".to_owned(),
            handle: "gone-claude".to_owned(),
            transcript_path: Some(deleted_claude.display().to_string()),
            cwd: None,
            server_url: Some(base_url.clone()),
        },
    );
    store.insert(
        session_binding_key("agy", "gone-agy-1"),
        BoundSession {
            runtime: "agy".to_owned(),
            session_id: "gone-agy-1".to_owned(),
            mailbox_id: "amx_gone_agy".to_owned(),
            handle: "gone-agy".to_owned(),
            transcript_path: Some(deleted_agy.display().to_string()),
            cwd: None,
            server_url: Some(base_url.clone()),
        },
    );
    save_session_store(&sessions, &store).unwrap();

    let cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "agent-reconcile",
        "--sessions-file",
        sessions.to_str().unwrap(),
        "--agy-home",
        agy_home.to_str().unwrap(),
    ])
    .unwrap();
    let mut out = Vec::new();
    let code = run_cli(cli, &mut out).await.unwrap();
    assert_eq!(code, EXIT_OK);

    let report: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["checked"], 3);
    assert_eq!(report["archived"], 2);
    assert_eq!(report["remaining"], 1);

    let remaining_store = load_session_store(&sessions).unwrap();
    assert_eq!(remaining_store.len(), 1);
    assert!(remaining_store.contains_key("claude:live-1"));

    let calls = state.calls.lock().await;
    assert!(
        calls
            .iter()
            .any(|(m, p, _)| m == "POST" && p == "/v1/agent-mail/mailboxes/amx_gone_claude/archive")
    );
    assert!(
        calls
            .iter()
            .any(|(m, p, _)| m == "POST" && p == "/v1/agent-mail/mailboxes/amx_gone_agy/archive")
    );
    assert!(!calls.iter().any(|(_, p, _)| p.contains("amx_live")));
}

#[tokio::test]
async fn plugin_install_generates_valid_manifests_and_hooks_for_all_three_runtimes() {
    let tmp = tempfile::tempdir().unwrap();
    let creds = tmp.path().join("creds.json");

    let cli = Cli::try_parse_from([
        "mailctl",
        "--credentials-file",
        creds.to_str().unwrap(),
        "plugin",
        "install",
        "all",
        "--scope",
        "project",
        "--target-dir",
        tmp.path().to_str().unwrap(),
        "--server-url",
        "http://127.0.0.1:9090",
    ])
    .unwrap();
    let mut out = Vec::new();
    let code = run_cli(cli, &mut out).await.unwrap();
    assert_eq!(code, EXIT_OK);

    let report: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["scope"], "project");
    assert_eq!(report["mcp_url"], "http://127.0.0.1:9090/mcp");
    assert_eq!(report["installed"].as_array().unwrap().len(), 3);

    // Verify AGY layout: root plugin.json, root hooks.json (named-hook map), mcp_config.json, SKILL.md.
    let agy_dir = tmp.path().join("agy");
    let agy_manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(agy_dir.join("plugin.json")).unwrap())
            .unwrap();
    assert_eq!(agy_manifest["name"], "corvus-agent-mail");
    let agy_hooks: Value =
        serde_json::from_str(&std::fs::read_to_string(agy_dir.join("hooks.json")).unwrap())
            .unwrap();
    assert!(
        agy_hooks.get("hooks").is_none(),
        "AGY hooks.json must NOT wrap in top-level hooks"
    );
    assert_eq!(agy_hooks["corvus-agent-mail"]["enabled"], true);
    assert!(agy_hooks["corvus-agent-mail"]["PreInvocation"].is_array());
    assert!(agy_hooks["corvus-agent-mail"]["PreToolUse"][0]["matcher"].is_string());
    let agy_mcp: Value =
        serde_json::from_str(&std::fs::read_to_string(agy_dir.join("mcp_config.json")).unwrap())
            .unwrap();
    assert_eq!(
        agy_mcp["mcpServers"]["corvus-agent-mail"]["url"],
        "http://127.0.0.1:9090/mcp"
    );
    assert!(agy_dir.join("skills/corvus-agent-mail/SKILL.md").exists());

    // Verify Claude Code layout: .claude-plugin/plugin.json, hooks/hooks.json, .mcp.json, SKILL.md.
    let claude_dir = tmp.path().join("claude");
    let claude_manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(claude_dir.join(".claude-plugin/plugin.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(claude_manifest["name"], "corvus-agent-mail");
    let claude_hooks: Value = serde_json::from_str(
        &std::fs::read_to_string(claude_dir.join("hooks/hooks.json")).unwrap(),
    )
    .unwrap();
    assert!(claude_hooks["hooks"]["SessionStart"].is_array());
    assert!(claude_hooks["hooks"]["SessionEnd"].is_array());
    let claude_mcp: Value =
        serde_json::from_str(&std::fs::read_to_string(claude_dir.join(".mcp.json")).unwrap())
            .unwrap();
    assert_eq!(
        claude_mcp["mcpServers"]["corvus-agent-mail"]["type"],
        "http"
    );
    assert_eq!(
        claude_mcp["mcpServers"]["corvus-agent-mail"]["url"],
        "http://127.0.0.1:9090/mcp"
    );
    assert!(
        claude_dir
            .join("skills/corvus-agent-mail/SKILL.md")
            .exists()
    );

    // Verify Codex CLI layout: .codex-plugin/plugin.json, hooks/hooks.json, .mcp.json, SKILL.md.
    let codex_dir = tmp.path().join("codex");
    let codex_manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(codex_dir.join(".codex-plugin/plugin.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(codex_manifest["name"], "corvus-agent-mail");
    assert_eq!(
        codex_manifest["extensions"]["com.openai"]["hooks"],
        "./hooks/hooks.json"
    );
    let codex_hooks: Value =
        serde_json::from_str(&std::fs::read_to_string(codex_dir.join("hooks/hooks.json")).unwrap())
            .unwrap();
    let codex_cmd = codex_hooks["hooks"]["SessionEnd"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(codex_cmd.contains("--runtime codex --event SessionEnd"));
    assert!(codex_dir.join(".mcp.json").exists());
    assert!(codex_dir.join("skills/corvus-agent-mail/SKILL.md").exists());
}

#[tokio::test]
async fn mailctl_agent_subcommands_roundtrip_and_sync_local_bindings() {
    let (base_url, state) = start_agent_mock_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let creds = tmp.path().join("creds.json");
    let sessions = tmp.path().join("agent-sessions.json");

    // 1. `mailctl agent enable` creates mailbox and persists local binding with 0600 permissions.
    let cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "agent",
        "enable",
        "--runtime",
        "agy",
        "--session-id",
        "sess-100",
        "--handle",
        "builder",
        "--role",
        "implementer",
        "--capability",
        "rust",
        "--tag",
        "wave3",
        "--swarm-id",
        "swarm-1",
    ])
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(run_cli(cli, &mut out).await.unwrap(), EXIT_OK);
    let store = load_session_store(&sessions).unwrap();
    assert_eq!(store["agy:sess-100"].mailbox_id, "amx_01test");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sessions).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "agent-sessions.json must be strictly 0600");
    }

    // 2. `mailctl agent send` builds text + data parts, channel_slug, and ttl expires_at.
    let cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "agent",
        "send",
        "--from",
        "amx_01test",
        "--to",
        "@reviewer",
        "--channel",
        "#build",
        "--subject",
        "Wave 3 ready",
        "--text",
        "All checks green",
        "--data-json",
        "{\"tests\":5}",
        "--kind",
        "handoff",
        "--priority",
        "high",
        "--requires-ack",
        "--ttl-secs",
        "3600",
        "--idempotency-key",
        "idem-1",
    ])
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(run_cli(cli, &mut out).await.unwrap(), EXIT_OK);

    // 3. Remaining `mailctl agent` subcommands.
    for argv in [
        vec!["agent", "status", "amx_01test"],
        vec!["agent", "resume", "amx_01test"],
        vec!["agent", "deactivate", "amx_01test"],
        vec!["agent", "heartbeat", "amx_01test", "--git-branch", "main"],
        vec![
            "agent",
            "peers",
            "--swarm-id",
            "swarm-1",
            "--runtime",
            "agy",
        ],
        vec![
            "agent",
            "inbox",
            "amx_01test",
            "--unread-only",
            "--limit",
            "10",
        ],
        vec!["agent", "thread", "ath_01", "--mailbox-id", "amx_01test"],
        vec!["agent", "ack", "adl_01"],
        vec!["agent", "nack", "adl_01", "--reason", "busy"],
        vec!["agent", "read", "adl_01"],
        vec![
            "agent",
            "channel",
            "create",
            "--slug",
            "build",
            "--member",
            "amx_01test",
        ],
        vec!["agent", "channel", "list", "--swarm-id", "swarm-1"],
        vec![
            "agent",
            "channel",
            "join",
            "ach_01",
            "--mailbox-id",
            "amx_01test",
        ],
        vec![
            "agent",
            "channel",
            "leave",
            "ach_01",
            "--mailbox-id",
            "amx_01test",
        ],
    ] {
        let mut full = vec![
            "mailctl",
            "--url",
            &base_url,
            "--token",
            "cvk_tok",
            "--credentials-file",
            creds.to_str().unwrap(),
        ];
        full.extend(argv);
        let cli = Cli::try_parse_from(full).unwrap();
        let mut out = Vec::new();
        assert_eq!(run_cli(cli, &mut out).await.unwrap(), EXIT_OK);
    }

    // 4. `mailctl agent archive` archives mailbox and removes local binding.
    let cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "agent",
        "archive",
        "amx_01test",
    ])
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(run_cli(cli, &mut out).await.unwrap(), EXIT_OK);
    assert!(load_session_store(&sessions).unwrap().is_empty());

    let calls = state.calls.lock().await;
    let send_call = calls
        .iter()
        .find(|(m, p, _)| m == "POST" && p == "/v1/agent-mail/messages")
        .expect("send call recorded");
    assert_eq!(send_call.2["channel_slug"], "build");
    assert_eq!(send_call.2["parts"][0]["type"], "text");
    assert_eq!(send_call.2["parts"][1]["type"], "data");
    assert_eq!(send_call.2["parts"][1]["data"]["tests"], 5);
    assert!(send_call.2["expires_at"].is_string());
}
