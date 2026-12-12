//! Integration tests for `mailctl agent`, `mailctl agent-reconcile`, and `mailctl plugin install`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::PathBuf;

use clap::Parser;
use mailctl::plugin_install::SHARED_SKILL_MD;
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
    let codex_home = tmp.path().join("codex-home");
    std::fs::create_dir_all(agy_home.join("conversations")).unwrap();
    std::fs::create_dir_all(codex_home.join("sessions/2026/12/12")).unwrap();
    std::fs::create_dir_all(codex_home.join("archived_sessions")).unwrap();

    // Live Claude transcript file on disk.
    let live_claude = tmp.path().join("live-claude.jsonl");
    std::fs::write(&live_claude, "{}\n").unwrap();

    // Missing Claude transcript file (simulates `claude purge`).
    let deleted_claude = tmp.path().join("deleted-claude.jsonl");

    // Missing AGY transcript + missing conversation DB (simulates `agy conversations clean`).
    let deleted_agy = tmp.path().join("deleted-agy.jsonl");

    // Reversible `codex archive` (`threads.archived = 1` in state_5.sqlite) keeps rollout intact -> stays Dormant.
    let codex_archived_rollout = codex_home.join("sessions/2026/12/12/rollout-codex-arch.jsonl");
    std::fs::write(&codex_archived_rollout, "{}\n").unwrap();

    // Reversible `codex archive` relocated to `archived_sessions/` -> also stays Dormant.
    let codex_moved_orig = codex_home.join("sessions/2026/12/12/rollout-codex-moved.jsonl");
    std::fs::write(
        codex_home.join("archived_sessions/rollout-codex-moved.jsonl"),
        "{}\n",
    )
    .unwrap();

    // Permanent `codex delete` removes the rollout file -> must archive mailbox.
    let codex_deleted_rollout = codex_home.join("sessions/2026/12/12/rollout-codex-del.jsonl");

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
            notified_delivery_ids: Vec::new(),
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
            notified_delivery_ids: Vec::new(),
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
            notified_delivery_ids: Vec::new(),
        },
    );
    store.insert(
        session_binding_key("codex", "codex-arch-1"),
        BoundSession {
            runtime: "codex".to_owned(),
            session_id: "codex-arch-1".to_owned(),
            mailbox_id: "amx_codex_dormant".to_owned(),
            handle: "codex-arch".to_owned(),
            transcript_path: Some(codex_archived_rollout.display().to_string()),
            cwd: None,
            server_url: Some(base_url.clone()),
            notified_delivery_ids: Vec::new(),
        },
    );
    store.insert(
        session_binding_key("codex", "codex-moved-1"),
        BoundSession {
            runtime: "codex".to_owned(),
            session_id: "codex-moved-1".to_owned(),
            mailbox_id: "amx_codex_moved".to_owned(),
            handle: "codex-moved".to_owned(),
            transcript_path: Some(codex_moved_orig.display().to_string()),
            cwd: None,
            server_url: Some(base_url.clone()),
            notified_delivery_ids: Vec::new(),
        },
    );
    store.insert(
        session_binding_key("codex", "codex-del-1"),
        BoundSession {
            runtime: "codex".to_owned(),
            session_id: "codex-del-1".to_owned(),
            mailbox_id: "amx_gone_codex".to_owned(),
            handle: "codex-del".to_owned(),
            transcript_path: Some(codex_deleted_rollout.display().to_string()),
            cwd: None,
            server_url: Some(base_url.clone()),
            notified_delivery_ids: Vec::new(),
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
        "--codex-home",
        codex_home.to_str().unwrap(),
    ])
    .unwrap();
    let mut out = Vec::new();
    let code = run_cli(cli, &mut out).await.unwrap();
    assert_eq!(code, EXIT_OK);

    let report: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["checked"], 6);
    assert_eq!(report["archived"], 3);
    assert_eq!(report["remaining"], 3);

    let remaining_store = load_session_store(&sessions).unwrap();
    assert_eq!(remaining_store.len(), 3);
    assert!(remaining_store.contains_key("claude:live-1"));
    assert!(remaining_store.contains_key("codex:codex-arch-1"));
    assert!(remaining_store.contains_key("codex:codex-moved-1"));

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
    assert!(
        calls
            .iter()
            .any(|(m, p, _)| m == "POST" && p == "/v1/agent-mail/mailboxes/amx_gone_codex/archive")
    );
    assert!(!calls.iter().any(|(_, p, _)| p.contains("amx_live")));
    assert!(
        !calls
            .iter()
            .any(|(_, p, _)| p.contains("amx_codex_dormant"))
    );
    assert!(!calls.iter().any(|(_, p, _)| p.contains("amx_codex_moved")));
}

#[tokio::test]
async fn plugin_install_generates_zero_mcp_manifests_and_hooks_by_default() {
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
    assert_eq!(report["with_legacy_mcp"], false);
    assert_eq!(report["installed"].as_array().unwrap().len(), 3);

    // Verify AGY layout: root plugin.json, root hooks.json (named-hook map), SKILL.md, NO mcp_config.json!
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
    assert!(agy_hooks["corvus-agent-mail"].get("PreToolUse").is_none());
    assert!(agy_hooks["corvus-agent-mail"].get("PostToolUse").is_none());
    assert!(
        !agy_dir.join("mcp_config.json").exists(),
        "default AGY plugin must be 100% zero-MCP"
    );
    let agy_skill =
        std::fs::read_to_string(agy_dir.join("skills/corvus-agent-mail/SKILL.md")).unwrap();
    assert!(agy_skill.contains("mailctl agent enable"));
    assert!(agy_skill.contains("mailctl agent watch"));
    assert!(agy_skill.contains("mailctl agent a2a discover"));

    // Verify Claude Code layout: .claude-plugin/plugin.json, hooks/hooks.json, SKILL.md, NO .mcp.json!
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
    assert!(claude_hooks["hooks"]["UserPromptSubmit"].is_array());
    assert!(claude_hooks["hooks"]["Stop"].is_array());
    assert!(claude_hooks["hooks"]["SessionEnd"].is_array());
    assert!(claude_hooks["hooks"].get("PreToolUse").is_none());
    assert!(claude_hooks["hooks"].get("PostToolUse").is_none());
    assert!(
        !claude_dir.join(".mcp.json").exists(),
        "default Claude plugin must be 100% zero-MCP"
    );
    assert!(
        claude_dir
            .join("skills/corvus-agent-mail/SKILL.md")
            .exists()
    );

    // Verify Codex CLI layout: .codex-plugin/plugin.json, hooks/hooks.json, SKILL.md, NO .mcp.json!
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
    assert!(codex_hooks["hooks"]["UserPromptSubmit"].is_array());
    let codex_cmd = codex_hooks["hooks"]["SessionEnd"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(codex_cmd.contains("--runtime codex --event SessionEnd"));
    assert!(codex_hooks["hooks"].get("PreToolUse").is_none());
    assert!(
        !codex_dir.join(".mcp.json").exists(),
        "default Codex plugin must be 100% zero-MCP"
    );
    assert!(codex_dir.join("skills/corvus-agent-mail/SKILL.md").exists());
}

#[tokio::test]
async fn plugin_install_with_legacy_mcp_writes_authenticated_stdio_bridge_with_zero_secrets() {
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
        "--with-legacy-mcp",
    ])
    .unwrap();
    let mut out = Vec::new();
    let code = run_cli(cli, &mut out).await.unwrap();
    assert_eq!(code, EXIT_OK);

    let report: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["with_legacy_mcp"], true);

    for (runtime, mcp_file) in [
        ("agy", "mcp_config.json"),
        ("claude", ".mcp.json"),
        ("codex", ".mcp.json"),
    ] {
        let dir = tmp.path().join(runtime);
        let raw = std::fs::read_to_string(dir.join(mcp_file)).unwrap();
        assert!(
            !raw.contains("Bearer") && !raw.contains("cvk_") && !raw.contains("Authorization"),
            "legacy MCP config must contain zero plaintext tokens or auth headers"
        );
        let mcp: Value = serde_json::from_str(&raw).unwrap();
        let entry = &mcp["mcpServers"]["corvus-agent-mail"];
        assert_eq!(entry["command"], "mailctl");
        assert_eq!(
            entry["args"],
            serde_json::json!(["mcp", "--runtime", runtime])
        );
    }

    let agy_hooks: Value =
        serde_json::from_str(&std::fs::read_to_string(tmp.path().join("agy/hooks.json")).unwrap())
            .unwrap();
    assert!(agy_hooks["corvus-agent-mail"]["PreToolUse"][0]["matcher"].is_string());
    assert!(agy_hooks["corvus-agent-mail"]["PostToolUse"][0]["matcher"].is_string());

    let claude_hooks: Value = serde_json::from_str(
        &std::fs::read_to_string(tmp.path().join("claude/hooks/hooks.json")).unwrap(),
    )
    .unwrap();
    assert!(claude_hooks["hooks"]["PreToolUse"].is_array());
    assert!(claude_hooks["hooks"]["PostToolUse"].is_array());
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

#[tokio::test]
async fn checked_in_plugins_match_mailctl_plugin_install_with_zero_drift_and_zero_mcp() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let plugins_dir = repo_root.join("plugins");

    // 1. All 3 checked-in SKILL.md files must be byte-for-byte identical to SHARED_SKILL_MD.
    for plugin in [
        "agy-corvus-agent-mail",
        "claude-corvus-agent-mail",
        "codex-corvus-agent-mail",
    ] {
        let skill_path = plugins_dir
            .join(plugin)
            .join("skills/corvus-agent-mail/SKILL.md");
        let content = std::fs::read_to_string(&skill_path).unwrap();
        assert_eq!(
            content,
            SHARED_SKILL_MD,
            "{} drifted from SHARED_SKILL_MD",
            skill_path.display()
        );
        assert!(content.contains("--spotlight"));
        assert!(content.contains("--code-ref"));
        assert!(content.contains("--text-file"));
        assert!(content.contains("exit code 6") || content.contains("exit `6`"));
        assert!(content.contains("GET /llms.txt"));
        assert!(content.contains("GET /v1/agent-mail/openapi.json"));
        assert!(!plugins_dir.join(plugin).join(".mcp.json").exists());
        assert!(!plugins_dir.join(plugin).join("mcp_config.json").exists());
    }

    // 2. Default Zero-MCP `mailctl plugin install all` outputs match checked-in JSON & SKILL.md verbatim.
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
    ])
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(run_cli(cli, &mut out).await.unwrap(), EXIT_OK);

    let pairs = [
        ("agy/plugin.json", "agy-corvus-agent-mail/plugin.json"),
        ("agy/hooks.json", "agy-corvus-agent-mail/hooks.json"),
        (
            "claude/.claude-plugin/plugin.json",
            "claude-corvus-agent-mail/.claude-plugin/plugin.json",
        ),
        (
            "claude/hooks/hooks.json",
            "claude-corvus-agent-mail/hooks/hooks.json",
        ),
        (
            "codex/.codex-plugin/plugin.json",
            "codex-corvus-agent-mail/.codex-plugin/plugin.json",
        ),
        (
            "codex/hooks/hooks.json",
            "codex-corvus-agent-mail/hooks/hooks.json",
        ),
    ];

    for (gen_rel, repo_rel) in pairs {
        let gen_val: Value =
            serde_json::from_str(&std::fs::read_to_string(tmp.path().join(gen_rel)).unwrap())
                .unwrap();
        let repo_val: Value =
            serde_json::from_str(&std::fs::read_to_string(plugins_dir.join(repo_rel)).unwrap())
                .unwrap();
        assert_eq!(
            gen_val, repo_val,
            "generated {gen_rel} drifted from checked-in plugins/{repo_rel}"
        );
    }

    for rt in ["agy", "claude", "codex"] {
        assert!(!tmp.path().join(rt).join(".mcp.json").exists());
        assert!(!tmp.path().join(rt).join("mcp_config.json").exists());
        let gen_skill = std::fs::read_to_string(
            tmp.path()
                .join(rt)
                .join("skills/corvus-agent-mail/SKILL.md"),
        )
        .unwrap();
        assert_eq!(gen_skill, SHARED_SKILL_MD);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn channel_peers_and_inbox_spotlighting_and_corrupt_session_protection() {
    let (base_url, _state) = start_agent_mock_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let creds = tmp.path().join("creds.json");
    let sessions = tmp.path().join("agent-sessions.json");
    let bin = env!("CARGO_BIN_EXE_mailctl");

    // 1. `mailctl agent channel list --spotlight` wraps name, description, swarm_id on array items.
    let list_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "--spotlight",
        "agent",
        "channel",
        "list",
    ])
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(run_cli(list_cli, &mut out).await.unwrap(), EXIT_OK);
    let list_json: Value = serde_json::from_slice(&out).unwrap();
    let l_open = list_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    let ch = &list_json["items"][0];
    assert_eq!(ch["id"], "ach_01");
    assert_eq!(ch["slug"], "build");
    assert!(ch["name"].as_str().unwrap().starts_with(l_open));
    assert!(ch["description"].as_str().unwrap().starts_with(l_open));
    assert!(ch["swarm_id"].as_str().unwrap().starts_with(l_open));

    // 2. `mailctl agent channel join` and `leave` with `--spotlight` wrap name, description, swarm_id.
    for sub in ["join", "leave"] {
        let cli = Cli::try_parse_from([
            "mailctl",
            "--url",
            &base_url,
            "--token",
            "cvk_tok",
            "--credentials-file",
            creds.to_str().unwrap(),
            "--spotlight",
            "agent",
            "channel",
            sub,
            "#build",
            "--mailbox-id",
            "amx_01test",
        ])
        .unwrap();
        let mut out = Vec::new();
        assert_eq!(run_cli(cli, &mut out).await.unwrap(), EXIT_OK);
        let resp: Value = serde_json::from_slice(&out).unwrap();
        let open = resp["spotlighting"]["open_delimiter"].as_str().unwrap();
        assert_eq!(resp["id"], "ach_01");
        assert_eq!(resp["slug"], "build");
        assert!(resp["name"].as_str().unwrap().starts_with(open));
        assert!(resp["description"].as_str().unwrap().starts_with(open));
        assert!(resp["swarm_id"].as_str().unwrap().starts_with(open));
    }

    // 3. `CORVUS_AGENT_SPOTLIGHT=1` spotlights `mailctl agent channel list` and `channel join`.
    let env_list = std::process::Command::new(bin)
        .args([
            "--url",
            &base_url,
            "--token",
            "cvk_tok",
            "--credentials-file",
            creds.to_str().unwrap(),
            "agent",
            "channel",
            "list",
        ])
        .env("CORVUS_AGENT_SPOTLIGHT", "1")
        .output()
        .unwrap();
    assert!(env_list.status.success());
    let env_list_json: Value = serde_json::from_slice(&env_list.stdout).unwrap();
    let el_open = env_list_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    assert!(
        env_list_json["items"][0]["name"]
            .as_str()
            .unwrap()
            .starts_with(el_open)
    );

    let env_join = std::process::Command::new(bin)
        .args([
            "--url",
            &base_url,
            "--token",
            "cvk_tok",
            "--credentials-file",
            creds.to_str().unwrap(),
            "agent",
            "channel",
            "join",
            "#build",
            "--mailbox-id",
            "amx_01test",
        ])
        .env("CORVUS_AGENT_SPOTLIGHT", "1")
        .output()
        .unwrap();
    assert!(env_join.status.success());
    let env_join_json: Value = serde_json::from_slice(&env_join.stdout).unwrap();
    let ej_open = env_join_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    assert!(
        env_join_json["description"]
            .as_str()
            .unwrap()
            .starts_with(ej_open)
    );

    // 4. `peers --spotlight` wraps session_id, machine_id, git_repo, git_branch, swarm_id;
    //    `inbox --spotlight` wraps idempotency_key.
    let peers_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "--spotlight",
        "agent",
        "peers",
    ])
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(run_cli(peers_cli, &mut out).await.unwrap(), EXIT_OK);
    let peers_json: Value = serde_json::from_slice(&out).unwrap();
    let p_open = peers_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    let peer = &peers_json["items"][0];
    for field in [
        "session_id",
        "machine_id",
        "git_repo",
        "git_branch",
        "swarm_id",
    ] {
        assert!(
            peer[field].as_str().unwrap().starts_with(p_open),
            "peer field '{field}' must be spotlighted"
        );
    }

    let inbox_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "--spotlight",
        "agent",
        "inbox",
        "amx_01test",
    ])
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(run_cli(inbox_cli, &mut out).await.unwrap(), EXIT_OK);
    let inbox_json: Value = serde_json::from_slice(&out).unwrap();
    let i_open = inbox_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    assert!(
        inbox_json["items"][0]["message"]["idempotency_key"]
            .as_str()
            .unwrap()
            .starts_with(i_open)
    );

    // 5. `agent enable` fails without silently wiping a corrupt `agent-sessions.json`.
    let corrupt_bytes = "{not-valid-json";
    std::fs::write(&sessions, corrupt_bytes).unwrap();
    let enable_cli = Cli::try_parse_from([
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
        "claude",
        "--session-id",
        "sess-corrupt-test",
        "--handle",
        "builder",
    ])
    .unwrap();
    let mut out = Vec::new();
    let err = run_cli(enable_cli, &mut out)
        .await
        .expect_err("corrupt agent-sessions.json must fail rather than wipe");
    assert!(err.to_string().contains("JSON error"));
    assert_eq!(std::fs::read_to_string(&sessions).unwrap(), corrupt_bytes);
}
