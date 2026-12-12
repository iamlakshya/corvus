//! Integration tests for `mailctl agent`, `mailctl agent-reconcile`, and `mailctl plugin install`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::PathBuf;
use std::process::Command;

use mailctl::plugin_install::SHARED_SKILL_MD;
use serde_json::{Value, json};

use common::{TestEnv, make_bound_with_transcript, start_agent_mock_server};

#[tokio::test]
async fn agent_reconcile_archives_deleted_sessions_and_preserves_live_ones() {
    let (base_url, state) = start_agent_mock_server().await;
    let env = TestEnv::new(&base_url, Some("cvk_tok"));
    let agy_home = env.tmp.path().join("agy-home");
    let codex_home = env.tmp.path().join("codex-home");
    std::fs::create_dir_all(agy_home.join("conversations")).unwrap();
    std::fs::create_dir_all(codex_home.join("sessions/2026/12/12")).unwrap();
    std::fs::create_dir_all(codex_home.join("archived_sessions")).unwrap();

    let live_claude = env.tmp.path().join("live-claude.jsonl");
    std::fs::write(&live_claude, "{}\n").unwrap();
    let deleted_claude = env.tmp.path().join("deleted-claude.jsonl");
    let deleted_agy = env.tmp.path().join("deleted-agy.jsonl");

    let codex_archived_rollout = codex_home.join("sessions/2026/12/12/rollout-codex-arch.jsonl");
    std::fs::write(&codex_archived_rollout, "{}\n").unwrap();

    let codex_moved_orig = codex_home.join("sessions/2026/12/12/rollout-codex-moved.jsonl");
    std::fs::write(
        codex_home.join("archived_sessions/rollout-codex-moved.jsonl"),
        "{}\n",
    )
    .unwrap();
    let codex_deleted_rollout = codex_home.join("sessions/2026/12/12/rollout-codex-del.jsonl");

    env.save_sessions([
        make_bound_with_transcript(
            "claude",
            "live-1",
            "amx_live",
            "live",
            &base_url,
            &live_claude,
        ),
        make_bound_with_transcript(
            "claude",
            "gone-1",
            "amx_gone_claude",
            "gone-claude",
            &base_url,
            &deleted_claude,
        ),
        make_bound_with_transcript(
            "agy",
            "gone-agy-1",
            "amx_gone_agy",
            "gone-agy",
            &base_url,
            &deleted_agy,
        ),
        make_bound_with_transcript(
            "codex",
            "codex-arch-1",
            "amx_codex_dormant",
            "codex-arch",
            &base_url,
            &codex_archived_rollout,
        ),
        make_bound_with_transcript(
            "codex",
            "codex-moved-1",
            "amx_codex_moved",
            "codex-moved",
            &base_url,
            &codex_moved_orig,
        ),
        make_bound_with_transcript(
            "codex",
            "codex-del-1",
            "amx_gone_codex",
            "codex-del",
            &base_url,
            &codex_deleted_rollout,
        ),
    ]);

    let report = env
        .run_cli_json(&[
            "agent-reconcile",
            "--sessions-file",
            env.sessions.to_str().unwrap(),
            "--agy-home",
            agy_home.to_str().unwrap(),
            "--codex-home",
            codex_home.to_str().unwrap(),
        ])
        .await;
    assert_eq!(report["checked"], 6);
    assert_eq!(report["archived"], 3);
    assert_eq!(report["remaining"], 3);

    let remaining_store = env.load_sessions();
    assert_eq!(remaining_store.len(), 3);
    assert!(remaining_store.contains_key("claude:live-1"));
    assert!(remaining_store.contains_key("codex:codex-arch-1"));
    assert!(remaining_store.contains_key("codex:codex-moved-1"));

    let calls = state.calls.lock().await;
    for archived_id in ["amx_gone_claude", "amx_gone_agy", "amx_gone_codex"] {
        let expected_path = format!("/v1/agent-mail/mailboxes/{archived_id}/archive");
        assert!(
            calls
                .iter()
                .any(|(m, p, _)| m == "POST" && p == &expected_path)
        );
    }
    for kept_id in ["amx_live", "amx_codex_dormant", "amx_codex_moved"] {
        assert!(!calls.iter().any(|(_, p, _)| p.contains(kept_id)));
    }
}

#[tokio::test]
async fn plugin_install_generates_zero_mcp_manifests_and_hooks_by_default() {
    let env = TestEnv::offline();
    let report = env
        .run_cli_json(&[
            "plugin",
            "install",
            "all",
            "--scope",
            "project",
            "--target-dir",
            env.tmp.path().to_str().unwrap(),
            "--server-url",
            "http://127.0.0.1:9090",
        ])
        .await;

    assert_eq!(report["scope"], "project");
    assert_eq!(report["server_url"], "http://127.0.0.1:9090");
    assert!(
        report.get("mcp_url").is_none(),
        "mcp_url must be omitted when --with-legacy-mcp is not set"
    );
    assert_eq!(report["with_legacy_mcp"], false);
    assert_eq!(report["installed"].as_array().unwrap().len(), 3);

    // AGY layout: root plugin.json, root hooks.json (named-hook map), SKILL.md, NO mcp_config.json.
    let agy_dir = env.tmp.path().join("agy");
    let agy_manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(agy_dir.join("plugin.json")).unwrap())
            .unwrap();
    assert_eq!(agy_manifest["name"], "corvus-agent-mail");
    let agy_hooks: Value =
        serde_json::from_str(&std::fs::read_to_string(agy_dir.join("hooks.json")).unwrap())
            .unwrap();
    assert!(agy_hooks.get("hooks").is_none());
    assert_eq!(agy_hooks["corvus-agent-mail"]["enabled"], true);
    assert!(agy_hooks["corvus-agent-mail"]["PreInvocation"].is_array());
    assert!(agy_hooks["corvus-agent-mail"].get("PreToolUse").is_none());
    assert!(agy_hooks["corvus-agent-mail"].get("PostToolUse").is_none());
    assert!(!agy_dir.join("mcp_config.json").exists());
    let agy_skill =
        std::fs::read_to_string(agy_dir.join("skills/corvus-agent-mail/SKILL.md")).unwrap();
    assert!(agy_skill.contains("mailctl agent enable"));
    assert!(agy_skill.contains("mailctl agent watch"));
    assert!(agy_skill.contains("mailctl agent a2a discover"));

    // Claude Code layout.
    let claude_dir = env.tmp.path().join("claude");
    let claude_manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(claude_dir.join(".claude-plugin/plugin.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(claude_manifest["name"], "corvus-agent-mail");
    let claude_hooks: Value = serde_json::from_str(
        &std::fs::read_to_string(claude_dir.join("hooks/hooks.json")).unwrap(),
    )
    .unwrap();
    for event in ["SessionStart", "UserPromptSubmit", "Stop", "SessionEnd"] {
        assert!(claude_hooks["hooks"][event].is_array());
    }
    assert!(claude_hooks["hooks"].get("PreToolUse").is_none());
    assert!(claude_hooks["hooks"].get("PostToolUse").is_none());
    assert!(!claude_dir.join(".mcp.json").exists());
    assert!(
        claude_dir
            .join("skills/corvus-agent-mail/SKILL.md")
            .exists()
    );

    // Codex CLI layout.
    let codex_dir = env.tmp.path().join("codex");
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
    assert!(!codex_dir.join(".mcp.json").exists());
    assert!(codex_dir.join("skills/corvus-agent-mail/SKILL.md").exists());
}

#[tokio::test]
async fn plugin_install_with_legacy_mcp_writes_authenticated_stdio_bridge_with_zero_secrets() {
    let env = TestEnv::offline();
    let report = env
        .run_cli_json(&[
            "plugin",
            "install",
            "all",
            "--scope",
            "project",
            "--target-dir",
            env.tmp.path().to_str().unwrap(),
            "--server-url",
            "http://127.0.0.1:9090",
            "--with-legacy-mcp",
        ])
        .await;

    assert_eq!(report["with_legacy_mcp"], true);
    assert_eq!(report["mcp_url"], "http://127.0.0.1:9090/mcp");

    for (runtime, mcp_file) in [
        ("agy", "mcp_config.json"),
        ("claude", ".mcp.json"),
        ("codex", ".mcp.json"),
    ] {
        let raw = std::fs::read_to_string(env.tmp.path().join(runtime).join(mcp_file)).unwrap();
        assert!(
            !raw.contains("Bearer") && !raw.contains("cvk_") && !raw.contains("Authorization"),
            "legacy MCP config must contain zero plaintext tokens or auth headers"
        );
        let mcp: Value = serde_json::from_str(&raw).unwrap();
        let entry = &mcp["mcpServers"]["corvus-agent-mail"];
        assert_eq!(entry["command"], "mailctl");
        assert_eq!(entry["args"], json!(["mcp", "--runtime", runtime]));
    }

    let agy_hooks: Value = serde_json::from_str(
        &std::fs::read_to_string(env.tmp.path().join("agy/hooks.json")).unwrap(),
    )
    .unwrap();
    assert!(agy_hooks["corvus-agent-mail"]["PreToolUse"][0]["matcher"].is_string());
    assert!(agy_hooks["corvus-agent-mail"]["PostToolUse"][0]["matcher"].is_string());

    let claude_hooks: Value = serde_json::from_str(
        &std::fs::read_to_string(env.tmp.path().join("claude/hooks/hooks.json")).unwrap(),
    )
    .unwrap();
    assert!(claude_hooks["hooks"]["PreToolUse"].is_array());
    assert!(claude_hooks["hooks"]["PostToolUse"].is_array());
}

#[tokio::test]
async fn mailctl_agent_subcommands_roundtrip_and_sync_local_bindings() {
    let (base_url, state) = start_agent_mock_server().await;
    let env = TestEnv::new(base_url, Some("cvk_tok"));

    env.run_cli_json(&[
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
        "release",
        "--swarm-id",
        "swarm-1",
    ])
    .await;
    assert_eq!(env.load_sessions()["agy:sess-100"].mailbox_id, "amx_01test");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&env.sessions)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "agent-sessions.json must be strictly 0600");
    }

    env.run_cli_json(&[
        "agent",
        "send",
        "--from",
        "amx_01test",
        "--to",
        "@reviewer",
        "--channel",
        "#build",
        "--subject",
        "Release ready",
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
    .await;

    for argv in [
        &["agent", "status", "amx_01test"][..],
        &["agent", "resume", "amx_01test"],
        &["agent", "deactivate", "amx_01test"],
        &["agent", "heartbeat", "amx_01test", "--git-branch", "main"],
        &[
            "agent",
            "peers",
            "--swarm-id",
            "swarm-1",
            "--runtime",
            "agy",
        ],
        &[
            "agent",
            "inbox",
            "amx_01test",
            "--unread-only",
            "--limit",
            "10",
        ],
        &["agent", "thread", "ath_01", "--mailbox-id", "amx_01test"],
        &["agent", "ack", "adl_01"],
        &["agent", "nack", "adl_01", "--reason", "busy"],
        &["agent", "read", "adl_01"],
        &[
            "agent",
            "channel",
            "create",
            "--slug",
            "build",
            "--member",
            "amx_01test",
        ],
        &["agent", "channel", "list", "--swarm-id", "swarm-1"],
        &[
            "agent",
            "channel",
            "join",
            "ach_01",
            "--mailbox-id",
            "amx_01test",
        ],
        &[
            "agent",
            "channel",
            "leave",
            "ach_01",
            "--mailbox-id",
            "amx_01test",
        ],
    ] {
        env.run_cli_json(argv).await;
    }

    env.run_cli_json(&["agent", "archive", "amx_01test"]).await;
    assert!(env.load_sessions().is_empty());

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

    for plugin in [
        "agy-corvus-agent-mail",
        "claude-corvus-agent-mail",
        "codex-corvus-agent-mail",
    ] {
        let skill_path = plugins_dir
            .join(plugin)
            .join("skills/corvus-agent-mail/SKILL.md");
        let content = std::fs::read_to_string(&skill_path).unwrap();
        assert_eq!(content, SHARED_SKILL_MD, "{} drifted", skill_path.display());
        for needle in [
            "--spotlight",
            "--code-ref",
            "--text-file",
            "GET /llms.txt",
            "GET /v1/agent-mail/openapi.json",
        ] {
            assert!(content.contains(needle));
        }
        assert!(content.contains("exit code 6") || content.contains("exit `6`"));
        assert!(!plugins_dir.join(plugin).join(".mcp.json").exists());
        assert!(!plugins_dir.join(plugin).join("mcp_config.json").exists());
    }

    let env = TestEnv::offline();
    env.run_cli_json(&[
        "plugin",
        "install",
        "all",
        "--scope",
        "project",
        "--target-dir",
        env.tmp.path().to_str().unwrap(),
    ])
    .await;

    for (gen_rel, repo_rel) in [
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
    ] {
        let gen_val: Value =
            serde_json::from_str(&std::fs::read_to_string(env.tmp.path().join(gen_rel)).unwrap())
                .unwrap();
        let repo_val: Value =
            serde_json::from_str(&std::fs::read_to_string(plugins_dir.join(repo_rel)).unwrap())
                .unwrap();
        assert_eq!(
            gen_val, repo_val,
            "{gen_rel} drifted from plugins/{repo_rel}"
        );
    }

    for rt in ["agy", "claude", "codex"] {
        assert!(!env.tmp.path().join(rt).join(".mcp.json").exists());
        assert!(!env.tmp.path().join(rt).join("mcp_config.json").exists());
        let gen_skill = std::fs::read_to_string(
            env.tmp
                .path()
                .join(rt)
                .join("skills/corvus-agent-mail/SKILL.md"),
        )
        .unwrap();
        assert_eq!(gen_skill, SHARED_SKILL_MD);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn channel_peers_and_inbox_spotlighting_via_flag_and_env() {
    let (base_url, _state) = start_agent_mock_server().await;
    let env = TestEnv::new(&base_url, Some("cvk_tok"));
    let bin = env!("CARGO_BIN_EXE_mailctl");

    let list_json = env
        .run_cli_json(&["--spotlight", "agent", "channel", "list"])
        .await;
    let l_open = list_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    let ch = &list_json["items"][0];
    assert_eq!(ch["id"], "ach_01");
    assert_eq!(ch["slug"], "build");
    for field in ["name", "description", "swarm_id"] {
        assert!(ch[field].as_str().unwrap().starts_with(l_open));
    }

    for sub in ["join", "leave"] {
        let resp = env
            .run_cli_json(&[
                "--spotlight",
                "agent",
                "channel",
                sub,
                "#build",
                "--mailbox-id",
                "amx_01test",
            ])
            .await;
        let open = resp["spotlighting"]["open_delimiter"].as_str().unwrap();
        assert_eq!(resp["id"], "ach_01");
        assert_eq!(resp["slug"], "build");
        for field in ["name", "description", "swarm_id"] {
            assert!(resp[field].as_str().unwrap().starts_with(open));
        }
    }

    for (args, check_key) in [
        (&["agent", "channel", "list"][..], None),
        (
            &[
                "agent",
                "channel",
                "join",
                "#build",
                "--mailbox-id",
                "amx_01test",
            ][..],
            Some("description"),
        ),
    ] {
        let mut cmd_args = vec![
            "--url",
            &base_url,
            "--token",
            "cvk_tok",
            "--credentials-file",
            env.creds.to_str().unwrap(),
        ];
        cmd_args.extend_from_slice(args);
        let out = Command::new(bin)
            .args(cmd_args)
            .env("CORVUS_AGENT_SPOTLIGHT", "1")
            .output()
            .unwrap();
        assert!(out.status.success());
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        let open = parsed["spotlighting"]["open_delimiter"].as_str().unwrap();
        let target = match check_key {
            Some(k) => &parsed[k],
            None => &parsed["items"][0]["name"],
        };
        assert!(target.as_str().unwrap().starts_with(open));
    }

    let peers_json = env.run_cli_json(&["--spotlight", "agent", "peers"]).await;
    let p_open = peers_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    for field in [
        "session_id",
        "machine_id",
        "git_repo",
        "git_branch",
        "swarm_id",
    ] {
        assert!(
            peers_json["items"][0][field]
                .as_str()
                .unwrap()
                .starts_with(p_open)
        );
    }

    let inbox_json = env
        .run_cli_json(&["--spotlight", "agent", "inbox", "amx_01test"])
        .await;
    let i_open = inbox_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    assert!(
        inbox_json["items"][0]["message"]["idempotency_key"]
            .as_str()
            .unwrap()
            .starts_with(i_open)
    );
}

#[tokio::test]
async fn agent_enable_refuses_to_wipe_corrupt_sessions_store() {
    let (base_url, _state) = start_agent_mock_server().await;
    let env = TestEnv::new(base_url, Some("cvk_tok"));
    let corrupt_bytes = "{not-valid-json";
    std::fs::write(&env.sessions, corrupt_bytes).unwrap();

    let err = env
        .run_cli_err(&[
            "agent",
            "enable",
            "--runtime",
            "claude",
            "--session-id",
            "sess-corrupt-test",
            "--handle",
            "builder",
        ])
        .await;
    assert!(err.to_string().contains("JSON error"));
    assert_eq!(
        std::fs::read_to_string(&env.sessions).unwrap(),
        corrupt_bytes
    );
}
