//! Cross-runtime lifecycle hook router tests covering Antigravity (camelCase),
//! Claude Code (snake_case), and Codex CLI (snake_case).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::Ordering;

use mailctl::{
    AgentHookEvent, AgentRuntimeArg, BoundSession, EXIT_OK, load_session_store,
    run_agent_hook_with_input, save_session_store, session_binding_key,
};
use serde_json::{Value, json};

use common::start_agent_mock_server;

#[tokio::test]
async fn default_off_unbound_session_returns_empty_json_with_zero_http_requests() {
    let (base_url, state) = start_agent_mock_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("agent-sessions.json");
    let creds = tmp.path().join("creds.json");

    // 1. Unbound Claude SessionStart(resume) -> {} and 0 HTTP calls.
    let claude_stdin = serde_json::to_vec(&json!({
        "session_id": "sess-unbound-claude",
        "cwd": "/repo",
        "transcript_path": "/tmp/unbound.jsonl",
        "source": "resume"
    }))
    .unwrap();
    let mut out = Vec::new();
    let code = run_agent_hook_with_input(
        AgentRuntimeArg::Claude,
        AgentHookEvent::SessionStart,
        &claude_stdin,
        &sessions,
        &creds,
        Some(&base_url),
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(code, EXIT_OK);
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), json!({}));

    // 2. Unbound AGY PreInvocation -> {} and 0 HTTP calls.
    let agy_stdin = serde_json::to_vec(&json!({
        "conversationId": "conv-unbound-agy",
        "cwd": "/repo",
        "transcriptPath": "/tmp/agy.jsonl"
    }))
    .unwrap();
    let mut out = Vec::new();
    let code = run_agent_hook_with_input(
        AgentRuntimeArg::Agy,
        AgentHookEvent::PreInvocation,
        &agy_stdin,
        &sessions,
        &creds,
        Some(&base_url),
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(code, EXIT_OK);
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), json!({}));

    // 3. Malformed stdin never crashes and returns {} with 0 HTTP calls.
    let mut out = Vec::new();
    let code = run_agent_hook_with_input(
        AgentRuntimeArg::Codex,
        AgentHookEvent::Stop,
        b"not-valid-json",
        &sessions,
        &creds,
        Some(&base_url),
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(code, EXIT_OK);
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), json!({}));

    assert_eq!(
        state.request_count.load(Ordering::SeqCst),
        0,
        "unbound sessions must make zero HTTP requests"
    );
}

#[tokio::test]
async fn agy_and_claude_codex_pre_and_post_tool_use_injection_and_binding() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("agent-sessions.json");
    let creds = tmp.path().join("creds.json");

    // 1. AGY camelCase PreToolUse on agent_mailbox_enable injects overwrite fields.
    let agy_pre = serde_json::to_vec(&json!({
        "conversationId": "agy-conv-1",
        "cwd": "/work/corvus",
        "transcriptPath": "/home/u/.gemini/antigravity-cli/brain/agy-conv-1/.system_generated/logs/transcript.jsonl",
        "toolCall": {
            "id": "call_1",
            "name": "mcp_corvus-agent-mail_agent_mailbox_enable",
            "args": { "handle": "builder-agy" }
        }
    }))
    .unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Agy,
        AgentHookEvent::PreToolUse,
        &agy_pre,
        &sessions,
        &creds,
        Some("http://127.0.0.1:8080"),
        None,
        None,
        &mut out,
    )
    .await
    .unwrap();
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["overwrite"]["runtime"], "agy");
    assert_eq!(parsed["overwrite"]["session_id"], "agy-conv-1");
    assert_eq!(parsed["overwrite"]["workspace_root"], "/work/corvus");
    assert_eq!(
        parsed["overwrite"]["transcript_path"],
        "/home/u/.gemini/antigravity-cli/brain/agy-conv-1/.system_generated/logs/transcript.jsonl"
    );

    // 2. AGY PostToolUse on agent_mailbox_enable persists binding in agent-sessions.json.
    let agy_post = serde_json::to_vec(&json!({
        "conversationId": "agy-conv-1",
        "cwd": "/work/corvus",
        "transcriptPath": "/home/u/.gemini/antigravity-cli/brain/agy-conv-1/.system_generated/logs/transcript.jsonl",
        "toolCall": {
            "id": "call_1",
            "name": "mcp_corvus-agent-mail_agent_mailbox_enable",
            "args": { "handle": "builder-agy" }
        },
        "toolResult": {
            "content": [
                {
                    "type": "text",
                    "text": "{\"mailbox\":{\"id\":\"amx_agy1\",\"handle\":\"builder-agy\"},\"liveness\":\"online\"}"
                }
            ]
        }
    }))
    .unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Agy,
        AgentHookEvent::PostToolUse,
        &agy_post,
        &sessions,
        &creds,
        Some("http://127.0.0.1:8080"),
        None,
        None,
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), json!({}));

    let store = load_session_store(&sessions).unwrap();
    let agy_bound = store.get("agy:agy-conv-1").expect("AGY binding persisted");
    assert_eq!(agy_bound.mailbox_id, "amx_agy1");
    assert_eq!(agy_bound.handle, "builder-agy");

    // 3. AGY PreToolUse on bound session's agent_mail_send injects sender_mailbox_id.
    let agy_send = serde_json::to_vec(&json!({
        "conversationId": "agy-conv-1",
        "toolCall": {
            "id": "call_2",
            "name": "agent_mail_send",
            "args": { "to": ["@reviewer"], "text": "hello" }
        }
    }))
    .unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Agy,
        AgentHookEvent::PreToolUse,
        &agy_send,
        &sessions,
        &creds,
        Some("http://127.0.0.1:8080"),
        None,
        None,
        &mut out,
    )
    .await
    .unwrap();
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["overwrite"]["sender_mailbox_id"], "amx_agy1");
    assert_eq!(parsed["overwrite"]["runtime"], "agy");

    // 4. Claude snake_case PreToolUse preserves existing tool_input keys + merges injected keys.
    let claude_pre = serde_json::to_vec(&json!({
        "session_id": "claude-sess-42",
        "cwd": "/work/app",
        "transcript_path": "/home/u/.claude/projects/app/claude-sess-42.jsonl",
        "tool_name": "mcp__corvus-agent-mail__agent_mailbox_enable",
        "tool_input": { "handle": "claude-worker", "role": "reviewer" }
    }))
    .unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Claude,
        AgentHookEvent::PreToolUse,
        &claude_pre,
        &sessions,
        &creds,
        Some("http://127.0.0.1:8080"),
        None,
        None,
        &mut out,
    )
    .await
    .unwrap();
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    let updated = &parsed["hookSpecificOutput"]["updatedInput"];
    assert_eq!(updated["handle"], "claude-worker");
    assert_eq!(updated["role"], "reviewer");
    assert_eq!(updated["runtime"], "claude");
    assert_eq!(updated["session_id"], "claude-sess-42");
    assert_eq!(updated["workspace_root"], "/work/app");
    assert_eq!(
        updated["transcript_path"],
        "/home/u/.claude/projects/app/claude-sess-42.jsonl"
    );

    // 5. Codex PostToolUse binds on enable, PreToolUse injects mailbox_id, PostToolUse removes on archive.
    let codex_post_enable = serde_json::to_vec(&json!({
        "session_id": "codex-sess-7",
        "cwd": "/work/codex",
        "transcript_path": "/home/u/.codex/sessions/2026/rollout-codex-sess-7.jsonl",
        "tool_name": "mcp__corvus-agent-mail__agent_mailbox_enable",
        "tool_input": { "handle": "codex-worker" },
        "tool_response": { "id": "amx_codex7", "handle": "codex-worker" }
    }))
    .unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Codex,
        AgentHookEvent::PostToolUse,
        &codex_post_enable,
        &sessions,
        &creds,
        Some("http://127.0.0.1:8080"),
        None,
        None,
        &mut out,
    )
    .await
    .unwrap();
    assert!(
        load_session_store(&sessions)
            .unwrap()
            .contains_key("codex:codex-sess-7")
    );

    let codex_inbox = serde_json::to_vec(&json!({
        "session_id": "codex-sess-7",
        "tool_name": "mcp__corvus-agent-mail__agent_mail_inbox",
        "tool_input": { "unread_only": true }
    }))
    .unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Codex,
        AgentHookEvent::PreToolUse,
        &codex_inbox,
        &sessions,
        &creds,
        Some("http://127.0.0.1:8080"),
        None,
        None,
        &mut out,
    )
    .await
    .unwrap();
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        parsed["hookSpecificOutput"]["updatedInput"]["unread_only"],
        true
    );
    assert_eq!(
        parsed["hookSpecificOutput"]["updatedInput"]["mailbox_id"],
        "amx_codex7"
    );

    let codex_archive = serde_json::to_vec(&json!({
        "session_id": "codex-sess-7",
        "tool_name": "mcp__corvus-agent-mail__agent_mailbox_archive",
        "tool_input": { "mailbox_id": "amx_codex7" },
        "tool_response": { "id": "amx_codex7", "status": "archived" }
    }))
    .unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Codex,
        AgentHookEvent::PostToolUse,
        &codex_archive,
        &sessions,
        &creds,
        Some("http://127.0.0.1:8080"),
        None,
        None,
        &mut out,
    )
    .await
    .unwrap();
    assert!(
        !load_session_store(&sessions)
            .unwrap()
            .contains_key("codex:codex-sess-7")
    );
}

#[tokio::test]
async fn resume_digest_stop_and_session_end_emit_runtime_native_formats() {
    let (base_url, state) = start_agent_mock_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("agent-sessions.json");
    let creds = tmp.path().join("creds.json");

    let mut store = std::collections::BTreeMap::new();
    store.insert(
        session_binding_key("agy", "agy-1"),
        BoundSession {
            runtime: "agy".to_owned(),
            session_id: "agy-1".to_owned(),
            mailbox_id: "amx_agy1".to_owned(),
            handle: "builder".to_owned(),
            transcript_path: None,
            cwd: None,
            server_url: Some(base_url.clone()),
            notified_delivery_ids: Vec::new(),
        },
    );
    store.insert(
        session_binding_key("claude", "claude-1"),
        BoundSession {
            runtime: "claude".to_owned(),
            session_id: "claude-1".to_owned(),
            mailbox_id: "amx_claude1".to_owned(),
            handle: "reviewer".to_owned(),
            transcript_path: None,
            cwd: None,
            server_url: Some(base_url.clone()),
            notified_delivery_ids: Vec::new(),
        },
    );
    save_session_store(&sessions, &store).unwrap();

    // 1. AGY SessionStart emits injectSteps[0].systemMessage.systemMessage via /resume,
    //    and records surfaced delivery IDs while AGY PreInvocation uses /heartbeat + dedup.
    let agy_in = serde_json::to_vec(&json!({ "conversationId": "agy-1" })).unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Agy,
        AgentHookEvent::SessionStart,
        &agy_in,
        &sessions,
        &creds,
        None,
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    let agy_resp: Value = serde_json::from_slice(&out).unwrap();
    let agy_msg = agy_resp["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("AGY systemMessage text");
    assert!(agy_msg.contains("2 unread"));
    assert!(agy_msg.contains("1 pending ack"));
    assert!(agy_msg.contains("Please review patch"));
    assert!(agy_msg.contains("<<<UNTRUSTED_EMAIL_DATA_"));

    // 2. Claude SessionStart(resume) emits hookSpecificOutput.additionalContext.
    let claude_in = serde_json::to_vec(&json!({
        "session_id": "claude-1",
        "source": "resume"
    }))
    .unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Claude,
        AgentHookEvent::SessionStart,
        &claude_in,
        &sessions,
        &creds,
        None,
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    let claude_resp: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        claude_resp["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let claude_ctx = claude_resp["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("Claude additionalContext");
    assert!(claude_ctx.contains("2 unread"));
    assert!(claude_ctx.contains("@reviewer"));

    // 3. Claude SessionEnd calls /deactivate and AGY Stop calls /heartbeat.
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Claude,
        AgentHookEvent::SessionEnd,
        &claude_in,
        &sessions,
        &creds,
        None,
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), json!({}));

    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Agy,
        AgentHookEvent::Stop,
        &agy_in,
        &sessions,
        &creds,
        None,
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), json!({}));

    let calls = state.calls.lock().await;
    assert!(calls.iter().any(|(m, p, _)| {
        m == "POST" && p == "/v1/agent-mail/mailboxes/amx_claude1/deactivate"
    }));
    assert!(
        calls
            .iter()
            .any(|(m, p, _)| m == "POST" && p == "/v1/agent-mail/mailboxes/amx_agy1/heartbeat")
    );
}

#[tokio::test]
async fn user_prompt_submit_injects_passive_unread_and_interrupt_notifications_zero_mcp() {
    let (base_url, state) = start_agent_mock_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("agent-sessions.json");
    let creds = tmp.path().join("creds.json");

    let mut store = std::collections::BTreeMap::new();
    store.insert(
        session_binding_key("claude", "claude-push-1"),
        BoundSession {
            runtime: "claude".to_owned(),
            session_id: "claude-push-1".to_owned(),
            mailbox_id: "amx_claude_push".to_owned(),
            handle: "builder-claude".to_owned(),
            transcript_path: None,
            cwd: None,
            server_url: Some(base_url.clone()),
            notified_delivery_ids: Vec::new(),
        },
    );
    store.insert(
        session_binding_key("codex", "codex-push-1"),
        BoundSession {
            runtime: "codex".to_owned(),
            session_id: "codex-push-1".to_owned(),
            mailbox_id: "amx_codex_push".to_owned(),
            handle: "builder-codex".to_owned(),
            transcript_path: None,
            cwd: None,
            server_url: Some(base_url.clone()),
            notified_delivery_ids: Vec::new(),
        },
    );
    store.insert(
        session_binding_key("agy", "agy-push-1"),
        BoundSession {
            runtime: "agy".to_owned(),
            session_id: "agy-push-1".to_owned(),
            mailbox_id: "amx_agy_push".to_owned(),
            handle: "builder-agy".to_owned(),
            transcript_path: None,
            cwd: None,
            server_url: Some(base_url.clone()),
            notified_delivery_ids: Vec::new(),
        },
    );
    save_session_store(&sessions, &store).unwrap();

    // 1. Zero unread / pending_ack / interrupt -> emits `{}` (zero noise).
    let claude_in = serde_json::to_vec(&json!({ "session_id": "claude-push-1" })).unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Claude,
        AgentHookEvent::UserPromptSubmit,
        &claude_in,
        &sessions,
        &creds,
        None,
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), json!({}));

    // 2. Normal unread messages (interrupt_count == 0) still passively inject unread push on Claude.
    state.heartbeat_unread.store(2, Ordering::SeqCst);
    state.heartbeat_pending_ack.store(1, Ordering::SeqCst);
    state.heartbeat_interrupt.store(0, Ordering::SeqCst);

    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Claude,
        AgentHookEvent::UserPromptSubmit,
        &claude_in,
        &sessions,
        &creds,
        None,
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    let claude_resp: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        claude_resp["hookSpecificOutput"]["hookEventName"],
        "UserPromptSubmit"
    );
    let claude_ctx = claude_resp["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("Claude passive unread additionalContext");
    assert!(claude_ctx.contains("2 unread"));
    assert!(claude_ctx.contains("1 pending ack"));
    assert!(claude_ctx.contains("Heads up on migration"));
    assert!(claude_ctx.contains("mailctl agent inbox amx_claude_push --unread-only"));

    // 3. Interrupt message triggers interrupt-first push on Codex and AGY injectSteps.
    state.heartbeat_interrupt.store(1, Ordering::SeqCst);
    let codex_in = serde_json::to_vec(&json!({ "session_id": "codex-push-1" })).unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Codex,
        AgentHookEvent::UserPromptSubmit,
        &codex_in,
        &sessions,
        &creds,
        None,
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    let codex_resp: Value = serde_json::from_slice(&out).unwrap();
    let codex_ctx = codex_resp["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("Codex passive interrupt additionalContext");
    assert!(codex_ctx.contains("1 interrupt"));
    assert!(codex_ctx.contains("2 unread"));
    assert!(codex_ctx.contains("mailctl agent ack"));

    let agy_in = serde_json::to_vec(&json!({ "conversationId": "agy-push-1" })).unwrap();
    let mut out = Vec::new();
    run_agent_hook_with_input(
        AgentRuntimeArg::Agy,
        AgentHookEvent::UserPromptSubmit,
        &agy_in,
        &sessions,
        &creds,
        None,
        Some("cvk_tok"),
        None,
        &mut out,
    )
    .await
    .unwrap();
    let agy_resp: Value = serde_json::from_slice(&out).unwrap();
    let agy_msg = agy_resp["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("AGY passive unread systemMessage");
    assert!(agy_msg.contains("1 interrupt"));
    assert!(agy_msg.contains("mailctl agent inbox amx_agy_push --unread-only"));

    // Verify passive preview requested mark_delivered=false so unread deliveries stay untouched.
    let calls = state.calls.lock().await;
    assert!(calls.iter().any(|(m, p, q)| {
        m == "GET"
            && p == "/v1/agent-mail/mailboxes/amx_claude_push/inbox"
            && q["mark_delivered"] == "false"
    }));
}
