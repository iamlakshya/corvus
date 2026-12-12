//! Cross-runtime lifecycle hook router tests covering Antigravity (camelCase),
//! Claude Code (snake_case), and Codex CLI (snake_case).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::Ordering;

use mailctl::{AgentHookEvent, AgentRuntimeArg};
use serde_json::json;

use common::{TestEnv, make_bound, start_agent_mock_server};

#[tokio::test]
async fn default_off_unbound_session_returns_empty_json_with_zero_http_requests() {
    let (base_url, state) = start_agent_mock_server().await;
    let env = TestEnv::new(base_url, Some("cvk_tok"));

    // 1. Unbound Claude SessionStart(resume) -> {} and 0 HTTP calls.
    let claude_out = env
        .run_hook_json(
            AgentRuntimeArg::Claude,
            AgentHookEvent::SessionStart,
            &json!({
                "session_id": "sess-unbound-claude",
                "cwd": "/repo",
                "transcript_path": "/tmp/unbound.jsonl",
                "source": "resume"
            }),
        )
        .await;
    assert_eq!(claude_out, json!({}));

    // 2. Unbound AGY PreInvocation -> {} and 0 HTTP calls.
    let agy_out = env
        .run_hook_json(
            AgentRuntimeArg::Agy,
            AgentHookEvent::PreInvocation,
            &json!({
                "conversationId": "conv-unbound-agy",
                "cwd": "/repo",
                "transcriptPath": "/tmp/agy.jsonl"
            }),
        )
        .await;
    assert_eq!(agy_out, json!({}));

    // 3. Malformed stdin never crashes and returns {} with 0 HTTP calls.
    let bad_out = env
        .run_hook_raw(
            AgentRuntimeArg::Codex,
            AgentHookEvent::Stop,
            b"not-valid-json",
        )
        .await;
    assert_eq!(bad_out, json!({}));

    assert_eq!(
        state.request_count.load(Ordering::SeqCst),
        0,
        "unbound sessions must make zero HTTP requests"
    );
}

#[tokio::test]
async fn agy_and_claude_codex_pre_and_post_tool_use_injection_and_binding() {
    let env = TestEnv::new("http://127.0.0.1:8080", None);

    // 1. AGY camelCase PreToolUse on agent_mailbox_enable injects overwrite fields.
    let agy_pre = env
        .run_hook_json(
            AgentRuntimeArg::Agy,
            AgentHookEvent::PreToolUse,
            &json!({
                "conversationId": "agy-conv-1",
                "cwd": "/work/corvus",
                "transcriptPath": "/home/u/.gemini/antigravity-cli/brain/agy-conv-1/.system_generated/logs/transcript.jsonl",
                "toolCall": {
                    "id": "call_1",
                    "name": "mcp_corvus-agent-mail_agent_mailbox_enable",
                    "args": { "handle": "builder-agy" }
                }
            }),
        )
        .await;
    assert_eq!(agy_pre["overwrite"]["runtime"], "agy");
    assert_eq!(agy_pre["overwrite"]["session_id"], "agy-conv-1");
    assert_eq!(agy_pre["overwrite"]["workspace_root"], "/work/corvus");
    assert_eq!(
        agy_pre["overwrite"]["transcript_path"],
        "/home/u/.gemini/antigravity-cli/brain/agy-conv-1/.system_generated/logs/transcript.jsonl"
    );

    // 2. AGY PostToolUse on agent_mailbox_enable persists binding in agent-sessions.json.
    let agy_post = env
        .run_hook_json(
            AgentRuntimeArg::Agy,
            AgentHookEvent::PostToolUse,
            &json!({
                "conversationId": "agy-conv-1",
                "cwd": "/work/corvus",
                "transcriptPath": "/home/u/.gemini/antigravity-cli/brain/agy-conv-1/.system_generated/logs/transcript.jsonl",
                "toolCall": {
                    "id": "call_1",
                    "name": "mcp_corvus-agent-mail_agent_mailbox_enable",
                    "args": { "handle": "builder-agy" }
                },
                "toolResult": {
                    "content": [{
                        "type": "text",
                        "text": "{\"mailbox\":{\"id\":\"amx_agy1\",\"handle\":\"builder-agy\"},\"liveness\":\"online\"}"
                    }]
                }
            }),
        )
        .await;
    assert_eq!(agy_post, json!({}));
    let store = env.load_sessions();
    let agy_bound = store.get("agy:agy-conv-1").expect("AGY binding persisted");
    assert_eq!(agy_bound.mailbox_id, "amx_agy1");
    assert_eq!(agy_bound.handle, "builder-agy");

    // 3. AGY PreToolUse on bound session's agent_mail_send injects sender_mailbox_id.
    let agy_send = env
        .run_hook_json(
            AgentRuntimeArg::Agy,
            AgentHookEvent::PreToolUse,
            &json!({
                "conversationId": "agy-conv-1",
                "toolCall": {
                    "id": "call_2",
                    "name": "agent_mail_send",
                    "args": { "to": ["@reviewer"], "text": "hello" }
                }
            }),
        )
        .await;
    assert_eq!(agy_send["overwrite"]["sender_mailbox_id"], "amx_agy1");
    assert_eq!(agy_send["overwrite"]["runtime"], "agy");

    // 4. Claude snake_case PreToolUse preserves existing tool_input keys + merges injected keys.
    let claude_pre = env
        .run_hook_json(
            AgentRuntimeArg::Claude,
            AgentHookEvent::PreToolUse,
            &json!({
                "session_id": "claude-sess-42",
                "cwd": "/work/app",
                "transcript_path": "/home/u/.claude/projects/app/claude-sess-42.jsonl",
                "tool_name": "mcp__corvus-agent-mail__agent_mailbox_enable",
                "tool_input": { "handle": "claude-worker", "role": "reviewer" }
            }),
        )
        .await;
    assert_eq!(
        claude_pre["hookSpecificOutput"]["hookEventName"],
        "PreToolUse"
    );
    let updated = &claude_pre["hookSpecificOutput"]["updatedInput"];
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
    env.run_hook_json(
        AgentRuntimeArg::Codex,
        AgentHookEvent::PostToolUse,
        &json!({
            "session_id": "codex-sess-7",
            "cwd": "/work/codex",
            "transcript_path": "/home/u/.codex/sessions/2026/rollout-codex-sess-7.jsonl",
            "tool_name": "mcp__corvus-agent-mail__agent_mailbox_enable",
            "tool_input": { "handle": "codex-worker" },
            "tool_response": { "id": "amx_codex7", "handle": "codex-worker" }
        }),
    )
    .await;
    assert!(env.load_sessions().contains_key("codex:codex-sess-7"));

    let codex_inbox = env
        .run_hook_json(
            AgentRuntimeArg::Codex,
            AgentHookEvent::PreToolUse,
            &json!({
                "session_id": "codex-sess-7",
                "tool_name": "mcp__corvus-agent-mail__agent_mail_inbox",
                "tool_input": { "unread_only": true }
            }),
        )
        .await;
    assert_eq!(
        codex_inbox["hookSpecificOutput"]["updatedInput"]["unread_only"],
        true
    );
    assert_eq!(
        codex_inbox["hookSpecificOutput"]["updatedInput"]["mailbox_id"],
        "amx_codex7"
    );

    env.run_hook_json(
        AgentRuntimeArg::Codex,
        AgentHookEvent::PostToolUse,
        &json!({
            "session_id": "codex-sess-7",
            "tool_name": "mcp__corvus-agent-mail__agent_mailbox_archive",
            "tool_input": { "mailbox_id": "amx_codex7" },
            "tool_response": { "id": "amx_codex7", "status": "archived" }
        }),
    )
    .await;
    assert!(!env.load_sessions().contains_key("codex:codex-sess-7"));
}

#[tokio::test]
async fn resume_digest_stop_and_session_end_emit_runtime_native_formats() {
    let (base_url, state) = start_agent_mock_server().await;
    let env = TestEnv::new(&base_url, Some("cvk_tok"));
    env.save_sessions([
        make_bound("agy", "agy-1", "amx_agy1", "builder", &base_url),
        make_bound("claude", "claude-1", "amx_claude1", "reviewer", &base_url),
    ]);

    let agy_in = json!({ "conversationId": "agy-1" });
    let agy_resp = env
        .run_hook_json_bound_url(AgentRuntimeArg::Agy, AgentHookEvent::SessionStart, &agy_in)
        .await;
    let agy_msg = agy_resp["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("AGY systemMessage text");
    assert!(agy_msg.contains("2 unread"));
    assert!(agy_msg.contains("1 pending ack"));
    assert!(agy_msg.contains("Please review patch"));
    assert!(agy_msg.contains("<<<UNTRUSTED_EMAIL_DATA_"));

    let claude_in = json!({ "session_id": "claude-1", "source": "resume" });
    let claude_resp = env
        .run_hook_json_bound_url(
            AgentRuntimeArg::Claude,
            AgentHookEvent::SessionStart,
            &claude_in,
        )
        .await;
    assert_eq!(
        claude_resp["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let claude_ctx = claude_resp["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("Claude additionalContext");
    assert!(claude_ctx.contains("2 unread"));
    assert!(claude_ctx.contains("@reviewer"));

    assert_eq!(
        env.run_hook_json_bound_url(
            AgentRuntimeArg::Claude,
            AgentHookEvent::SessionEnd,
            &claude_in
        )
        .await,
        json!({})
    );
    assert_eq!(
        env.run_hook_json_bound_url(AgentRuntimeArg::Agy, AgentHookEvent::Stop, &agy_in)
            .await,
        json!({})
    );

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
    let env = TestEnv::new(&base_url, Some("cvk_tok"));
    env.save_sessions([
        make_bound(
            "claude",
            "claude-push-1",
            "amx_claude_push",
            "builder-claude",
            &base_url,
        ),
        make_bound(
            "codex",
            "codex-push-1",
            "amx_codex_push",
            "builder-codex",
            &base_url,
        ),
        make_bound(
            "agy",
            "agy-push-1",
            "amx_agy_push",
            "builder-agy",
            &base_url,
        ),
    ]);

    // 1. Zero unread / pending_ack / interrupt -> emits `{}` (zero noise).
    let claude_in = json!({ "session_id": "claude-push-1" });
    assert_eq!(
        env.run_hook_json_bound_url(
            AgentRuntimeArg::Claude,
            AgentHookEvent::UserPromptSubmit,
            &claude_in
        )
        .await,
        json!({})
    );

    // 2. Normal unread messages passively inject unread push on Claude.
    state.heartbeat_unread.store(2, Ordering::SeqCst);
    state.heartbeat_pending_ack.store(1, Ordering::SeqCst);
    state.heartbeat_interrupt.store(0, Ordering::SeqCst);

    let claude_resp = env
        .run_hook_json_bound_url(
            AgentRuntimeArg::Claude,
            AgentHookEvent::UserPromptSubmit,
            &claude_in,
        )
        .await;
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
    let codex_resp = env
        .run_hook_json_bound_url(
            AgentRuntimeArg::Codex,
            AgentHookEvent::UserPromptSubmit,
            &json!({ "session_id": "codex-push-1" }),
        )
        .await;
    let codex_ctx = codex_resp["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("Codex passive interrupt additionalContext");
    assert!(codex_ctx.contains("1 interrupt"));
    assert!(codex_ctx.contains("2 unread"));
    assert!(codex_ctx.contains("mailctl agent ack"));

    let agy_resp = env
        .run_hook_json_bound_url(
            AgentRuntimeArg::Agy,
            AgentHookEvent::UserPromptSubmit,
            &json!({ "conversationId": "agy-push-1" }),
        )
        .await;
    let agy_msg = agy_resp["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("AGY passive unread systemMessage");
    assert!(agy_msg.contains("1 interrupt"));
    assert!(agy_msg.contains("mailctl agent inbox amx_agy_push --unread-only"));

    let calls = state.calls.lock().await;
    assert!(calls.iter().any(|(m, p, q)| {
        m == "GET"
            && p == "/v1/agent-mail/mailboxes/amx_claude_push/inbox"
            && q["mark_delivered"] == "false"
    }));
}
