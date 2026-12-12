//! Cross-runtime lifecycle hook router (`mailctl agent-hook`) supporting Antigravity
//! (`camelCase`), Claude Code (`snake_case`), and OpenAI Codex CLI (`snake_case`).

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde_json::{Map, Value, json};

use crate::CliError;
use crate::agent_cli::{AgentHookArgs, AgentHookEvent, AgentRuntimeArg};
use crate::agent_hook_format::{
    MAX_PASSIVE_PREVIEW_ITEMS, MAX_RESUME_PREVIEW_ITEMS, MailboxSummaryCounters,
    extract_preview_delivery_ids, filter_unnotified_items, write_claude_env_file,
};
pub use crate::agent_hook_format::{
    format_context_injection, format_passive_unread_summary, format_resume_digest_summary,
};
use crate::agent_hook_legacy_mcp::handle_tool_hook;
use crate::agent_sessions::{
    BoundSession, load_session_store, session_binding_key, update_notified_delivery_ids,
};
use crate::client::CorvusClient;
use crate::connection::{ConnectionOptions, write_output_line};

/// Short network timeout for synchronous lifecycle hooks so unreachable daemons never stall agents.
const HOOK_HTTP_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum stdin bytes read by `mailctl agent-hook` (4 MiB).
const MAX_HOOK_STDIN_BYTES: u64 = 4 * 1024 * 1024;

/// Local session store and connection options threaded through lifecycle hook handlers.
#[derive(Debug, Clone, Copy)]
pub struct HookContext<'a> {
    pub sessions_path: &'a Path,
    pub conn: ConnectionOptions<'a>,
}

#[derive(Debug, Default)]
pub(crate) struct NormalizedHookInput {
    pub session_id: String,
    pub cwd: Option<String>,
    pub transcript_path: Option<String>,
    pub source: Option<String>,
    pub tool_name: Option<String>,
    pub tool_args: Option<Value>,
    pub tool_result: Option<Value>,
}

/// Runs `mailctl agent-hook` reading stdin from the process standard input.
pub(crate) async fn run_agent_hook(
    args: AgentHookArgs,
    ctx: &HookContext<'_>,
    out: &mut dyn Write,
) -> Result<u8, CliError> {
    let mut buf = Vec::new();
    let _ = std::io::stdin()
        .take(MAX_HOOK_STDIN_BYTES)
        .read_to_end(&mut buf);
    run_agent_hook_with_input(args.runtime, args.event, &buf, ctx, out).await
}

/// Executes the hook router against an explicit `stdin_bytes` payload, writing the runtime-native
/// JSON response to `out`. Always fails open with `{}` and exit code `0` so coding-agent sessions
/// are never disrupted.
pub async fn run_agent_hook_with_input(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    stdin_bytes: &[u8],
    ctx: &HookContext<'_>,
    out: &mut dyn Write,
) -> Result<u8, CliError> {
    let response = evaluate_hook(runtime, event, stdin_bytes, ctx).await;
    let rendered = serde_json::to_string(&response)?;
    write_output_line(out, &rendered)
}

async fn evaluate_hook(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    stdin_bytes: &[u8],
    ctx: &HookContext<'_>,
) -> Value {
    let Some(input) = parse_hook_stdin(runtime, stdin_bytes) else {
        return json!({});
    };
    if input.session_id.trim().is_empty() {
        return json!({});
    }

    let store = load_session_store(ctx.sessions_path).unwrap_or_default();
    let key = session_binding_key(runtime.as_str(), &input.session_id);
    let bound = store.get(&key).cloned();

    // Auto-export Claude Code session identity into `$CLAUDE_ENV_FILE` on `SessionStart` even for
    // unbound sessions (zero HTTP calls, zero prompt injection).
    if runtime == AgentRuntimeArg::Claude && event == AgentHookEvent::SessionStart {
        maybe_write_claude_env_file(&input, bound.as_ref());
    }

    if matches!(
        event,
        AgentHookEvent::PreToolUse | AgentHookEvent::PostToolUse
    ) {
        return handle_tool_hook(runtime, event, &input, bound.as_ref(), ctx);
    }

    // Default-OFF fast path: unbound sessions exit immediately with zero network calls.
    let Some(bound) = bound else {
        return json!({});
    };

    match event {
        AgentHookEvent::SessionStart => {
            if matches!(input.source.as_deref(), Some("startup" | "fork" | "clear")) {
                return json!({});
            }
            handle_resume_digest(runtime, event, &bound, ctx).await
        }
        AgentHookEvent::PreInvocation | AgentHookEvent::UserPromptSubmit => {
            handle_passive_unread_poll(runtime, event, &bound, ctx).await
        }
        AgentHookEvent::Stop => {
            post_bound_action(&bound, ctx, "heartbeat", Some(&json!({}))).await;
            json!({})
        }
        AgentHookEvent::SessionEnd => {
            post_bound_action(&bound, ctx, "deactivate", None).await;
            json!({})
        }
        AgentHookEvent::PreToolUse | AgentHookEvent::PostToolUse => json!({}),
    }
}

fn maybe_write_claude_env_file(input: &NormalizedHookInput, bound: Option<&BoundSession>) {
    let Ok(raw_path) = std::env::var("CLAUDE_ENV_FILE") else {
        return;
    };
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return;
    }
    let transcript = input
        .transcript_path
        .as_deref()
        .or_else(|| bound.and_then(|b| b.transcript_path.as_deref()));
    let mailbox_id = bound.map(|b| b.mailbox_id.as_str());
    let _ = write_claude_env_file(
        Path::new(trimmed),
        &input.session_id,
        transcript,
        mailbox_id,
    );
}

fn first_str(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

fn first_val(obj: &Map<String, Value>, keys: &[&str]) -> Option<Value> {
    keys.iter().find_map(|k| obj.get(*k)).cloned()
}

fn parse_hook_stdin(runtime: AgentRuntimeArg, stdin_bytes: &[u8]) -> Option<NormalizedHookInput> {
    if stdin_bytes.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    let raw: Value = serde_json::from_slice(stdin_bytes).ok()?;
    let obj = raw.as_object()?;

    if runtime != AgentRuntimeArg::Agy {
        return Some(NormalizedHookInput {
            session_id: first_str(obj, &["session_id"]).unwrap_or_default(),
            cwd: first_str(obj, &["cwd"]),
            transcript_path: first_str(obj, &["transcript_path"]),
            source: first_str(obj, &["source"]),
            tool_name: first_str(obj, &["tool_name"]),
            tool_args: first_val(obj, &["tool_input"]),
            tool_result: first_val(obj, &["tool_response", "tool_result"]),
        });
    }

    let tool_call = obj.get("toolCall").and_then(Value::as_object);
    let cwd = first_str(obj, &["cwd"]).or_else(|| {
        obj.get("workspacePaths")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    });
    Some(NormalizedHookInput {
        session_id: first_str(obj, &["conversationId", "session_id"]).unwrap_or_default(),
        cwd,
        transcript_path: first_str(obj, &["transcriptPath", "transcript_path"]),
        source: first_str(obj, &["source"]),
        tool_name: tool_call
            .and_then(|tc| first_str(tc, &["name"]))
            .or_else(|| first_str(obj, &["toolName", "tool_name"])),
        tool_args: tool_call
            .and_then(|tc| first_val(tc, &["args"]))
            .or_else(|| first_val(obj, &["toolInput", "tool_input"])),
        tool_result: first_val(
            obj,
            &["toolResult", "toolResponse", "result", "tool_response"],
        )
        .or_else(|| tool_call.and_then(|tc| first_val(tc, &["result", "response", "output"]))),
    })
}

async fn post_bound_action(
    bound: &BoundSession,
    ctx: &HookContext<'_>,
    action: &str,
    body: Option<&Value>,
) {
    let Some(client) = build_hook_client(bound.server_url.as_deref(), ctx) else {
        return;
    };
    let path = format!(
        "/v1/agent-mail/mailboxes/{}/{action}",
        encode_path_segment(&bound.mailbox_id)
    );
    let _ = client.request_json(Method::POST, &path, body, None).await;
}

async fn handle_resume_digest(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    bound: &BoundSession,
    ctx: &HookContext<'_>,
) -> Value {
    let Some(client) = build_hook_client(bound.server_url.as_deref(), ctx) else {
        return json!({});
    };
    let path = format!(
        "/v1/agent-mail/mailboxes/{}/resume",
        encode_path_segment(&bound.mailbox_id)
    );
    let Ok(digest) = client.request_json(Method::POST, &path, None, None).await else {
        return json!({});
    };

    let surfaced_ids = digest
        .get("recent_unread")
        .and_then(Value::as_array)
        .map(|items| extract_preview_delivery_ids(items, MAX_RESUME_PREVIEW_ITEMS))
        .unwrap_or_default();
    let _ = update_notified_delivery_ids(
        ctx.sessions_path,
        runtime.as_str(),
        &bound.session_id,
        &surfaced_ids,
        true,
    );

    let Some(summary) = format_resume_digest_summary(&digest, bound) else {
        return json!({});
    };
    format_context_injection(runtime, event, &summary)
}

async fn handle_passive_unread_poll(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    bound: &BoundSession,
    ctx: &HookContext<'_>,
) -> Value {
    let Some(client) = build_hook_client(bound.server_url.as_deref(), ctx) else {
        return json!({});
    };
    let path = format!(
        "/v1/agent-mail/mailboxes/{}/heartbeat",
        encode_path_segment(&bound.mailbox_id)
    );
    let Ok(hb) = client
        .request_json(Method::POST, &path, Some(&json!({})), None)
        .await
    else {
        return json!({});
    };

    let counters = MailboxSummaryCounters::from_value(&hb);
    if counters.is_empty() {
        return json!({});
    }

    // Best-effort preview without transitioning delivery state.
    let filter_param = if counters.unread_count > 0 || counters.interrupt_count > 0 {
        Some("unread_only=true")
    } else if counters.overdue_ack_count > 0 {
        Some("requires_ack_only=true")
    } else {
        None
    };
    let fetched_preview = match filter_param {
        Some(filter) => {
            let inbox_path = format!(
                "/v1/agent-mail/mailboxes/{}/inbox?{filter}&limit=10&mark_delivered=false",
                encode_path_segment(&bound.mailbox_id)
            );
            client
                .request_json(Method::GET, &inbox_path, None, None)
                .await
                .ok()
                .and_then(|v| v.as_array().cloned())
        }
        None => None,
    };

    let unnotified_preview = match fetched_preview {
        Some(items) => {
            let unnotified = filter_unnotified_items(&items, &bound.notified_delivery_ids);
            if unnotified.is_empty() {
                return json!({});
            }
            let new_ids = extract_preview_delivery_ids(&unnotified, MAX_PASSIVE_PREVIEW_ITEMS);
            let _ = update_notified_delivery_ids(
                ctx.sessions_path,
                runtime.as_str(),
                &bound.session_id,
                &new_ids,
                false,
            );
            Some(unnotified)
        }
        None => {
            // Only inject without a preview when inbox fetch failed and an urgent interrupt exists.
            if counters.interrupt_count == 0 {
                return json!({});
            }
            None
        }
    };

    let Some(summary) = format_passive_unread_summary(&hb, unnotified_preview.as_deref(), bound)
    else {
        return json!({});
    };
    format_context_injection(runtime, event, &summary)
}

fn build_hook_client(
    bound_server_url: Option<&str>,
    ctx: &HookContext<'_>,
) -> Option<CorvusClient> {
    let (resolved_url, resolved_token) = ctx.conn.resolve_with_fallback(bound_server_url).ok()?;
    CorvusClient::with_timeout(resolved_url, resolved_token, HOOK_HTTP_TIMEOUT).ok()
}
