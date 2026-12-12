//! Cross-runtime lifecycle hook router (`mailctl agent-hook`) supporting Antigravity
//! (`camelCase`), Claude Code (`snake_case`), and OpenAI Codex CLI (`snake_case`).

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde_json::{Map, Value, json};

use crate::agent_cli::{AgentHookArgs, AgentHookEvent, AgentRuntimeArg};
use crate::agent_hook_format::{
    MAX_PASSIVE_PREVIEW_ITEMS, MAX_RESUME_PREVIEW_ITEMS, extract_mailbox_identity,
    extract_preview_delivery_ids, filter_unnotified_items, tool_result_indicates_error,
    write_claude_env_file,
};
pub use crate::agent_hook_format::{
    format_context_injection, format_passive_unread_summary, format_resume_digest_summary,
};
pub use crate::agent_sessions::{
    BoundSession, default_sessions_path, load_session_store, remove_bound_session_by_key,
    remove_bound_session_by_mailbox_id, run_agent_reconcile, save_session_store,
    session_binding_key, update_notified_delivery_ids, upsert_bound_session,
};
use crate::client::{CorvusClient, EXIT_OK};
use crate::{CliError, resolve_connection, resolve_connection_with_fallback};

/// Short network timeout for synchronous lifecycle hooks so unreachable daemons never stall agents.
const HOOK_HTTP_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum stdin bytes read by `mailctl agent-hook` (4 MiB).
const MAX_HOOK_STDIN_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Default)]
struct NormalizedHookInput {
    session_id: String,
    cwd: Option<String>,
    transcript_path: Option<String>,
    source: Option<String>,
    tool_name: Option<String>,
    tool_args: Option<Value>,
    tool_result: Option<Value>,
}

/// Runs `mailctl agent-hook` reading stdin from the process standard input.
pub(crate) async fn run_agent_hook(
    args: AgentHookArgs,
    sessions_path: &Path,
    creds_path: &Path,
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
    out: &mut dyn Write,
) -> Result<u8, CliError> {
    let mut buf = Vec::new();
    let _ = std::io::stdin()
        .take(MAX_HOOK_STDIN_BYTES)
        .read_to_end(&mut buf);
    run_agent_hook_with_input(
        args.runtime,
        args.event,
        &buf,
        sessions_path,
        creds_path,
        cli_url,
        cli_token,
        cli_token_file,
        out,
    )
    .await
}

/// Executes the hook router against an explicit `stdin_bytes` payload, writing the runtime-native
/// JSON response to `out`. Always fails open with `{}` and exit code `0` so coding-agent sessions
/// are never disrupted.
#[allow(clippy::too_many_arguments)]
pub async fn run_agent_hook_with_input(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    stdin_bytes: &[u8],
    sessions_path: &Path,
    creds_path: &Path,
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
    out: &mut dyn Write,
) -> Result<u8, CliError> {
    let response = evaluate_hook(
        runtime,
        event,
        stdin_bytes,
        sessions_path,
        creds_path,
        cli_url,
        cli_token,
        cli_token_file,
    )
    .await;
    write_hook_json(out, &response)
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_hook(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    stdin_bytes: &[u8],
    sessions_path: &Path,
    creds_path: &Path,
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
) -> Value {
    let Some(input) = parse_hook_stdin(runtime, stdin_bytes) else {
        return json!({});
    };
    if input.session_id.trim().is_empty() {
        return json!({});
    }

    let runtime_str = runtime.as_str();
    let canonical_tool = input
        .tool_name
        .as_deref()
        .and_then(canonical_agent_tool_name);
    let is_enable_tool_event = matches!(
        event,
        AgentHookEvent::PreToolUse | AgentHookEvent::PostToolUse
    ) && canonical_tool == Some("agent_mailbox_enable");

    let store = load_session_store(sessions_path).unwrap_or_default();
    let key = session_binding_key(runtime_str, &input.session_id);
    let bound = store.get(&key).cloned();

    // Auto-export Claude Code session identity into `$CLAUDE_ENV_FILE` on `SessionStart` even for
    // unbound sessions (zero HTTP calls, zero prompt injection).
    if runtime == AgentRuntimeArg::Claude && event == AgentHookEvent::SessionStart {
        maybe_write_claude_env_file(&input, bound.as_ref());
    }

    // Default-OFF fast path: unbound sessions exit immediately with zero network calls.
    if bound.is_none() && !is_enable_tool_event {
        return json!({});
    }

    match event {
        AgentHookEvent::PreToolUse => {
            handle_pre_tool_use(runtime, &input, canonical_tool, bound.as_ref())
        }
        AgentHookEvent::PostToolUse => {
            handle_post_tool_use(
                runtime_str,
                &input,
                canonical_tool,
                sessions_path,
                creds_path,
                cli_url,
                cli_token,
                cli_token_file,
            );
            json!({})
        }
        AgentHookEvent::SessionStart => {
            let Some(bound) = bound else {
                return json!({});
            };
            if matches!(input.source.as_deref(), Some("startup" | "fork" | "clear")) {
                return json!({});
            }
            handle_resume_digest(
                runtime,
                event,
                &bound,
                sessions_path,
                creds_path,
                cli_url,
                cli_token,
                cli_token_file,
            )
            .await
        }
        AgentHookEvent::PreInvocation | AgentHookEvent::UserPromptSubmit => {
            let Some(bound) = bound else {
                return json!({});
            };
            handle_passive_unread_poll(
                runtime,
                event,
                &bound,
                sessions_path,
                creds_path,
                cli_url,
                cli_token,
                cli_token_file,
            )
            .await
        }
        AgentHookEvent::Stop => {
            if let Some(bound) = bound
                && let Some(client) = build_hook_client(
                    bound.server_url.as_deref(),
                    creds_path,
                    cli_url,
                    cli_token,
                    cli_token_file,
                )
            {
                let path = format!(
                    "/v1/agent-mail/mailboxes/{}/heartbeat",
                    encode_path_segment(&bound.mailbox_id)
                );
                let _ = client
                    .request_json(Method::POST, &path, Some(&json!({})), None)
                    .await;
            }
            json!({})
        }
        AgentHookEvent::SessionEnd => {
            if let Some(bound) = bound
                && let Some(client) = build_hook_client(
                    bound.server_url.as_deref(),
                    creds_path,
                    cli_url,
                    cli_token,
                    cli_token_file,
                )
            {
                let path = format!(
                    "/v1/agent-mail/mailboxes/{}/deactivate",
                    encode_path_segment(&bound.mailbox_id)
                );
                let _ = client.request_json(Method::POST, &path, None, None).await;
            }
            json!({})
        }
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

fn parse_hook_stdin(runtime: AgentRuntimeArg, stdin_bytes: &[u8]) -> Option<NormalizedHookInput> {
    if stdin_bytes.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    let raw: Value = serde_json::from_slice(stdin_bytes).ok()?;
    let obj = raw.as_object()?;

    match runtime {
        AgentRuntimeArg::Agy => {
            let session_id = obj
                .get("conversationId")
                .or_else(|| obj.get("session_id"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let cwd = obj
                .get("cwd")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| {
                    obj.get("workspacePaths")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                });
            let transcript_path = obj
                .get("transcriptPath")
                .or_else(|| obj.get("transcript_path"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let source = obj
                .get("source")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let tool_call = obj.get("toolCall");
            let tool_name = tool_call
                .and_then(|tc| tc.get("name"))
                .or_else(|| obj.get("toolName"))
                .or_else(|| obj.get("tool_name"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let tool_args = tool_call
                .and_then(|tc| tc.get("args"))
                .or_else(|| obj.get("toolInput"))
                .or_else(|| obj.get("tool_input"))
                .cloned();
            let tool_result = obj
                .get("toolResult")
                .or_else(|| obj.get("toolResponse"))
                .or_else(|| obj.get("result"))
                .or_else(|| obj.get("tool_response"))
                .or_else(|| {
                    tool_call.and_then(|tc| {
                        tc.get("result")
                            .or_else(|| tc.get("response"))
                            .or_else(|| tc.get("output"))
                    })
                })
                .cloned();
            Some(NormalizedHookInput {
                session_id,
                cwd,
                transcript_path,
                source,
                tool_name,
                tool_args,
                tool_result,
            })
        }
        AgentRuntimeArg::Claude
        | AgentRuntimeArg::Codex
        | AgentRuntimeArg::A2aRemote
        | AgentRuntimeArg::Custom => Some(NormalizedHookInput {
            session_id: obj
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            cwd: obj
                .get("cwd")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            transcript_path: obj
                .get("transcript_path")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            source: obj
                .get("source")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            tool_name: obj
                .get("tool_name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            tool_args: obj.get("tool_input").cloned(),
            tool_result: obj
                .get("tool_response")
                .or_else(|| obj.get("tool_result"))
                .cloned(),
        }),
    }
}

/// Resolves a runtime-qualified MCP tool name into its canonical Corvus Agent Mail tool name.
fn canonical_agent_tool_name(raw_name: &str) -> Option<&'static str> {
    const KNOWN_TOOLS: [&str; 12] = [
        "agent_mailbox_enable",
        "agent_mailbox_status",
        "agent_mailbox_deactivate",
        "agent_mailbox_archive",
        "agent_mailbox_peers",
        "agent_mail_send",
        "agent_mail_inbox",
        "agent_mail_read_thread",
        "agent_mail_ack",
        "agent_mail_nack",
        "agent_channel_create",
        "agent_channel_join",
    ];

    let lower = raw_name.trim().to_ascii_lowercase();
    for tool in KNOWN_TOOLS {
        if lower == tool {
            return Some(tool);
        }
        if let Some(prefix) = lower.strip_suffix(tool)
            && prefix
                .chars()
                .last()
                .is_some_and(|ch| matches!(ch, '_' | ':' | '/' | '.' | '-'))
        {
            return Some(tool);
        }
    }
    None
}

fn is_missing_string_field(map: &Map<String, Value>, key: &str) -> bool {
    match map.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(_) => false,
    }
}

fn handle_pre_tool_use(
    runtime: AgentRuntimeArg,
    input: &NormalizedHookInput,
    canonical_tool: Option<&'static str>,
    bound: Option<&BoundSession>,
) -> Value {
    let Some(canonical_tool) = canonical_tool else {
        return json!({});
    };
    // `agent_mailbox_peers` uses `runtime` as a discovery filter and `agent_channel_create`
    // does not take caller mailbox identity; leave their arguments untouched.
    if matches!(
        canonical_tool,
        "agent_mailbox_peers" | "agent_channel_create"
    ) {
        return json!({});
    }

    let existing = input
        .tool_args
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let mut injected = Map::new();
    injected.insert(
        "runtime".to_owned(),
        Value::String(runtime.as_str().to_owned()),
    );
    injected.insert(
        "session_id".to_owned(),
        Value::String(input.session_id.clone()),
    );

    if canonical_tool == "agent_mailbox_enable" {
        if let Some(cwd) = &input.cwd
            && is_missing_string_field(&existing, "workspace_root")
        {
            injected.insert("workspace_root".to_owned(), Value::String(cwd.clone()));
        }
        if let Some(tp) = &input.transcript_path
            && is_missing_string_field(&existing, "transcript_path")
        {
            injected.insert("transcript_path".to_owned(), Value::String(tp.clone()));
        }
    } else if let Some(bound_sess) = bound {
        // Authoritatively overwrite mailbox identity to prevent stale or hallucinated
        // cross-session mailbox IDs from routing traffic to another session's mailbox.
        if canonical_tool == "agent_mail_send" {
            injected.insert(
                "sender_mailbox_id".to_owned(),
                Value::String(bound_sess.mailbox_id.clone()),
            );
            if existing.contains_key("mailbox_id") {
                injected.insert(
                    "mailbox_id".to_owned(),
                    Value::String(bound_sess.mailbox_id.clone()),
                );
            }
        } else {
            injected.insert(
                "mailbox_id".to_owned(),
                Value::String(bound_sess.mailbox_id.clone()),
            );
        }
    }

    match runtime {
        AgentRuntimeArg::Agy => json!({ "overwrite": Value::Object(injected) }),
        AgentRuntimeArg::Claude
        | AgentRuntimeArg::Codex
        | AgentRuntimeArg::A2aRemote
        | AgentRuntimeArg::Custom => {
            let mut merged = existing;
            for (k, v) in injected {
                merged.insert(k, v);
            }
            let mut hook_output = Map::new();
            hook_output.insert(
                "hookEventName".to_owned(),
                Value::String("PreToolUse".to_owned()),
            );
            // Strictly allow read-only tools; NEVER auto-approve `agent_mailbox_enable`.
            if matches!(
                canonical_tool,
                "agent_mailbox_status" | "agent_mail_inbox" | "agent_mail_read_thread"
            ) {
                hook_output.insert(
                    "permissionDecision".to_owned(),
                    Value::String("allow".to_owned()),
                );
            }
            hook_output.insert("updatedInput".to_owned(), Value::Object(merged));
            json!({ "hookSpecificOutput": Value::Object(hook_output) })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_post_tool_use(
    runtime_str: &str,
    input: &NormalizedHookInput,
    canonical_tool: Option<&'static str>,
    sessions_path: &Path,
    creds_path: &Path,
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
) {
    match canonical_tool {
        Some("agent_mailbox_enable") => {
            let Some(result_val) = input.tool_result.as_ref() else {
                return;
            };
            if tool_result_indicates_error(result_val) {
                return;
            }
            let Some((mailbox_id, result_handle)) = extract_mailbox_identity(result_val) else {
                return;
            };
            let arg_handle = input
                .tool_args
                .as_ref()
                .and_then(|v| v.get("handle"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let handle = result_handle
                .or(arg_handle)
                .unwrap_or_else(|| mailbox_id.clone());
            let transcript_path = input.transcript_path.clone().or_else(|| {
                input
                    .tool_args
                    .as_ref()
                    .and_then(|v| v.get("transcript_path"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            });
            let cwd = input.cwd.clone().or_else(|| {
                input
                    .tool_args
                    .as_ref()
                    .and_then(|v| v.get("workspace_root"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            });
            let server_url = resolve_connection(cli_url, cli_token, cli_token_file, creds_path)
                .ok()
                .map(|(url, _)| url);

            let _ = upsert_bound_session(
                sessions_path,
                BoundSession {
                    runtime: runtime_str.to_owned(),
                    session_id: input.session_id.clone(),
                    mailbox_id,
                    handle,
                    transcript_path,
                    cwd,
                    server_url,
                    notified_delivery_ids: Vec::new(),
                },
            );
        }
        Some("agent_mailbox_archive") => {
            // Preserve local session binding if the archive call failed.
            if input
                .tool_result
                .as_ref()
                .is_some_and(tool_result_indicates_error)
            {
                return;
            }
            let _ = remove_bound_session_by_key(sessions_path, runtime_str, &input.session_id);
            let mailbox_id = input
                .tool_args
                .as_ref()
                .and_then(|v| v.get("mailbox_id"))
                .and_then(Value::as_str)
                .filter(|id| id.starts_with("amx_"))
                .map(ToOwned::to_owned)
                .or_else(|| {
                    input
                        .tool_result
                        .as_ref()
                        .and_then(extract_mailbox_identity)
                        .map(|(id, _)| id)
                });
            if let Some(mailbox_id) = mailbox_id {
                let _ = remove_bound_session_by_mailbox_id(sessions_path, &mailbox_id);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_resume_digest(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    bound: &BoundSession,
    sessions_path: &Path,
    creds_path: &Path,
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
) -> Value {
    let Some(client) = build_hook_client(
        bound.server_url.as_deref(),
        creds_path,
        cli_url,
        cli_token,
        cli_token_file,
    ) else {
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
        sessions_path,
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

#[allow(clippy::too_many_arguments)]
async fn handle_passive_unread_poll(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    bound: &BoundSession,
    sessions_path: &Path,
    creds_path: &Path,
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
) -> Value {
    let Some(client) = build_hook_client(
        bound.server_url.as_deref(),
        creds_path,
        cli_url,
        cli_token,
        cli_token_file,
    ) else {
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

    let unread_count = hb.get("unread_count").and_then(Value::as_u64).unwrap_or(0);
    let pending_ack_count = hb
        .get("pending_ack_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let overdue_ack_count = hb
        .get("overdue_ack_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let interrupt_count = hb
        .get("interrupt_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if unread_count == 0 && pending_ack_count == 0 && overdue_ack_count == 0 && interrupt_count == 0
    {
        return json!({});
    }

    // Best-effort preview without transitioning delivery state.
    let fetched_preview = if unread_count > 0 || interrupt_count > 0 {
        let inbox_path = format!(
            "/v1/agent-mail/mailboxes/{}/inbox?unread_only=true&limit=10&mark_delivered=false",
            encode_path_segment(&bound.mailbox_id)
        );
        client
            .request_json(Method::GET, &inbox_path, None, None)
            .await
            .ok()
            .and_then(|v| v.as_array().cloned())
    } else if overdue_ack_count > 0 {
        let inbox_path = format!(
            "/v1/agent-mail/mailboxes/{}/inbox?requires_ack_only=true&limit=10&mark_delivered=false",
            encode_path_segment(&bound.mailbox_id)
        );
        client
            .request_json(Method::GET, &inbox_path, None, None)
            .await
            .ok()
            .and_then(|v| v.as_array().cloned())
    } else {
        None
    };

    let unnotified_preview = match fetched_preview {
        Some(items) => {
            let unnotified = filter_unnotified_items(&items, &bound.notified_delivery_ids);
            if unnotified.is_empty() {
                return json!({});
            }
            let new_ids = extract_preview_delivery_ids(&unnotified, MAX_PASSIVE_PREVIEW_ITEMS);
            let _ = update_notified_delivery_ids(
                sessions_path,
                runtime.as_str(),
                &bound.session_id,
                &new_ids,
                false,
            );
            Some(unnotified)
        }
        None => {
            // Only inject without a preview when inbox fetch failed and an urgent interrupt exists.
            if interrupt_count == 0 {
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
    creds_path: &Path,
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
) -> Option<CorvusClient> {
    let (resolved_url, resolved_token) = resolve_connection_with_fallback(
        cli_url,
        bound_server_url,
        cli_token,
        cli_token_file,
        creds_path,
    )
    .ok()?;
    CorvusClient::with_timeout(resolved_url, resolved_token, HOOK_HTTP_TIMEOUT).ok()
}

fn write_hook_json(out: &mut dyn Write, value: &Value) -> Result<u8, CliError> {
    let mut rendered = serde_json::to_string(value)?;
    rendered.push('\n');
    match out
        .write_all(rendered.as_bytes())
        .and_then(|()| out.flush())
    {
        Ok(()) => Ok(EXIT_OK),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(EXIT_OK),
        Err(err) => Err(CliError::Io(err)),
    }
}
