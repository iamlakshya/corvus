//! Cross-runtime lifecycle hook router (`mailctl agent-hook`) supporting Antigravity
//! (`camelCase`), Claude Code (`snake_case`), and OpenAI Codex CLI (`snake_case`).

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde_json::{Map, Value, json};

use crate::agent_cli::{AgentHookArgs, AgentHookEvent, AgentRuntimeArg};
pub use crate::agent_sessions::{
    BoundSession, default_sessions_path, load_session_store, remove_bound_session_by_key,
    remove_bound_session_by_mailbox_id, run_agent_reconcile, save_session_store,
    session_binding_key, upsert_bound_session,
};
use crate::client::{CorvusClient, EXIT_OK};
use crate::{CliError, resolve_connection};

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
                creds_path,
                cli_url,
                cli_token,
                cli_token_file,
            )
            .await
        }
        AgentHookEvent::PreInvocation => {
            let Some(bound) = bound else {
                return json!({});
            };
            handle_resume_digest(
                runtime,
                event,
                &bound,
                creds_path,
                cli_url,
                cli_token,
                cli_token_file,
            )
            .await
        }
        AgentHookEvent::UserPromptSubmit => {
            let Some(bound) = bound else {
                return json!({});
            };
            handle_user_prompt_submit(
                runtime,
                event,
                &bound,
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

fn is_any_agent_mail_tool(raw_name: &str) -> bool {
    let lower = raw_name.trim().to_ascii_lowercase();
    lower.contains("agent_mailbox_")
        || lower.contains("agent_mail_")
        || lower.contains("agent_channel_")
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
    let Some(raw_tool) = input.tool_name.as_deref() else {
        return json!({});
    };
    if canonical_tool.is_none() && !is_any_agent_mail_tool(raw_tool) {
        return json!({});
    }
    // `agent_mailbox_peers` uses `runtime` as a discovery filter and `agent_channel_create`
    // does not take caller mailbox identity; leave their arguments untouched.
    if matches!(
        canonical_tool,
        Some("agent_mailbox_peers" | "agent_channel_create")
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

    if canonical_tool == Some("agent_mailbox_enable") {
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
        if canonical_tool == Some("agent_mail_send") {
            if is_missing_string_field(&existing, "sender_mailbox_id")
                && is_missing_string_field(&existing, "mailbox_id")
            {
                injected.insert(
                    "sender_mailbox_id".to_owned(),
                    Value::String(bound_sess.mailbox_id.clone()),
                );
            }
        } else if is_missing_string_field(&existing, "mailbox_id") {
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
            if matches!(
                canonical_tool,
                Some(
                    "agent_mailbox_enable"
                        | "agent_mailbox_status"
                        | "agent_mail_inbox"
                        | "agent_mail_read_thread"
                )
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
                },
            );
        }
        Some("agent_mailbox_archive") => {
            let _ = remove_bound_session_by_key(sessions_path, runtime_str, &input.session_id);
            let mailbox_id = input
                .tool_args
                .as_ref()
                .and_then(|v| v.get("mailbox_id"))
                .and_then(Value::as_str)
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

fn extract_mailbox_identity(val: &Value) -> Option<(String, Option<String>)> {
    match val {
        Value::String(s) => {
            let parsed: Value = serde_json::from_str(s).ok()?;
            extract_mailbox_identity(&parsed)
        }
        Value::Array(items) => items.iter().find_map(extract_mailbox_identity),
        Value::Object(obj) => {
            if let Some(id) = obj
                .get("mailbox_id")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                let handle = obj
                    .get("handle")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(ToOwned::to_owned);
                return Some((id.to_owned(), handle));
            }
            if let Some(nested) = obj.get("mailbox")
                && let Some(found) = extract_mailbox_identity(nested)
            {
                return Some(found);
            }
            if let Some(content) = obj.get("content")
                && let Some(found) = extract_mailbox_identity(content)
            {
                return Some(found);
            }
            if let Some(text) = obj.get("text").and_then(Value::as_str)
                && let Ok(parsed) = serde_json::from_str::<Value>(text)
            {
                return extract_mailbox_identity(&parsed);
            }
            None
        }
        _ => None,
    }
}

async fn handle_resume_digest(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    bound: &BoundSession,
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

    let Some(summary) = format_resume_digest_summary(&digest, bound) else {
        return json!({});
    };
    format_context_injection(runtime, event, &summary)
}

async fn handle_user_prompt_submit(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    bound: &BoundSession,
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

    let interrupt_count = hb
        .get("interrupt_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if interrupt_count == 0 {
        return json!({});
    }
    let unread_count = hb.get("unread_count").and_then(Value::as_u64).unwrap_or(0);
    let summary = format!(
        "Corvus Agent Mail (@{}, {}): {} interrupt message(s) waiting ({} total unread). Call agent_mail_inbox to inspect.",
        bound.handle, bound.mailbox_id, interrupt_count, unread_count
    );
    format_context_injection(runtime, event, &summary)
}

/// Formats a compact unread digest summary from a `POST /v1/agent-mail/mailboxes/{id}/resume`
/// JSON response. Returns `None` if there are zero unread messages and zero pending acks.
#[must_use]
pub fn format_resume_digest_summary(digest: &Value, bound: &BoundSession) -> Option<String> {
    let unread_count = digest
        .get("unread_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let pending_ack_count = digest
        .get("pending_ack_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if unread_count == 0 && pending_ack_count == 0 {
        return None;
    }

    let interrupt_count = digest
        .get("interrupt_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let handle = digest
        .get("mailbox")
        .and_then(|m| m.get("handle"))
        .and_then(Value::as_str)
        .unwrap_or(&bound.handle);

    let mut summary = format!(
        "Corvus Agent Mail (@{handle}, {}): {unread_count} unread, {pending_ack_count} pending ack",
        bound.mailbox_id
    );
    if interrupt_count > 0 {
        summary.push_str(&format!(", {interrupt_count} interrupt"));
    }
    summary.push('.');

    if let Some(items) = digest.get("recent_unread").and_then(Value::as_array)
        && !items.is_empty()
    {
        summary.push_str("\nRecent unread:");
        for item in items.iter().take(5) {
            let sender = item
                .get("message")
                .and_then(|m| m.get("sender_handle"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let priority = item
                .get("message")
                .and_then(|m| m.get("priority"))
                .and_then(Value::as_str)
                .unwrap_or("normal");
            let subject = item
                .get("message")
                .and_then(|m| m.get("subject"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("(no subject)");
            let delivery_id = item
                .get("delivery")
                .and_then(|d| d.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if delivery_id.is_empty() {
                summary.push_str(&format!("\n- [{priority}] @{sender}: {subject}"));
            } else {
                summary.push_str(&format!(
                    "\n- [{priority}] @{sender}: {subject} (delivery {delivery_id})"
                ));
            }
        }
    }
    summary
        .push_str("\nUse agent_mail_inbox to inspect messages and agent_mail_ack to acknowledge.");
    Some(summary)
}

/// Wraps a context summary string into the runtime's native hook output JSON contract.
#[must_use]
pub fn format_context_injection(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    summary: &str,
) -> Value {
    match runtime {
        AgentRuntimeArg::Agy => json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": summary
                    }
                }
            ]
        }),
        AgentRuntimeArg::Claude
        | AgentRuntimeArg::Codex
        | AgentRuntimeArg::A2aRemote
        | AgentRuntimeArg::Custom => json!({
            "hookSpecificOutput": {
                "hookEventName": event.as_str(),
                "additionalContext": summary
            }
        }),
    }
}

fn build_hook_client(
    bound_server_url: Option<&str>,
    creds_path: &Path,
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
) -> Option<CorvusClient> {
    let effective_url = cli_url.or(bound_server_url);
    let (resolved_url, resolved_token) =
        resolve_connection(effective_url, cli_token, cli_token_file, creds_path).ok()?;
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
