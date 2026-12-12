//! Opt-in legacy MCP `PreToolUse` / `PostToolUse` hook handlers (`--with-legacy-mcp`),
//! including strict canonical tool matching, authoritative mailbox-ID injection, error
//! detection, and mailbox identity extraction.

use serde_json::{Map, Value, json};

use crate::agent_cli::{AgentHookEvent, AgentRuntimeArg};
use crate::agent_hook::{HookContext, NormalizedHookInput};
use crate::agent_sessions::{
    BoundSession, remove_bound_session_by_key, remove_bound_session_by_mailbox_id,
    upsert_bound_session,
};

/// Dispatches legacy MCP `PreToolUse` and `PostToolUse` lifecycle hook events.
pub(crate) fn handle_tool_hook(
    runtime: AgentRuntimeArg,
    event: AgentHookEvent,
    input: &NormalizedHookInput,
    bound: Option<&BoundSession>,
    ctx: &HookContext<'_>,
) -> Value {
    let Some(canonical_tool) = input
        .tool_name
        .as_deref()
        .and_then(canonical_agent_tool_name)
    else {
        return json!({});
    };

    // Default-OFF guard: unbound sessions only process `agent_mailbox_enable`.
    if bound.is_none() && canonical_tool != "agent_mailbox_enable" {
        return json!({});
    }

    match event {
        AgentHookEvent::PreToolUse => handle_pre_tool_use(runtime, input, canonical_tool, bound),
        AgentHookEvent::PostToolUse => {
            handle_post_tool_use(runtime.as_str(), input, canonical_tool, ctx);
            json!({})
        }
        _ => json!({}),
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
    canonical_tool: &'static str,
    bound: Option<&BoundSession>,
) -> Value {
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
            merged.extend(injected);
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

fn handle_post_tool_use(
    runtime_str: &str,
    input: &NormalizedHookInput,
    canonical_tool: &'static str,
    ctx: &HookContext<'_>,
) {
    match canonical_tool {
        "agent_mailbox_enable" => {
            let Some(result_val) = input.tool_result.as_ref() else {
                return;
            };
            if tool_result_indicates_error(result_val) {
                return;
            }
            let Some((mailbox_id, result_handle)) = extract_mailbox_identity(result_val) else {
                return;
            };
            let tool_arg_str = |key: &str| {
                input
                    .tool_args
                    .as_ref()
                    .and_then(|v| v.get(key))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            };
            let handle = result_handle
                .or_else(|| tool_arg_str("handle"))
                .unwrap_or_else(|| mailbox_id.clone());
            let transcript_path = input
                .transcript_path
                .clone()
                .or_else(|| tool_arg_str("transcript_path"));
            let cwd = input.cwd.clone().or_else(|| tool_arg_str("workspace_root"));
            let server_url = Some(ctx.conn.resolve_server_url());

            let _ = upsert_bound_session(
                ctx.sessions_path,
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
        "agent_mailbox_archive" => {
            // Preserve local session binding if the archive call failed.
            if input
                .tool_result
                .as_ref()
                .is_some_and(tool_result_indicates_error)
            {
                return;
            }
            let _ = remove_bound_session_by_key(ctx.sessions_path, runtime_str, &input.session_id);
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
                let _ = remove_bound_session_by_mailbox_id(ctx.sessions_path, &mailbox_id);
            }
        }
        _ => {}
    }
}

/// Returns `true` if a tool result payload indicates an error (`isError: true`,
/// `is_error: true`, or a non-null / non-false `"error"` key, including nested wrappers).
pub(crate) fn tool_result_indicates_error(val: &Value) -> bool {
    match val {
        Value::String(s) => serde_json::from_str::<Value>(s)
            .ok()
            .is_some_and(|parsed| tool_result_indicates_error(&parsed)),
        Value::Array(items) => items.iter().any(tool_result_indicates_error),
        Value::Object(obj) => {
            if obj.get("isError").and_then(Value::as_bool) == Some(true)
                || obj.get("is_error").and_then(Value::as_bool) == Some(true)
            {
                return true;
            }
            if let Some(err_val) = obj.get("error")
                && !err_val.is_null()
                && err_val != &Value::Bool(false)
            {
                return true;
            }
            ["structuredContent", "content"]
                .iter()
                .any(|key| obj.get(*key).is_some_and(tool_result_indicates_error))
                || obj
                    .get("text")
                    .and_then(Value::as_str)
                    .and_then(|text| serde_json::from_str::<Value>(text).ok())
                    .is_some_and(|parsed| tool_result_indicates_error(&parsed))
        }
        _ => false,
    }
}

/// Extracts `(mailbox_id, optional_handle)` from a tool response, rejecting error envelopes,
/// inspecting nested `"mailbox"` / `"structuredContent"` / `"content"` / `"text"` before
/// top-level `"id"`, and strictly requiring an `"amx_"` prefix.
pub(crate) fn extract_mailbox_identity(val: &Value) -> Option<(String, Option<String>)> {
    match val {
        Value::String(s) => {
            let parsed: Value = serde_json::from_str(s).ok()?;
            extract_mailbox_identity(&parsed)
        }
        Value::Array(items) => items.iter().find_map(extract_mailbox_identity),
        Value::Object(obj) => {
            if obj.get("isError").and_then(Value::as_bool) == Some(true)
                || obj.get("is_error").and_then(Value::as_bool) == Some(true)
            {
                return None;
            }
            for key in ["mailbox", "structuredContent", "content"] {
                if let Some(found) = obj.get(key).and_then(extract_mailbox_identity) {
                    return Some(found);
                }
            }
            if let Some(text) = obj.get("text").and_then(Value::as_str)
                && let Ok(parsed) = serde_json::from_str::<Value>(text)
                && let Some(found) = extract_mailbox_identity(&parsed)
            {
                return Some(found);
            }
            let id = obj
                .get("mailbox_id")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| s.starts_with("amx_"))?;
            let handle = obj
                .get("handle")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            Some((id.to_owned(), handle))
        }
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::agent_sessions::load_session_store;
    use crate::connection::ConnectionOptions;

    #[test]
    fn extract_mailbox_identity_and_error_detection_enforce_strict_rules() {
        assert_eq!(
            extract_mailbox_identity(&json!({
                "isError": true,
                "mailbox": { "id": "amx_should_ignore", "handle": "h" }
            })),
            None
        );
        assert_eq!(
            extract_mailbox_identity(&json!({
                "is_error": true,
                "id": "amx_should_ignore"
            })),
            None
        );
        assert_eq!(
            extract_mailbox_identity(&json!({ "id": "toolu_01abc" })),
            None
        );
        let wrapped = json!({
            "id": "toolu_01abc",
            "content": [
                {
                    "type": "text",
                    "text": "{\"mailbox\":{\"id\":\"amx_real123\",\"handle\":\"coder\"}}"
                }
            ]
        });
        assert_eq!(
            extract_mailbox_identity(&wrapped),
            Some(("amx_real123".to_owned(), Some("coder".to_owned())))
        );
        let structured = json!({
            "id": "toolu_99",
            "structuredContent": {
                "mailbox": { "id": "amx_struct", "handle": "rev" }
            }
        });
        assert_eq!(
            extract_mailbox_identity(&structured),
            Some(("amx_struct".to_owned(), Some("rev".to_owned())))
        );
        assert!(tool_result_indicates_error(&json!({ "isError": true })));
        assert!(tool_result_indicates_error(&json!({ "is_error": true })));
        assert!(tool_result_indicates_error(
            &json!({ "error": "forbidden" })
        ));
        assert!(tool_result_indicates_error(
            &json!({ "error": { "status": 403 } })
        ));
        assert!(!tool_result_indicates_error(&json!({ "error": null })));
        assert!(!tool_result_indicates_error(
            &json!({ "id": "amx_1", "status": "archived" })
        ));
    }

    #[test]
    fn post_tool_use_preserves_server_url_even_when_token_file_is_missing()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let sessions = tmp.path().join("agent-sessions.json");
        let creds = tmp.path().join("creds.json");
        let missing_token = tmp.path().join("does-not-exist.tok");

        let ctx = HookContext {
            sessions_path: &sessions,
            conn: ConnectionOptions {
                creds_path: &creds,
                url: Some("https://corvus.example.com"),
                token: None,
                token_file: Some(&missing_token),
            },
        };
        let input = NormalizedHookInput {
            session_id: "sess-1".to_owned(),
            tool_name: Some("agent_mailbox_enable".to_owned()),
            tool_result: Some(json!({ "id": "amx_123", "handle": "builder" })),
            ..NormalizedHookInput::default()
        };

        let _ = handle_tool_hook(
            AgentRuntimeArg::Claude,
            AgentHookEvent::PostToolUse,
            &input,
            None,
            &ctx,
        );
        let store = load_session_store(&sessions)?;
        assert_eq!(
            store["claude:sess-1"].server_url.as_deref(),
            Some("https://corvus.example.com")
        );
        Ok(())
    }
}
