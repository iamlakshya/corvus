//! Command handlers for `mailctl agent <subcommand>` over the `corvusd` Agent Mail REST API.

use std::path::Path;

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde_json::{Map, Value, json};

use crate::agent_cli::{
    AgentA2aCommand, AgentA2aSendArgs, AgentChannelCommand, AgentCommand, AgentEnableArgs,
    AgentSendArgs,
};
use crate::agent_helpers::{
    parse_code_ref, read_optional_bearer_token_file, read_text_file_or_stdin,
    resolve_active_mailbox_id, resolve_enable_runtime, rfc3339_after_secs,
    validate_remote_agent_url,
};
use crate::agent_hook::{BoundSession, remove_bound_session_by_mailbox_id, upsert_bound_session};
use crate::client::{ApiClientError, CorvusClient};
use crate::spotlight::{SpotlightTarget, spotlight_agent_json_output};
use crate::{CliError, build_path_with_query, non_empty_env};

/// Dispatches `mailctl agent <subcommand>` against the Corvus HTTP API and keeps the local
/// `agent-sessions.json` binding index synchronized on `enable` and `archive`.
pub(crate) async fn handle_agent(
    action: AgentCommand,
    client: &CorvusClient,
    server_url: &str,
    sessions_path: &Path,
    spotlight_enabled: bool,
) -> Result<Value, CliError> {
    match action {
        AgentCommand::Enable(args) => handle_enable(*args, client, server_url, sessions_path).await,
        AgentCommand::Status { mailbox_id } => {
            let mailbox_id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let path = format!(
                "/v1/agent-mail/mailboxes/{}/status",
                encode_path_segment(&mailbox_id)
            );
            let resp = client.request_json(Method::GET, &path, None, None).await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::Status,
                spotlight_enabled,
            ))
        }
        AgentCommand::Resume { mailbox_id } => {
            let mailbox_id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let path = format!(
                "/v1/agent-mail/mailboxes/{}/resume",
                encode_path_segment(&mailbox_id)
            );
            let resp = client.request_json(Method::POST, &path, None, None).await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::Resume,
                spotlight_enabled,
            ))
        }
        AgentCommand::Deactivate { mailbox_id } => {
            let mailbox_id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let path = format!(
                "/v1/agent-mail/mailboxes/{}/deactivate",
                encode_path_segment(&mailbox_id)
            );
            Ok(client.request_json(Method::POST, &path, None, None).await?)
        }
        AgentCommand::Archive { mailbox_id } => {
            let mailbox_id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let path = format!(
                "/v1/agent-mail/mailboxes/{}/archive",
                encode_path_segment(&mailbox_id)
            );
            let resp = client.request_json(Method::POST, &path, None, None).await?;
            let _ = remove_bound_session_by_mailbox_id(sessions_path, &mailbox_id)?;
            Ok(resp)
        }
        AgentCommand::Heartbeat {
            mailbox_id,
            git_branch,
        } => {
            let mailbox_id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let path = format!(
                "/v1/agent-mail/mailboxes/{}/heartbeat",
                encode_path_segment(&mailbox_id)
            );
            let body = json!({ "git_branch": git_branch });
            Ok(client
                .request_json(Method::POST, &path, Some(&body), None)
                .await?)
        }
        AgentCommand::Peers {
            swarm_id,
            status,
            runtime,
            role,
            capability,
            include_archived,
            limit,
        } => {
            let include_archived_str = include_archived.then_some("true");
            let limit_str = limit.map(|l| l.to_string());
            let runtime_str = runtime.map(|r| r.as_str());
            let path = build_path_with_query(
                "/v1/agent-mail/mailboxes",
                &[
                    ("swarm_id", swarm_id.as_deref()),
                    ("status", status.as_deref()),
                    ("runtime", runtime_str),
                    ("role", role.as_deref()),
                    ("capability", capability.as_deref()),
                    ("include_archived", include_archived_str),
                    ("limit", limit_str.as_deref()),
                ],
            );
            let resp = client.request_json(Method::GET, &path, None, None).await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::Peers,
                spotlight_enabled,
            ))
        }
        AgentCommand::Send(args) => handle_send(*args, client, sessions_path).await,
        AgentCommand::Inbox {
            mailbox_id,
            unread_only,
            requires_ack_only,
            min_priority,
            limit,
            no_mark_delivered,
        } => {
            let mailbox_id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let unread_str = unread_only.then_some("true");
            let ack_str = requires_ack_only.then_some("true");
            let limit_str = limit.map(|l| l.to_string());
            let mark_delivered_str = no_mark_delivered.then_some("false");
            let base = format!(
                "/v1/agent-mail/mailboxes/{}/inbox",
                encode_path_segment(&mailbox_id)
            );
            let path = build_path_with_query(
                &base,
                &[
                    ("unread_only", unread_str),
                    ("requires_ack_only", ack_str),
                    ("min_priority", min_priority.as_deref()),
                    ("limit", limit_str.as_deref()),
                    ("mark_delivered", mark_delivered_str),
                ],
            );
            let resp = client.request_json(Method::GET, &path, None, None).await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::Inbox,
                spotlight_enabled,
            ))
        }
        AgentCommand::Thread {
            thread_id,
            mailbox_id,
            limit,
        } => {
            let limit_str = limit.map(|l| l.to_string());
            let base = format!("/v1/agent-mail/threads/{}", encode_path_segment(&thread_id));
            let path = build_path_with_query(
                &base,
                &[
                    ("mailbox_id", mailbox_id.as_deref()),
                    ("limit", limit_str.as_deref()),
                ],
            );
            let resp = client.request_json(Method::GET, &path, None, None).await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::Thread,
                spotlight_enabled,
            ))
        }
        AgentCommand::Ack { delivery_id } => {
            let path = format!(
                "/v1/agent-mail/deliveries/{}/ack",
                encode_path_segment(&delivery_id)
            );
            Ok(client.request_json(Method::POST, &path, None, None).await?)
        }
        AgentCommand::Nack {
            delivery_id,
            reason,
        } => {
            let path = format!(
                "/v1/agent-mail/deliveries/{}/nack",
                encode_path_segment(&delivery_id)
            );
            let body = json!({ "reason": reason });
            Ok(client
                .request_json(Method::POST, &path, Some(&body), None)
                .await?)
        }
        AgentCommand::Read { delivery_id } => {
            let path = format!(
                "/v1/agent-mail/deliveries/{}/read",
                encode_path_segment(&delivery_id)
            );
            Ok(client.request_json(Method::POST, &path, None, None).await?)
        }
        AgentCommand::Channel { action } => {
            handle_channel(action, client, sessions_path, spotlight_enabled).await
        }
        AgentCommand::Watch { .. } => Ok(Value::Null),
        AgentCommand::A2a { action } => handle_a2a(action, client, spotlight_enabled).await,
    }
}

fn maybe_spotlight(value: Value, target: SpotlightTarget, enabled: bool) -> Value {
    if enabled {
        spotlight_agent_json_output(value, target)
    } else {
        value
    }
}

async fn handle_enable(
    args: AgentEnableArgs,
    client: &CorvusClient,
    server_url: &str,
    sessions_path: &Path,
) -> Result<Value, CliError> {
    let runtime_str = resolve_enable_runtime(args.runtime)?;
    let session_id = args
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| non_empty_env("CORVUS_AGENT_SESSION_ID"))
        .ok_or_else(|| {
            CliError::Usage("provide --session-id or set CORVUS_AGENT_SESSION_ID".to_owned())
        })?;
    let transcript_path = args
        .transcript_path
        .or_else(|| non_empty_env("CORVUS_AGENT_TRANSCRIPT_PATH"));

    let body = json!({
        "handle": args.handle,
        "display_name": args.display_name,
        "runtime": runtime_str,
        "session_id": session_id,
        "machine_id": args.machine_id,
        "workspace_root": args.workspace_root,
        "git_repo": args.git_repo,
        "git_branch": args.git_branch,
        "swarm_id": args.swarm_id,
        "parent_mailbox_id": args.parent_mailbox_id,
        "role": args.role,
        "capabilities": args.capabilities,
        "tags": args.tags,
        "heartbeat_ttl_secs": args.heartbeat_ttl_secs,
        "transcript_path": transcript_path,
        "metadata": {},
    });

    let resp = client
        .request_json(Method::POST, "/v1/agent-mail/mailboxes", Some(&body), None)
        .await?;

    if let Some(mailbox_id) = resp.get("id").and_then(Value::as_str) {
        let resolved_runtime = resp
            .get("runtime")
            .and_then(Value::as_str)
            .unwrap_or(runtime_str)
            .to_owned();
        let resolved_session = resp
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or(&session_id)
            .to_owned();
        let resolved_handle = resp
            .get("handle")
            .and_then(Value::as_str)
            .unwrap_or(&args.handle)
            .to_owned();
        let resolved_transcript = resp
            .get("transcript_path")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .or(transcript_path);
        let resolved_cwd = resp
            .get("workspace_root")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .or(args.workspace_root);

        upsert_bound_session(
            sessions_path,
            BoundSession {
                runtime: resolved_runtime,
                session_id: resolved_session,
                mailbox_id: mailbox_id.to_owned(),
                handle: resolved_handle,
                transcript_path: resolved_transcript,
                cwd: resolved_cwd,
                server_url: Some(server_url.to_owned()),
                notified_delivery_ids: Vec::new(),
            },
        )?;
    }

    Ok(resp)
}

async fn handle_send(
    args: AgentSendArgs,
    client: &CorvusClient,
    sessions_path: &Path,
) -> Result<Value, CliError> {
    if args.text.is_some() && args.text_file.is_some() {
        return Err(CliError::Usage(
            "cannot specify both --text and --text-file".to_owned(),
        ));
    }

    let sender_mailbox_id = resolve_active_mailbox_id(args.from, sessions_path)?;

    let mut parts: Vec<Value> = Vec::new();
    if let Some(text) = args.text {
        parts.push(json!({ "type": "text", "text": text }));
    } else if let Some(text_file) = args.text_file {
        let text = read_text_file_or_stdin(&text_file)?;
        parts.push(json!({ "type": "text", "text": text }));
    }
    if let Some(raw_data) = args.data_json {
        let parsed: Value = serde_json::from_str(&raw_data)
            .map_err(|err| CliError::Usage(format!("invalid --data-json payload: {err}")))?;
        parts.push(json!({ "type": "data", "data": parsed }));
    }
    for raw_ref in &args.code_refs {
        parts.push(parse_code_ref(raw_ref)?);
    }

    let (channel_id, channel_slug) = match args.channel {
        Some(ch) if ch.starts_with("ach_") => (Some(ch), None),
        Some(ch) => {
            let trimmed = ch.trim().trim_start_matches('#').to_owned();
            if trimmed.is_empty() {
                (None, None)
            } else {
                (None, Some(trimmed))
            }
        }
        None => (None, None),
    };

    let expires_at = args
        .ttl_secs
        .map(|secs| rfc3339_after_secs(secs, "--ttl-secs"))
        .transpose()?;
    let ack_deadline_at = args
        .ack_deadline_secs
        .map(|secs| rfc3339_after_secs(secs, "--ack-deadline-secs"))
        .transpose()?;

    let idempotency_header = args.idempotency_key.clone();
    let body = json!({
        "sender_mailbox_id": sender_mailbox_id,
        "to": args.to,
        "cc": args.cc,
        "channel_id": channel_id,
        "channel_slug": channel_slug,
        "thread_id": args.thread_id,
        "in_reply_to": args.in_reply_to,
        "kind": args.kind,
        "priority": args.priority,
        "subject": args.subject,
        "parts": parts,
        "task_id": args.task_id,
        "correlation_id": args.correlation_id,
        "idempotency_key": args.idempotency_key,
        "requires_ack": args.requires_ack,
        "ack_deadline_at": ack_deadline_at,
        "expires_at": expires_at,
        "metadata": {},
    });

    Ok(client
        .request_json(
            Method::POST,
            "/v1/agent-mail/messages",
            Some(&body),
            idempotency_header.as_deref(),
        )
        .await?)
}

async fn resolve_channel_id(raw: &str, client: &CorvusClient) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage(
            "channel selector must not be empty".to_owned(),
        ));
    }
    if trimmed.starts_with("ach_") {
        return Ok(trimmed.to_owned());
    }
    let slug = trimmed.trim_start_matches('#').trim();
    if slug.is_empty() {
        return Err(CliError::Usage("channel slug must not be empty".to_owned()));
    }
    let channels = client
        .request_json(Method::GET, "/v1/agent-mail/channels", None, None)
        .await?;
    let found = channels.as_array().and_then(|arr| {
        arr.iter().find_map(|ch| {
            let ch_slug = ch.get("slug").and_then(Value::as_str)?;
            if ch_slug.eq_ignore_ascii_case(slug) {
                ch.get("id").and_then(Value::as_str).map(ToOwned::to_owned)
            } else {
                None
            }
        })
    });
    found.ok_or_else(|| {
        CliError::Client(ApiClientError::Problem {
            status: 404,
            error_code: "agent_channel.not_found".to_owned(),
            detail: format!("no agent channel found matching slug '#{slug}'"),
            request_id: None,
        })
    })
}

async fn handle_channel(
    action: AgentChannelCommand,
    client: &CorvusClient,
    sessions_path: &Path,
    spotlight_enabled: bool,
) -> Result<Value, CliError> {
    match action {
        AgentChannelCommand::Create {
            slug,
            name,
            description,
            swarm_id,
            member_mailbox_ids,
        } => {
            let body = json!({
                "slug": slug,
                "name": name,
                "description": description,
                "swarm_id": swarm_id,
                "member_mailbox_ids": member_mailbox_ids,
            });
            Ok(client
                .request_json(Method::POST, "/v1/agent-mail/channels", Some(&body), None)
                .await?)
        }
        AgentChannelCommand::List { swarm_id } => {
            let path = build_path_with_query(
                "/v1/agent-mail/channels",
                &[("swarm_id", swarm_id.as_deref())],
            );
            let resp = client.request_json(Method::GET, &path, None, None).await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::Channels,
                spotlight_enabled,
            ))
        }
        AgentChannelCommand::Join {
            channel_id,
            mailbox_id,
        } => {
            let resolved_channel = resolve_channel_id(&channel_id, client).await?;
            let resolved_mailbox = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let path = format!(
                "/v1/agent-mail/channels/{}/members",
                encode_path_segment(&resolved_channel)
            );
            let body = json!({ "mailbox_id": resolved_mailbox });
            let resp = client
                .request_json(Method::POST, &path, Some(&body), None)
                .await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::Channels,
                spotlight_enabled,
            ))
        }
        AgentChannelCommand::Leave {
            channel_id,
            mailbox_id,
        } => {
            let resolved_channel = resolve_channel_id(&channel_id, client).await?;
            let resolved_mailbox = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let path = format!(
                "/v1/agent-mail/channels/{}/members/{}",
                encode_path_segment(&resolved_channel),
                encode_path_segment(&resolved_mailbox)
            );
            let resp = client
                .request_json(Method::DELETE, &path, None, None)
                .await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::Channels,
                spotlight_enabled,
            ))
        }
    }
}

async fn handle_a2a(
    action: AgentA2aCommand,
    client: &CorvusClient,
    spotlight_enabled: bool,
) -> Result<Value, CliError> {
    match action {
        AgentA2aCommand::Discover {
            agent_url,
            bearer_token_file,
        } => {
            let normalized_url = validate_remote_agent_url(&agent_url)?;
            let mut body = Map::new();
            body.insert("agent_url".to_owned(), Value::String(normalized_url));
            if let Some(tok) = read_optional_bearer_token_file(bearer_token_file.as_deref())? {
                body.insert("bearer_token".to_owned(), Value::String(tok));
            }
            let payload = Value::Object(body);
            let resp = client
                .request_json(
                    Method::POST,
                    "/v1/agent-mail/a2a/discover",
                    Some(&payload),
                    None,
                )
                .await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::ExternalJson,
                spotlight_enabled,
            ))
        }
        AgentA2aCommand::Send(args) => {
            let resp = handle_a2a_send(*args, client).await?;
            Ok(maybe_spotlight(
                resp,
                SpotlightTarget::ExternalJson,
                spotlight_enabled,
            ))
        }
    }
}

async fn handle_a2a_send(args: AgentA2aSendArgs, client: &CorvusClient) -> Result<Value, CliError> {
    let normalized_url = validate_remote_agent_url(&args.agent_url)?;
    let data = args
        .data_json
        .as_deref()
        .map(|raw| {
            serde_json::from_str::<Value>(raw)
                .map_err(|err| CliError::Usage(format!("invalid --data-json payload: {err}")))
        })
        .transpose()?;

    let has_text = args
        .text
        .as_deref()
        .is_some_and(|text| !text.trim().is_empty());
    if !has_text && data.is_none() {
        return Err(CliError::Usage(
            "provide --text and/or --data-json for `mailctl agent a2a send`".to_owned(),
        ));
    }

    let bearer_token = read_optional_bearer_token_file(args.bearer_token_file.as_deref())?;

    let mut body = Map::new();
    body.insert("agent_url".to_owned(), Value::String(normalized_url));
    if let Some(sender) = args.sender_mailbox_id {
        body.insert("sender_mailbox_id".to_owned(), Value::String(sender));
    }
    if let Some(text) = args.text {
        body.insert("text".to_owned(), Value::String(text));
    }
    if let Some(data_val) = data {
        body.insert("data".to_owned(), data_val);
    }
    if let Some(context_id) = args.context_id {
        body.insert("context_id".to_owned(), Value::String(context_id));
    }
    if let Some(task_id) = args.task_id {
        body.insert("task_id".to_owned(), Value::String(task_id));
    }
    if let Some(token) = bearer_token {
        body.insert("bearer_token".to_owned(), Value::String(token));
    }

    let payload = Value::Object(body);
    Ok(client
        .request_json(
            Method::POST,
            "/v1/agent-mail/a2a/send",
            Some(&payload),
            None,
        )
        .await?)
}
