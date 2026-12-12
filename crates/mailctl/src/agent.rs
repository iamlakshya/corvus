//! Command handlers for `mailctl agent <subcommand>` over the `corvusd` Agent Mail REST API.

use std::io::Write;
use std::path::Path;

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::agent_a2a::handle_a2a;
use crate::agent_cli::{AgentChannelCommand, AgentCommand, AgentEnableArgs, AgentSendArgs};
use crate::agent_helpers::{
    ChannelSelector, parse_code_ref, read_text_file_or_stdin, resolve_active_mailbox_id,
    resolve_enable_runtime, rfc3339_after_secs,
};
use crate::agent_sessions::{
    BoundSession, remove_bound_session_by_mailbox_id, upsert_bound_session,
};
use crate::client::{ApiClientError, CorvusClient, EXIT_OK};
use crate::connection::{build_path_with_query, non_empty_env};
use crate::spotlight::{SpotlightTarget, spotlight_agent_json_output};
use crate::{CliError, CommandOutcome};

#[derive(Deserialize)]
struct EnableMailboxResponse {
    id: String,
    runtime: Option<String>,
    session_id: Option<String>,
    handle: Option<String>,
    transcript_path: Option<String>,
    workspace_root: Option<String>,
}

#[derive(Deserialize)]
struct ChannelSummary {
    id: String,
    slug: String,
}

fn mailbox_path(id: &str, suffix: &str) -> String {
    format!(
        "/v1/agent-mail/mailboxes/{}/{suffix}",
        encode_path_segment(id)
    )
}

fn delivery_path(id: &str, suffix: &str) -> String {
    format!(
        "/v1/agent-mail/deliveries/{}/{suffix}",
        encode_path_segment(id)
    )
}

/// Dispatches `mailctl agent <subcommand>` against the Corvus HTTP API and keeps the local
/// `agent-sessions.json` binding index synchronized on `enable` and `archive`.
pub(crate) async fn handle_agent(
    action: AgentCommand,
    client: &CorvusClient,
    server_url: &str,
    sessions_path: &Path,
    spotlight_enabled: bool,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    let value = match action {
        AgentCommand::Watch {
            mailbox_id,
            swarm_id,
            after_seq,
            max_events,
        } => {
            let watch_spotlight = spotlight_enabled.then_some(SpotlightTarget::ExternalJson);
            let _ = client
                .watch_agent_events_with_spotlight(
                    mailbox_id.as_deref(),
                    swarm_id.as_deref(),
                    after_seq,
                    max_events,
                    watch_spotlight,
                    out,
                )
                .await?;
            return Ok(CommandOutcome::Done(EXIT_OK));
        }
        AgentCommand::Enable(args) => {
            handle_enable(*args, client, server_url, sessions_path).await?
        }
        AgentCommand::Status { mailbox_id } => {
            let id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let resp = client
                .request_json(Method::GET, &mailbox_path(&id, "status"), None, None)
                .await?;
            maybe_spotlight(resp, SpotlightTarget::Status, spotlight_enabled)
        }
        AgentCommand::Resume { mailbox_id } => {
            let id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let resp = client
                .request_json(Method::POST, &mailbox_path(&id, "resume"), None, None)
                .await?;
            maybe_spotlight(resp, SpotlightTarget::Resume, spotlight_enabled)
        }
        AgentCommand::Deactivate { mailbox_id } => {
            let id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            client
                .request_json(Method::POST, &mailbox_path(&id, "deactivate"), None, None)
                .await?
        }
        AgentCommand::Archive { mailbox_id } => {
            let id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let resp = client
                .request_json(Method::POST, &mailbox_path(&id, "archive"), None, None)
                .await?;
            let _ = remove_bound_session_by_mailbox_id(sessions_path, &id)?;
            resp
        }
        AgentCommand::Heartbeat {
            mailbox_id,
            git_branch,
        } => {
            let id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let body = json!({ "git_branch": git_branch });
            client
                .request_json(
                    Method::POST,
                    &mailbox_path(&id, "heartbeat"),
                    Some(&body),
                    None,
                )
                .await?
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
            let limit_str = limit.map(|l| l.to_string());
            let path = build_path_with_query(
                "/v1/agent-mail/mailboxes",
                &[
                    ("swarm_id", swarm_id.as_deref()),
                    ("status", status.as_deref()),
                    (
                        "runtime",
                        runtime.map(crate::agent_cli::AgentRuntimeArg::as_str),
                    ),
                    ("role", role.as_deref()),
                    ("capability", capability.as_deref()),
                    ("include_archived", include_archived.then_some("true")),
                    ("limit", limit_str.as_deref()),
                ],
            );
            let resp = client.request_json(Method::GET, &path, None, None).await?;
            maybe_spotlight(resp, SpotlightTarget::Peers, spotlight_enabled)
        }
        AgentCommand::Send(args) => handle_send(*args, client, sessions_path).await?,
        AgentCommand::Inbox {
            mailbox_id,
            unread_only,
            requires_ack_only,
            min_priority,
            limit,
            no_mark_delivered,
        } => {
            let id = resolve_active_mailbox_id(mailbox_id, sessions_path)?;
            let limit_str = limit.map(|l| l.to_string());
            let path = build_path_with_query(
                &mailbox_path(&id, "inbox"),
                &[
                    ("unread_only", unread_only.then_some("true")),
                    ("requires_ack_only", requires_ack_only.then_some("true")),
                    ("min_priority", min_priority.as_deref()),
                    ("limit", limit_str.as_deref()),
                    ("mark_delivered", no_mark_delivered.then_some("false")),
                ],
            );
            let resp = client.request_json(Method::GET, &path, None, None).await?;
            maybe_spotlight(resp, SpotlightTarget::Inbox, spotlight_enabled)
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
            maybe_spotlight(resp, SpotlightTarget::Thread, spotlight_enabled)
        }
        AgentCommand::Ack { delivery_id } => {
            client
                .request_json(
                    Method::POST,
                    &delivery_path(&delivery_id, "ack"),
                    None,
                    None,
                )
                .await?
        }
        AgentCommand::Nack {
            delivery_id,
            reason,
        } => {
            let body = json!({ "reason": reason });
            client
                .request_json(
                    Method::POST,
                    &delivery_path(&delivery_id, "nack"),
                    Some(&body),
                    None,
                )
                .await?
        }
        AgentCommand::Read { delivery_id } => {
            client
                .request_json(
                    Method::POST,
                    &delivery_path(&delivery_id, "read"),
                    None,
                    None,
                )
                .await?
        }
        AgentCommand::Channel { action } => {
            handle_channel(action, client, sessions_path, spotlight_enabled).await?
        }
        AgentCommand::A2a { action } => handle_a2a(action, client, spotlight_enabled).await?,
    };
    Ok(CommandOutcome::Json(value))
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

    if let Ok(created) = serde_json::from_value::<EnableMailboxResponse>(resp.clone()) {
        upsert_bound_session(
            sessions_path,
            BoundSession {
                runtime: created.runtime.unwrap_or_else(|| runtime_str.to_owned()),
                session_id: created.session_id.unwrap_or(session_id),
                mailbox_id: created.id,
                handle: created.handle.unwrap_or(args.handle),
                transcript_path: created.transcript_path.or(transcript_path),
                cwd: created.workspace_root.or(args.workspace_root),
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

    let (channel_id, channel_slug) = match args.channel.as_deref() {
        Some(raw) => match ChannelSelector::parse(raw)? {
            ChannelSelector::Id(id) => (Some(id), None),
            ChannelSelector::Slug(slug) => (None, Some(slug)),
        },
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
    let slug = match ChannelSelector::parse(raw)? {
        ChannelSelector::Id(id) => return Ok(id),
        ChannelSelector::Slug(slug) => slug,
    };
    let channels_val = client
        .request_json(Method::GET, "/v1/agent-mail/channels", None, None)
        .await?;
    let channels: Vec<ChannelSummary> = serde_json::from_value(channels_val).unwrap_or_default();
    channels
        .into_iter()
        .find(|ch| ch.slug.eq_ignore_ascii_case(&slug))
        .map(|ch| ch.id)
        .ok_or_else(|| {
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
