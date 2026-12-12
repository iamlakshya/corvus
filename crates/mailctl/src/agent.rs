//! Command handlers for `mailctl agent <subcommand>` over the `corvusd` Agent Mail REST API.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde_json::{Value, json};

use crate::agent_cli::{AgentChannelCommand, AgentCommand, AgentEnableArgs, AgentSendArgs};
use crate::agent_hook::{BoundSession, remove_bound_session_by_mailbox_id, upsert_bound_session};
use crate::client::CorvusClient;
use crate::{CliError, build_path_with_query};

/// Dispatches `mailctl agent <subcommand>` against the Corvus HTTP API and keeps the local
/// `agent-sessions.json` binding index synchronized on `enable` and `archive`.
pub(crate) async fn handle_agent(
    action: AgentCommand,
    client: &CorvusClient,
    server_url: &str,
    sessions_path: &Path,
) -> Result<Value, CliError> {
    match action {
        AgentCommand::Enable(args) => handle_enable(*args, client, server_url, sessions_path).await,
        AgentCommand::Status { mailbox_id } => {
            let path = format!(
                "/v1/agent-mail/mailboxes/{}",
                encode_path_segment(&mailbox_id)
            );
            Ok(client.request_json(Method::GET, &path, None, None).await?)
        }
        AgentCommand::Resume { mailbox_id } => {
            let path = format!(
                "/v1/agent-mail/mailboxes/{}/resume",
                encode_path_segment(&mailbox_id)
            );
            Ok(client.request_json(Method::POST, &path, None, None).await?)
        }
        AgentCommand::Deactivate { mailbox_id } => {
            let path = format!(
                "/v1/agent-mail/mailboxes/{}/deactivate",
                encode_path_segment(&mailbox_id)
            );
            Ok(client.request_json(Method::POST, &path, None, None).await?)
        }
        AgentCommand::Archive { mailbox_id } => {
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
            Ok(client.request_json(Method::GET, &path, None, None).await?)
        }
        AgentCommand::Send(args) => handle_send(*args, client).await,
        AgentCommand::Inbox {
            mailbox_id,
            unread_only,
            requires_ack_only,
            min_priority,
            limit,
            no_mark_delivered,
        } => {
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
            Ok(client.request_json(Method::GET, &path, None, None).await?)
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
            Ok(client.request_json(Method::GET, &path, None, None).await?)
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
        AgentCommand::Channel { action } => handle_channel(action, client).await,
    }
}

async fn handle_enable(
    args: AgentEnableArgs,
    client: &CorvusClient,
    server_url: &str,
    sessions_path: &Path,
) -> Result<Value, CliError> {
    let runtime_str = args.runtime.map(|r| r.as_str()).unwrap_or("custom");
    let body = json!({
        "handle": args.handle,
        "display_name": args.display_name,
        "runtime": runtime_str,
        "session_id": args.session_id,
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
        "transcript_path": args.transcript_path,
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
            .unwrap_or(&args.session_id)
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
            .or(args.transcript_path);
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
            },
        )?;
    }

    Ok(resp)
}

async fn handle_send(args: AgentSendArgs, client: &CorvusClient) -> Result<Value, CliError> {
    let mut parts: Vec<Value> = Vec::new();
    if let Some(text) = args.text {
        parts.push(json!({
            "type": "text",
            "text": text,
        }));
    }
    if let Some(raw_data) = args.data_json {
        let parsed: Value = serde_json::from_str(&raw_data)
            .map_err(|err| CliError::Usage(format!("invalid --data-json payload: {err}")))?;
        parts.push(json!({
            "type": "data",
            "data": parsed,
        }));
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
        "sender_mailbox_id": args.from,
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

async fn handle_channel(
    action: AgentChannelCommand,
    client: &CorvusClient,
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
            Ok(client.request_json(Method::GET, &path, None, None).await?)
        }
        AgentChannelCommand::Join {
            channel_id,
            mailbox_id,
        } => {
            let path = format!(
                "/v1/agent-mail/channels/{}/members",
                encode_path_segment(&channel_id)
            );
            let body = json!({ "mailbox_id": mailbox_id });
            Ok(client
                .request_json(Method::POST, &path, Some(&body), None)
                .await?)
        }
        AgentChannelCommand::Leave {
            channel_id,
            mailbox_id,
        } => {
            let path = format!(
                "/v1/agent-mail/channels/{}/members/{}",
                encode_path_segment(&channel_id),
                encode_path_segment(&mailbox_id)
            );
            Ok(client
                .request_json(Method::DELETE, &path, None, None)
                .await?)
        }
    }
}

fn rfc3339_after_secs(delta_secs: u64, flag: &str) -> Result<String, CliError> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| CliError::Usage(format!("system clock before UNIX epoch: {err}")))?
        .as_secs();
    let target = now_secs
        .checked_add(delta_secs)
        .ok_or_else(|| CliError::Usage(format!("{flag} exceeds supported timestamp range")))?;
    Ok(format_unix_rfc3339(target))
}

fn format_unix_rfc3339(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::format_unix_rfc3339;

    #[test]
    fn formats_known_utc_timestamps_as_rfc3339() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_709_208_000), "2024-02-29T12:00:00Z");
        assert_eq!(format_unix_rfc3339(1_735_689_599), "2024-12-31T23:59:59Z");
    }
}
