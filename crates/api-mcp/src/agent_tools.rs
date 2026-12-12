//! Isolated Corvus Agent Mail MCP tool handlers over [`ScopedWorkspace::agent_mail`].
//!
//! Every tool in this module is gated strictly on two-layer workspace permissions
//! (`L1 Instance ∩ L4 Principal`) and never touches human email accounts, OAuth tokens,
//! or outbound SMTP/IMAP/JMAP drivers. All untrusted peer message content returned by
//! inbox/thread/status tools is wrapped via [`ResponseSpotlighter`].

use chrono::{DateTime, Duration, Utc};
use core_model::{
    AgentChannelId, AgentDeliveryId, AgentMailboxId, AgentMailboxStatus, AgentMessageId,
    AgentMessagePart, AgentTaskId, AgentThreadId, CorvusError, PermissionSet,
};
use engine::agent_mail::normalize_channel_slug;
use engine::{
    CreateChannelInput, DEFAULT_RESUME_RECENT_LIMIT, EnableMailboxInput, ScopedWorkspace,
    SendAgentMessageInput,
};
use rmcp::ErrorData as McpError;
use rmcp::model::CallToolResult;
use serde_json::{Value, json};
use storage_core::{AgentInboxFilter, AgentMailboxFilter};

use crate::agent_a2a::{
    TOOL_AGENT_A2A_DISCOVER, TOOL_AGENT_A2A_SEND, handle_a2a_discover, handle_a2a_send,
};
use crate::agent_schemas::{
    AgentMailAckArgs, AgentMailInboxArgs, AgentMailNackArgs, AgentMailReadThreadArgs,
    AgentMailSendArgs, ChannelCreateArgs, ChannelJoinArgs, MailboxEnableArgs, MailboxIdentityArgs,
    MailboxPeersArgs, MailboxStatusArgs,
};
use crate::spotlighting::{
    ResponseSpotlighter, spotlight_agent_channel, spotlight_agent_delivery,
    spotlight_agent_inbox_item, spotlight_agent_mailbox_peer, spotlight_agent_message,
};
use crate::tools::{
    corvus_err_to_mcp, json_tool_result, parse_args, parse_prefixed_id, spotlighted_tool_result,
};

/// Canonical Corvus Agent Mail MCP tool names.
pub const TOOL_AGENT_MAILBOX_ENABLE: &str = "agent_mailbox_enable";
pub const TOOL_AGENT_MAILBOX_STATUS: &str = "agent_mailbox_status";
pub const TOOL_AGENT_MAILBOX_DEACTIVATE: &str = "agent_mailbox_deactivate";
pub const TOOL_AGENT_MAILBOX_ARCHIVE: &str = "agent_mailbox_archive";
pub const TOOL_AGENT_MAILBOX_PEERS: &str = "agent_mailbox_peers";
pub const TOOL_AGENT_MAIL_SEND: &str = "agent_mail_send";
pub const TOOL_AGENT_MAIL_INBOX: &str = "agent_mail_inbox";
pub const TOOL_AGENT_MAIL_READ_THREAD: &str = "agent_mail_read_thread";
pub const TOOL_AGENT_MAIL_ACK: &str = "agent_mail_ack";
pub const TOOL_AGENT_MAIL_NACK: &str = "agent_mail_nack";
pub const TOOL_AGENT_CHANNEL_CREATE: &str = "agent_channel_create";
pub const TOOL_AGENT_CHANNEL_JOIN: &str = "agent_channel_join";

/// Returns `true` iff `tool_name` is an Agent Mail tool permitted by `workspace_permissions` (`L1 ∩ L4`).
#[must_use]
pub(crate) fn allows_agent_tool(workspace_permissions: PermissionSet, tool_name: &str) -> bool {
    let ws = workspace_permissions;
    match tool_name {
        TOOL_AGENT_MAILBOX_ENABLE
        | TOOL_AGENT_MAILBOX_DEACTIVATE
        | TOOL_AGENT_MAILBOX_ARCHIVE
        | TOOL_AGENT_CHANNEL_CREATE
        | TOOL_AGENT_CHANNEL_JOIN => ws.contains(PermissionSet::AGENT_MAIL_MANAGE),
        TOOL_AGENT_MAILBOX_PEERS => {
            ws.intersects(PermissionSet::AGENT_MAIL_DISCOVER | PermissionSet::AGENT_MAIL_READ)
        }
        TOOL_AGENT_A2A_DISCOVER => ws.contains(PermissionSet::AGENT_MAIL_DISCOVER),
        TOOL_AGENT_MAILBOX_STATUS
        | TOOL_AGENT_MAIL_INBOX
        | TOOL_AGENT_MAIL_READ_THREAD
        | TOOL_AGENT_MAIL_ACK
        | TOOL_AGENT_MAIL_NACK => ws.contains(PermissionSet::AGENT_MAIL_READ),
        TOOL_AGENT_MAIL_SEND | TOOL_AGENT_A2A_SEND => ws.contains(PermissionSet::AGENT_MAIL_SEND),
        _ => false,
    }
}

/// Dispatches an Agent Mail MCP tool call against [`ScopedWorkspace::agent_mail`].
pub(crate) async fn invoke_agent_tool(
    workspace: &ScopedWorkspace,
    tool_name: &str,
    args: Value,
) -> Result<CallToolResult, McpError> {
    match tool_name {
        TOOL_AGENT_MAILBOX_ENABLE => handle_mailbox_enable(workspace, args).await,
        TOOL_AGENT_MAILBOX_STATUS => handle_mailbox_status(workspace, args).await,
        TOOL_AGENT_MAILBOX_DEACTIVATE => handle_mailbox_deactivate(workspace, args).await,
        TOOL_AGENT_MAILBOX_ARCHIVE => handle_mailbox_archive(workspace, args).await,
        TOOL_AGENT_MAILBOX_PEERS => handle_mailbox_peers(workspace, args).await,
        TOOL_AGENT_MAIL_SEND => handle_mail_send(workspace, args).await,
        TOOL_AGENT_MAIL_INBOX => handle_mail_inbox(workspace, args).await,
        TOOL_AGENT_MAIL_READ_THREAD => handle_mail_read_thread(workspace, args).await,
        TOOL_AGENT_MAIL_ACK => handle_mail_ack(workspace, args).await,
        TOOL_AGENT_MAIL_NACK => handle_mail_nack(workspace, args).await,
        TOOL_AGENT_CHANNEL_CREATE => handle_channel_create(workspace, args).await,
        TOOL_AGENT_CHANNEL_JOIN => handle_channel_join(workspace, args).await,
        TOOL_AGENT_A2A_DISCOVER => handle_a2a_discover(workspace, args).await,
        TOOL_AGENT_A2A_SEND => handle_a2a_send(workspace, args).await,
        other => Err(McpError::invalid_params(
            format!("unknown agent mail MCP tool '{other}'"),
            None,
        )),
    }
}

// -----------------------------------------------------------------------------
// Mailbox lifecycle & discovery handlers
// -----------------------------------------------------------------------------

async fn handle_mailbox_enable(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: MailboxEnableArgs = parse_args(args)?;
    let parent_mailbox_id = req
        .parent_mailbox_id
        .as_deref()
        .map(|raw| parse_prefixed_id("parent_mailbox_id", raw))
        .transpose()?;

    let mailbox = workspace
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: req.handle,
            display_name: req.display_name,
            runtime: req.runtime,
            session_id: req.session_id,
            machine_id: req.machine_id,
            workspace_root: req.workspace_root,
            git_repo: req.git_repo,
            git_branch: req.git_branch,
            swarm_id: req.swarm_id,
            parent_mailbox_id,
            role: req.role,
            capabilities: req.capabilities,
            tags: req.tags,
            heartbeat_ttl_secs: req.heartbeat_ttl_secs,
            transcript_path: req.transcript_path,
            metadata: req.metadata,
        })
        .await
        .map_err(corvus_err_to_mcp)?;

    let liveness = mailbox.liveness_at(Utc::now());
    json_tool_result(&json!({
        "mailbox": mailbox,
        "liveness": liveness,
    }))
}

async fn handle_mailbox_status(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: MailboxStatusArgs = parse_args(args)?;
    let mailbox_id = resolve_mailbox_id(workspace, &req.identity).await?;

    let recent_limit = req
        .recent_limit
        .unwrap_or(DEFAULT_RESUME_RECENT_LIMIT)
        .min(50);
    let digest = workspace
        .agent_mail()
        .mailbox_status(mailbox_id, recent_limit)
        .await
        .map_err(corvus_err_to_mcp)?;

    let now = Utc::now();
    let mut spotlight = ResponseSpotlighter::new();
    let mailbox_json = if digest.mailbox.owner_principal_id != workspace.principal().id {
        spotlight_agent_mailbox_peer(&mut spotlight, &digest.mailbox)
    } else {
        serde_json::to_value(&digest.mailbox).map_err(|err| {
            McpError::internal_error(format!("failed to serialize agent mailbox: {err}"), None)
        })?
    };
    let spotlighted_recent: Vec<Value> = digest
        .recent_unread
        .iter()
        .map(|item| spotlight_agent_inbox_item(&mut spotlight, item))
        .collect();

    let liveness = digest.mailbox.liveness_at(now);
    spotlighted_tool_result(
        json!({
            "mailbox": mailbox_json,
            "liveness": liveness,
            "unread_count": digest.unread_count,
            "pending_ack_count": digest.pending_ack_count,
            "overdue_ack_count": digest.overdue_ack_count,
            "interrupt_count": digest.interrupt_count,
            "recent_unread": spotlighted_recent,
        }),
        spotlight.metadata(),
    )
}

async fn handle_mailbox_deactivate(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let identity: MailboxIdentityArgs = parse_args(args)?;
    let mailbox_id = resolve_mailbox_id(workspace, &identity).await?;

    let mailbox = workspace
        .agent_mail()
        .deactivate_mailbox(mailbox_id)
        .await
        .map_err(corvus_err_to_mcp)?;

    let liveness = mailbox.liveness_at(Utc::now());
    json_tool_result(&json!({
        "mailbox": mailbox,
        "liveness": liveness,
    }))
}

async fn handle_mailbox_archive(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let identity: MailboxIdentityArgs = parse_args(args)?;
    let mailbox_id = resolve_mailbox_id(workspace, &identity).await?;

    let mailbox = workspace
        .agent_mail()
        .archive_mailbox(mailbox_id)
        .await
        .map_err(corvus_err_to_mcp)?;

    let liveness = mailbox.liveness_at(Utc::now());
    json_tool_result(&json!({
        "mailbox": mailbox,
        "liveness": liveness,
    }))
}

async fn handle_mailbox_peers(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: MailboxPeersArgs = parse_args(args)?;
    let swarm_id = trim_non_empty(req.swarm_id);

    let filter = AgentMailboxFilter {
        swarm_id: swarm_id.clone(),
        runtime: req.runtime,
        status: req.status,
        role: trim_non_empty(req.role),
        capability: trim_non_empty(req.capability),
        tag: trim_non_empty(req.tag),
        git_repo: trim_non_empty(req.git_repo),
        git_branch: trim_non_empty(req.git_branch),
        include_archived: req.include_archived || req.status == Some(AgentMailboxStatus::Archived),
        limit: req.limit.clamp(1, 100),
        ..AgentMailboxFilter::default()
    };

    let peers = workspace
        .agent_mail()
        .list_peers(filter)
        .await
        .map_err(corvus_err_to_mcp)?;

    let channels = if req.include_channels {
        workspace
            .agent_mail()
            .list_channels(swarm_id.as_deref())
            .await
            .map_err(corvus_err_to_mcp)?
    } else {
        Vec::new()
    };

    let now = Utc::now();
    let mut spotlight = ResponseSpotlighter::new();
    let peers_json: Vec<Value> = peers
        .iter()
        .map(|peer| {
            let liveness = peer.liveness_at(now);
            json!({
                "mailbox": spotlight_agent_mailbox_peer(&mut spotlight, peer),
                "liveness": liveness,
            })
        })
        .collect();
    let channels_json: Vec<Value> = channels
        .iter()
        .map(|chan| spotlight_agent_channel(&mut spotlight, chan))
        .collect();

    spotlighted_tool_result(
        json!({
            "peers": peers_json,
            "channels": channels_json,
        }),
        spotlight.metadata(),
    )
}

// -----------------------------------------------------------------------------
// Messaging, inbox, thread, and ack/nack handlers
// -----------------------------------------------------------------------------

async fn handle_mail_send(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: AgentMailSendArgs = parse_args(args)?;

    let explicit_sender = match (
        trim_non_empty(req.sender_mailbox_id),
        trim_non_empty(req.identity.mailbox_id),
    ) {
        (Some(a), Some(b)) if a != b => {
            return Err(McpError::invalid_params(
                format!(
                    "conflicting sender_mailbox_id '{a}' and mailbox_id '{b}'; provide only one"
                ),
                None,
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let sender_identity = MailboxIdentityArgs {
        mailbox_id: explicit_sender,
        runtime: req.identity.runtime,
        session_id: req.identity.session_id,
    };
    let sender_mailbox_id = resolve_mailbox_id(workspace, &sender_identity).await?;

    let (channel_id, channel_slug) = parse_channel_selector(req.channel.as_deref())?;
    let in_reply_to: Option<AgentMessageId> = req
        .in_reply_to
        .as_deref()
        .map(|raw| parse_prefixed_id("in_reply_to", raw))
        .transpose()?;
    let thread_id: Option<AgentThreadId> = req
        .thread_id
        .as_deref()
        .map(|raw| parse_prefixed_id("thread_id", raw))
        .transpose()?;
    let task_id: Option<AgentTaskId> = req
        .task_id
        .as_deref()
        .map(|raw| parse_prefixed_id("task_id", raw))
        .transpose()?;

    let now = Utc::now();
    let expires_at = compute_future_timestamp(now, req.ttl_secs, "ttl_secs")?;
    let ack_deadline_at =
        compute_future_timestamp(now, req.ack_deadline_secs, "ack_deadline_secs")?;

    let mut parts = Vec::new();
    if let Some(text) = req.text
        && !text.is_empty()
    {
        parts.push(AgentMessagePart::Text {
            text,
            media_type: None,
        });
    }
    if let Some(data) = req.data
        && !data.is_null()
    {
        parts.push(AgentMessagePart::Data {
            data,
            media_type: Some("application/json".to_owned()),
        });
    }
    if let Some(code_ref) = req.code_ref {
        let path = code_ref.path.trim().to_owned();
        if path.is_empty() {
            return Err(McpError::invalid_params(
                "code_ref.path must not be empty",
                None,
            ));
        }
        parts.push(AgentMessagePart::CodeRef {
            repo: trim_non_empty(code_ref.repo),
            branch: trim_non_empty(code_ref.branch),
            commit: trim_non_empty(code_ref.commit),
            path,
            start_line: code_ref.start_line,
            end_line: code_ref.end_line,
        });
    }
    parts.extend(req.parts);

    let result = workspace
        .agent_mail()
        .send_message(SendAgentMessageInput {
            sender_mailbox_id,
            to: req.to,
            cc: req.cc,
            channel_id,
            channel_slug,
            thread_id,
            in_reply_to,
            kind: req.kind,
            priority: req.priority,
            subject: req.subject,
            parts,
            task_id,
            correlation_id: req.correlation_id,
            idempotency_key: req.idempotency_key,
            requires_ack: req.requires_ack,
            ack_deadline_at,
            expires_at,
            metadata: req.metadata,
        })
        .await
        .map_err(corvus_err_to_mcp)?;

    json_tool_result(&result)
}

async fn handle_mail_inbox(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: AgentMailInboxArgs = parse_args(args)?;
    let mailbox_id = resolve_mailbox_id(workspace, &req.identity).await?;

    let channel_id: Option<AgentChannelId> = req
        .channel_id
        .as_deref()
        .map(|raw| parse_prefixed_id("channel_id", raw))
        .transpose()?;
    let thread_id: Option<AgentThreadId> = req
        .thread_id
        .as_deref()
        .map(|raw| parse_prefixed_id("thread_id", raw))
        .transpose()?;

    let filter = AgentInboxFilter {
        recipient_mailbox_id: mailbox_id,
        unread_only: req.unread_only,
        requires_ack_only: req.requires_ack_only,
        min_priority: req.min_priority,
        kind: req.kind,
        channel_id,
        thread_id,
        include_expired: req.include_expired,
        limit: req.limit.clamp(1, 100),
        ..AgentInboxFilter::for_mailbox(mailbox_id)
    };

    let items = workspace
        .agent_mail()
        .poll_inbox_with_options(mailbox_id, filter, req.mark_delivered)
        .await
        .map_err(corvus_err_to_mcp)?;

    let mut spotlight = ResponseSpotlighter::new();
    let spotlighted_items: Vec<Value> = items
        .iter()
        .map(|item| spotlight_agent_inbox_item(&mut spotlight, item))
        .collect();
    let count = spotlighted_items.len();

    spotlighted_tool_result(
        json!({
            "mailbox_id": mailbox_id,
            "count": count,
            "items": spotlighted_items,
        }),
        spotlight.metadata(),
    )
}

async fn handle_mail_read_thread(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: AgentMailReadThreadArgs = parse_args(args)?;
    let thread_id: AgentThreadId = parse_prefixed_id("thread_id", &req.thread_id)?;
    let mailbox_id = resolve_optional_mailbox_id(workspace, &req.identity).await?;

    let detail = workspace
        .agent_mail()
        .read_thread(thread_id, mailbox_id, req.limit.clamp(1, 200))
        .await
        .map_err(corvus_err_to_mcp)?;

    let mut spotlight = ResponseSpotlighter::new();
    let messages: Vec<Value> = detail
        .messages
        .iter()
        .map(|msg| spotlight_agent_message(&mut spotlight, msg))
        .collect();
    let deliveries: Vec<Value> = detail
        .deliveries
        .iter()
        .map(|d| spotlight_agent_delivery(&mut spotlight, d))
        .collect();

    spotlighted_tool_result(
        json!({
            "thread_id": detail.thread_id,
            "messages": messages,
            "deliveries": deliveries,
        }),
        spotlight.metadata(),
    )
}

async fn handle_mail_ack(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: AgentMailAckArgs = parse_args(args)?;
    let delivery_id: AgentDeliveryId = parse_prefixed_id("delivery_id", &req.delivery_id)?;
    verify_delivery_matches_identity(workspace, delivery_id, &req.identity).await?;

    let delivery = workspace
        .agent_mail()
        .ack_delivery(delivery_id)
        .await
        .map_err(corvus_err_to_mcp)?;

    json_tool_result(&json!({ "delivery": delivery }))
}

async fn handle_mail_nack(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: AgentMailNackArgs = parse_args(args)?;
    let delivery_id: AgentDeliveryId = parse_prefixed_id("delivery_id", &req.delivery_id)?;
    verify_delivery_matches_identity(workspace, delivery_id, &req.identity).await?;

    let delivery = workspace
        .agent_mail()
        .nack_delivery(delivery_id, req.reason)
        .await
        .map_err(corvus_err_to_mcp)?;

    json_tool_result(&json!({ "delivery": delivery }))
}

async fn verify_delivery_matches_identity(
    workspace: &ScopedWorkspace,
    delivery_id: AgentDeliveryId,
    identity: &MailboxIdentityArgs,
) -> Result<(), McpError> {
    let Some(expected_mailbox_id) = resolve_optional_mailbox_id(workspace, identity).await? else {
        return Ok(());
    };
    let delivery = workspace
        .storage()
        .agent_mail
        .get_delivery(delivery_id)
        .await
        .map_err(|err| corvus_err_to_mcp(CorvusError::from(err)))?
        .ok_or_else(|| {
            corvus_err_to_mcp(CorvusError::NotFound {
                resource: "agent_delivery",
                id: delivery_id.to_string(),
            })
        })?;
    if delivery.recipient_mailbox_id != expected_mailbox_id {
        return Err(McpError::invalid_request(
            format!(
                "policy.agent_delivery_mailbox_mismatch: delivery '{delivery_id}' belongs to a different recipient mailbox than '{expected_mailbox_id}'"
            ),
            Some(json!({
                "code": "policy.agent_delivery_mailbox_mismatch",
                "status": 403,
            })),
        ));
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Channel handlers
// -----------------------------------------------------------------------------

async fn handle_channel_create(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: ChannelCreateArgs = parse_args(args)?;
    let mut member_mailbox_ids = Vec::with_capacity(req.member_mailbox_ids.len());
    for raw in &req.member_mailbox_ids {
        member_mailbox_ids.push(parse_prefixed_id("member_mailbox_ids", raw)?);
    }

    let channel = workspace
        .agent_mail()
        .create_channel(CreateChannelInput {
            slug: req.slug,
            name: req.name,
            description: req.description,
            swarm_id: req.swarm_id,
            member_mailbox_ids,
        })
        .await
        .map_err(corvus_err_to_mcp)?;

    json_tool_result(&json!({ "channel": channel }))
}

async fn handle_channel_join(
    workspace: &ScopedWorkspace,
    args: Value,
) -> Result<CallToolResult, McpError> {
    let req: ChannelJoinArgs = parse_args(args)?;
    let channel_id = resolve_channel_id(
        workspace,
        req.channel.as_deref(),
        req.channel_id.as_deref(),
        req.channel_slug.as_deref(),
    )
    .await?;
    let mailbox_id = resolve_mailbox_id(workspace, &req.identity).await?;

    let channel = workspace
        .agent_mail()
        .join_channel(channel_id, mailbox_id)
        .await
        .map_err(corvus_err_to_mcp)?;

    let mut spotlight = ResponseSpotlighter::new();
    let spotlighted_channel = spotlight_agent_channel(&mut spotlight, &channel);
    spotlighted_tool_result(
        json!({ "channel": spotlighted_channel }),
        spotlight.metadata(),
    )
}

// -----------------------------------------------------------------------------
// Identity, channel, and timestamp helpers
// -----------------------------------------------------------------------------

async fn resolve_mailbox_id(
    workspace: &ScopedWorkspace,
    identity: &MailboxIdentityArgs,
) -> Result<AgentMailboxId, McpError> {
    if let Some(raw) = identity
        .mailbox_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_prefixed_id("mailbox_id", raw);
    }

    let (Some(rt), Some(sid)) = (
        identity.runtime,
        identity
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) else {
        return Err(McpError::invalid_params(
            "must provide either 'mailbox_id' or both 'runtime' and non-empty 'session_id'",
            None,
        ));
    };

    let mailbox = workspace
        .storage()
        .agent_mail
        .get_mailbox_by_session(rt, sid)
        .await
        .map_err(|err| corvus_err_to_mcp(CorvusError::from(err)))?
        .ok_or_else(|| {
            corvus_err_to_mcp(CorvusError::NotFound {
                resource: "agent_mailbox",
                id: format!("{}:{sid}", rt.as_str()),
            })
        })?;

    Ok(mailbox.id)
}

async fn resolve_optional_mailbox_id(
    workspace: &ScopedWorkspace,
    identity: &MailboxIdentityArgs,
) -> Result<Option<AgentMailboxId>, McpError> {
    if identity
        .mailbox_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || (identity.runtime.is_some()
            && identity
                .session_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()))
    {
        return resolve_mailbox_id(workspace, identity).await.map(Some);
    }
    Ok(None)
}

fn parse_channel_selector(
    raw: Option<&str>,
) -> Result<(Option<AgentChannelId>, Option<String>), McpError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    if trimmed.starts_with("ach_") {
        let cid: AgentChannelId = parse_prefixed_id("channel", trimmed)?;
        Ok((Some(cid), None))
    } else {
        Ok((None, Some(trimmed.to_owned())))
    }
}

async fn resolve_channel_id(
    workspace: &ScopedWorkspace,
    channel: Option<&str>,
    channel_id: Option<&str>,
    channel_slug: Option<&str>,
) -> Result<AgentChannelId, McpError> {
    let (from_channel_id, from_channel_slug) = parse_channel_selector(channel)?;
    let explicit_id: Option<AgentChannelId> = channel_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| parse_prefixed_id("channel_id", raw))
        .transpose()?;
    let explicit_slug = channel_slug
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let resolved_id = match (from_channel_id, explicit_id) {
        (Some(a), Some(b)) if a != b => {
            return Err(McpError::invalid_params(
                format!("conflicting channel '{a}' and channel_id '{b}'"),
                None,
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let normalized_from = from_channel_slug
        .as_deref()
        .map(normalize_channel_slug)
        .transpose()
        .map_err(corvus_err_to_mcp)?;
    let normalized_explicit = explicit_slug
        .as_deref()
        .map(normalize_channel_slug)
        .transpose()
        .map_err(corvus_err_to_mcp)?;

    let resolved_slug = match (normalized_from, normalized_explicit) {
        (Some(a), Some(b)) if a != b => {
            return Err(McpError::invalid_params(
                format!("conflicting channel '{a}' and channel_slug '{b}'"),
                None,
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let by_slug = if let Some(slug) = resolved_slug {
        let chan = workspace
            .storage()
            .agent_mail
            .get_channel_by_slug(&slug)
            .await
            .map_err(|err| corvus_err_to_mcp(CorvusError::from(err)))?
            .ok_or_else(|| {
                corvus_err_to_mcp(CorvusError::NotFound {
                    resource: "agent_channel",
                    id: slug,
                })
            })?;
        Some(chan.id)
    } else {
        None
    };

    match (resolved_id, by_slug) {
        (Some(a), Some(b)) if a != b => Err(McpError::invalid_params(
            format!("channel_id '{a}' and channel slug refer to different channels"),
            None,
        )),
        (Some(a), _) => Ok(a),
        (None, Some(b)) => Ok(b),
        (None, None) => Err(McpError::invalid_params(
            "must provide 'channel' (#slug or ach_...), 'channel_id', or 'channel_slug'",
            None,
        )),
    }
}

fn compute_future_timestamp(
    now: DateTime<Utc>,
    secs: Option<u64>,
    field: &str,
) -> Result<Option<DateTime<Utc>>, McpError> {
    let Some(raw) = secs else {
        return Ok(None);
    };
    if raw == 0 {
        return Err(McpError::invalid_params(
            format!("{field} must be greater than zero"),
            None,
        ));
    }
    let secs_i64 = i64::try_from(raw)
        .map_err(|_| McpError::invalid_params(format!("{field} exceeds maximum duration"), None))?;
    let delta = Duration::try_seconds(secs_i64).ok_or_else(|| {
        McpError::invalid_params(format!("{field} exceeds maximum duration"), None)
    })?;
    let ts = now
        .checked_add_signed(delta)
        .ok_or_else(|| McpError::invalid_params(format!("{field} overflowed timestamp"), None))?;
    Ok(Some(ts))
}

fn trim_non_empty(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}
