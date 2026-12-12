//! Native Corvus Agent Mail REST API endpoints under `/v1/agent-mail/*`.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use core_model::{
    AgentChannelId, AgentDeliveryId, AgentMailboxId, AgentMessageId, AgentMessageKind,
    AgentMessagePriority, AgentRuntimeKind, AgentTaskId, AgentThreadId,
};
use engine::{
    CreateChannelInput, DEFAULT_RESUME_RECENT_LIMIT, EnableMailboxInput, SendAgentMessageInput,
};
use serde::Deserialize;
use storage_core::{AgentInboxFilter, AgentMailboxFilter, DEFAULT_PAGE_LIMIT};
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::dto::{
    AddChannelMemberRequest, AgentChannelDto, AgentDeliveryDto, AgentInboxItemDto, AgentMailboxDto,
    AgentResumeDigestDto, AgentThreadDetailDto, CreateAgentChannelRequest, EnableMailboxRequest,
    HeartbeatMailboxRequest, HeartbeatResultDto, NackDeliveryRequest, SendAgentMessageRequest,
    SendAgentMessageResponseDto, parse_agent_mailbox_status, parse_agent_message_kind,
    parse_agent_message_priority, parse_agent_runtime,
};
use crate::problem::{ApiError, parse_id, parse_optional_id};
use crate::state::AppState;

/// Query parameters for `GET /v1/agent-mail/mailboxes`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListAgentMailboxesQuery {
    pub swarm_id: Option<String>,
    pub status: Option<String>,
    pub runtime: Option<String>,
    pub role: Option<String>,
    pub capability: Option<String>,
    pub include_archived: Option<bool>,
    pub limit: Option<u32>,
}

/// Query parameters for `GET /v1/agent-mail/channels`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListAgentChannelsQuery {
    pub swarm_id: Option<String>,
}

/// Query parameters for `GET /v1/agent-mail/mailboxes/{id}/status`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct AgentMailboxStatusQuery {
    /// Maximum number of recent unread inbox items to include (default 10, clamped to `1..=50`).
    pub recent_limit: Option<u32>,
}

/// Query parameters for `GET /v1/agent-mail/mailboxes/{id}/inbox`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct PollAgentInboxQuery {
    pub unread_only: Option<bool>,
    pub requires_ack_only: Option<bool>,
    pub min_priority: Option<String>,
    pub limit: Option<u32>,
    pub mark_delivered: Option<bool>,
}

/// Query parameters for `GET /v1/agent-mail/threads/{id}`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ReadAgentThreadQuery {
    pub mailbox_id: Option<String>,
    pub limit: Option<u32>,
}

/// Enables a new agent mailbox or reactivates an existing non-archived session mailbox (`POST /v1/agent-mail/mailboxes`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/mailboxes",
    tag = "Agent Mail",
    request_body = EnableMailboxRequest,
    responses(
        (status = 201, description = "New agent mailbox enabled", body = AgentMailboxDto),
        (status = 200, description = "Existing session mailbox reactivated", body = AgentMailboxDto),
        (status = 400, description = "Invalid mailbox parameters", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:manage capability or mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 409, description = "Handle conflict", body = crate::problem::ProblemDetails),
        (status = 410, description = "Session mailbox is permanently archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn enable_mailbox(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<EnableMailboxRequest>,
) -> Result<(StatusCode, Json<AgentMailboxDto>), ApiError> {
    let runtime = req
        .runtime
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(parse_agent_runtime)
        .transpose()?
        .unwrap_or(AgentRuntimeKind::Custom);
    let parent_mailbox_id: Option<AgentMailboxId> =
        parse_optional_id(req.parent_mailbox_id.as_deref())?;

    let input = EnableMailboxInput {
        handle: req.handle,
        display_name: req.display_name,
        runtime,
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
    };

    let mailbox = auth.workspace.agent_mail().enable_mailbox(input).await?;
    state.flush_outbox_events().await;
    let status = if mailbox.lease_generation == 1 {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(AgentMailboxDto::from(mailbox))))
}

/// Discovers registered agent mailboxes matching optional filters (`GET /v1/agent-mail/mailboxes`).
#[utoipa::path(
    get,
    path = "/v1/agent-mail/mailboxes",
    tag = "Agent Mail",
    params(ListAgentMailboxesQuery),
    responses(
        (status = 200, description = "Matching agent mailboxes", body = [AgentMailboxDto]),
        (status = 400, description = "Invalid filter value", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:discover or agent_mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_mailboxes(
    auth: AuthContext,
    Query(query): Query<ListAgentMailboxesQuery>,
) -> Result<Json<Vec<AgentMailboxDto>>, ApiError> {
    let status = query
        .status
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(parse_agent_mailbox_status)
        .transpose()?;
    let runtime = query
        .runtime
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(parse_agent_runtime)
        .transpose()?;

    let filter = AgentMailboxFilter {
        swarm_id: query.swarm_id.filter(|s| !s.trim().is_empty()),
        status,
        runtime,
        role: query.role.filter(|s| !s.trim().is_empty()),
        capability: query.capability.filter(|s| !s.trim().is_empty()),
        include_archived: query.include_archived.unwrap_or(false),
        limit: query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, 500),
        ..AgentMailboxFilter::default()
    };

    let mailboxes = auth.workspace.agent_mail().list_peers(filter).await?;
    Ok(Json(
        mailboxes.into_iter().map(AgentMailboxDto::from).collect(),
    ))
}

/// Retrieves a single agent mailbox by ID (`GET /v1/agent-mail/mailboxes/{id}`).
#[utoipa::path(
    get,
    path = "/v1/agent-mail/mailboxes/{id}",
    tag = "Agent Mail",
    params(("id" = String, Path, description = "Agent mailbox ID (amx_...)")),
    responses(
        (status = 200, description = "Agent mailbox details", body = AgentMailboxDto),
        (status = 403, description = "Missing agent_mail:discover or agent_mail:read capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Mailbox not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_mailbox(
    auth: AuthContext,
    Path(id): Path<String>,
) -> Result<Json<AgentMailboxDto>, ApiError> {
    let mailbox_id: AgentMailboxId = parse_id(&id)?;
    let mailbox = auth.workspace.agent_mail().get_mailbox(mailbox_id).await?;
    Ok(Json(AgentMailboxDto::from(mailbox)))
}

/// Returns a read-only liveness and unread inbox digest snapshot for an owned agent mailbox
/// without mutating delivery states or heartbeat timestamps (`GET /v1/agent-mail/mailboxes/{id}/status`).
#[utoipa::path(
    get,
    path = "/v1/agent-mail/mailboxes/{id}/status",
    tag = "Agent Mail",
    params(
        ("id" = String, Path, description = "Agent mailbox ID (amx_...)"),
        AgentMailboxStatusQuery
    ),
    responses(
        (status = 200, description = "Owned mailbox liveness and unread inbox summary digest", body = AgentResumeDigestDto),
        (status = 403, description = "Missing agent_mail:read capability or mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Mailbox not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_agent_mailbox_status(
    auth: AuthContext,
    Path(id): Path<String>,
    Query(query): Query<AgentMailboxStatusQuery>,
) -> Result<Json<AgentResumeDigestDto>, ApiError> {
    let mailbox_id: AgentMailboxId = parse_id(&id)?;
    let recent_limit = query
        .recent_limit
        .unwrap_or(DEFAULT_RESUME_RECENT_LIMIT)
        .clamp(1, 50);
    let digest = auth
        .workspace
        .agent_mail()
        .mailbox_status(mailbox_id, recent_limit)
        .await?;
    Ok(Json(AgentResumeDigestDto::from(digest)))
}

/// Resumes a dormant or active mailbox and returns its unread digest (`POST /v1/agent-mail/mailboxes/{id}/resume`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/mailboxes/{id}/resume",
    tag = "Agent Mail",
    params(("id" = String, Path, description = "Agent mailbox ID (amx_...)")),
    responses(
        (status = 200, description = "Mailbox resumed with unread digest", body = AgentResumeDigestDto),
        (status = 403, description = "Missing agent_mail:manage capability or mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Mailbox not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Mailbox is permanently archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn resume_mailbox(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AgentResumeDigestDto>, ApiError> {
    let mailbox_id: AgentMailboxId = parse_id(&id)?;
    let digest = auth
        .workspace
        .agent_mail()
        .resume_mailbox(mailbox_id)
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(AgentResumeDigestDto::from(digest)))
}

/// Transitions an active mailbox to `dormant` (`POST /v1/agent-mail/mailboxes/{id}/deactivate`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/mailboxes/{id}/deactivate",
    tag = "Agent Mail",
    params(("id" = String, Path, description = "Agent mailbox ID (amx_...)")),
    responses(
        (status = 200, description = "Mailbox deactivated to dormant", body = AgentMailboxDto),
        (status = 403, description = "Missing agent_mail:manage capability or mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Mailbox not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Mailbox is permanently archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn deactivate_mailbox(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AgentMailboxDto>, ApiError> {
    let mailbox_id: AgentMailboxId = parse_id(&id)?;
    let mailbox = auth
        .workspace
        .agent_mail()
        .deactivate_mailbox(mailbox_id)
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(AgentMailboxDto::from(mailbox)))
}

/// Permanently archives an agent mailbox (`POST /v1/agent-mail/mailboxes/{id}/archive`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/mailboxes/{id}/archive",
    tag = "Agent Mail",
    params(("id" = String, Path, description = "Agent mailbox ID (amx_...)")),
    responses(
        (status = 200, description = "Mailbox permanently archived", body = AgentMailboxDto),
        (status = 403, description = "Missing agent_mail:manage capability or mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Mailbox not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn archive_mailbox(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AgentMailboxDto>, ApiError> {
    let mailbox_id: AgentMailboxId = parse_id(&id)?;
    let mailbox = auth
        .workspace
        .agent_mail()
        .archive_mailbox(mailbox_id)
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(AgentMailboxDto::from(mailbox)))
}

/// Refreshes a mailbox heartbeat, reactivates dormant mailboxes, and returns inbox counts (`POST /v1/agent-mail/mailboxes/{id}/heartbeat`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/mailboxes/{id}/heartbeat",
    tag = "Agent Mail",
    params(("id" = String, Path, description = "Agent mailbox ID (amx_...)")),
    request_body = HeartbeatMailboxRequest,
    responses(
        (status = 200, description = "Heartbeat recorded with inbox summary counters", body = HeartbeatResultDto),
        (status = 403, description = "Missing agent_mail:manage capability or mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Mailbox not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Mailbox is permanently archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn heartbeat_mailbox(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
    req: Option<Json<HeartbeatMailboxRequest>>,
) -> Result<Json<HeartbeatResultDto>, ApiError> {
    let mailbox_id: AgentMailboxId = parse_id(&id)?;
    let git_branch = req.and_then(|Json(body)| body.git_branch);
    let result = auth
        .workspace
        .agent_mail()
        .heartbeat_mailbox(mailbox_id, git_branch)
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(HeartbeatResultDto::from(result)))
}

/// Creates a named agent fan-out channel (`POST /v1/agent-mail/channels`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/channels",
    tag = "Agent Mail",
    request_body = CreateAgentChannelRequest,
    responses(
        (status = 201, description = "Agent channel created", body = AgentChannelDto),
        (status = 400, description = "Invalid channel slug or member ID", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:manage capability", body = crate::problem::ProblemDetails),
        (status = 409, description = "Channel slug already exists", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_channel(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<CreateAgentChannelRequest>,
) -> Result<(StatusCode, Json<AgentChannelDto>), ApiError> {
    let member_mailbox_ids: Vec<AgentMailboxId> = req
        .member_mailbox_ids
        .iter()
        .map(|raw| parse_id::<AgentMailboxId>(raw))
        .collect::<Result<_, _>>()?;

    let input = CreateChannelInput {
        slug: req.slug,
        name: req.name,
        description: req.description,
        swarm_id: req.swarm_id,
        member_mailbox_ids,
    };
    let channel = auth.workspace.agent_mail().create_channel(input).await?;
    state.flush_outbox_events().await;
    Ok((StatusCode::CREATED, Json(AgentChannelDto::from(channel))))
}

/// Lists agent channels optionally filtered by `swarm_id` (`GET /v1/agent-mail/channels`).
#[utoipa::path(
    get,
    path = "/v1/agent-mail/channels",
    tag = "Agent Mail",
    params(ListAgentChannelsQuery),
    responses(
        (status = 200, description = "Registered agent channels", body = [AgentChannelDto]),
        (status = 403, description = "Missing agent_mail:discover or agent_mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_channels(
    auth: AuthContext,
    Query(query): Query<ListAgentChannelsQuery>,
) -> Result<Json<Vec<AgentChannelDto>>, ApiError> {
    let swarm_id = query.swarm_id.as_deref().filter(|s| !s.trim().is_empty());
    let channels = auth.workspace.agent_mail().list_channels(swarm_id).await?;
    Ok(Json(
        channels.into_iter().map(AgentChannelDto::from).collect(),
    ))
}

/// Adds an owned agent mailbox to a channel (`POST /v1/agent-mail/channels/{id}/members`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/channels/{id}/members",
    tag = "Agent Mail",
    params(("id" = String, Path, description = "Agent channel ID (ach_...)")),
    request_body = AddChannelMemberRequest,
    responses(
        (status = 200, description = "Updated channel membership", body = AgentChannelDto),
        (status = 403, description = "Missing agent_mail:manage capability or mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Channel or mailbox not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Channel or mailbox is archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn add_channel_member(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<AddChannelMemberRequest>,
) -> Result<Json<AgentChannelDto>, ApiError> {
    let channel_id: AgentChannelId = parse_id(&id)?;
    let mailbox_id: AgentMailboxId = parse_id(&req.mailbox_id)?;
    let channel = auth
        .workspace
        .agent_mail()
        .join_channel(channel_id, mailbox_id)
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(AgentChannelDto::from(channel)))
}

/// Removes an owned agent mailbox from a channel (`DELETE /v1/agent-mail/channels/{id}/members/{mailbox_id}`).
#[utoipa::path(
    delete,
    path = "/v1/agent-mail/channels/{id}/members/{mailbox_id}",
    tag = "Agent Mail",
    params(
        ("id" = String, Path, description = "Agent channel ID (ach_...)"),
        ("mailbox_id" = String, Path, description = "Agent mailbox ID (amx_...)")
    ),
    responses(
        (status = 200, description = "Updated channel membership", body = AgentChannelDto),
        (status = 403, description = "Missing agent_mail:manage capability or mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Channel or mailbox not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn remove_channel_member(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((id, mailbox_id)): Path<(String, String)>,
) -> Result<Json<AgentChannelDto>, ApiError> {
    let channel_id: AgentChannelId = parse_id(&id)?;
    let mailbox_id: AgentMailboxId = parse_id(&mailbox_id)?;
    let channel = auth
        .workspace
        .agent_mail()
        .leave_channel(channel_id, mailbox_id)
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(AgentChannelDto::from(channel)))
}

/// Sends an agent message with recipient resolution and idempotent replay (`POST /v1/agent-mail/messages`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/messages",
    tag = "Agent Mail",
    request_body = SendAgentMessageRequest,
    responses(
        (status = 201, description = "Agent message queued for recipients", body = SendAgentMessageResponseDto),
        (status = 200, description = "Idempotent replay of previously sent agent message", body = SendAgentMessageResponseDto),
        (status = 400, description = "Invalid message payload, Idempotency-Key header, or recipient selector", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:send capability or sender mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Sender, recipient, channel, or parent message not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Sender, direct recipient, or channel is archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn send_message(
    auth: AuthContext,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SendAgentMessageRequest>,
) -> Result<(StatusCode, Json<SendAgentMessageResponseDto>), ApiError> {
    let header_idempotency_key = extract_idempotency_key(&headers)?;
    let idempotency_key = req
        .idempotency_key
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or(header_idempotency_key);
    let sender_mailbox_id: AgentMailboxId = parse_id(&req.sender_mailbox_id)?;
    let channel_id: Option<AgentChannelId> = parse_optional_id(req.channel_id.as_deref())?;
    let thread_id: Option<AgentThreadId> = parse_optional_id(req.thread_id.as_deref())?;
    let in_reply_to: Option<AgentMessageId> = parse_optional_id(req.in_reply_to.as_deref())?;
    let task_id: Option<AgentTaskId> = parse_optional_id(req.task_id.as_deref())?;
    let kind = req
        .kind
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(parse_agent_message_kind)
        .transpose()?
        .unwrap_or(AgentMessageKind::Chat);
    let priority = req
        .priority
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(parse_agent_message_priority)
        .transpose()?
        .unwrap_or(AgentMessagePriority::Normal);

    let input = SendAgentMessageInput {
        sender_mailbox_id,
        to: req.to,
        cc: req.cc,
        channel_id,
        channel_slug: req.channel_slug,
        thread_id,
        in_reply_to,
        kind,
        priority,
        subject: req.subject,
        parts: req.parts.into_iter().map(Into::into).collect(),
        task_id,
        correlation_id: req.correlation_id,
        idempotency_key,
        requires_ack: req.requires_ack,
        ack_deadline_at: req.ack_deadline_at,
        expires_at: req.expires_at,
        metadata: req.metadata,
    };

    let result = auth.workspace.agent_mail().send_message(input).await?;
    state.flush_outbox_events().await;
    let status = if result.idempotent_replay {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(SendAgentMessageResponseDto::from(result))))
}

const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

fn extract_idempotency_key(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let Some(raw_val) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let text = raw_val.to_str().map_err(|_| {
        ApiError::bad_request(
            "request.invalid_idempotency_key",
            "Idempotency-Key header must be valid ASCII/UTF-8",
        )
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(ApiError::bad_request(
            "request.invalid_idempotency_key",
            format!("Idempotency-Key must be between 1 and {MAX_IDEMPOTENCY_KEY_LEN} characters"),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ApiError::bad_request(
            "request.invalid_idempotency_key",
            "Idempotency-Key may contain only ASCII letters, digits, '-', '_', '.', and ':'",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Polls an owned agent mailbox inbox (`GET /v1/agent-mail/mailboxes/{id}/inbox`).
#[utoipa::path(
    get,
    path = "/v1/agent-mail/mailboxes/{id}/inbox",
    tag = "Agent Mail",
    params(
        ("id" = String, Path, description = "Agent mailbox ID (amx_...)"),
        PollAgentInboxQuery
    ),
    responses(
        (status = 200, description = "Inbox deliveries paired with messages", body = [AgentInboxItemDto]),
        (status = 400, description = "Invalid priority filter", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:read capability or mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Mailbox not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn poll_inbox(
    auth: AuthContext,
    Path(id): Path<String>,
    Query(query): Query<PollAgentInboxQuery>,
) -> Result<Json<Vec<AgentInboxItemDto>>, ApiError> {
    let mailbox_id: AgentMailboxId = parse_id(&id)?;
    let min_priority = query
        .min_priority
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(parse_agent_message_priority)
        .transpose()?;
    let mark_delivered = query.mark_delivered.unwrap_or(true);

    let mut filter = AgentInboxFilter::for_mailbox(mailbox_id);
    filter.unread_only = query.unread_only.unwrap_or(false);
    filter.requires_ack_only = query.requires_ack_only.unwrap_or(false);
    filter.min_priority = min_priority;
    filter.limit = query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, 500);

    let items = auth
        .workspace
        .agent_mail()
        .poll_inbox_with_options(mailbox_id, filter, mark_delivered)
        .await?;
    Ok(Json(
        items.into_iter().map(AgentInboxItemDto::from).collect(),
    ))
}

/// Reads an agent mail thread after verifying caller participation (`GET /v1/agent-mail/threads/{id}`).
#[utoipa::path(
    get,
    path = "/v1/agent-mail/threads/{id}",
    tag = "Agent Mail",
    params(
        ("id" = String, Path, description = "Agent thread ID (ath_...)"),
        ReadAgentThreadQuery
    ),
    responses(
        (status = 200, description = "Ordered messages and delivery receipts in thread", body = AgentThreadDetailDto),
        (status = 403, description = "Missing agent_mail:read capability or caller is not a thread participant", body = crate::problem::ProblemDetails),
        (status = 404, description = "Thread not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn read_thread(
    auth: AuthContext,
    Path(id): Path<String>,
    Query(query): Query<ReadAgentThreadQuery>,
) -> Result<Json<AgentThreadDetailDto>, ApiError> {
    let thread_id: AgentThreadId = parse_id(&id)?;
    let mailbox_id: Option<AgentMailboxId> = parse_optional_id(query.mailbox_id.as_deref())?;
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, 500);

    let detail = auth
        .workspace
        .agent_mail()
        .read_thread(thread_id, mailbox_id, limit)
        .await?;
    Ok(Json(AgentThreadDetailDto::from(detail)))
}

/// Marks an owned delivery receipt as read (`POST /v1/agent-mail/deliveries/{id}/read`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/deliveries/{id}/read",
    tag = "Agent Mail",
    params(("id" = String, Path, description = "Agent delivery ID (adl_...)")),
    responses(
        (status = 200, description = "Delivery marked read", body = AgentDeliveryDto),
        (status = 403, description = "Missing agent_mail:read capability or delivery not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Delivery not found", body = crate::problem::ProblemDetails),
        (status = 409, description = "Delivery has expired", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn mark_delivery_read(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AgentDeliveryDto>, ApiError> {
    let delivery_id: AgentDeliveryId = parse_id(&id)?;
    let delivery = auth.workspace.agent_mail().mark_read(delivery_id).await?;
    state.flush_outbox_events().await;
    Ok(Json(AgentDeliveryDto::from(delivery)))
}

/// Acknowledges an owned delivery receipt (`POST /v1/agent-mail/deliveries/{id}/ack`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/deliveries/{id}/ack",
    tag = "Agent Mail",
    params(("id" = String, Path, description = "Agent delivery ID (adl_...)")),
    responses(
        (status = 200, description = "Delivery acknowledged", body = AgentDeliveryDto),
        (status = 403, description = "Missing agent_mail:read capability or delivery not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Delivery not found", body = crate::problem::ProblemDetails),
        (status = 409, description = "Delivery already nacked or expired", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn ack_delivery(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AgentDeliveryDto>, ApiError> {
    let delivery_id: AgentDeliveryId = parse_id(&id)?;
    let delivery = auth
        .workspace
        .agent_mail()
        .ack_delivery(delivery_id)
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(AgentDeliveryDto::from(delivery)))
}

/// Negatively acknowledges an owned delivery receipt (`POST /v1/agent-mail/deliveries/{id}/nack`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/deliveries/{id}/nack",
    tag = "Agent Mail",
    params(("id" = String, Path, description = "Agent delivery ID (adl_...)")),
    request_body = NackDeliveryRequest,
    responses(
        (status = 200, description = "Delivery negatively acknowledged", body = AgentDeliveryDto),
        (status = 403, description = "Missing agent_mail:read capability or delivery not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Delivery not found", body = crate::problem::ProblemDetails),
        (status = 409, description = "Delivery already acknowledged or expired", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn nack_delivery(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
    req: Option<Json<NackDeliveryRequest>>,
) -> Result<Json<AgentDeliveryDto>, ApiError> {
    let delivery_id: AgentDeliveryId = parse_id(&id)?;
    let reason = req.and_then(|Json(body)| body.reason);
    let delivery = auth
        .workspace
        .agent_mail()
        .nack_delivery(delivery_id, reason)
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(AgentDeliveryDto::from(delivery)))
}
