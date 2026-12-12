//! Google Agent2Agent (A2A) v1.0 HTTP+JSON interoperability gateway routes.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, Query, State};
use core_model::{
    AgentDelivery, AgentMailbox, AgentMailboxId, AgentMailboxStatus, AgentMessage,
    AgentMessageKind, AgentMessagePriority, AgentRuntimeKind, AgentTaskId, AgentThreadId,
    CorvusError, PermissionSet, PolicyLayerKind,
};
use engine::agent_mail::normalize_handle;
use engine::{EnableMailboxInput, SendAgentMessageInput};
use serde::Deserialize;
use serde_json::{Map, Value};
use storage_core::{AgentInboxFilter, AgentMailboxFilter};
use utoipa::IntoParams;

use super::a2a_projection::{
    A2A_HUB_VERSION, A2A_PROTOCOL_BINDING, A2A_PROTOCOL_VERSION, MAX_TOTAL_INLINE_A2A_BYTES,
    default_modes, default_security_schemes, is_task_canceled, parse_a2a_task_id,
    parse_a2a_task_status_filter, project_a2a_task, project_a2a_task_with_budget,
    project_mailbox_agent_card, translate_a2a_parts_to_native,
};
use crate::auth::AuthContext;
use crate::dto::{
    A2A_MAILBOX_EXTENSION_URI, A2aAgentCapabilitiesDto, A2aAgentCardDto, A2aAgentExtensionDto,
    A2aAgentInterfaceDto, A2aAgentSkillDto, A2aListTasksResponse, A2aSendMessageRequest,
    A2aTaskDto,
};
use crate::problem::{ApiError, parse_id};
use crate::state::AppState;

pub(super) const A2A_TASK_MESSAGE_LIMIT: u32 = 200;
const A2A_LIST_TASKS_DEFAULT_PAGE_SIZE: u32 = 50;
const A2A_LIST_TASKS_MAX_PAGE_SIZE: u32 = 200;
const A2A_LIST_TASKS_SCAN_LIMIT: u32 = 1_000;
const CANCEL_PERMS: PermissionSet =
    PermissionSet::AGENT_MAIL_SEND.union(PermissionSet::AGENT_MAIL_MANAGE);

/// Query parameters for A2A v1.0 `ListTasks` (`GET /a2a/agents/{handle}/tasks`).
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListA2aTasksQuery {
    /// Optional context/thread ID filter (`ath_...` or custom `contextId`).
    #[serde(default, alias = "contextId")]
    pub context_id: Option<String>,
    /// Optional A2A task status filter (e.g. `TASK_STATE_SUBMITTED`, `TASK_STATE_COMPLETED`).
    #[serde(default)]
    pub status: Option<String>,
    /// Maximum number of tasks to return (default 50, clamped to `1..=200`).
    #[serde(default, alias = "pageSize")]
    pub page_size: Option<u32>,
}

/// Unauthenticated A2A v1.0 discovery card for the Corvus Agent Mail Hub (`GET /.well-known/agent-card.json`).
#[utoipa::path(
    get,
    path = "/.well-known/agent-card.json",
    tag = "A2A",
    responses(
        (status = 200, description = "Corvus Agent Mail Hub A2A v1.0 discovery card", body = A2aAgentCardDto)
    )
)]
pub async fn hub_agent_card() -> Json<A2aAgentCardDto> {
    Json(A2aAgentCardDto {
        name: "Corvus Agent Mail Hub".to_owned(),
        description: "Self-hosted Corvus Agent Mail Hub exposing durable agent mailboxes over Google A2A v1.0 HTTP+JSON.".to_owned(),
        version: A2A_HUB_VERSION.to_owned(),
        supported_interfaces: vec![A2aAgentInterfaceDto {
            url: "/a2a".to_owned(),
            protocol_binding: A2A_PROTOCOL_BINDING.to_owned(),
            protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
        }],
        capabilities: A2aAgentCapabilitiesDto {
            streaming: true,
            push_notifications: true,
            state_transition_history: true,
            extensions: vec![A2aAgentExtensionDto {
                uri: A2A_MAILBOX_EXTENSION_URI.to_owned(),
                description: Some(
                    "Corvus Agent Mail durable mailbox addressing, session resumption, and ack semantics"
                        .to_owned(),
                ),
                required: false,
                params: None,
            }],
        },
        default_input_modes: default_modes(),
        default_output_modes: default_modes(),
        security_schemes: default_security_schemes(),
        skills: vec![A2aAgentSkillDto {
            id: "corvus-agent-mail-hub".to_owned(),
            name: "Corvus Agent Mail Routing".to_owned(),
            description: "Discover per-agent A2A cards at /a2a/agents/{handle}/.well-known/agent-card.json and exchange durable async tasks.".to_owned(),
            tags: vec!["agent-mail".to_owned(), "a2a".to_owned(), "corvus".to_owned()],
            input_modes: default_modes(),
            output_modes: default_modes(),
        }],
    })
}

/// Authenticated per-mailbox A2A v1.0 Agent Card (`GET /a2a/agents/{handle}/.well-known/agent-card.json`).
#[utoipa::path(
    get,
    path = "/a2a/agents/{handle}/.well-known/agent-card.json",
    tag = "A2A",
    params(("handle" = String, Path, description = "Target agent mailbox handle")),
    responses(
        (status = 200, description = "Per-agent A2A v1.0 Agent Card", body = A2aAgentCardDto),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:discover or agent_mail:read capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Agent mailbox handle not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn agent_card(
    auth: AuthContext,
    Path(handle): Path<String>,
) -> Result<Json<A2aAgentCardDto>, ApiError> {
    let mailbox = auth
        .workspace
        .agent_mail()
        .get_mailbox_by_handle(&handle)
        .await?;
    Ok(Json(project_mailbox_agent_card(&mailbox)))
}

/// Submits an A2A v1.0 HTTP+JSON message to a target agent mailbox (`POST /a2a/agents/{handle}/message:send`).
#[utoipa::path(
    post,
    path = "/a2a/agents/{handle}/message:send",
    tag = "A2A",
    params(("handle" = String, Path, description = "Target agent mailbox handle")),
    request_body = A2aSendMessageRequest,
    responses(
        (status = 200, description = "A2A task created or updated", body = A2aTaskDto),
        (status = 400, description = "Invalid A2A message, part, or missing sender mailbox", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:send capability or sender mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Target agent mailbox not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Target agent mailbox is permanently archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn send_a2a_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(handle): Path<String>,
    Json(req): Json<A2aSendMessageRequest>,
) -> Result<Json<A2aTaskDto>, ApiError> {
    let (_target, _task_id, task, _threads) =
        ingest_a2a_message(&auth, &state, &handle, req).await?;
    Ok(Json(task))
}

pub(super) async fn ingest_a2a_message(
    auth: &AuthContext,
    state: &AppState,
    handle: &str,
    req: A2aSendMessageRequest,
) -> Result<(AgentMailbox, AgentTaskId, A2aTaskDto, HashSet<String>), ApiError> {
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_SEND)?;

    if req.message.parts.is_empty() {
        return Err(ApiError::bad_request(
            "a2a.empty_parts",
            "A2A message must contain at least one content part",
        ));
    }
    if req.message.parts.len() > engine::agent_mail::MAX_MESSAGE_PARTS {
        return Err(ApiError::bad_request(
            "agent_message.too_many_parts",
            format!(
                "A2A message has {} parts, exceeding maximum of {}",
                req.message.parts.len(),
                engine::agent_mail::MAX_MESSAGE_PARTS
            ),
        ));
    }

    let explicit_task_id = match req.message.task_id.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(parse_a2a_task_id(raw)?),
        _ => None,
    };
    let task_id = explicit_task_id.unwrap_or_else(AgentTaskId::new_v7);

    // P0-1 / P0-3: Resolve & authorize target mailbox, existing task & thread participation,
    // part count, and sender mailbox ownership BEFORE persisting any A2A `raw` part bytes to
    // blob CAS or auto-creating remote mailboxes.
    let target = load_mailbox_by_handle(state, handle).await?;
    if target.status == AgentMailboxStatus::Archived {
        return Err(ApiError::from(CorvusError::Gone {
            code: "agent_mailbox.archived".to_owned(),
            detail: format!(
                "agent mailbox '{}' ({}) is permanently archived",
                target.handle, target.id
            ),
        }));
    }

    if let Some(existing_task_id) = explicit_task_id {
        let probe = state
            .engine
            .storage()
            .agent_mail
            .list_latest_task_messages(existing_task_id, 1)
            .await?;
        if !probe.is_empty() {
            let _ = auth
                .workspace
                .agent_mail()
                .authorize_task_messages(
                    existing_task_id,
                    target.id,
                    A2A_TASK_MESSAGE_LIMIT,
                    "agent_mail.message.send",
                )
                .await?;
        }
    }

    let thread_id = req
        .message
        .context_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<AgentThreadId>().ok());
    if let Some(tid) = thread_id {
        verify_a2a_thread_participant(auth, state, tid).await?;
    }

    let sender_mailbox_id = resolve_a2a_sender_mailbox(auth, state, &req).await?;
    let parts = translate_a2a_parts_to_native(auth, &req.message.parts).await?;

    let mut metadata_map = Map::new();
    if let Some(Value::Object(obj)) = req.metadata.clone() {
        metadata_map.extend(obj);
    }
    if let Some(Value::Object(obj)) = req.message.metadata.clone() {
        metadata_map.extend(obj);
    }
    metadata_map.insert(
        "a2a_role".to_owned(),
        Value::String(req.message.role.clone()),
    );
    if let Some(mid) = req
        .message
        .message_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        metadata_map.insert("a2a_message_id".to_owned(), Value::String(mid.to_owned()));
    }
    if let Some(cid) = req
        .message
        .context_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        metadata_map.insert("a2a_context_id".to_owned(), Value::String(cid.to_owned()));
    }

    let send_input = SendAgentMessageInput {
        sender_mailbox_id,
        to: vec![target.handle.clone()],
        cc: Vec::new(),
        channel_id: None,
        channel_slug: None,
        thread_id,
        in_reply_to: None,
        kind: AgentMessageKind::A2aTask,
        priority: AgentMessagePriority::Normal,
        subject: None,
        parts,
        task_id: Some(task_id),
        correlation_id: req.message.message_id.clone(),
        idempotency_key: None,
        requires_ack: true,
        ack_deadline_at: None,
        expires_at: None,
        metadata: Value::Object(metadata_map),
    };

    let sent = auth.workspace.agent_mail().send_message(send_input).await?;
    state.flush_outbox_events().await;

    let messages = state
        .engine
        .storage()
        .agent_mail
        .list_latest_task_messages(task_id, A2A_TASK_MESSAGE_LIMIT)
        .await?;
    let all_messages = if messages.is_empty() {
        vec![sent.message]
    } else {
        messages
    };
    let all_threads: HashSet<String> = all_messages
        .iter()
        .map(|m| m.thread_id.to_string())
        .collect();
    let deliveries = load_deliveries_for_messages(state, &all_messages).await?;

    // P0-3: Send-only callers without AGENT_MAIL_READ must not receive task history/artifacts.
    let include_details = auth.has_workspace_capability(PermissionSet::AGENT_MAIL_READ);
    let task = project_a2a_task(
        state,
        &target,
        task_id,
        &all_messages,
        &deliveries,
        include_details,
    )
    .await;
    Ok((target, task_id, task, all_threads))
}

/// Lists distinct A2A v1.0 tasks addressed to or involving `{handle}` (`GET /a2a/agents/{handle}/tasks`).
#[utoipa::path(
    get,
    path = "/a2a/agents/{handle}/tasks",
    tag = "A2A",
    params(
        ("handle" = String, Path, description = "Target agent mailbox handle"),
        ListA2aTasksQuery
    ),
    responses(
        (status = 200, description = "Matching A2A v1.0 tasks", body = A2aListTasksResponse),
        (status = 400, description = "Invalid task filter", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:read capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Agent mailbox not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_a2a_tasks(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(handle): Path<String>,
    Query(query): Query<ListA2aTasksQuery>,
) -> Result<Json<A2aListTasksResponse>, ApiError> {
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_READ)?;
    let target = auth
        .workspace
        .agent_mail()
        .get_mailbox_by_handle(&handle)
        .await?;

    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_a2a_task_status_filter)
        .transpose()?;
    let context_filter = query
        .context_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let page_size = usize::try_from(
        query
            .page_size
            .unwrap_or(A2A_LIST_TASKS_DEFAULT_PAGE_SIZE)
            .clamp(1, A2A_LIST_TASKS_MAX_PAGE_SIZE),
    )
    .unwrap_or(A2A_LIST_TASKS_DEFAULT_PAGE_SIZE as usize);

    let is_admin = auth.has_workspace_capability(PermissionSet::AGENT_MAIL_ADMIN);

    let owned_mailboxes = state
        .engine
        .storage()
        .agent_mail
        .list_mailboxes(&AgentMailboxFilter {
            owner_principal_id: Some(auth.principal.id),
            include_archived: true,
            limit: 500,
            ..AgentMailboxFilter::default()
        })
        .await?;
    let owned_ids: HashSet<AgentMailboxId> = owned_mailboxes.iter().map(|m| m.id).collect();
    if !is_admin && owned_ids.is_empty() {
        return Ok(Json(A2aListTasksResponse {
            tasks: Vec::new(),
            total_size: 0,
        }));
    }

    let thread_filter = context_filter
        .as_deref()
        .and_then(|s| s.parse::<AgentThreadId>().ok());

    let mut task_ids = Vec::new();
    let mut seen_tasks = HashSet::new();

    let mut target_inbox_filter = AgentInboxFilter::for_mailbox(target.id);
    target_inbox_filter.include_expired = true;
    target_inbox_filter.thread_id = thread_filter;
    target_inbox_filter.limit = A2A_LIST_TASKS_SCAN_LIMIT;
    for item in state
        .engine
        .storage()
        .agent_mail
        .list_inbox(&target_inbox_filter)
        .await?
    {
        if let Some(tid) = item.message.task_id
            && seen_tasks.insert(tid)
        {
            task_ids.push(tid);
        }
    }

    // Also include tasks initiated by `target` to any of the caller's owned mailboxes.
    for &owned_id in &owned_ids {
        if owned_id == target.id {
            continue;
        }
        let mut owned_filter = AgentInboxFilter::for_mailbox(owned_id);
        owned_filter.include_expired = true;
        owned_filter.thread_id = thread_filter;
        owned_filter.limit = A2A_LIST_TASKS_SCAN_LIMIT;
        for item in state
            .engine
            .storage()
            .agent_mail
            .list_inbox(&owned_filter)
            .await?
        {
            if let Some(tid) = item.message.task_id
                && (item.message.sender_mailbox_id == target.id
                    || item.message.to_mailbox_ids.contains(&target.id)
                    || item.message.cc_mailbox_ids.contains(&target.id))
                && seen_tasks.insert(tid)
            {
                task_ids.push(tid);
            }
        }
    }

    // When an explicit thread_id context filter is supplied, also scan thread messages directly.
    if let Some(tid) = thread_filter {
        for msg in state
            .engine
            .storage()
            .agent_mail
            .list_thread_messages(tid, A2A_LIST_TASKS_SCAN_LIMIT)
            .await?
        {
            if let Some(task_id) = msg.task_id
                && (msg.sender_mailbox_id == target.id
                    || msg.to_mailbox_ids.contains(&target.id)
                    || msg.cc_mailbox_ids.contains(&target.id))
                && seen_tasks.insert(task_id)
            {
                task_ids.push(task_id);
            }
        }
    }

    // Pass 1: Lightweight metadata/status projection (no history, artifacts, or CAS blob reads)
    // to apply filters, sort by latest activity, and truncate to `page_size`.
    let mut matched = Vec::new();
    for task_id in task_ids {
        let messages = state
            .engine
            .storage()
            .agent_mail
            .list_latest_task_messages(task_id, A2A_TASK_MESSAGE_LIMIT)
            .await?;
        if messages.is_empty() {
            continue;
        }
        let deliveries = load_deliveries_for_messages(&state, &messages).await?;
        let mut participants = collect_task_participants(&messages, &deliveries);
        if messages.len() as u32 == A2A_TASK_MESSAGE_LIMIT {
            let earliest = state
                .engine
                .storage()
                .agent_mail
                .list_task_messages(task_id, 1)
                .await?;
            let early_deliveries = load_deliveries_for_messages(&state, &earliest).await?;
            participants.extend(collect_task_participants(&earliest, &early_deliveries));
        }
        if !participants.contains(&target.id) {
            continue;
        }
        if !is_admin && !participants.iter().any(|pid| owned_ids.contains(pid)) {
            continue;
        }

        let summary =
            project_a2a_task(&state, &target, task_id, &messages, &deliveries, false).await;
        if let Some(ref wanted_ctx) = context_filter {
            let matches_ctx = summary.context_id == *wanted_ctx
                || messages.iter().any(|m| {
                    m.metadata.get("a2a_context_id").and_then(Value::as_str)
                        == Some(wanted_ctx.as_str())
                });
            if !matches_ctx {
                continue;
            }
        }
        if let Some(wanted_status) = status_filter
            && summary.status.state != wanted_status
        {
            continue;
        }
        matched.push((
            task_id,
            summary.id,
            summary.status.timestamp,
            messages,
            deliveries,
        ));
    }

    matched.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
    let total_size = matched.len();
    matched.truncate(page_size);

    // Pass 2: Project full history and artifacts ONLY for the `<= page_size` returned tasks
    // using a single shared cumulative inline blob budget across the entire HTTP response.
    let mut remaining_inline_budget = MAX_TOTAL_INLINE_A2A_BYTES;
    let mut tasks = Vec::with_capacity(matched.len());
    for (task_id, _id, _ts, messages, deliveries) in matched {
        let task = project_a2a_task_with_budget(
            &state,
            &target,
            task_id,
            &messages,
            &deliveries,
            true,
            &mut remaining_inline_budget,
        )
        .await;
        tasks.push(task);
    }

    Ok(Json(A2aListTasksResponse { tasks, total_size }))
}

/// Retrieves the current status, history, and artifacts of an A2A v1.0 task (`GET /a2a/agents/{handle}/tasks/{task_id}`).
#[utoipa::path(
    get,
    path = "/a2a/agents/{handle}/tasks/{task_id}",
    tag = "A2A",
    params(
        ("handle" = String, Path, description = "Target agent mailbox handle"),
        ("task_id" = String, Path, description = "A2A task ID (atk_...)")
    ),
    responses(
        (status = 200, description = "A2A v1.0 task state and history", body = A2aTaskDto),
        (status = 400, description = "Invalid task ID", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:read capability or not a task participant", body = crate::problem::ProblemDetails),
        (status = 404, description = "Agent mailbox or task not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_a2a_task(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((handle, raw_task_id)): Path<(String, String)>,
) -> Result<Json<A2aTaskDto>, ApiError> {
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_READ)?;
    let target = auth
        .workspace
        .agent_mail()
        .get_mailbox_by_handle(&handle)
        .await?;
    let task_id = parse_a2a_task_id(&raw_task_id)?;

    let (messages, deliveries) =
        load_authorized_task(&auth, &state, &target, task_id, "agent_mail.task.get").await?;
    let task = project_a2a_task(&state, &target, task_id, &messages, &deliveries, true).await;
    Ok(Json(task))
}

/// Cancels an active A2A v1.0 task by recording a system cancel message (`POST /a2a/agents/{handle}/tasks/{task_id}:cancel`).
#[utoipa::path(
    post,
    path = "/a2a/agents/{handle}/tasks/{task_id}:cancel",
    tag = "A2A",
    params(
        ("handle" = String, Path, description = "Target agent mailbox handle"),
        ("task_id" = String, Path, description = "A2A task ID (atk_...)")
    ),
    responses(
        (status = 200, description = "A2A task canceled", body = A2aTaskDto),
        (status = 400, description = "Invalid task ID", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:send/manage capability or not a task participant", body = crate::problem::ProblemDetails),
        (status = 404, description = "Agent mailbox or task not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Target agent mailbox is archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn cancel_a2a_task(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((handle, raw_segment)): Path<(String, String)>,
) -> Result<Json<A2aTaskDto>, ApiError> {
    let Some(raw_task_id) = raw_segment.strip_suffix(":cancel") else {
        return Err(ApiError::not_found(
            "a2a_action",
            format!("/a2a/agents/{handle}/tasks/{raw_segment}"),
        ));
    };
    cancel_a2a_task_inner(auth, state, handle, raw_task_id.to_owned()).await
}

pub(super) async fn cancel_a2a_task_inner(
    auth: AuthContext,
    state: AppState,
    handle: String,
    raw_task_id: String,
) -> Result<Json<A2aTaskDto>, ApiError> {
    auth.require_any_workspace_capability(CANCEL_PERMS, PermissionSet::AGENT_MAIL_SEND)?;
    let target = load_mailbox_by_handle(&state, &handle).await?;
    let task_id = parse_a2a_task_id(&raw_task_id)?;

    let (messages, deliveries) =
        load_authorized_task(&auth, &state, &target, task_id, "agent_mail.task.cancel").await?;
    let include_details = auth.has_workspace_capability(PermissionSet::AGENT_MAIL_READ);

    if is_task_canceled(&messages) {
        let task = project_a2a_task(
            &state,
            &target,
            task_id,
            &messages,
            &deliveries,
            include_details,
        )
        .await;
        return Ok(Json(task));
    }

    let _ = auth
        .workspace
        .agent_mail()
        .cancel_a2a_task(task_id, target.id, None, None)
        .await?;
    state.flush_outbox_events().await;

    let updated_messages = state
        .engine
        .storage()
        .agent_mail
        .list_latest_task_messages(task_id, A2A_TASK_MESSAGE_LIMIT)
        .await?;
    let updated_deliveries = load_deliveries_for_messages(&state, &updated_messages).await?;
    let task = project_a2a_task(
        &state,
        &target,
        task_id,
        &updated_messages,
        &updated_deliveries,
        include_details,
    )
    .await;
    Ok(Json(task))
}

async fn load_mailbox_by_handle(
    state: &AppState,
    raw_handle: &str,
) -> Result<AgentMailbox, ApiError> {
    let normalized = normalize_handle(raw_handle)?;
    state
        .engine
        .storage()
        .agent_mail
        .get_mailbox_by_handle(&normalized)
        .await?
        .ok_or_else(|| ApiError::not_found("agent_mailbox", normalized))
}

async fn resolve_a2a_sender_mailbox(
    auth: &AuthContext,
    state: &AppState,
    req: &A2aSendMessageRequest,
) -> Result<AgentMailboxId, ApiError> {
    let ext = req
        .metadata
        .as_ref()
        .and_then(|m| m.get(A2A_MAILBOX_EXTENSION_URI))
        .or_else(|| {
            req.message
                .metadata
                .as_ref()
                .and_then(|m| m.get(A2A_MAILBOX_EXTENSION_URI))
        });
    let is_admin = auth.has_workspace_capability(PermissionSet::AGENT_MAIL_ADMIN);

    if let Some(raw_id) = ext
        .and_then(|v| v.get("sender_mailbox_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let sender_id: AgentMailboxId = parse_id(raw_id)?;
        let sender = state
            .engine
            .storage()
            .agent_mail
            .get_mailbox(sender_id)
            .await?
            .ok_or_else(|| ApiError::not_found("agent_mailbox", raw_id))?;
        if sender.owner_principal_id != auth.principal.id && !is_admin {
            return Err(ApiError::forbidden(
                "policy.agent_mailbox_not_owned",
                format!(
                    "principal '{}' does not own agent mailbox '{}' ({})",
                    auth.principal.id, sender.handle, sender.id
                ),
                Some(PolicyLayerKind::Principal),
                Some("agent_mail:admin".to_owned()),
            ));
        }
        if sender.status == AgentMailboxStatus::Archived {
            return Err(ApiError::from(CorvusError::Gone {
                code: "agent_mailbox.archived".to_owned(),
                detail: format!(
                    "agent mailbox '{}' ({}) is permanently archived",
                    sender.handle, sender.id
                ),
            }));
        }
        return Ok(sender.id);
    }

    if let Some(raw_handle) = ext
        .and_then(|v| v.get("sender_handle"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let normalized = normalize_handle(raw_handle)?;
        if let Some(existing) = state
            .engine
            .storage()
            .agent_mail
            .get_mailbox_by_handle(&normalized)
            .await?
            && (existing.owner_principal_id == auth.principal.id || is_admin)
        {
            if existing.status == AgentMailboxStatus::Archived {
                return Err(ApiError::from(CorvusError::Gone {
                    code: "agent_mailbox.archived".to_owned(),
                    detail: format!(
                        "agent mailbox '{}' ({}) is permanently archived",
                        existing.handle, existing.id
                    ),
                }));
            }
            return Ok(existing.id);
        }
        let created = auth
            .workspace
            .agent_mail()
            .enable_mailbox(EnableMailboxInput {
                handle: normalized.clone(),
                display_name: None,
                runtime: AgentRuntimeKind::A2aRemote,
                session_id: format!("a2a:{}:{normalized}", auth.principal.id),
                ..EnableMailboxInput::default()
            })
            .await?;
        return Ok(created.id);
    }

    let filter = AgentMailboxFilter {
        owner_principal_id: Some(auth.principal.id),
        status: Some(AgentMailboxStatus::Active),
        include_archived: false,
        limit: 1,
        ..AgentMailboxFilter::default()
    };
    let owned = state
        .engine
        .storage()
        .agent_mail
        .list_mailboxes(&filter)
        .await?;
    if let Some(first) = owned.into_iter().next() {
        return Ok(first.id);
    }

    Err(ApiError::bad_request(
        "a2a.missing_sender_mailbox",
        "caller principal has no active agent mailbox; enable a mailbox or supply sender_mailbox_id / sender_handle in Corvus extension metadata",
    ))
}

pub(super) async fn load_deliveries_for_messages(
    state: &AppState,
    messages: &[AgentMessage],
) -> Result<Vec<AgentDelivery>, ApiError> {
    let mut all = Vec::new();
    for msg in messages {
        let rows = state
            .engine
            .storage()
            .agent_mail
            .list_deliveries_for_message(msg.id)
            .await?;
        all.extend(rows);
    }
    Ok(all)
}

fn collect_task_participants(
    messages: &[AgentMessage],
    deliveries: &[AgentDelivery],
) -> HashSet<AgentMailboxId> {
    let mut participants = HashSet::new();
    for msg in messages {
        participants.insert(msg.sender_mailbox_id);
        participants.extend(msg.to_mailbox_ids.iter().copied());
        participants.extend(msg.cc_mailbox_ids.iter().copied());
    }
    for d in deliveries {
        participants.insert(d.recipient_mailbox_id);
    }
    participants
}

async fn verify_a2a_thread_participant(
    auth: &AuthContext,
    state: &AppState,
    thread_id: AgentThreadId,
) -> Result<(), ApiError> {
    if auth.has_workspace_capability(PermissionSet::AGENT_MAIL_ADMIN) {
        return Ok(());
    }
    let existing = state
        .engine
        .storage()
        .agent_mail
        .list_thread_messages(thread_id, A2A_TASK_MESSAGE_LIMIT)
        .await?;
    if existing.is_empty() {
        return Ok(());
    }
    let deliveries = load_deliveries_for_messages(state, &existing).await?;
    let participants = collect_task_participants(&existing, &deliveries);
    for pid in participants {
        if let Some(mbx) = state.engine.storage().agent_mail.get_mailbox(pid).await?
            && mbx.owner_principal_id == auth.principal.id
        {
            return Ok(());
        }
    }
    Err(ApiError::forbidden(
        "policy.agent_thread_not_participant",
        format!("caller does not own a participating mailbox in thread '{thread_id}'"),
        Some(PolicyLayerKind::Principal),
        Some("agent_mail:admin".to_owned()),
    ))
}

pub(super) async fn load_authorized_task(
    auth: &AuthContext,
    state: &AppState,
    target: &AgentMailbox,
    task_id: AgentTaskId,
    operation: &str,
) -> Result<(Vec<AgentMessage>, Vec<AgentDelivery>), ApiError> {
    let messages = auth
        .workspace
        .agent_mail()
        .authorize_task_messages(task_id, target.id, A2A_TASK_MESSAGE_LIMIT, operation)
        .await?;
    let deliveries = load_deliveries_for_messages(state, &messages).await?;
    Ok((messages, deliveries))
}
