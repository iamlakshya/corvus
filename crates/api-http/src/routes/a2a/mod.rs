//! Google Agent2Agent (A2A) v1.0 HTTP+JSON interoperability gateway routes.

pub mod card;
pub mod outbound;
mod parts;
mod projection;
pub mod stream;

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, Query, State};
use core_model::{AgentMailbox, AgentTaskId, AgentThreadId, CorvusError, PermissionSet};
use engine::{A2aSenderHint, SendA2aMessageInput, normalize_handle};
use serde::Deserialize;
use serde_json::{Map, Value};
use utoipa::IntoParams;

pub use card::{agent_card, hub_agent_card};

use self::parts::{MAX_TOTAL_INLINE_A2A_BYTES, decode_a2a_parts};
use self::projection::{
    A2aTaskState, is_task_canceled, parse_a2a_task_id, project_a2a_task, project_a2a_task_status,
    project_a2a_task_with_budget,
};
use crate::auth::AuthContext;
use crate::dto::{
    A2A_MAILBOX_EXTENSION_URI, A2aListTasksResponse, A2aSendMessageRequest, A2aTaskDto,
};
use crate::problem::{ApiError, parse_id, trim_non_empty};
use crate::state::AppState;

const A2A_TASK_MESSAGE_LIMIT: u32 = 200;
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

/// Maps A2A-domain validation errors from [`engine::ScopedAgentMail`] onto `400 Bad Request`
/// to preserve the HTTP A2A contract while delegating all other variants to [`ApiError::from`].
fn map_a2a_engine_err(err: CorvusError) -> ApiError {
    match err {
        CorvusError::Validation { code, detail }
            if code.starts_with("a2a.") || code == "agent_message.too_many_parts" =>
        {
            ApiError::bad_request(code, detail)
        }
        other => ApiError::from(other),
    }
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

async fn ingest_a2a_message(
    auth: &AuthContext,
    state: &AppState,
    handle: &str,
    req: A2aSendMessageRequest,
) -> Result<(AgentMailbox, AgentTaskId, A2aTaskDto, HashSet<String>), ApiError> {
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_SEND)?;

    let explicit_task_id = trim_non_empty(req.message.task_id.as_deref())
        .map(parse_a2a_task_id)
        .transpose()?;
    let thread_id = trim_non_empty(req.message.context_id.as_deref())
        .and_then(|s| s.parse::<AgentThreadId>().ok());
    let sender = extract_sender_hint(&req)?;
    let parts = decode_a2a_parts(&req.message.parts)?;

    let mut metadata_map = Map::new();
    if let Some(Value::Object(obj)) = req.metadata {
        metadata_map.extend(obj);
    }
    if let Some(Value::Object(obj)) = req.message.metadata {
        metadata_map.extend(obj);
    }
    metadata_map.insert("a2a_role".to_owned(), Value::String(req.message.role));
    if let Some(mid) = trim_non_empty(req.message.message_id.as_deref()) {
        metadata_map.insert("a2a_message_id".to_owned(), Value::String(mid.to_owned()));
    }
    if let Some(cid) = trim_non_empty(req.message.context_id.as_deref()) {
        metadata_map.insert("a2a_context_id".to_owned(), Value::String(cid.to_owned()));
    }

    let result = auth
        .workspace
        .agent_mail()
        .send_a2a_message(SendA2aMessageInput {
            target_handle: handle.to_owned(),
            sender,
            explicit_task_id,
            thread_id,
            correlation_id: req.message.message_id,
            parts,
            metadata: Value::Object(metadata_map),
            task_message_limit: A2A_TASK_MESSAGE_LIMIT,
        })
        .await
        .map_err(map_a2a_engine_err)?;
    state.flush_outbox_events().await;

    let all_threads: HashSet<String> = result
        .task
        .messages
        .iter()
        .map(|m| m.thread_id.to_string())
        .collect();

    // Send-only callers without AGENT_MAIL_READ must not receive task history or artifacts.
    let include_details = auth.has_workspace_capability(PermissionSet::AGENT_MAIL_READ);
    let task = project_a2a_task(
        state,
        &result.target,
        result.task_id,
        &result.task.messages,
        &result.task.deliveries,
        include_details,
    )
    .await;
    Ok((result.target, result.task_id, task, all_threads))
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

    let status_filter: Option<A2aTaskState> = trim_non_empty(query.status.as_deref())
        .map(str::parse)
        .transpose()?;
    let context_filter = trim_non_empty(query.context_id.as_deref()).map(ToOwned::to_owned);
    let thread_filter = context_filter
        .as_deref()
        .and_then(|s| s.parse::<AgentThreadId>().ok());
    let page_size = usize::try_from(
        query
            .page_size
            .unwrap_or(A2A_LIST_TASKS_DEFAULT_PAGE_SIZE)
            .clamp(1, A2A_LIST_TASKS_MAX_PAGE_SIZE),
    )
    .unwrap_or(A2A_LIST_TASKS_DEFAULT_PAGE_SIZE as usize);

    let entries = auth
        .workspace
        .agent_mail()
        .list_authorized_tasks(
            target.id,
            thread_filter,
            A2A_LIST_TASKS_SCAN_LIMIT,
            A2A_TASK_MESSAGE_LIMIT,
        )
        .await?;

    // Pass 1: Synchronous status projection (zero history/artifact/CAS I/O) to filter,
    // sort by latest activity, and truncate to `page_size`.
    let mut matched = Vec::new();
    for entry in entries {
        let projected = project_a2a_task_status(
            &target,
            entry.task_id,
            &entry.task.messages,
            &entry.task.deliveries,
            false,
        );
        if let Some(ref wanted_ctx) = context_filter {
            let matches_ctx = projected.context_id == *wanted_ctx
                || entry.task.messages.iter().any(|m| {
                    m.metadata.get("a2a_context_id").and_then(Value::as_str)
                        == Some(wanted_ctx.as_str())
                });
            if !matches_ctx {
                continue;
            }
        }
        if let Some(wanted_status) = status_filter
            && projected.state != wanted_status
        {
            continue;
        }
        let id_str = entry.task_id.to_string();
        matched.push((entry, id_str, projected.status.timestamp));
    }

    matched.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
    let total_size = matched.len();
    matched.truncate(page_size);

    // Pass 2: Project full history & artifacts only for the returned page under one shared
    // cumulative inline blob budget across the entire HTTP response.
    let mut remaining_inline_budget = MAX_TOTAL_INLINE_A2A_BYTES;
    let mut tasks = Vec::with_capacity(matched.len());
    for (entry, _, _) in matched {
        let task = project_a2a_task_with_budget(
            &state,
            &target,
            entry.task_id,
            &entry.task.messages,
            &entry.task.deliveries,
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

    let authorized = auth
        .workspace
        .agent_mail()
        .authorize_task(
            task_id,
            target.id,
            A2A_TASK_MESSAGE_LIMIT,
            "agent_mail.task.get",
        )
        .await?;
    let task = project_a2a_task(
        &state,
        &target,
        task_id,
        &authorized.messages,
        &authorized.deliveries,
        true,
    )
    .await;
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
    state: AppState,
    handle: String,
    raw_task_id: String,
) -> Result<Json<A2aTaskDto>, ApiError> {
    auth.require_any_workspace_capability(CANCEL_PERMS, PermissionSet::AGENT_MAIL_SEND)?;
    let normalized = normalize_handle(&handle)?;
    let target = state
        .engine
        .storage()
        .agent_mail
        .get_mailbox_by_handle(&normalized)
        .await?
        .ok_or_else(|| ApiError::not_found("agent_mailbox", normalized))?;
    let task_id = parse_a2a_task_id(&raw_task_id)?;

    let authorized = auth
        .workspace
        .agent_mail()
        .authorize_task(
            task_id,
            target.id,
            A2A_TASK_MESSAGE_LIMIT,
            "agent_mail.task.cancel",
        )
        .await?;
    let include_details = auth.has_workspace_capability(PermissionSet::AGENT_MAIL_READ);

    let snapshot = if is_task_canceled(&authorized.messages) {
        authorized
    } else {
        let _ = auth
            .workspace
            .agent_mail()
            .cancel_a2a_task(task_id, target.id, None, None)
            .await?;
        state.flush_outbox_events().await;
        auth.workspace
            .agent_mail()
            .authorize_task(
                task_id,
                target.id,
                A2A_TASK_MESSAGE_LIMIT,
                "agent_mail.task.cancel",
            )
            .await?
    };

    let task = project_a2a_task(
        &state,
        &target,
        task_id,
        &snapshot.messages,
        &snapshot.deliveries,
        include_details,
    )
    .await;
    Ok(Json(task))
}

fn find_mailbox_extension(meta: Option<&Value>) -> Option<&Value> {
    meta?.get(A2A_MAILBOX_EXTENSION_URI)
}

fn extract_sender_hint(req: &A2aSendMessageRequest) -> Result<A2aSenderHint, ApiError> {
    let ext = find_mailbox_extension(req.metadata.as_ref())
        .or_else(|| find_mailbox_extension(req.message.metadata.as_ref()));

    if let Some(raw_id) = trim_non_empty(
        ext.and_then(|v| v.get("sender_mailbox_id"))
            .and_then(Value::as_str),
    ) {
        return Ok(A2aSenderHint::MailboxId(parse_id(raw_id)?));
    }
    if let Some(raw_handle) = trim_non_empty(
        ext.and_then(|v| v.get("sender_handle"))
            .and_then(Value::as_str),
    ) {
        return Ok(A2aSenderHint::Handle(raw_handle.to_owned()));
    }
    Ok(A2aSenderHint::DefaultActive)
}
