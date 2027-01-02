//! Thread, message, context-slice, and triage endpoints under `/v1/accounts/{acc}`.

use axum::Json;
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Utc};
use core_model::{AccountId, ContainerId, Keyword, LabelId, MessageId, ThreadId};
use engine::{MarkAllReadScope, ThreadQuery};
use serde::Deserialize;
use storage_core::{DEFAULT_PAGE_LIMIT, MessageListFilter, ThreadListFilter};
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::cursor::{decode_cursor, encode_cursor};
use crate::dto::{
    MarkAllReadReceiptDto, MarkAllReadRequest, MarkReadRequest, MessageDto, MessagePageDto,
    ModifyContainersRequest, ModifyLabelsRequest, PurgeReceiptDto, StarRequest, ThreadContextDto,
    ThreadDto, ThreadPageDto, TriageReceiptDto, parse_container_role,
};
use crate::problem::{ApiError, parse_id, parse_optional_id};
use crate::state::AppState;

/// Query parameters for `GET /v1/accounts/{acc}/threads`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListThreadsQuery {
    /// Keeps threads with a message in this container.
    pub container_id: Option<String>,
    pub unread_only: Option<bool>,
    /// Page size, 1 to 200 (default 50).
    pub limit: Option<u32>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Query parameters for `GET /v1/accounts/{acc}/messages`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListMessagesQuery {
    /// Keeps messages in this container.
    pub container_id: Option<String>,
    /// Keeps messages of this thread.
    pub thread_id: Option<String>,
    pub unread_only: Option<bool>,
    pub starred_only: Option<bool>,
    /// Keeps messages received at or after this time.
    pub received_after: Option<DateTime<Utc>>,
    /// Keeps messages received before this time.
    pub received_before: Option<DateTime<Utc>>,
    /// Page size, 1 to 200 (default 50).
    pub limit: Option<u32>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Query parameters for `GET /v1/threads`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListAllThreadsQuery {
    /// Keeps threads in the folders with this role, such as `inbox`, `sent`, or `flagged`.
    pub role: Option<String>,
    /// Comma-separated account IDs. Leave it out for every account the caller can read.
    pub account_ids: Option<String>,
    /// Uses the accounts of this profile.
    pub profile_id: Option<String>,
    pub unread_only: Option<bool>,
    /// Page size, 1 to 200 (default 50).
    pub limit: Option<u32>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

fn keyword_if(wanted: Option<bool>, keyword: Keyword) -> Vec<Keyword> {
    wanted
        .unwrap_or(false)
        .then_some(keyword)
        .into_iter()
        .collect()
}

/// Lists threads of several accounts together, newest first. `role=inbox` gives a shared inbox.
#[utoipa::path(
    get,
    path = "/v1/threads",
    tag = "Mail",
    params(ListAllThreadsQuery),
    responses(
        (status = 200, description = "Paginated threads", body = ThreadPageDto),
        (status = 400, description = "Unknown role or malformed ID", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_all_threads(
    auth: AuthContext,
    Query(query): Query<ListAllThreadsQuery>,
) -> Result<Json<ThreadPageDto>, ApiError> {
    let account_ids = query
        .account_ids
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(parse_id)
        .collect::<Result<Vec<AccountId>, _>>()?;
    let page = auth
        .workspace
        .list_threads(ThreadQuery {
            account_ids,
            profile_id: parse_optional_id(query.profile_id.as_deref())?,
            role: query
                .role
                .as_deref()
                .map(parse_container_role)
                .transpose()?,
            unread_only: query.unread_only.unwrap_or(false),
            limit: query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, 200),
            cursor: decode_cursor(query.cursor.as_deref())?,
        })
        .await?;
    Ok(Json(ThreadPageDto {
        items: page.items.into_iter().map(ThreadDto::from).collect(),
        next_cursor: encode_cursor(page.next_cursor),
        total_estimate: page.total_estimate,
    }))
}

/// Lists threads in `acc` visible to the caller.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/threads",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ListThreadsQuery
    ),
    responses(
        (status = 200, description = "Paginated threads", body = ThreadPageDto),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_threads(
    auth: AuthContext,
    Path(acc): Path<String>,
    Query(query): Query<ListThreadsQuery>,
) -> Result<Json<ThreadPageDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let container_id: Option<ContainerId> = parse_optional_id(query.container_id.as_deref())?;
    let filter = ThreadListFilter {
        account_ids: vec![acc_id],
        container_ids: container_id.into_iter().collect(),
        unread_only: query.unread_only.unwrap_or(false),
        limit: query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, 200),
        cursor: decode_cursor(query.cursor.as_deref())?,
    };
    let mail = auth.workspace.mail(acc_id).await?;
    let page = mail.list_threads(filter).await?;
    Ok(Json(ThreadPageDto {
        items: page.items.into_iter().map(ThreadDto::from).collect(),
        next_cursor: encode_cursor(page.next_cursor),
        total_estimate: page.total_estimate,
    }))
}

/// Retrieves a single thread summary by ID (`thd_...`).
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/threads/{id}",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Thread ID (thd_...)")
    ),
    responses(
        (status = 200, description = "Thread summary", body = ThreadDto),
        (status = 404, description = "Thread not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_thread(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<ThreadDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let thread_id: ThreadId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let thread = mail.get_thread(thread_id).await?;
    Ok(Json(ThreadDto::from(thread)))
}

/// Builds a deduplicated, context-engineered [`ThreadContextDto`] for a thread.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/threads/{id}/context",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Thread ID (thd_...)")
    ),
    responses(
        (status = 200, description = "Deduplicated thread context turns", body = ThreadContextDto),
        (status = 404, description = "Thread not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_thread_context(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<ThreadContextDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let thread_id: ThreadId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let ctx = mail.build_thread_context(thread_id).await?;
    Ok(Json(ThreadContextDto::from(ctx)))
}

/// Lists messages in `acc` visible to the caller.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/messages",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ListMessagesQuery
    ),
    responses(
        (status = 200, description = "Paginated messages", body = MessagePageDto),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_messages(
    auth: AuthContext,
    Path(acc): Path<String>,
    Query(query): Query<ListMessagesQuery>,
) -> Result<Json<MessagePageDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let container_id: Option<ContainerId> = parse_optional_id(query.container_id.as_deref())?;
    let thread_id: Option<ThreadId> = parse_optional_id(query.thread_id.as_deref())?;
    let filter = MessageListFilter {
        account_ids: vec![acc_id],
        container_ids: container_id.into_iter().collect(),
        thread_id,
        required_keywords: keyword_if(query.starred_only, Keyword::Flagged),
        excluded_keywords: keyword_if(query.unread_only, Keyword::Seen),
        received_after: query.received_after,
        received_before: query.received_before,
        limit: query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, 200),
        cursor: decode_cursor(query.cursor.as_deref())?,
        ..MessageListFilter::default()
    };
    let mail = auth.workspace.mail(acc_id).await?;
    let page = mail.list_messages(filter).await?;
    Ok(Json(MessagePageDto {
        items: page.items.into_iter().map(MessageDto::from).collect(),
        next_cursor: encode_cursor(page.next_cursor),
        total_estimate: page.total_estimate,
    }))
}

/// Retrieves a single canonical message by ID (`msg_...`).
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/messages/{id}",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    responses(
        (status = 200, description = "Message record", body = MessageDto),
        (status = 404, description = "Message not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_message(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<MessageDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let msg = mail.get_message(msg_id).await?;
    Ok(Json(MessageDto::from(msg)))
}

/// Marks a message read or unread with 7-day reversible undo.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/read",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    request_body = MarkReadRequest,
    responses(
        (status = 200, description = "Read status updated", body = TriageReceiptDto),
        (status = 403, description = "Missing mail:mark capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn mark_message_read(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<MarkReadRequest>,
) -> Result<Json<TriageReceiptDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let receipt = mail.mark_read(msg_id, req.read).await?;
    state.flush_outbox_events().await;
    Ok(Json(TriageReceiptDto::from(receipt)))
}

/// Stars or unstars a message (`$flagged`) with 7-day reversible undo.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/star",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    request_body = StarRequest,
    responses(
        (status = 200, description = "Star status updated", body = TriageReceiptDto),
        (status = 403, description = "Missing mail:mark capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn star_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<StarRequest>,
) -> Result<Json<TriageReceiptDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let receipt = mail.star(msg_id, req.starred).await?;
    state.flush_outbox_events().await;
    Ok(Json(TriageReceiptDto::from(receipt)))
}

/// Archives a message (removes Inbox, adds Archive) with 7-day reversible undo.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/archive",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    responses(
        (status = 200, description = "Message archived", body = TriageReceiptDto),
        (status = 403, description = "Missing mail:move capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn archive_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<TriageReceiptDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let receipt = mail.archive(msg_id).await?;
    state.flush_outbox_events().await;
    Ok(Json(TriageReceiptDto::from(receipt)))
}

/// Moves a message to Trash with 7-day reversible undo.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/trash",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    responses(
        (status = 200, description = "Message moved to Trash", body = TriageReceiptDto),
        (status = 403, description = "Missing mail:trash capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn trash_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<TriageReceiptDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let receipt = mail.trash(msg_id).await?;
    state.flush_outbox_events().await;
    Ok(Json(TriageReceiptDto::from(receipt)))
}

/// Marks a message as spam/junk with 7-day reversible undo.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/spam",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    responses(
        (status = 200, description = "Message marked as spam", body = TriageReceiptDto),
        (status = 403, description = "Missing mail:move capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn spam_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<TriageReceiptDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let receipt = mail.mark_spam(msg_id).await?;
    state.flush_outbox_events().await;
    Ok(Json(TriageReceiptDto::from(receipt)))
}

/// Moves a message back to the inbox, out of the archive, trash, and spam, with 7-day reversible undo.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/inbox",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    responses(
        (status = 200, description = "Message moved to the inbox", body = TriageReceiptDto),
        (status = 403, description = "Missing mail:move capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn move_message_to_inbox(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<TriageReceiptDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let receipt = mail.move_to_inbox(msg_id).await?;
    state.flush_outbox_events().await;
    Ok(Json(TriageReceiptDto::from(receipt)))
}

/// Adds and/or removes user labels on a message.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/labels",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    request_body = ModifyLabelsRequest,
    responses(
        (status = 200, description = "Message labels updated", body = TriageReceiptDto),
        (status = 400, description = "Must specify at least one label to add or remove", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing mail:label capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn modify_message_labels(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<ModifyLabelsRequest>,
) -> Result<Json<TriageReceiptDto>, ApiError> {
    if req.add.is_empty() && req.remove.is_empty() {
        return Err(ApiError::bad_request(
            "mail.labels.empty_mutation",
            "at least one label id must be specified in 'add' or 'remove'",
        ));
    }
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let add_ids = req
        .add
        .iter()
        .map(|raw| parse_id::<LabelId>(raw))
        .collect::<Result<Vec<_>, _>>()?;
    let remove_ids = req
        .remove
        .iter()
        .map(|raw| parse_id::<LabelId>(raw))
        .collect::<Result<Vec<_>, _>>()?;
    let mail = auth.workspace.mail(acc_id).await?;

    let mut last_receipt = None;
    for lid in add_ids {
        last_receipt = Some(mail.add_label(msg_id, lid).await?);
    }
    for lid in remove_ids {
        last_receipt = Some(mail.remove_label(msg_id, lid).await?);
    }
    state.flush_outbox_events().await;
    let receipt = last_receipt.ok_or_else(|| {
        ApiError::bad_request("mail.labels.empty_mutation", "no label mutation applied")
    })?;
    Ok(Json(TriageReceiptDto::from(receipt)))
}

/// Adds and/or removes container memberships on a message.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/containers",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    request_body = ModifyContainersRequest,
    responses(
        (status = 200, description = "Message containers updated", body = TriageReceiptDto),
        (status = 403, description = "Missing mail:move capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn modify_message_containers(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<ModifyContainersRequest>,
) -> Result<Json<TriageReceiptDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let add = req
        .add
        .iter()
        .map(|s| parse_id::<ContainerId>(s))
        .collect::<Result<Vec<_>, _>>()?;
    let remove = req
        .remove
        .iter()
        .map(|s| parse_id::<ContainerId>(s))
        .collect::<Result<Vec<_>, _>>()?;
    let mail = auth.workspace.mail(acc_id).await?;
    let receipt = mail.modify_containers(msg_id, &add, &remove).await?;
    state.flush_outbox_events().await;
    Ok(Json(TriageReceiptDto::from(receipt)))
}

/// Marks all unread messages (or an explicit `part` subset) in a container as read with 7-day undo.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/mark-all-read",
    tag = "Mail",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = MarkAllReadRequest,
    responses(
        (status = 200, description = "Unread messages marked read", body = MarkAllReadReceiptDto),
        (status = 403, description = "Missing mail:mark capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn mark_all_read(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(acc): Path<String>,
    Json(req): Json<MarkAllReadRequest>,
) -> Result<Json<MarkAllReadReceiptDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let container_id: ContainerId = parse_id(&req.container_id)?;
    let scope = match req.mode.trim().to_ascii_lowercase().as_str() {
        "whole" => MarkAllReadScope::Whole,
        "part" => {
            let message_ids = req
                .message_ids
                .iter()
                .map(|s| parse_id::<MessageId>(s))
                .collect::<Result<Vec<_>, _>>()?;
            MarkAllReadScope::Part { message_ids }
        }
        other => {
            return Err(ApiError::bad_request(
                "mail.mark_all_read.invalid_mode",
                format!("unknown mode '{other}'; expected 'whole' or 'part'"),
            ));
        }
    };
    let mail = auth.workspace.mail(acc_id).await?;
    let receipt = mail.mark_all_read(container_id, scope).await?;
    state.flush_outbox_events().await;
    Ok(Json(MarkAllReadReceiptDto::from(receipt)))
}

/// Permanently deletes a message (requires opt-in `mail:purge`, NOT undoable).
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/messages/{id}/purge",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    responses(
        (status = 200, description = "Message permanently purged", body = PurgeReceiptDto),
        (status = 403, description = "Missing opt-in mail:purge capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn purge_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<PurgeReceiptDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let audit_id = mail.purge_message(msg_id).await?;
    state.flush_outbox_events().await;
    Ok(Json(PurgeReceiptDto {
        audit_id: audit_id.to_string(),
        message_id: id,
        purged: true,
    }))
}
