//! Snooze, reply reminders, blocked senders, headless approvals, and 7-day audit undo endpoints.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use core_model::{
    AccountId, ApprovalId, AuditId, MessageId, PermissionSet, PolicyLayerKind, PrincipalId,
    ThreadId,
};
use serde::Deserialize;
use storage_core::DEFAULT_PAGE_LIMIT;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::cursor::{decode_cursor, encode_cursor};
use crate::dto::{
    ApprovalDto, ApprovalPageDto, ApprovalReviewRequest, ApprovedSendResponse, ArmReminderRequest,
    AuditEntryDto, AuditPageDto, BlockSenderRequest, BlockSenderResponse, DeleteResponse,
    ReplyReminderDto, SnoozeDto, SnoozeThreadRequest, parse_approval_status,
};
use crate::problem::{ApiError, parse_id, parse_optional_id, trim_non_empty};
use crate::state::AppState;

/// Optional query for `DELETE /v1/accounts/{acc}/threads/{id}/snooze`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct UnsnoozeQuery {
    pub snooze_id: Option<String>,
}

/// Optional query for `DELETE /v1/accounts/{acc}/messages/{id}/reminder`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct CancelReminderQuery {
    pub reminder_id: Option<String>,
}

/// Query filters for `GET /v1/approvals`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListApprovalsQuery {
    /// `pending`, `approved`, `rejected`, `expired`, or `dispatched`.
    pub status: Option<String>,
    pub account_id: Option<String>,
    /// Page size, 1 to 200 (default 50).
    pub limit: Option<u32>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Query filters for `GET /v1/audit`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListAuditQuery {
    /// Needs `admin` to look at anyone but yourself.
    pub principal_id: Option<String>,
    pub account_id: Option<String>,
    /// Page size, 1 to 200 (default 50).
    pub limit: Option<u32>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Snoozes a thread until a future timestamp (`POST /v1/accounts/{acc}/threads/{id}/snooze`).
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/threads/{id}/snooze",
    tag = "Workflows",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Thread ID (thd_...)")
    ),
    request_body = SnoozeThreadRequest,
    responses(
        (status = 201, description = "Thread snoozed", body = SnoozeDto),
        (status = 403, description = "Missing workflows:write capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn snooze_thread(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<SnoozeThreadRequest>,
) -> Result<(StatusCode, Json<SnoozeDto>), ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let thread_id: ThreadId = parse_id(&id)?;
    let wf = auth.workspace.workflows(acc_id).await?;
    let record = wf
        .snooze_thread(thread_id, req.snooze_until, req.unsnooze_on_reply)
        .await?;
    state.flush_outbox_events().await;
    Ok((StatusCode::CREATED, Json(SnoozeDto::from(record))))
}

/// Manually unsnoozes a thread (`DELETE /v1/accounts/{acc}/threads/{id}/snooze`).
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/threads/{id}/snooze",
    tag = "Workflows",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Thread ID (thd_...)"),
        UnsnoozeQuery
    ),
    responses(
        (status = 200, description = "Thread unsnoozed", body = SnoozeDto),
        (status = 404, description = "No active snooze found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn unsnooze_thread(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    Query(query): Query<UnsnoozeQuery>,
) -> Result<Json<SnoozeDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let thread_id: ThreadId = parse_id(&id)?;
    auth.require_workspace_capability(PermissionSet::WORKFLOWS_WRITE)?;
    let wf = auth.workspace.workflows(acc_id).await?;
    let wanted = trim_non_empty(query.snooze_id.as_deref());
    let snooze_id = wf
        .list_snoozes()
        .await?
        .into_iter()
        .find(|s| s.thread_id == thread_id && wanted.is_none_or(|id| s.id == id))
        .map(|s| s.id)
        .ok_or_else(|| ApiError::not_found("snooze", wanted.unwrap_or(&id)))?;
    let record = wf.unsnooze_thread(&snooze_id).await?;
    state.flush_outbox_events().await;
    Ok(Json(SnoozeDto::from(record)))
}

/// Lists the threads that are snoozed now, those returning soonest first.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/snoozes",
    tag = "Workflows",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Snoozed threads", body = [SnoozeDto]),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_snoozes(
    auth: AuthContext,
    Path(acc): Path<String>,
) -> Result<Json<Vec<SnoozeDto>>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let wf = auth.workspace.workflows(acc_id).await?;
    let snoozes = wf.list_snoozes().await?;
    Ok(Json(snoozes.into_iter().map(Into::into).collect()))
}

/// Lists the reminders still waiting for an answer, those due soonest first.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/reminders",
    tag = "Workflows",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Armed reminders", body = [ReplyReminderDto]),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_reminders(
    auth: AuthContext,
    Path(acc): Path<String>,
) -> Result<Json<Vec<ReplyReminderDto>>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let wf = auth.workspace.workflows(acc_id).await?;
    let reminders = wf.list_reply_reminders().await?;
    Ok(Json(reminders.into_iter().map(Into::into).collect()))
}

/// Arms a "remind me if no reply" timer on a message.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/reminder",
    tag = "Workflows",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    request_body = ArmReminderRequest,
    responses(
        (status = 201, description = "Reply reminder armed", body = ReplyReminderDto),
        (status = 403, description = "Missing workflows:write capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn arm_reminder(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<ArmReminderRequest>,
) -> Result<(StatusCode, Json<ReplyReminderDto>), ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    let wf = auth.workspace.workflows(acc_id).await?;
    let reminder = wf.arm_reply_reminder(msg_id, req.remind_at).await?;
    state.flush_outbox_events().await;
    Ok((StatusCode::CREATED, Json(ReplyReminderDto::from(reminder))))
}

/// Cancels an armed reply reminder on a message.
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/messages/{id}/reminder",
    tag = "Workflows",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)"),
        CancelReminderQuery
    ),
    responses(
        (status = 200, description = "Reply reminder cancelled", body = DeleteResponse),
        (status = 404, description = "No armed reminder found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn cancel_reminder(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
    Query(query): Query<CancelReminderQuery>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let msg_id: MessageId = parse_id(&id)?;
    auth.require_workspace_capability(PermissionSet::WORKFLOWS_WRITE)?;
    let wf = auth.workspace.workflows(acc_id).await?;
    let wanted = trim_non_empty(query.reminder_id.as_deref());
    let reminder_id = wf
        .list_reply_reminders()
        .await?
        .into_iter()
        .find(|r| r.message_id == msg_id && wanted.is_none_or(|id| r.id == id))
        .map(|r| r.id)
        .ok_or_else(|| ApiError::not_found("reply_reminder", wanted.unwrap_or(&id)))?;
    let deleted = wf.cancel_reply_reminder(&reminder_id).await?;
    Ok(Json(DeleteResponse {
        deleted,
        id: reminder_id,
    }))
}

/// Lists blocked sender email addresses for `acc`.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/blocked-senders",
    tag = "Workflows",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Blocked sender addresses", body = [String])
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_blocked_senders(
    auth: AuthContext,
    Path(acc): Path<String>,
) -> Result<Json<Vec<String>>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let wf = auth.workspace.workflows(acc_id).await?;
    let senders = wf.list_blocked_senders().await?;
    Ok(Json(senders))
}

/// Blocks a sender email address on `acc` with 7-day reversible undo.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/blocked-senders",
    tag = "Workflows",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = BlockSenderRequest,
    responses(
        (status = 201, description = "Sender blocked", body = BlockSenderResponse),
        (status = 422, description = "Invalid email address", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn block_sender(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(acc): Path<String>,
    Json(req): Json<BlockSenderRequest>,
) -> Result<(StatusCode, Json<BlockSenderResponse>), ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let wf = auth.workspace.workflows(acc_id).await?;
    let audit_id = wf.block_sender(&req.address).await?;
    state.flush_outbox_events().await;
    Ok((
        StatusCode::CREATED,
        Json(BlockSenderResponse {
            audit_id: audit_id.to_string(),
            address: req.address.trim().to_ascii_lowercase(),
        }),
    ))
}

/// Unblocks a sender email address on `acc`.
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/blocked-senders/{address}",
    tag = "Workflows",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("address" = String, Path, description = "Sender email address to unblock")
    ),
    responses(
        (status = 200, description = "Sender unblocked", body = DeleteResponse)
    ),
    security(("bearer_auth" = []))
)]
pub async fn unblock_sender(
    auth: AuthContext,
    Path((acc, address)): Path<(String, String)>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let wf = auth.workspace.workflows(acc_id).await?;
    let deleted = wf.unblock_sender(&address).await?;
    Ok(Json(DeleteResponse {
        deleted,
        id: address,
    }))
}

/// Lists outbound send approval requests visible to the caller.
#[utoipa::path(
    get,
    path = "/v1/approvals",
    tag = "Approvals & Audit",
    params(ListApprovalsQuery),
    responses(
        (status = 200, description = "Paginated approval requests", body = ApprovalPageDto)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_approvals(
    auth: AuthContext,
    Query(query): Query<ListApprovalsQuery>,
) -> Result<Json<ApprovalPageDto>, ApiError> {
    let status = query
        .status
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(parse_approval_status)
        .transpose()?;
    let account_id: Option<AccountId> = parse_optional_id(query.account_id.as_deref())?;
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, 200);
    let cursor = decode_cursor(query.cursor.as_deref())?;

    let page = auth
        .workspace
        .approvals()
        .list_approvals(status, account_id, limit, cursor.as_ref())
        .await?;
    Ok(Json(ApprovalPageDto {
        items: page.items.into_iter().map(ApprovalDto::from).collect(),
        next_cursor: encode_cursor(page.next_cursor),
        total_estimate: page.total_estimate,
    }))
}

/// Approves a pending outbound send request and dispatches it immediately via `VerifiedOutbound`.
#[utoipa::path(
    post,
    path = "/v1/approvals/{id}/approve",
    tag = "Approvals & Audit",
    params(("id" = String, Path, description = "Approval ID (apr_...)")),
    request_body = ApprovalReviewRequest,
    responses(
        (status = 200, description = "Outbound send approved and dispatched", body = ApprovedSendResponse),
        (status = 403, description = "Only human or admin principals may approve", body = crate::problem::ProblemDetails),
        (status = 409, description = "Approval no longer pending or expired", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn approve_send(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
    req: Option<Json<ApprovalReviewRequest>>,
) -> Result<Json<ApprovedSendResponse>, ApiError> {
    let approval_id: ApprovalId = parse_id(&id)?;
    let note = req.and_then(|Json(v)| v.review_note);
    let outcome = auth
        .workspace
        .approvals()
        .approve_send(approval_id, note.as_deref())
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(ApprovedSendResponse::from(outcome)))
}

/// Rejects a pending outbound send approval request.
#[utoipa::path(
    post,
    path = "/v1/approvals/{id}/reject",
    tag = "Approvals & Audit",
    params(("id" = String, Path, description = "Approval ID (apr_...)")),
    request_body = ApprovalReviewRequest,
    responses(
        (status = 200, description = "Outbound send rejected", body = ApprovalDto),
        (status = 403, description = "Only human or admin principals may reject", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn reject_send(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
    req: Option<Json<ApprovalReviewRequest>>,
) -> Result<Json<ApprovalDto>, ApiError> {
    let approval_id: ApprovalId = parse_id(&id)?;
    let note = req.and_then(|Json(v)| v.review_note);
    let updated = auth
        .workspace
        .approvals()
        .reject_send(approval_id, note.as_deref())
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(ApprovalDto::from(updated)))
}

/// Lists append-only audit log entries visible to the caller.
#[utoipa::path(
    get,
    path = "/v1/audit",
    tag = "Approvals & Audit",
    params(ListAuditQuery),
    responses(
        (status = 200, description = "Paginated audit entries", body = AuditPageDto)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_audit(
    auth: AuthContext,
    Query(query): Query<ListAuditQuery>,
) -> Result<Json<AuditPageDto>, ApiError> {
    let requested_principal: Option<PrincipalId> =
        parse_optional_id(query.principal_id.as_deref())?;
    let principal_id = if auth.require_admin().is_ok() {
        requested_principal
    } else {
        if requested_principal.is_some_and(|pid| pid != auth.principal.id) {
            return Err(ApiError::forbidden(
                "policy.admin_required",
                "non-admin principals may only query their own audit entries",
                Some(PolicyLayerKind::Principal),
                Some("admin".to_owned()),
            ));
        }
        Some(auth.principal.id)
    };
    let account_id: Option<AccountId> = parse_optional_id(query.account_id.as_deref())?;
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, 200);
    let cursor = decode_cursor(query.cursor.as_deref())?;

    let page = auth
        .workspace
        .audit()
        .list_audit(principal_id, account_id, limit, cursor.as_ref())
        .await?;
    Ok(Json(AuditPageDto {
        items: page.items.into_iter().map(AuditEntryDto::from).collect(),
        next_cursor: encode_cursor(page.next_cursor),
        total_estimate: page.total_estimate,
    }))
}

/// Reverses an undoable audit entry within its 7-day retention window (`POST /v1/audit/{id}/undo`).
#[utoipa::path(
    post,
    path = "/v1/audit/{id}/undo",
    tag = "Approvals & Audit",
    params(("id" = String, Path, description = "Audit ID (aud_...)")),
    responses(
        (status = 200, description = "Audit action reversed", body = AuditEntryDto),
        (status = 403, description = "Not permitted to undo this entry", body = crate::problem::ProblemDetails),
        (status = 409, description = "Entry not undoable, already undone, or expired", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn undo_audit(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AuditEntryDto>, ApiError> {
    let audit_id: AuditId = parse_id(&id)?;
    let entry = auth.workspace.audit().undo_audit(audit_id).await?;
    state.flush_outbox_events().await;
    Ok(Json(AuditEntryDto::from(entry)))
}
