//! Bulk triage, and undoing several changes at once.

use axum::Json;
use axum::extract::{Path, State};
use core_model::{AccountId, AuditId, MessageId, ThreadId};

use crate::auth::AuthContext;
use crate::dto::{BulkTriageRequest, BulkTriageResponse, BulkUndoRequest, BulkUndoResponse};
use crate::problem::{ApiError, parse_id};
use crate::state::AppState;

/// Most entries one undo request may list, the same as a bulk change produces at most.
const MAX_BULK_UNDO: usize = engine::MAX_BULK_MESSAGES;

/// Applies one action to up to 200 messages, or to whole threads. Every change can be undone for
/// 7 days.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/bulk",
    tag = "Mail",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = BulkTriageRequest,
    responses(
        (status = 200, description = "Messages changed, and any that could not be", body = BulkTriageResponse),
        (status = 400, description = "No messages or threads listed", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing the capability for this action", body = crate::problem::ProblemDetails),
        (status = 404, description = "A listed thread, or every listed message, was not found", body = crate::problem::ProblemDetails),
        (status = 422, description = "More than 200 messages", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn bulk_triage(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(acc): Path<String>,
    Json(req): Json<BulkTriageRequest>,
) -> Result<Json<BulkTriageResponse>, ApiError> {
    if req.message_ids.is_empty() && req.thread_ids.is_empty() {
        return Err(ApiError::bad_request(
            "mail.bulk.nothing_selected",
            "list at least one message or thread",
        ));
    }
    let acc_id: AccountId = parse_id(&acc)?;
    let action = req.triage_action()?;
    let message_ids = parse_all::<MessageId>(&req.message_ids)?;
    let thread_ids = parse_all::<ThreadId>(&req.thread_ids)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let receipt = mail.triage_many(&action, &message_ids, &thread_ids).await;
    // Some messages may have changed even if the request failed part way.
    state.flush_outbox_events().await;
    Ok(Json(receipt?.into()))
}

/// Undoes up to 200 changes, such as everything one bulk request did.
#[utoipa::path(
    post,
    path = "/v1/audit/undo",
    tag = "Approvals & Audit",
    request_body = BulkUndoRequest,
    responses(
        (status = 200, description = "Changes undone, and any that could not be", body = BulkUndoResponse),
        (status = 400, description = "No entries, or more than 200", body = crate::problem::ProblemDetails),
        (status = 409, description = "No listed entry can be undone any more", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn bulk_undo(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<BulkUndoRequest>,
) -> Result<Json<BulkUndoResponse>, ApiError> {
    if req.audit_ids.is_empty() || req.audit_ids.len() > MAX_BULK_UNDO {
        return Err(ApiError::bad_request(
            "audit.undo.invalid_count",
            format!("list between 1 and {MAX_BULK_UNDO} audit entries"),
        ));
    }
    let audit_ids = parse_all::<AuditId>(&req.audit_ids)?;
    let receipt = auth.workspace.audit().undo_many(&audit_ids).await;
    state.flush_outbox_events().await;
    Ok(Json(receipt?.into()))
}

fn parse_all<T>(ids: &[String]) -> Result<Vec<T>, ApiError>
where
    T: std::str::FromStr<Err = core_model::IdParseError>,
{
    ids.iter().map(|id| parse_id(id)).collect()
}
