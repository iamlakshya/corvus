//! Draft CRUD, preflight checks, and guarded outbound mail send/reply endpoints.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use core_model::{AccountId, DraftId, MessageId, ThreadId};
use engine::{
    DraftInput, DraftPatch, PreflightInput, ReplyMailRequest, SendMailRequest, SendOptions,
};

use crate::auth::AuthContext;
use crate::dto::{
    CreateDraftRequest, DeleteResponse, DraftDto, PatchDraftRequest, PreflightReportDto,
    PreflightRequest, ReplyMessageRequest, SendDraftRequest, SendMessageRequest, SendOutcomeDto,
};
use crate::problem::{ApiError, parse_id};
use crate::state::AppState;

/// Maximum accepted length in bytes for an `Idempotency-Key` header.
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

/// Extracts and validates the optional `Idempotency-Key` header (`1..=128` bytes,
/// ASCII `[A-Za-z0-9._-:]`). Rejects malformed headers with `400 Bad Request`.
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

/// Lists mutable drafts in `acc` visible to the caller.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/drafts",
    tag = "Drafts & Send",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Visible drafts", body = [DraftDto]),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_drafts(
    auth: AuthContext,
    Path(acc): Path<String>,
) -> Result<Json<Vec<DraftDto>>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let drafts = mail.list_drafts().await?;
    Ok(Json(drafts.into_iter().map(DraftDto::from).collect()))
}

/// Creates a new mutable draft owned by the authenticated principal.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/drafts",
    tag = "Drafts & Send",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = CreateDraftRequest,
    responses(
        (status = 201, description = "Draft created", body = DraftDto),
        (status = 403, description = "Missing mail:draft capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_draft(
    auth: AuthContext,
    Path(acc): Path<String>,
    Json(req): Json<CreateDraftRequest>,
) -> Result<(StatusCode, Json<DraftDto>), ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let thread_id = req
        .thread_id
        .as_deref()
        .map(parse_id::<ThreadId>)
        .transpose()?;
    let in_reply_to_message_id = req
        .in_reply_to_message_id
        .as_deref()
        .map(parse_id::<MessageId>)
        .transpose()?;
    let mail = auth.workspace.mail(acc_id).await?;
    let draft = mail
        .create_draft(DraftInput {
            thread_id,
            in_reply_to_message_id,
            from: req.from.map(Into::into),
            to: req.to.into_iter().map(Into::into).collect(),
            cc: req.cc.into_iter().map(Into::into).collect(),
            bcc: req.bcc.into_iter().map(Into::into).collect(),
            subject: req.subject,
            body_markdown: req.body_markdown,
            body_html: req.body_html,
            attachment_ids: Vec::new(),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(DraftDto::from(draft))))
}

/// Retrieves a single draft by ID (`dft_...`).
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/drafts/{id}",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Draft ID (dft_...)")
    ),
    responses(
        (status = 200, description = "Draft record", body = DraftDto),
        (status = 404, description = "Draft not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_draft(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<DraftDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let draft_id: DraftId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let draft = mail.get_draft(draft_id).await?;
    Ok(Json(DraftDto::from(draft)))
}

/// Patches an existing draft with atomic CAS principal ownership handoff.
#[utoipa::path(
    patch,
    path = "/v1/accounts/{acc}/drafts/{id}",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Draft ID (dft_...)")
    ),
    request_body = PatchDraftRequest,
    responses(
        (status = 200, description = "Draft updated", body = DraftDto),
        (status = 403, description = "Missing mail:draft capability", body = crate::problem::ProblemDetails),
        (status = 409, description = "Concurrent ownership CAS conflict", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn patch_draft(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<PatchDraftRequest>,
) -> Result<Json<DraftDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let draft_id: DraftId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let draft = mail
        .update_draft(
            draft_id,
            DraftPatch {
                from: req.from.map(|a| Some(a.into())),
                to: req.to.map(|v| v.into_iter().map(Into::into).collect()),
                cc: req.cc.map(|v| v.into_iter().map(Into::into).collect()),
                bcc: req.bcc.map(|v| v.into_iter().map(Into::into).collect()),
                subject: req.subject,
                body_markdown: req.body_markdown,
                body_html: req.body_html.map(Some),
                attachment_ids: None,
            },
        )
        .await?;
    Ok(Json(DraftDto::from(draft)))
}

/// Deletes an existing draft.
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/drafts/{id}",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Draft ID (dft_...)")
    ),
    responses(
        (status = 200, description = "Draft deleted", body = DeleteResponse),
        (status = 403, description = "Missing mail:draft capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Draft not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_draft(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let draft_id: DraftId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let deleted = mail.delete_draft(draft_id).await?;
    Ok(Json(DeleteResponse { deleted, id }))
}

/// Runs preflight checks (empty subject, unfilled template variables, forgotten attachment cues).
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/preflight",
    tag = "Drafts & Send",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = PreflightRequest,
    responses(
        (status = 200, description = "Preflight report", body = PreflightReportDto)
    ),
    security(("bearer_auth" = []))
)]
pub async fn preflight_message(
    auth: AuthContext,
    Path(acc): Path<String>,
    Json(req): Json<PreflightRequest>,
) -> Result<Json<PreflightReportDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let report = mail.preflight_message(&PreflightInput {
        subject: req.subject,
        body_text: req.body_text,
        attachment_count: req.attachment_count,
    });
    Ok(Json(PreflightReportDto::from(report)))
}

/// Composes and dispatches an outbound message through `GuardrailGate`, honoring `Idempotency-Key`.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/send",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("Idempotency-Key" = Option<String>, Header, description = "Optional deduplication key for safe retries")
    ),
    request_body = SendMessageRequest,
    responses(
        (status = 200, description = "Outbound message dispatched, scheduled, or queued for approval", body = SendOutcomeDto),
        (status = 403, description = "Policy or guardrail denied", body = crate::problem::ProblemDetails),
        (status = 409, description = "Idempotency key payload mismatch", body = crate::problem::ProblemDetails),
        (status = 429, description = "Outbound send rate limit exceeded", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn send_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(acc): Path<String>,
    headers: HeaderMap,
    Json(req): Json<SendMessageRequest>,
) -> Result<Json<SendOutcomeDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let idempotency_key = extract_idempotency_key(&headers)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let outcome = mail
        .send_message(SendMailRequest {
            from: req.from.map(Into::into),
            to: req.to.into_iter().map(Into::into).collect(),
            cc: req.cc.into_iter().map(Into::into).collect(),
            bcc: req.bcc.into_iter().map(Into::into).collect(),
            reply_to: req.reply_to.into_iter().map(Into::into).collect(),
            subject: req.subject,
            body_markdown: req.body_markdown,
            body_html: req.body_html,
            attachments: Vec::new(),
            reply_context: None,
            reply_target_safety: None,
            draft_id: None,
            options: SendOptions {
                idempotency_key,
                undo_send_secs: req.undo_send_secs,
                send_at: req.send_at,
                override_auto_reply_block: req.override_auto_reply_block,
                ..SendOptions::default()
            },
        })
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(SendOutcomeDto::from(outcome)))
}

/// Composes and sends an RFC 5322 threaded reply to an existing message.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/reply",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Parent message ID (msg_...)"),
        ("Idempotency-Key" = Option<String>, Header, description = "Optional deduplication key")
    ),
    request_body = ReplyMessageRequest,
    responses(
        (status = 200, description = "Reply dispatched, scheduled, or queued for approval", body = SendOutcomeDto),
        (status = 403, description = "Policy or guardrail denied", body = crate::problem::ProblemDetails),
        (status = 404, description = "Parent message not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn reply_to_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<ReplyMessageRequest>,
) -> Result<Json<SendOutcomeDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let parent_id: MessageId = parse_id(&id)?;
    let idempotency_key = extract_idempotency_key(&headers)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let outcome = mail
        .reply_to_message(
            parent_id,
            ReplyMailRequest {
                reply_all: req.reply_all,
                from: req.from.map(Into::into),
                extra_to: req.extra_to.into_iter().map(Into::into).collect(),
                extra_cc: req.extra_cc.into_iter().map(Into::into).collect(),
                bcc: req.bcc.into_iter().map(Into::into).collect(),
                subject_override: req.subject_override,
                body_markdown: req.body_markdown,
                body_html: req.body_html,
                attachments: Vec::new(),
                options: SendOptions {
                    idempotency_key,
                    undo_send_secs: req.undo_send_secs,
                    send_at: req.send_at,
                    override_auto_reply_block: req.override_auto_reply_block,
                    ..SendOptions::default()
                },
            },
        )
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(SendOutcomeDto::from(outcome)))
}

/// Sends an existing draft through `GuardrailGate`, honoring `Idempotency-Key`.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/drafts/{id}/send",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Draft ID (dft_...)"),
        ("Idempotency-Key" = Option<String>, Header, description = "Optional deduplication key")
    ),
    request_body = SendDraftRequest,
    responses(
        (status = 200, description = "Draft dispatched, scheduled, or queued for approval", body = SendOutcomeDto),
        (status = 403, description = "Policy or guardrail denied", body = crate::problem::ProblemDetails),
        (status = 404, description = "Draft not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn send_draft(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    headers: HeaderMap,
    req: Option<Json<SendDraftRequest>>,
) -> Result<Json<SendOutcomeDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let draft_id: DraftId = parse_id(&id)?;
    let idempotency_key = extract_idempotency_key(&headers)?;
    let body = req.map(|Json(v)| v).unwrap_or_default();
    let mail = auth.workspace.mail(acc_id).await?;
    let outcome = mail
        .send_draft(
            draft_id,
            SendOptions {
                idempotency_key,
                undo_send_secs: body.undo_send_secs,
                send_at: body.send_at,
                override_auto_reply_block: body.override_auto_reply_block,
                ..SendOptions::default()
            },
        )
        .await?;
    state.flush_outbox_events().await;
    Ok(Json(SendOutcomeDto::from(outcome)))
}
