//! Full message content, attachment downloads, and the files attached to drafts.

use axum::Json;
use axum::extract::{Path, Query};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use core_model::{AccountId, AttachmentId, DraftId, MessageId};
use engine::NewAttachment;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::dto::{AttachmentDto, MessageContentDto};
use crate::problem::{ApiError, parse_id};

const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";

/// Query parameters for `POST /v1/accounts/{acc}/drafts/{id}/attachments`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct AddAttachmentQuery {
    pub filename: String,
}

/// Returns the full body of a message and lists its attachments.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/messages/{id}/content",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    responses(
        (status = 200, description = "Message body and attachment list", body = MessageContentDto),
        (status = 404, description = "Message not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_message_content(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<MessageContentDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let message_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    Ok(Json(mail.get_message_content(message_id).await?.into()))
}

/// Downloads an attachment of a message or draft.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/attachments/{id}",
    tag = "Mail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Attachment ID (att_...)")
    ),
    responses(
        (status = 200, description = "File data", body = Vec<u8>, content_type = "application/octet-stream"),
        (status = 404, description = "Attachment not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn download_attachment(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let attachment_id: AttachmentId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let file = mail.get_attachment(attachment_id).await?;

    let content_type = HeaderValue::try_from(file.meta.mime_type)
        .unwrap_or(HeaderValue::from_static(DEFAULT_CONTENT_TYPE));
    let filename = file.meta.filename.unwrap_or(id);
    let encoded_name = utf8_percent_encode(&filename, NON_ALPHANUMERIC);
    // The file comes from a stranger, so browsers must save it instead of opening it here.
    let disposition = format!("attachment; filename*=UTF-8''{encoded_name}");
    Ok((
        [(CONTENT_TYPE, content_type)],
        [
            (CONTENT_DISPOSITION, disposition.as_str()),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        file.data,
    )
        .into_response())
}

/// Lists the files attached to a draft.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/drafts/{id}/attachments",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Draft ID (dft_...)")
    ),
    responses(
        (status = 200, description = "Attached files", body = [AttachmentDto]),
        (status = 404, description = "Draft not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_draft_attachments(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<Vec<AttachmentDto>>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let draft_id: DraftId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let attached = mail.list_draft_attachments(draft_id).await?;
    Ok(Json(attached.into_iter().map(Into::into).collect()))
}

/// Attaches the request body as a file to a draft. It goes out when the draft is sent.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/drafts/{id}/attachments",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Draft ID (dft_...)"),
        AddAttachmentQuery
    ),
    request_body(
        content = Vec<u8>,
        content_type = "application/octet-stream",
        description = "File data, with the file's own type in `Content-Type`. All files on one draft may total 15 MiB."
    ),
    responses(
        (status = 201, description = "File attached", body = AttachmentDto),
        (status = 403, description = "Missing mail:draft capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Draft not found", body = crate::problem::ProblemDetails),
        (status = 413, description = "File larger than the limit"),
        (status = 422, description = "Invalid name or type, or too much data on this draft", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn add_draft_attachment(
    auth: AuthContext,
    Path((acc, id)): Path<(String, String)>,
    Query(query): Query<AddAttachmentQuery>,
    headers: HeaderMap,
    data: Bytes,
) -> Result<(StatusCode, Json<AttachmentDto>), ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let draft_id: DraftId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let attached = mail
        .add_draft_attachment(
            draft_id,
            NewAttachment {
                filename: query.filename,
                mime_type: media_type(&headers).to_owned(),
                data,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(attached.into())))
}

/// Removes a file from a draft.
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/drafts/{id}/attachments/{attachment_id}",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Draft ID (dft_...)"),
        ("attachment_id" = String, Path, description = "Attachment ID (att_...)")
    ),
    responses(
        (status = 204, description = "File removed"),
        (status = 403, description = "Missing mail:draft capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Draft or attachment not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn remove_draft_attachment(
    auth: AuthContext,
    Path((acc, id, attachment_id)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let draft_id: DraftId = parse_id(&id)?;
    let attachment_id: AttachmentId = parse_id(&attachment_id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    mail.remove_draft_attachment(draft_id, attachment_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The `type/subtype` of `Content-Type`, without parameters such as `charset`.
fn media_type(headers: &HeaderMap) -> &str {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map_or(DEFAULT_CONTENT_TYPE, str::trim)
}
