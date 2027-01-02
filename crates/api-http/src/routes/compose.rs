//! Endpoints behind a compose window: prefilled drafts, scheduled sends, sender identities,
//! signatures, templates, and recipient suggestions.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use contacts_engine::suggest_recipients;
use core_model::{AccountId, MessageId};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::dto::{
    DeleteResponse, DraftDto, DraftFromMessageRequest, RecipientSuggestionDto,
    SaveSenderIdentityRequest, SaveSignatureRequest, SaveTemplateRequest, ScheduledSendDto,
    SenderIdentityDto, SignatureDto, TemplateDto,
};
use crate::problem::{ApiError, parse_id, parse_optional_id};
use crate::state::AppState;

const DEFAULT_SUGGESTIONS: usize = 10;
const MAX_SUGGESTIONS: usize = 50;

/// Query parameters for `GET /v1/contacts/suggest`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct SuggestRecipientsQuery {
    /// Part of a name or address. Leave it out to get the people written to most.
    #[serde(default)]
    pub q: String,
    /// Uses the contacts of one account instead of every account the caller can read.
    pub account_id: Option<String>,
    /// Most suggestions to return (default 10, maximum 50).
    pub limit: Option<usize>,
}

/// Creates a draft that replies to or forwards a message.
///
/// The draft has the recipients, subject, and quoted text filled in, and a forward also carries
/// the original files. Edit it with `PATCH /v1/accounts/{acc}/drafts/{id}`, then send it.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/messages/{id}/draft",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "Message ID (msg_...)")
    ),
    request_body = DraftFromMessageRequest,
    responses(
        (status = 201, description = "Draft created", body = DraftDto),
        (status = 403, description = "Missing mail:draft capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Message not found", body = crate::problem::ProblemDetails),
        (status = 422, description = "The files to forward are larger than 15 MiB in total", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_draft_from_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
    Json(req): Json<DraftFromMessageRequest>,
) -> Result<(StatusCode, Json<DraftDto>), ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let message_id: MessageId = parse_id(&id)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let draft = mail.draft_from_message(message_id, req.kind.into()).await?;
    state.flush_outbox_events().await;
    Ok((StatusCode::CREATED, Json(draft.into())))
}

/// Lists outgoing mail that is waiting, failed, or may have been sent, soonest first.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/scheduled-sends",
    tag = "Drafts & Send",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Outgoing mail", body = [ScheduledSendDto]),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_scheduled_sends(
    auth: AuthContext,
    Path(acc): Path<String>,
) -> Result<Json<Vec<ScheduledSendDto>>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let sends = mail.list_scheduled_sends().await?;
    Ok(Json(sends.into_iter().map(Into::into).collect()))
}

/// Takes back a message before it is sent, or dismisses one that failed.
///
/// `deleted` is `false` if the message had already been sent or taken back. A draft that was
/// being sent is kept. Use a new `Idempotency-Key` to send the message again.
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/scheduled-sends/{id}",
    tag = "Drafts & Send",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        ("id" = String, Path, description = "The `automation_id` from the send response (aut_...)")
    ),
    responses(
        (status = 200, description = "Whether the message was taken back", body = DeleteResponse),
        (status = 403, description = "Missing mail:send capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "No such outgoing message", body = crate::problem::ProblemDetails),
        (status = 409, description = "The message is being sent right now", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn cancel_scheduled_send(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((acc, id)): Path<(String, String)>,
) -> Result<Json<DeleteResponse>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    let mail = auth.workspace.mail(acc_id).await?;
    let deleted = mail.cancel_scheduled_send(&id).await?;
    state.flush_outbox_events().await;
    Ok(Json(DeleteResponse { deleted, id }))
}

/// Suggests recipients, learned from the people you write to and hear from.
#[utoipa::path(
    get,
    path = "/v1/contacts/suggest",
    tag = "Drafts & Send",
    params(SuggestRecipientsQuery),
    responses(
        (status = 200, description = "Suggestions, best first", body = [RecipientSuggestionDto]),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn suggest_contacts(
    auth: AuthContext,
    Query(query): Query<SuggestRecipientsQuery>,
) -> Result<Json<Vec<RecipientSuggestionDto>>, ApiError> {
    let account_id: Option<AccountId> = parse_optional_id(query.account_id.as_deref())?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_SUGGESTIONS)
        .clamp(1, MAX_SUGGESTIONS);
    let found = suggest_recipients(&auth.workspace, &query.q, account_id, limit).await?;
    Ok(Json(found.into_iter().map(Into::into).collect()))
}

/// Defines list, create, replace, and delete endpoints for one kind of compose setting.
macro_rules! compose_setting_routes {
    (
        $name:literal, $path:literal, $write_capability:literal, $dto:ty, $request:ty,
        $list:ident => $list_fn:ident, $create:ident, $replace:ident => $save_fn:ident,
        $delete:ident => $delete_fn:ident
    ) => {
        #[doc = concat!("Lists every ", $name, " of an account.")]
        #[utoipa::path(
            get,
            summary = concat!("Lists every ", $name, " of an account."),
            path = concat!("/v1/accounts/{acc}/", $path),
            tag = "Compose Settings",
            params(("acc" = String, Path, description = "Account ID (acc_...)")),
            responses(
                (status = 200, description = concat!("Every ", $name, " of the account"), body = [$dto]),
                (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
            ),
            security(("bearer_auth" = []))
        )]
        pub async fn $list(
            auth: AuthContext,
            Path(acc): Path<String>,
        ) -> Result<Json<Vec<$dto>>, ApiError> {
            let mail = auth.workspace.mail(parse_id::<AccountId>(&acc)?).await?;
            let items = mail.$list_fn().await?;
            Ok(Json(items.into_iter().map(Into::into).collect()))
        }

        #[doc = concat!("Creates a ", $name, ".")]
        #[utoipa::path(
            post,
            summary = concat!("Creates a ", $name, "."),
            path = concat!("/v1/accounts/{acc}/", $path),
            tag = "Compose Settings",
            params(("acc" = String, Path, description = "Account ID (acc_...)")),
            request_body = $request,
            responses(
                (status = 201, description = "Created", body = $dto),
                (status = 403, description = concat!("Missing ", $write_capability, " capability"), body = crate::problem::ProblemDetails),
                (status = 422, description = "Invalid content", body = crate::problem::ProblemDetails)
            ),
            security(("bearer_auth" = []))
        )]
        pub async fn $create(
            auth: AuthContext,
            Path(acc): Path<String>,
            Json(req): Json<$request>,
        ) -> Result<(StatusCode, Json<$dto>), ApiError> {
            let mail = auth.workspace.mail(parse_id::<AccountId>(&acc)?).await?;
            let saved = mail.$save_fn(None, req.into()).await?;
            Ok((StatusCode::CREATED, Json(saved.into())))
        }

        #[doc = concat!("Replaces a ", $name, ". Fields left out return to their defaults.")]
        #[utoipa::path(
            put,
            summary = concat!("Replaces a ", $name, ". Fields left out return to their defaults."),
            path = concat!("/v1/accounts/{acc}/", $path, "/{id}"),
            tag = "Compose Settings",
            params(
                ("acc" = String, Path, description = "Account ID (acc_...)"),
                ("id" = String, Path, description = "ID from the list or create response")
            ),
            request_body = $request,
            responses(
                (status = 200, description = "Replaced", body = $dto),
                (status = 403, description = concat!("Missing ", $write_capability, " capability"), body = crate::problem::ProblemDetails),
                (status = 404, description = "Not found", body = crate::problem::ProblemDetails),
                (status = 422, description = "Invalid content", body = crate::problem::ProblemDetails)
            ),
            security(("bearer_auth" = []))
        )]
        pub async fn $replace(
            auth: AuthContext,
            Path((acc, id)): Path<(String, String)>,
            Json(req): Json<$request>,
        ) -> Result<Json<$dto>, ApiError> {
            let mail = auth.workspace.mail(parse_id::<AccountId>(&acc)?).await?;
            let saved = mail.$save_fn(Some(&id), req.into()).await?;
            Ok(Json(saved.into()))
        }

        #[doc = concat!("Deletes a ", $name, ".")]
        #[utoipa::path(
            delete,
            summary = concat!("Deletes a ", $name, "."),
            path = concat!("/v1/accounts/{acc}/", $path, "/{id}"),
            tag = "Compose Settings",
            params(
                ("acc" = String, Path, description = "Account ID (acc_...)"),
                ("id" = String, Path, description = "ID from the list or create response")
            ),
            responses(
                (status = 204, description = "Deleted"),
                (status = 403, description = concat!("Missing ", $write_capability, " capability"), body = crate::problem::ProblemDetails),
                (status = 404, description = "Not found", body = crate::problem::ProblemDetails)
            ),
            security(("bearer_auth" = []))
        )]
        pub async fn $delete(
            auth: AuthContext,
            Path((acc, id)): Path<(String, String)>,
        ) -> Result<StatusCode, ApiError> {
            let mail = auth.workspace.mail(parse_id::<AccountId>(&acc)?).await?;
            mail.$delete_fn(&id).await?;
            Ok(StatusCode::NO_CONTENT)
        }
    };
}

compose_setting_routes!(
    "signature", "signatures", "mail:draft:any", SignatureDto, SaveSignatureRequest,
    list_signatures => list_signatures, create_signature, replace_signature => save_signature,
    delete_signature => delete_signature
);

compose_setting_routes!(
    "sender identity", "identities", "admin", SenderIdentityDto, SaveSenderIdentityRequest,
    list_identities => list_sender_identities, create_identity, replace_identity => save_sender_identity,
    delete_identity => delete_sender_identity
);

compose_setting_routes!(
    "template", "templates", "mail:draft:any", TemplateDto, SaveTemplateRequest,
    list_templates => list_templates, create_template, replace_template => save_template,
    delete_template => delete_template
);
