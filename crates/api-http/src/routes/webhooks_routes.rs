//! Standard Webhooks v1 subscription CRUD and dual-secret rotation endpoints.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::Utc;
use core_model::{AccountId, PermissionSet, WebhookId};
use storage_core::{WebhookPayloadMode, WebhookSubscription};
use url::Url;

use crate::auth::AuthContext;
use crate::dto::{
    CreateWebhookRequest, DeleteResponse, PatchWebhookRequest, WebhookDto,
    WebhookWithSecretResponse, parse_webhook_payload_mode,
};
use crate::problem::{ApiError, parse_id};
use crate::state::AppState;
use crate::webhooks::{generate_webhook_secret, seal_webhook_secret};

/// Lists registered Standard Webhooks v1 subscriptions.
#[utoipa::path(
    get,
    path = "/v1/webhooks",
    tag = "Webhooks",
    responses(
        (status = 200, description = "Registered webhook subscriptions", body = [WebhookDto]),
        (status = 403, description = "Missing webhooks:manage capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_webhooks(
    auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<Vec<WebhookDto>>, ApiError> {
    auth.require_workspace_capability(PermissionSet::WEBHOOKS_MANAGE)?;
    let all = state.engine.storage().outbox.list_webhooks().await?;
    let visible = all
        .into_iter()
        .filter(|w| {
            w.account_ids.is_empty()
                || w.account_ids
                    .iter()
                    .all(|aid| auth.principal.scope.is_account_visible(*aid))
        })
        .map(WebhookDto::from)
        .collect();
    Ok(Json(visible))
}

/// Creates a new Standard Webhooks v1 subscription and returns its one-time signing secret.
#[utoipa::path(
    post,
    path = "/v1/webhooks",
    tag = "Webhooks",
    request_body = CreateWebhookRequest,
    responses(
        (status = 201, description = "Webhook created with signing secret", body = WebhookWithSecretResponse),
        (status = 400, description = "Invalid webhook URL or parameters", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing webhooks:manage or webhooks:write:context", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_webhook(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<CreateWebhookRequest>,
) -> Result<(StatusCode, Json<WebhookWithSecretResponse>), ApiError> {
    auth.require_workspace_capability(PermissionSet::WEBHOOKS_MANAGE)?;
    let payload_mode = parse_webhook_payload_mode(&req.payload_mode)?;
    if payload_mode == WebhookPayloadMode::Context {
        auth.require_workspace_capability(PermissionSet::WEBHOOKS_CONTEXT)?;
    }

    validate_webhook_url(&req.url)?;

    let account_ids = req
        .account_ids
        .iter()
        .map(|raw| {
            let aid: AccountId = parse_id(raw)?;
            if !auth.principal.scope.is_account_visible(aid) {
                return Err(ApiError::not_found("account", raw));
            }
            Ok(aid)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let webhook_id = WebhookId::new_v7();
    let signing_secret = generate_webhook_secret();
    let secret_ref = seal_webhook_secret(
        state.engine.storage().vault.as_ref(),
        webhook_id,
        &signing_secret,
    )
    .await
    .map_err(|e| ApiError::bad_request("webhook.secret_seal_failed", e.to_string()))?;

    let now = Utc::now();
    let sub = WebhookSubscription {
        id: webhook_id,
        url: req.url,
        secret_ref,
        previous_secret_ref: None,
        event_types: req.event_types,
        account_ids,
        payload_mode,
        filter_expr: req.filter_expr,
        enabled: req.enabled,
        consecutive_failures: 0,
        created_at: now,
        updated_at: now,
    };

    state.engine.storage().outbox.upsert_webhook(&sub).await?;

    Ok((
        StatusCode::CREATED,
        Json(WebhookWithSecretResponse {
            webhook: WebhookDto::from(sub),
            signing_secret,
        }),
    ))
}

/// Updates an existing webhook subscription (`PATCH /v1/webhooks/{id}`).
#[utoipa::path(
    patch,
    path = "/v1/webhooks/{id}",
    tag = "Webhooks",
    params(("id" = String, Path, description = "Webhook ID (whk_...)")),
    request_body = PatchWebhookRequest,
    responses(
        (status = 200, description = "Webhook updated", body = WebhookDto),
        (status = 403, description = "Missing webhooks:manage capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Webhook not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn patch_webhook(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PatchWebhookRequest>,
) -> Result<Json<WebhookDto>, ApiError> {
    auth.require_workspace_capability(PermissionSet::WEBHOOKS_MANAGE)?;
    let webhook_id: WebhookId = parse_id(&id)?;
    let mut sub = state
        .engine
        .storage()
        .outbox
        .get_webhook(webhook_id)
        .await?
        .ok_or_else(|| ApiError::not_found("webhook", &id))?;

    if let Some(url) = req.url {
        validate_webhook_url(&url)?;
        sub.url = url;
    }
    if let Some(event_types) = req.event_types {
        sub.event_types = event_types;
    }
    if let Some(account_ids) = req.account_ids {
        sub.account_ids = account_ids
            .iter()
            .map(|raw| {
                let aid: AccountId = parse_id(raw)?;
                if !auth.principal.scope.is_account_visible(aid) {
                    return Err(ApiError::not_found("account", raw));
                }
                Ok(aid)
            })
            .collect::<Result<Vec<_>, _>>()?;
    }
    if let Some(mode_raw) = req.payload_mode {
        let mode = parse_webhook_payload_mode(&mode_raw)?;
        if mode == WebhookPayloadMode::Context {
            auth.require_workspace_capability(PermissionSet::WEBHOOKS_CONTEXT)?;
        }
        sub.payload_mode = mode;
    }
    if let Some(filter) = req.filter_expr {
        sub.filter_expr = if filter.trim().is_empty() {
            None
        } else {
            Some(filter)
        };
    }
    if let Some(enabled) = req.enabled {
        sub.enabled = enabled;
    }
    sub.updated_at = Utc::now();

    state.engine.storage().outbox.upsert_webhook(&sub).await?;
    Ok(Json(WebhookDto::from(sub)))
}

/// Deletes a webhook subscription (`DELETE /v1/webhooks/{id}`).
#[utoipa::path(
    delete,
    path = "/v1/webhooks/{id}",
    tag = "Webhooks",
    params(("id" = String, Path, description = "Webhook ID (whk_...)")),
    responses(
        (status = 200, description = "Webhook deleted", body = DeleteResponse),
        (status = 403, description = "Missing webhooks:manage capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Webhook not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_webhook(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<DeleteResponse>, ApiError> {
    auth.require_workspace_capability(PermissionSet::WEBHOOKS_MANAGE)?;
    let webhook_id: WebhookId = parse_id(&id)?;
    let deleted = state
        .engine
        .storage()
        .outbox
        .delete_webhook(webhook_id)
        .await?;
    if !deleted {
        return Err(ApiError::not_found("webhook", &id));
    }
    Ok(Json(DeleteResponse { deleted, id }))
}

/// Rotates a webhook's signing secret, retaining the prior secret as `previous_secret_ref`
/// so deliveries sign with BOTH secrets simultaneously during zero-downtime consumer rollover.
#[utoipa::path(
    post,
    path = "/v1/webhooks/{id}/rotate-secret",
    tag = "Webhooks",
    params(("id" = String, Path, description = "Webhook ID (whk_...)")),
    responses(
        (status = 200, description = "New primary signing secret minted (previous secret retained for dual-signature grace period)", body = WebhookWithSecretResponse),
        (status = 403, description = "Missing webhooks:manage capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Webhook not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn rotate_webhook_secret(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<WebhookWithSecretResponse>, ApiError> {
    auth.require_workspace_capability(PermissionSet::WEBHOOKS_MANAGE)?;
    let webhook_id: WebhookId = parse_id(&id)?;
    let mut sub = state
        .engine
        .storage()
        .outbox
        .get_webhook(webhook_id)
        .await?
        .ok_or_else(|| ApiError::not_found("webhook", &id))?;

    let new_secret = generate_webhook_secret();
    let new_ref = seal_webhook_secret(
        state.engine.storage().vault.as_ref(),
        webhook_id,
        &new_secret,
    )
    .await
    .map_err(|e| ApiError::bad_request("webhook.secret_seal_failed", e.to_string()))?;

    sub.previous_secret_ref = Some(sub.secret_ref);
    sub.secret_ref = new_ref;
    sub.updated_at = Utc::now();

    state.engine.storage().outbox.upsert_webhook(&sub).await?;

    Ok(Json(WebhookWithSecretResponse {
        webhook: WebhookDto::from(sub),
        signing_secret: new_secret,
    }))
}

fn validate_webhook_url(raw: &str) -> Result<(), ApiError> {
    let parsed = Url::parse(raw).map_err(|e| {
        ApiError::bad_request("webhook.invalid_url", format!("invalid webhook URL: {e}"))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::bad_request(
            "webhook.invalid_scheme",
            "webhook URL must use http:// or https://",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ApiError::bad_request(
            "webhook.missing_host",
            "webhook URL must specify a host",
        ));
    }
    Ok(())
}
