//! Standard Webhooks v1 subscription CRUD and dual-secret rotation endpoints.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::Utc;
use core_model::{AccountId, PermissionSet, PolicyLayerKind, ResourceScope, WebhookId};
use runtime_net::IpPolicy;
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

/// Lists registered Standard Webhooks v1 subscriptions visible to the caller's scope.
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
    require_webhook_management(&auth)?;
    let all = state.engine.storage().outbox.list_webhooks().await?;
    let visible = all
        .into_iter()
        .filter(|w| webhook_visible_to_scope(w, &auth))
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
    require_webhook_management(&auth)?;
    validate_webhook_event_types(&auth, &req.event_types)?;
    let payload_mode = parse_webhook_payload_mode(&req.payload_mode)?;
    if payload_mode == WebhookPayloadMode::Context {
        auth.require_workspace_capability(PermissionSet::WEBHOOKS_CONTEXT)?;
    }

    validate_webhook_url(&req.url, state.engine.runtime().policy())?;
    let targets_human = event_patterns_target_human_plane(&req.event_types);
    let account_ids = parse_and_validate_webhook_accounts(&req.account_ids, &auth, targets_human)?;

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
    require_webhook_management(&auth)?;
    let webhook_id: WebhookId = parse_id(&id)?;
    let mut sub = load_visible_webhook(&state, webhook_id, &id, &auth).await?;

    if let Some(url) = req.url {
        validate_webhook_url(&url, state.engine.runtime().policy())?;
        sub.url = url;
    }
    if let Some(event_types) = req.event_types {
        validate_webhook_event_types(&auth, &event_types)?;
        sub.event_types = event_types;
    }
    let targets_human = event_patterns_target_human_plane(&sub.event_types);
    if let Some(account_ids) = req.account_ids {
        sub.account_ids = parse_and_validate_webhook_accounts(&account_ids, &auth, targets_human)?;
    } else if targets_human
        && sub.account_ids.is_empty()
        && is_account_scope_restricted(&auth.principal.scope)
    {
        return Err(ApiError::forbidden(
            "webhook.account_scope_required",
            "account-scoped principals must explicitly specify visible account_ids for webhooks",
            Some(PolicyLayerKind::Principal),
            Some("webhooks:manage".to_owned()),
        ));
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
    require_webhook_management(&auth)?;
    let webhook_id: WebhookId = parse_id(&id)?;
    let _ = load_visible_webhook(&state, webhook_id, &id, &auth).await?;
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
    require_webhook_management(&auth)?;
    let webhook_id: WebhookId = parse_id(&id)?;
    let mut sub = load_visible_webhook(&state, webhook_id, &id, &auth).await?;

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

fn require_webhook_management(auth: &AuthContext) -> Result<(), ApiError> {
    auth.require_workspace_capability(PermissionSet::WEBHOOKS_MANAGE)?;
    // Webhooks filter at account granularity, so container-restricted principals must not
    // manage account-wide webhooks that could exfiltrate events from denied containers.
    let scope = &auth.principal.scope;
    if scope.allowed_containers.is_some() || !scope.denied_containers.is_empty() {
        return Err(ApiError::forbidden(
            "webhook.container_scope_restricted",
            "principals with container scope restrictions cannot manage account-wide webhooks",
            Some(PolicyLayerKind::Principal),
            Some("webhooks:manage".to_owned()),
        ));
    }
    Ok(())
}

fn is_agent_mail_event_pattern(pat: &str) -> bool {
    pat.trim().to_ascii_lowercase().starts_with("agent_mail")
}

fn event_patterns_target_agent_mail(event_types: &[String]) -> bool {
    event_types.iter().any(|p| is_agent_mail_event_pattern(p))
}

fn event_patterns_target_human_plane(event_types: &[String]) -> bool {
    event_types.is_empty() || event_types.iter().any(|p| !is_agent_mail_event_pattern(p))
}

/// P0-4: Enforces plane isolation on webhook event subscriptions:
/// - Any pattern targeting `agent_mail*` requires `AGENT_MAIL_ADMIN`.
/// - Wildcard (`[]`, `"*"`) or non-`agent_mail*` patterns require human-plane capability
///   (`HUMAN_PLANE_READ | ADMIN`).
fn validate_webhook_event_types(
    auth: &AuthContext,
    event_types: &[String],
) -> Result<(), ApiError> {
    if event_patterns_target_agent_mail(event_types) {
        auth.require_workspace_capability(PermissionSet::AGENT_MAIL_ADMIN)?;
    }
    if event_patterns_target_human_plane(event_types)
        && !auth
            .has_any_workspace_capability(PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN)
    {
        return Err(ApiError::forbidden(
            "policy.human_plane_denied",
            "caller principal lacks human-plane capability to subscribe to human-plane webhook events",
            Some(PolicyLayerKind::Principal),
            Some("mail:read".to_owned()),
        ));
    }
    Ok(())
}

fn is_account_scope_restricted(scope: &ResourceScope) -> bool {
    scope.allowed_accounts.is_some() || !scope.denied_accounts.is_empty()
}

fn webhook_visible_to_scope(sub: &WebhookSubscription, auth: &AuthContext) -> bool {
    let targets_agent = event_patterns_target_agent_mail(&sub.event_types);
    let targets_human = event_patterns_target_human_plane(&sub.event_types);

    if targets_agent && !auth.has_workspace_capability(PermissionSet::AGENT_MAIL_ADMIN) {
        return false;
    }
    if targets_human
        && !auth
            .has_any_workspace_capability(PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN)
    {
        return false;
    }

    let scope = &auth.principal.scope;
    if !targets_human || !is_account_scope_restricted(scope) {
        return true;
    }
    !sub.account_ids.is_empty()
        && sub
            .account_ids
            .iter()
            .all(|aid| scope.is_account_visible(*aid))
}

async fn load_visible_webhook(
    state: &AppState,
    webhook_id: WebhookId,
    raw_id: &str,
    auth: &AuthContext,
) -> Result<WebhookSubscription, ApiError> {
    let sub = state
        .engine
        .storage()
        .outbox
        .get_webhook(webhook_id)
        .await?
        .ok_or_else(|| ApiError::not_found("webhook", raw_id))?;
    if !webhook_visible_to_scope(&sub, auth) {
        return Err(ApiError::not_found("webhook", raw_id));
    }
    Ok(sub)
}

fn parse_and_validate_webhook_accounts(
    raw_ids: &[String],
    auth: &AuthContext,
    targets_human_plane: bool,
) -> Result<Vec<AccountId>, ApiError> {
    let scope = &auth.principal.scope;
    if raw_ids.is_empty() {
        if targets_human_plane && is_account_scope_restricted(scope) {
            return Err(ApiError::forbidden(
                "webhook.account_scope_required",
                "account-scoped principals must explicitly specify visible account_ids for webhooks",
                Some(PolicyLayerKind::Principal),
                Some("webhooks:manage".to_owned()),
            ));
        }
        return Ok(Vec::new());
    }
    if !auth.has_any_workspace_capability(PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN) {
        return Err(ApiError::forbidden(
            "policy.human_plane_denied",
            "caller principal lacks human-plane capability to bind webhooks to human accounts",
            Some(PolicyLayerKind::Principal),
            Some("mail:read".to_owned()),
        ));
    }
    raw_ids
        .iter()
        .map(|raw| {
            let aid: AccountId = parse_id(raw)?;
            if !scope.is_account_visible(aid) {
                return Err(ApiError::not_found("account", raw));
            }
            Ok(aid)
        })
        .collect()
}

/// Validates a webhook target URL against SSRF policy: requires `https://` unless the host
/// is explicitly allowlisted in `policy.allowed_hosts` with `allow_http_scheme`, and enforces
/// `IpPolicy::verify_url` (blocking loopback, link-local/IMDS, private CIDRs, and credentials).
fn validate_webhook_url(raw: &str, policy: &IpPolicy) -> Result<(), ApiError> {
    let parsed = Url::parse(raw).map_err(|e| {
        ApiError::bad_request("webhook.invalid_url", format!("invalid webhook URL: {e}"))
    })?;

    let host_allowlisted = parsed.host_str().is_some_and(|h| {
        let norm = h.trim_end_matches('.').to_ascii_lowercase();
        policy
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&norm))
    });

    match parsed.scheme() {
        "https" => {}
        "http" if policy.allow_http_scheme && host_allowlisted => {}
        "http" => {
            return Err(ApiError::bad_request(
                "webhook.https_required",
                "webhook URL must use https:// unless host is explicitly allowlisted",
            ));
        }
        other => {
            return Err(ApiError::bad_request(
                "webhook.invalid_scheme",
                format!("unsupported webhook URL scheme '{other}'; expected https://"),
            ));
        }
    }

    policy.verify_url(&parsed).map_err(|err| {
        ApiError::bad_request(
            "webhook.ssrf_blocked",
            format!("webhook URL rejected by SSRF policy: {err}"),
        )
    })?;

    Ok(())
}
