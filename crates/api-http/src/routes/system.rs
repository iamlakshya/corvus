//! Health, readiness, the guide for agents (`/llms.txt`), caller capabilities, and live L1
//! instance policy endpoints.

use axum::Json;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use chrono::Utc;
use core_model::{PermissionSet, PolicyLayer, PolicyLayerKind};
use futures::future::try_join_all;

use crate::auth::AuthContext;
use crate::dto::{
    AccountCapabilityDto, BackendCapabilitiesDto, CapabilitiesResponse, HealthzResponse,
    PolicyLayerDto, ReadyzResponse, UpdatePolicyRequest, actor_kind_to_str, capability_names_vec,
    parse_capability_list, parse_preset, send_mode_to_str,
};
use crate::problem::ApiError;
use crate::state::AppState;

const LLMS_TXT_BODY: &str = include_str!("../llms.txt");

/// Explains to an agent how to read and answer email through this server (`GET /llms.txt`).
#[utoipa::path(
    get,
    path = "/llms.txt",
    tag = "System",
    responses(
        (status = 200, description = "A short guide for agents", content_type = "text/plain; charset=utf-8", body = String)
    )
)]
pub async fn llms_txt() -> impl IntoResponse {
    ([(CONTENT_TYPE, "text/plain; charset=utf-8")], LLMS_TXT_BODY)
}

/// Unauthenticated liveness probe (`GET /healthz`).
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "System",
    responses(
        (status = 200, description = "Service is alive", body = HealthzResponse)
    )
)]
pub async fn healthz(State(state): State<AppState>) -> Json<HealthzResponse> {
    let uptime_secs = (Utc::now() - state.started_at).num_seconds().max(0);
    Json(HealthzResponse {
        status: "ok".to_owned(),
        service: "corvusd".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        uptime_secs,
    })
}

/// Unauthenticated readiness probe verifying active storage backend health (`GET /readyz`).
#[utoipa::path(
    get,
    path = "/readyz",
    tag = "System",
    responses(
        (status = 200, description = "Storage backend is healthy and ready", body = ReadyzResponse),
        (status = 503, description = "Storage backend unavailable", body = crate::problem::ProblemDetails)
    )
)]
pub async fn readyz(State(state): State<AppState>) -> Result<Json<ReadyzResponse>, ApiError> {
    let health = state
        .engine
        .storage()
        .accounts
        .health_check()
        .await
        .map_err(|err| {
            ApiError::service_unavailable("storage.unhealthy", err.to_string(), Some(2))
        })?;
    if !health.healthy {
        return Err(ApiError::service_unavailable(
            "storage.unhealthy",
            health
                .detail
                .unwrap_or_else(|| "storage health check reported unhealthy".to_owned()),
            Some(2),
        ));
    }
    Ok(Json(ReadyzResponse::from(health)))
}

/// Returns the caller's effective capabilities across visible accounts plus backend capabilities.
#[utoipa::path(
    get,
    path = "/v1/capabilities",
    tag = "System",
    responses(
        (status = 200, description = "Caller effective permissions and backend capabilities", body = CapabilitiesResponse),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_capabilities(
    auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<CapabilitiesResponse>, ApiError> {
    let instance_policy = state.engine.instance_policy();
    let effective_workspace_caps = auth.workspace_capabilities();

    let account_caps = if effective_workspace_caps.intersects(PermissionSet::READ_ACCESS) {
        let visible_accounts = auth.workspace.accounts().list_accounts(None).await?;
        let workspace = &auth.workspace;
        let summaries = try_join_all(
            visible_accounts
                .into_iter()
                .map(|acc| workspace.effective_capabilities(acc.id)),
        )
        .await?;
        summaries
            .into_iter()
            .map(AccountCapabilityDto::from)
            .collect()
    } else {
        Vec::new()
    };

    let principal_caps = capability_names_vec(effective_workspace_caps);

    Ok(Json(CapabilitiesResponse {
        principal_id: auth.principal.id.to_string(),
        principal_name: auth.principal.name,
        actor_kind: actor_kind_to_str(auth.principal.actor_kind).to_owned(),
        send_mode: send_mode_to_str(auth.principal.send_mode).to_owned(),
        instance_policy: PolicyLayerDto::from(&instance_policy),
        principal_capabilities: principal_caps,
        backend: BackendCapabilitiesDto::from(state.engine.storage().capabilities),
        accounts: account_caps,
    }))
}

/// Returns the active L1 instance policy (defaults to `PermissionPreset::Standard`).
#[utoipa::path(
    get,
    path = "/v1/policy",
    tag = "System",
    responses(
        (status = 200, description = "Current L1 instance policy", body = PolicyLayerDto),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_policy(_auth: AuthContext, State(state): State<AppState>) -> Json<PolicyLayerDto> {
    let current = state.engine.instance_policy();
    Json(PolicyLayerDto::from(&current))
}

/// Live-reconfigures the L1 instance policy without restarting `corvusd`.
#[utoipa::path(
    put,
    path = "/v1/policy",
    tag = "System",
    request_body = UpdatePolicyRequest,
    responses(
        (status = 200, description = "Updated L1 instance policy", body = PolicyLayerDto),
        (status = 400, description = "Invalid preset or capability name", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_policy(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<UpdatePolicyRequest>,
) -> Result<Json<PolicyLayerDto>, ApiError> {
    // Checked against principal policy so an admin can also recover L1 from a restrictive preset.
    if !auth
        .principal
        .policy
        .resolve()
        .contains(PermissionSet::ADMIN)
    {
        return Err(ApiError::forbidden(
            "policy.admin_required",
            "principal must hold the 'admin' capability to reconfigure L1 instance policy",
            Some(PolicyLayerKind::Principal),
            Some("admin".to_owned()),
        ));
    }

    let next_policy = PolicyLayer {
        preset: parse_preset(&req.preset)?,
        allow_extra: parse_capability_list(&req.allow_extra)?,
        forbid: parse_capability_list(&req.forbid)?,
    };
    state.engine.set_instance_policy(next_policy.clone());
    Ok(Json(PolicyLayerDto::from(&next_policy)))
}
