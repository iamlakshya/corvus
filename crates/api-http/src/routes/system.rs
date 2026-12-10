//! Health, readiness, caller capabilities, and live L1 instance policy endpoints.

use axum::Json;
use axum::extract::State;
use chrono::Utc;
use core_model::PolicyLayer;

use crate::auth::AuthContext;
use crate::dto::{
    AccountCapabilityDto, BackendCapabilitiesDto, CapabilitiesResponse, HealthzResponse,
    PolicyLayerDto, ReadyzResponse, UpdatePolicyRequest, actor_kind_to_str, send_mode_to_str,
};
use crate::problem::ApiError;
use crate::state::AppState;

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
    let visible_accounts = auth.workspace.accounts().list_accounts(None).await?;
    let mut account_caps = Vec::with_capacity(visible_accounts.len());
    for acc in visible_accounts {
        let summary = auth.workspace.effective_capabilities(acc.id).await?;
        account_caps.push(AccountCapabilityDto::from(summary));
    }

    let instance_policy = state.engine.instance_policy();
    let principal_caps = (instance_policy.resolve() & auth.principal.policy.resolve())
        .capability_names()
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();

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
    // Allow any admin principal (checked against principal policy so an operator can also
    // recover L1 from a restrictive preset like `read_only` back to `standard` or `full`!).
    if !auth
        .principal
        .policy
        .resolve()
        .contains(core_model::PermissionSet::ADMIN)
    {
        return Err(ApiError::forbidden(
            "policy.admin_required",
            "principal must hold the 'admin' capability to reconfigure L1 instance policy",
            Some(core_model::PolicyLayerKind::Principal),
            Some("admin".to_owned()),
        ));
    }

    let dto = PolicyLayerDto {
        preset: req.preset,
        allow_extra: req.allow_extra,
        forbid: req.forbid,
        resolved_capabilities: Vec::new(),
    };
    let next_policy: PolicyLayer = dto.into_domain()?;
    state.engine.set_instance_policy(next_policy.clone());
    Ok(Json(PolicyLayerDto::from(&next_policy)))
}
