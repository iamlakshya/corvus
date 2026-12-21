//! Clean-room mail provider autodiscovery route (`POST /v1/providers/discover`).

use std::sync::Arc;

use axum::Json;
use drivers_mail::{
    DefaultDiscoveryTransport, StaticDiscoveryTransport, discover_provider, parse_discovery_email,
};
use engine::DriverError;

use crate::auth::AuthContext;
use crate::dto::{ProviderDiscoverRequest, ProviderDiscoveryDto};
use crate::problem::ApiError;

/// Discovers recommended mail protocol, TLS endpoints, and authentication hints for an email address.
///
/// Requires effective `admin` capability across L1 instance and L4 principal policy layers so
/// non-admin and `agent_mail_only` tokens can never trigger outbound DNS/HTTPS discovery probes.
#[utoipa::path(
    post,
    path = "/v1/providers/discover",
    tag = "Providers",
    request_body = ProviderDiscoverRequest,
    responses(
        (status = 200, description = "Discovered mail provider endpoints and protocol recommendations", body = ProviderDiscoveryDto),
        (status = 400, description = "Invalid email address or malformed/blocked upstream discovery response", body = crate::problem::ProblemDetails),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails),
        (status = 404, description = "No mail provider configuration discovered for the given domain", body = crate::problem::ProblemDetails),
        (status = 502, description = "Upstream discovery probe failed", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn discover_mail_provider(
    auth: AuthContext,
    Json(req): Json<ProviderDiscoverRequest>,
) -> Result<Json<ProviderDiscoveryDto>, ApiError> {
    auth.require_admin()?;

    if let Err(err) = parse_discovery_email(&req.email) {
        return Err(ApiError::bad_request(
            "provider.invalid_email",
            err.to_string(),
        ));
    }

    let result = if req.offline_only {
        let transport = StaticDiscoveryTransport::default();
        discover_provider(&req.email, &transport).await
    } else {
        let transport =
            DefaultDiscoveryTransport::new(Arc::clone(auth.workspace.engine().runtime()));
        discover_provider(&req.email, &transport).await
    };

    let discovered = result.map_err(|err| match err {
        DriverError::InvalidInput { detail } => {
            ApiError::bad_request("provider.discovery_invalid", detail)
        }
        DriverError::NotFound { resource, id } => ApiError::not_found(resource, id),
        DriverError::Transport { detail } | DriverError::Transient { detail } => {
            ApiError::bad_gateway("provider.discovery_failed", detail, true)
        }
        other => ApiError::from(core_model::CorvusError::from(other)),
    })?;

    Ok(Json(ProviderDiscoveryDto::from(discovered)))
}
