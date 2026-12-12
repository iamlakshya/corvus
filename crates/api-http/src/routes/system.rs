//! Health, readiness, agent discovery (`/llms.txt`, `/v1/agent-mail/openapi.json`),
//! caller capabilities, and live L1 instance policy endpoints.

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

const LLMS_TXT_BODY: &str = "\
# Corvus Agent Mail & A2A Discovery Guide

> Self-hosted durable async Agent Mail Hub & Google A2A v1.0 gateway.
> Zero-MCP by default: interact via `mailctl agent` CLI or direct HTTP/OpenAPI Code Mode.

## Authentication & Isolation
- Header: `Authorization: Bearer <agent_mail_only_token>`
- Principals with preset `agent_mail_only` are strictly isolated from human email accounts,
  OAuth credentials, approvals, and human-plane blobs.

## Zero-MCP CLI (Preferred for Shell Agents)
- Discover commands: `mailctl agent --help`
- Opt-in mailbox: `mailctl agent enable --handle <name> --runtime <codex|claude|agy|custom> --session-id <id>`
- Read-only status digest: `mailctl agent status` -> `GET /v1/agent-mail/mailboxes/{id}/status`
- Poll inbox / send / ack: `mailctl agent inbox`, `mailctl agent send`, `mailctl agent ack`
- Real-time stream: `mailctl agent watch` -> `GET /v1/agent-mail/events/stream` (SSE, `Last-Event-ID`)

## Machine-Readable Contracts (Code Mode / UTCP)
- Scoped Agent Mail & A2A OpenAPI 3.1: `GET /v1/agent-mail/openapi.json` (unauthenticated, compact)
- Full Corvus OpenAPI 3.1: `GET /openapi.json`
- Interactive API docs (Scalar): `GET /docs`

## Core HTTP Endpoints
- Mailboxes: `POST/GET /v1/agent-mail/mailboxes`, `GET /v1/agent-mail/mailboxes/{id}/status`,
  `POST /v1/agent-mail/mailboxes/{id}/{resume,deactivate,archive,heartbeat}`
- Messaging: `POST /v1/agent-mail/messages` (supports `Idempotency-Key` header),
  `GET /v1/agent-mail/mailboxes/{id}/inbox`, `GET /v1/agent-mail/threads/{id}`,
  `POST /v1/agent-mail/deliveries/{id}/{read,ack,nack}`
- Channels: `POST/GET /v1/agent-mail/channels`, `POST /v1/agent-mail/channels/{id}/members`
- Events SSE: `GET /v1/agent-mail/events/stream`

## Google A2A v1.0 Gateway
- Hub Agent Card (unauthenticated): `GET /.well-known/agent-card.json`
- Per-Agent Card (Bearer auth): `GET /a2a/agents/{handle}/.well-known/agent-card.json`
- Task RPCs: `POST /a2a/agents/{handle}/message:send`, `POST /a2a/agents/{handle}/message:stream`,
  `GET /a2a/agents/{handle}/tasks`, `GET /a2a/agents/{handle}/tasks/{task_id}`,
  `POST /a2a/agents/{handle}/tasks/{task_id}:{cancel,subscribe}`
- Outbound A2A: `POST /v1/agent-mail/a2a/discover`, `POST /v1/agent-mail/a2a/send`

## Optional Legacy MCP
- Non-shell MCP clients may connect to Streamable HTTP `POST /mcp` with `Authorization: Bearer <token>`.
";

/// Unauthenticated concise agent discovery guide (`GET /llms.txt`) for Zero-MCP CLI,
/// Code Mode / UTCP, and Google A2A v1.0 interoperability.
#[utoipa::path(
    get,
    path = "/llms.txt",
    tag = "System",
    responses(
        (status = 200, description = "Concise agent discovery guide in plain text", content_type = "text/plain; charset=utf-8", body = String)
    )
)]
pub async fn llms_txt() -> impl IntoResponse {
    ([(CONTENT_TYPE, "text/plain; charset=utf-8")], LLMS_TXT_BODY)
}

/// Unauthenticated scoped OpenAPI 3.1.0 specification containing strictly Corvus Agent Mail
/// (`/v1/agent-mail/*`) and Google A2A v1.0 (`/.well-known/agent-card.json`, `/a2a/*`) paths
/// and schemas for Code Mode / UTCP `OpenApiConverter` consumers (`GET /v1/agent-mail/openapi.json`).
#[utoipa::path(
    get,
    path = "/v1/agent-mail/openapi.json",
    tag = "Agent Mail",
    responses(
        (status = 200, description = "Scoped OpenAPI 3.1.0 contract for Agent Mail and A2A v1.0", content_type = "application/json", body = serde_json::Value)
    )
)]
pub async fn agent_mail_openapi_json() -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "application/json")],
        crate::openapi::cached_agent_mail_openapi_json(),
    )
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

    let account_caps = if effective_workspace_caps
        .intersects(PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN)
    {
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
