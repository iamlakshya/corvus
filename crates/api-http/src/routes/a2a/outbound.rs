//! Outbound Google A2A v1.0 client endpoints delegating URL/SSRF validation, bounded HTTP
//! transport, and audit logging to [`engine::ScopedAgentMail`].

use axum::Json;
use axum::extract::State;
use core_model::AgentMailboxId;
use engine::{RemoteA2aDiscoverInput, RemoteA2aSendInput};
use serde_json::Value;

use super::map_a2a_engine_err;
use crate::auth::AuthContext;
use crate::dto::{A2aAgentCardDto, A2aDiscoverRequest, A2aOutboundSendRequest};
use crate::problem::{ApiError, parse_optional_id};
use crate::state::AppState;

/// Discovers a remote A2A v1.0 Agent Card via SSRF-safe `EndpointRuntime` (`POST /v1/agent-mail/a2a/discover`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/a2a/discover",
    tag = "A2A",
    request_body = A2aDiscoverRequest,
    responses(
        (status = 200, description = "Discovered remote A2A v1.0 Agent Card", body = A2aAgentCardDto),
        (status = 400, description = "Invalid remote URL, bearer token, or SSRF policy violation", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:discover capability", body = crate::problem::ProblemDetails),
        (status = 502, description = "Remote A2A agent unreachable, returned non-2xx, exceeded 1 MiB, or returned invalid AgentCard JSON", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn discover_a2a_agent(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<A2aDiscoverRequest>,
) -> Result<Json<A2aAgentCardDto>, ApiError> {
    let remote = auth
        .workspace
        .agent_mail()
        .discover_remote_a2a(
            RemoteA2aDiscoverInput {
                agent_url: req.agent_url,
                bearer_token: req.bearer_token,
            },
            state.a2a_outbound_http.as_ref(),
        )
        .await
        .map_err(map_a2a_engine_err)?;
    let card: A2aAgentCardDto = serde_json::from_value(remote.payload).map_err(|err| {
        ApiError::bad_gateway(
            "a2a.invalid_agent_card",
            format!("remote A2A agent returned malformed AgentCard JSON: {err}"),
            false,
        )
    })?;
    Ok(Json(card))
}

/// Sends an A2A v1.0 `message:send` request to a remote A2A agent via SSRF-safe `EndpointRuntime`
/// (`POST /v1/agent-mail/a2a/send`).
#[utoipa::path(
    post,
    path = "/v1/agent-mail/a2a/send",
    tag = "A2A",
    request_body = A2aOutboundSendRequest,
    responses(
        (status = 200, description = "Remote A2A v1.0 Task or response JSON", body = Value),
        (status = 400, description = "Invalid remote URL, empty content parts, or SSRF policy violation", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:send capability or sender mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Local sender mailbox not found", body = crate::problem::ProblemDetails),
        (status = 502, description = "Remote A2A agent unreachable, returned non-2xx, exceeded 4 MiB, or returned invalid JSON", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn send_outbound_a2a(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<A2aOutboundSendRequest>,
) -> Result<Json<Value>, ApiError> {
    let sender_mailbox_id: Option<AgentMailboxId> =
        parse_optional_id(req.sender_mailbox_id.as_deref())?;
    let remote = auth
        .workspace
        .agent_mail()
        .send_remote_a2a(
            RemoteA2aSendInput {
                agent_url: req.agent_url,
                sender_mailbox_id,
                text: req.text,
                data: req.data,
                context_id: req.context_id,
                task_id: req.task_id,
                return_immediately: req.return_immediately,
                bearer_token: req.bearer_token,
            },
            state.a2a_outbound_http.as_ref(),
        )
        .await
        .map_err(map_a2a_engine_err)?;
    Ok(Json(remote.payload))
}
