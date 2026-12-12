//! Outbound Google A2A v1.0 client endpoints allowing Corvus agents and operators to discover
//! and message remote A2A agents through the SSRF-hardened [`runtime_net::EndpointRuntime`].

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use core_model::{AgentMailboxId, PermissionSet, PolicyLayerKind};
use reqwest::Method;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderValue};
use runtime_net::{
    HttpUtilError, IpPolicy, NetError, build_bearer_auth_header_value, parse_http_base_url,
    read_bounded_bytes, read_truncated_bytes, strip_control_chars,
};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::auth::AuthContext;
use crate::dto::{
    A2A_MAILBOX_EXTENSION_URI, A2aAgentCardDto, A2aDiscoverRequest, A2aMessageDto,
    A2aOutboundSendRequest, A2aPartDto, A2aSendMessageConfigurationDto, A2aSendMessageRequest,
};
use crate::problem::{ApiError, parse_id};
use crate::state::AppState;

/// Hard response size ceiling for remote A2A Agent Card discovery (1 MiB).
const MAX_A2A_DISCOVER_BYTES: usize = 1024 * 1024;

/// Hard response size ceiling for remote A2A `message:send` responses (4 MiB).
const MAX_A2A_SEND_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Bounded diagnostic snippet size read from non-2xx upstream A2A responses.
const MAX_REMOTE_ERROR_SNIPPET_BYTES: usize = 2048;

/// Outbound HTTP timeout for remote A2A discovery and message delivery.
const A2A_OUTBOUND_TIMEOUT: Duration = Duration::from_secs(30);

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
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_DISCOVER)?;

    let card_url = resolve_agent_card_url(&req.agent_url)?;
    let mut builder = prepare_outbound_request(&state, Method::GET, &card_url)?;
    builder = builder
        .timeout(A2A_OUTBOUND_TIMEOUT)
        .header(ACCEPT, HeaderValue::from_static("application/json"));
    if let Some(auth_header) = build_optional_bearer_header(req.bearer_token.as_deref())? {
        builder = builder.header(AUTHORIZATION, auth_header);
    }

    let bytes = execute_bounded_request(builder, MAX_A2A_DISCOVER_BYTES).await?;
    let card: A2aAgentCardDto = serde_json::from_slice(&bytes).map_err(|err| {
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
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_SEND)?;

    let mut parts = Vec::new();
    if let Some(text) = req.text.as_deref().filter(|s| !s.is_empty()) {
        parts.push(A2aPartDto {
            text: Some(text.to_owned()),
            media_type: Some("text/plain".to_owned()),
            ..A2aPartDto::default()
        });
    }
    if let Some(data) = req.data.clone() {
        parts.push(A2aPartDto {
            data: Some(data),
            media_type: Some("application/json".to_owned()),
            ..A2aPartDto::default()
        });
    }
    if parts.is_empty() {
        return Err(ApiError::bad_request(
            "a2a.empty_parts",
            "outbound A2A send must supply at least one of 'text' or 'data'",
        ));
    }

    let metadata = resolve_outbound_sender_metadata(&auth, &state, &req).await?;
    let send_url = resolve_message_send_url(&req.agent_url)?;
    let auth_header = build_optional_bearer_header(req.bearer_token.as_deref())?;

    let payload = A2aSendMessageRequest {
        message: A2aMessageDto {
            message_id: Some(format!("a2a_{}", Uuid::now_v7())),
            role: "ROLE_USER".to_owned(),
            parts,
            context_id: trim_optional(req.context_id.as_deref()),
            task_id: trim_optional(req.task_id.as_deref()),
            metadata: None,
        },
        configuration: req
            .return_immediately
            .map(|ri| A2aSendMessageConfigurationDto {
                return_immediately: Some(ri),
                ..A2aSendMessageConfigurationDto::default()
            }),
        metadata,
    };

    let mut builder = prepare_outbound_request(&state, Method::POST, &send_url)?;
    builder = builder
        .timeout(A2A_OUTBOUND_TIMEOUT)
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .json(&payload);
    if let Some(header_val) = auth_header {
        builder = builder.header(AUTHORIZATION, header_val);
    }

    let bytes = execute_bounded_request(builder, MAX_A2A_SEND_RESPONSE_BYTES).await?;
    let remote_json: Value = serde_json::from_slice(&bytes).map_err(|err| {
        ApiError::bad_gateway(
            "a2a.invalid_remote_response",
            format!("remote A2A agent returned malformed JSON response: {err}"),
            false,
        )
    })?;
    Ok(Json(remote_json))
}

async fn resolve_outbound_sender_metadata(
    auth: &AuthContext,
    state: &AppState,
    req: &A2aOutboundSendRequest,
) -> Result<Option<Value>, ApiError> {
    let Some(raw_id) = trim_optional(req.sender_mailbox_id.as_deref()) else {
        return Ok(None);
    };
    let mailbox_id: AgentMailboxId = parse_id(&raw_id)?;
    let mailbox = state
        .engine
        .storage()
        .agent_mail
        .get_mailbox(mailbox_id)
        .await?
        .ok_or_else(|| ApiError::not_found("agent_mailbox", raw_id))?;

    let eff = state.engine.instance_policy().resolve() & auth.principal.policy.resolve();
    if mailbox.owner_principal_id != auth.principal.id
        && !eff.contains(PermissionSet::AGENT_MAIL_ADMIN)
    {
        return Err(ApiError::forbidden(
            "policy.agent_mailbox_not_owned",
            format!(
                "principal '{}' does not own agent mailbox '{}' ({})",
                auth.principal.id, mailbox.handle, mailbox.id
            ),
            Some(PolicyLayerKind::Principal),
            Some("agent_mail:admin".to_owned()),
        ));
    }

    Ok(Some(json!({
        A2A_MAILBOX_EXTENSION_URI: {
            "sender_handle": mailbox.handle,
            "origin_mailbox_id": mailbox.id.to_string(),
        }
    })))
}

fn resolve_agent_card_url(raw: &str) -> Result<Url, ApiError> {
    let mut url = parse_http_base_url(raw.trim())
        .map_err(|err| ApiError::bad_request("a2a.invalid_agent_url", err.to_string()))?;
    if !url.path().to_ascii_lowercase().ends_with(".json") {
        let base_path = url.path().trim_end_matches('/').to_owned();
        url.set_path(&format!("{base_path}/.well-known/agent-card.json"));
        url.set_query(None);
        url.set_fragment(None);
    }
    Ok(url)
}

fn resolve_message_send_url(raw: &str) -> Result<Url, ApiError> {
    let mut url = parse_http_base_url(raw.trim())
        .map_err(|err| ApiError::bad_request("a2a.invalid_agent_url", err.to_string()))?;
    if !url.path().ends_with("/message:send") {
        let base_path = url.path().trim_end_matches('/').to_owned();
        url.set_path(&format!("{base_path}/message:send"));
        url.set_query(None);
        url.set_fragment(None);
    }
    Ok(url)
}

fn validate_outbound_url(policy: &IpPolicy, url: &Url) -> Result<(), ApiError> {
    let host_allowlisted = url.host_str().is_some_and(|h| {
        let norm = h.trim_end_matches('.').to_ascii_lowercase();
        policy
            .allowed_hosts
            .iter()
            .any(|allowed| allowed.trim_end_matches('.').eq_ignore_ascii_case(&norm))
    });

    if let Err(err) = policy.verify_url(url) {
        return match err {
            NetError::SsrfBlocked { reason } => {
                if url.scheme() == "http" && !policy.allow_http_scheme {
                    Err(ApiError::bad_request(
                        "a2a.https_required",
                        "remote A2A URL must use https:// unless host is explicitly allowlisted",
                    ))
                } else {
                    Err(ApiError::bad_request(
                        "a2a.ssrf_blocked",
                        format!("remote A2A URL rejected by SSRF policy: {reason}"),
                    ))
                }
            }
            other => Err(ApiError::bad_request(
                "a2a.invalid_agent_url",
                other.to_string(),
            )),
        };
    }

    match url.scheme() {
        "https" => Ok(()),
        "http" if policy.allow_http_scheme && host_allowlisted => Ok(()),
        "http" => Err(ApiError::bad_request(
            "a2a.https_required",
            "remote A2A URL must use https:// unless host is explicitly allowlisted",
        )),
        other => Err(ApiError::bad_request(
            "a2a.invalid_agent_url",
            format!("unsupported remote A2A URL scheme '{other}'; expected https://"),
        )),
    }
}

fn prepare_outbound_request(
    state: &AppState,
    method: Method,
    url: &Url,
) -> Result<reqwest::RequestBuilder, ApiError> {
    if let Some(ref client) = state.a2a_outbound_http {
        return Ok(client.request(method, url.clone()));
    }
    let http_client = state.engine.runtime().http_client();
    validate_outbound_url(http_client.policy(), url)?;
    http_client.request(method, url).map_err(|err| match err {
        NetError::SsrfBlocked { reason } => ApiError::bad_request(
            "a2a.ssrf_blocked",
            format!("remote A2A URL rejected by SSRF policy: {reason}"),
        ),
        other => ApiError::bad_request("a2a.invalid_agent_url", other.to_string()),
    })
}

fn build_optional_bearer_header(raw: Option<&str>) -> Result<Option<HeaderValue>, ApiError> {
    let Some(token) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    build_bearer_auth_header_value(token)
        .map(Some)
        .map_err(|err| ApiError::bad_request("a2a.invalid_bearer_token", err.to_string()))
}

async fn execute_bounded_request(
    builder: reqwest::RequestBuilder,
    max_bytes: usize,
) -> Result<Vec<u8>, ApiError> {
    let response = builder.send().await.map_err(|err| {
        ApiError::bad_gateway(
            "a2a.remote_transport_error",
            format!("remote A2A HTTP request failed: {}", err.without_url()),
            true,
        )
    })?;

    let status = response.status();
    if !status.is_success() {
        let snippet_bytes = read_truncated_bytes(response, MAX_REMOTE_ERROR_SNIPPET_BYTES).await;
        let snippet = strip_control_chars(&String::from_utf8_lossy(&snippet_bytes));
        let detail = if snippet.trim().is_empty() {
            format!("remote A2A endpoint returned HTTP {}", status.as_u16())
        } else {
            format!(
                "remote A2A endpoint returned HTTP {}: {}",
                status.as_u16(),
                snippet.trim()
            )
        };
        return Err(ApiError::bad_gateway(
            "a2a.remote_error",
            detail,
            status.is_server_error() || status.as_u16() == 429,
        ));
    }

    read_bounded_bytes(response, max_bytes)
        .await
        .map_err(|err| match err {
            HttpUtilError::ResponseTooLarge { limit } => ApiError::bad_gateway(
                "a2a.remote_response_too_large",
                format!("remote A2A response exceeded maximum allowed size of {limit} bytes"),
                false,
            ),
            other => ApiError::bad_gateway(
                "a2a.remote_transport_error",
                format!("failed to read remote A2A response body: {other}"),
                true,
            ),
        })
}

fn trim_optional(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn resolve_agent_card_url_appends_well_known_or_preserves_json_url() {
        assert_eq!(
            resolve_agent_card_url("https://peer.example")
                .unwrap()
                .as_str(),
            "https://peer.example/.well-known/agent-card.json"
        );
        assert_eq!(
            resolve_agent_card_url("https://peer.example/")
                .unwrap()
                .as_str(),
            "https://peer.example/.well-known/agent-card.json"
        );
        assert_eq!(
            resolve_agent_card_url("https://peer.example/a2a/agents/reviewer")
                .unwrap()
                .as_str(),
            "https://peer.example/a2a/agents/reviewer/.well-known/agent-card.json"
        );
        assert_eq!(
            resolve_agent_card_url("https://peer.example/custom/card.json")
                .unwrap()
                .as_str(),
            "https://peer.example/custom/card.json"
        );
        assert!(resolve_agent_card_url("ftp://peer.example").is_err());
        assert!(resolve_agent_card_url("https://user:pass@peer.example").is_err());
    }

    #[test]
    fn resolve_message_send_url_appends_action_without_duplication() {
        assert_eq!(
            resolve_message_send_url("https://peer.example/a2a/agents/worker")
                .unwrap()
                .as_str(),
            "https://peer.example/a2a/agents/worker/message:send"
        );
        assert_eq!(
            resolve_message_send_url("https://peer.example/a2a/agents/worker/")
                .unwrap()
                .as_str(),
            "https://peer.example/a2a/agents/worker/message:send"
        );
        assert_eq!(
            resolve_message_send_url("https://peer.example/a2a/agents/worker/message:send")
                .unwrap()
                .as_str(),
            "https://peer.example/a2a/agents/worker/message:send"
        );
    }

    #[test]
    fn validate_outbound_url_enforces_https_unless_explicitly_allowlisted() {
        let strict = IpPolicy::strict();
        assert!(
            validate_outbound_url(&strict, &Url::parse("https://peer.example/a2a").unwrap())
                .is_ok()
        );

        let err = validate_outbound_url(&strict, &Url::parse("http://peer.example/a2a").unwrap())
            .unwrap_err();
        assert_eq!(err.problem.status, 400);
        assert_eq!(err.problem.error_code, "a2a.https_required");

        let loopback_err =
            validate_outbound_url(&strict, &Url::parse("http://127.0.0.1:8080/a2a").unwrap())
                .unwrap_err();
        assert_eq!(loopback_err.problem.status, 400);
        assert_eq!(loopback_err.problem.error_code, "a2a.ssrf_blocked");

        let allowlisted = IpPolicy::strict().with_allowed_host("internal.peer.local");
        assert!(
            validate_outbound_url(
                &allowlisted,
                &Url::parse("http://INTERNAL.PEER.LOCAL./a2a").unwrap()
            )
            .is_ok()
        );
        let non_allowlisted = validate_outbound_url(
            &allowlisted,
            &Url::parse("http://other.peer.local/a2a").unwrap(),
        )
        .unwrap_err();
        assert_eq!(non_allowlisted.problem.error_code, "a2a.https_required");

        let https_only_allowlisted = IpPolicy::strict()
            .https_only()
            .with_allowed_host("internal.peer.local");
        let denied = validate_outbound_url(
            &https_only_allowlisted,
            &Url::parse("http://internal.peer.local/a2a").unwrap(),
        )
        .unwrap_err();
        assert_eq!(denied.problem.error_code, "a2a.https_required");
    }
}
