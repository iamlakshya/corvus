#![forbid(unsafe_code)]

//! `crates/api-http` — Corvus OpenAPI 3.1 REST API, interactive Scalar UI (`/docs`),
//! RFC 9457 `ProblemDetails`, SSE (`Last-Event-ID`), WebSocket bidirectional streaming,
//! and Standard Webhooks v1 dispatcher.
//!
//! Strictly database-agnostic: imports **zero** `sqlx`, `storage-sqlite`, or
//! `storage-postgres` dependencies.

pub mod auth;
mod cursor;
pub mod dto;
pub mod openapi;
pub mod problem;
pub mod routes;
pub mod sse_ws;
mod sse_ws_scope;
pub mod state;
mod stream_util;
pub mod webhooks;

use axum::http::header::{CONTENT_TYPE, HeaderName};
use axum::http::{HeaderValue, Method, Request};
use axum::routing::get;
use axum::{Router, middleware};
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;
use utoipa_scalar::{Scalar, Servable};

pub use auth::{AuthContext, BEARER_TOKEN_PREFIX, generate_bearer_token, hash_bearer_token};
pub use openapi::{
    AgentMailApiDoc, ApiDoc, agent_mail_openapi_spec, openapi_json_pretty, openapi_spec,
};
pub use problem::{
    ApiError, PROBLEM_JSON_CONTENT_TYPE, PROBLEM_TYPE_PREFIX, ProblemDetails, parse_id,
};
pub use state::{
    ApiConfig, AppState, DEFAULT_EVENT_CHANNEL_CAPACITY, DEFAULT_MAX_BODY_BYTES, EventBroadcaster,
};
pub use webhooks::{
    DEFAULT_WEBHOOK_TOLERANCE_SECS, HEADER_WEBHOOK_ID, HEADER_WEBHOOK_SIGNATURE,
    HEADER_WEBHOOK_TIMESTAMP, WEBHOOK_SECRET_PREFIX, WebhookDispatchReport, WebhookDispatcher,
    WebhookDispatcherConfig, WebhookError, build_signature_header, generate_webhook_secret,
    seal_webhook_secret, sign_standard_webhook, subscription_matches_event, unseal_webhook_secret,
    verify_standard_webhook, verify_standard_webhook_with_tolerance,
};

/// Header name used for correlation request IDs.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Builds the complete Axum HTTP router wired with all `/v1/*` routes, `/healthz`, `/readyz`,
/// `/openapi.json`, interactive Scalar UI at `/docs`, RFC 9457 error enrichment, CORS,
/// request-ID propagation, query-redacted tracing, and body-size limiting.
pub fn build_router(state: AppState) -> Router {
    let spec = openapi_spec();
    let max_body = state.config.max_body_bytes;
    let cors = build_cors_layer(&state.config.cors_allowed_origins);
    let x_request_id = HeaderName::from_static(REQUEST_ID_HEADER);

    let openapi_router: Router<AppState> = Router::new()
        .route(
            "/openapi.json",
            get(|| async {
                (
                    [(CONTENT_TYPE, "application/json")],
                    openapi::cached_openapi_json(),
                )
            }),
        )
        .merge(Scalar::with_url("/docs", spec));

    // Never log query strings (which may carry `?access_token=` on SSE/WS streaming routes).
    let trace_layer = TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
        let req_id = req
            .headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-");
        tracing::info_span!(
            "http_request",
            method = %req.method(),
            path = %req.uri().path(),
            request_id = %req_id,
        )
    });

    routes::api_routes()
        .merge(openapi_router)
        .with_state(state)
        .layer(middleware::from_fn(
            problem::enrich_problem_details_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(cors)
        .layer(trace_layer)
        .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
        .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuid))
}

fn build_cors_layer(origins: &[String]) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(Any);

    if origins.is_empty() {
        return base.allow_origin(Any);
    }

    let mut parsed = Vec::with_capacity(origins.len());
    for origin in origins {
        match HeaderValue::from_str(origin) {
            Ok(val) => parsed.push(val),
            Err(err) => {
                tracing::warn!(
                    origin = %origin,
                    error = %err,
                    "ignoring invalid CORS allowed origin entry"
                );
            }
        }
    }
    if parsed.is_empty() {
        tracing::warn!(
            configured_count = origins.len(),
            "all configured cors_allowed_origins were invalid; failing closed"
        );
    }
    base.allow_origin(parsed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    async fn send_cors_probe(origins: &[String], req_origin: &str) -> Option<String> {
        let app = Router::new()
            .route("/probe", get(|| async { "ok" }))
            .layer(build_cors_layer(origins));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let resp = reqwest::Client::new()
            .get(format!("http://{addr}/probe"))
            .header("Origin", req_origin)
            .send()
            .await
            .unwrap();
        let acao = resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        server.abort();
        acao
    }

    #[tokio::test]
    async fn invalid_explicit_cors_origins_fail_closed_without_wildcard() {
        let invalid = vec!["https://bad\r\norigin.example".to_owned()];
        let acao = send_cors_probe(&invalid, "https://attacker.example").await;
        assert_ne!(acao.as_deref(), Some("*"));
        assert!(acao.is_none());

        let mixed = vec![
            "https://bad\norigin.example".to_owned(),
            "https://app.corvus.example".to_owned(),
        ];
        assert_eq!(
            send_cors_probe(&mixed, "https://app.corvus.example")
                .await
                .as_deref(),
            Some("https://app.corvus.example")
        );
        assert!(
            send_cors_probe(&mixed, "https://attacker.example")
                .await
                .is_none()
        );
    }
}
