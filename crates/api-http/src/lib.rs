#![forbid(unsafe_code)]

//! `crates/api-http` — Corvus OpenAPI 3.1 REST API, interactive Scalar UI (`/docs`),
//! RFC 9457 `ProblemDetails`, SSE (`Last-Event-ID`), WebSocket bidirectional streaming,
//! and Standard Webhooks v1 dispatcher.
//!
//! Strictly database-agnostic: imports **zero** `sqlx`, `storage-sqlite`, or
//! `storage-postgres` dependencies.

pub mod auth;
pub mod dto;
pub mod openapi;
pub mod problem;
pub mod routes;
pub mod sse_ws;
pub mod state;
pub mod webhooks;

use axum::http::header::HeaderName;
use axum::http::{HeaderValue, Method};
use axum::routing::get;
use axum::{Json, Router, middleware};
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;
use utoipa_scalar::{Scalar, Servable};

pub use auth::{AuthContext, BEARER_TOKEN_PREFIX, generate_bearer_token, hash_bearer_token};
pub use openapi::{ApiDoc, openapi_json_pretty, openapi_spec};
pub use problem::{
    ApiError, PROBLEM_JSON_CONTENT_TYPE, PROBLEM_TYPE_PREFIX, ProblemDetails, parse_id,
};
pub use state::{
    ApiConfig, AppState, DEFAULT_EVENT_CHANNEL_CAPACITY, DEFAULT_MAX_BODY_BYTES, EventBroadcaster,
};
pub use webhooks::{
    HEADER_WEBHOOK_ID, HEADER_WEBHOOK_SIGNATURE, HEADER_WEBHOOK_TIMESTAMP, WEBHOOK_SECRET_PREFIX,
    WebhookDispatchReport, WebhookDispatcher, WebhookDispatcherConfig, WebhookError,
    build_signature_header, generate_webhook_secret, seal_webhook_secret, sign_standard_webhook,
    subscription_matches_event, unseal_webhook_secret, verify_standard_webhook,
};

/// Header name used for correlation request IDs.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Builds the complete Axum HTTP router wired with all `/v1/*` routes, `/healthz`, `/readyz`,
/// `/openapi.json`, interactive Scalar UI at `/docs`, RFC 9457 error enrichment, CORS,
/// request-ID propagation, tracing, and body-size limiting.
pub fn build_router(state: AppState) -> Router {
    let spec = openapi_spec();
    let max_body = state.config.max_body_bytes;
    let cors = build_cors_layer(&state.config.cors_allowed_origins);
    let x_request_id = HeaderName::from_static(REQUEST_ID_HEADER);

    let openapi_router: Router<AppState> = Router::new()
        .route("/openapi.json", get(|| async { Json(openapi_spec()) }))
        .merge(Scalar::with_url("/docs", spec));

    routes::api_routes()
        .merge(openapi_router)
        .with_state(state)
        .layer(middleware::from_fn(
            problem::enrich_problem_details_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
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

    let parsed: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    if parsed.is_empty() {
        base.allow_origin(Any)
    } else {
        base.allow_origin(parsed)
    }
}
