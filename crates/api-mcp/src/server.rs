//! `rmcp` `ServerHandler` implementation and Axum Streamable HTTP (`/mcp`) + stdio transports.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, HttpBody as _};
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_LENGTH, HeaderName, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use core_model::Principal;
use engine::{CorvusEngine, ScopedWorkspace};
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, transport};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;

use crate::tools::{invoke_tool, list_permitted_tools};

/// Default maximum HTTP request payload size enforced on `/mcp` (16 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Header name used for correlation request IDs on `/mcp`.
const REQUEST_ID_HEADER: &str = "x-request-id";

/// Source of the authenticated caller [`Principal`] for [`CorvusMcpHandler`].
#[derive(Clone)]
pub enum PrincipalSource {
    /// Bound to a fixed principal (used for local `stdio` transport).
    Static(Box<Principal>),
    /// Resolved per HTTP request from `http::request::Parts` (Bearer token auth middleware).
    HttpRequestExtension,
}

/// Configuration for [`mcp_http_router_with_config`].
#[derive(Debug, Clone)]
pub struct McpHttpConfig {
    /// Mount path for Streamable HTTP MCP requests (defaults to `"/mcp"`).
    pub mount_path: String,
    /// When `true`, simple request/response calls return `application/json` directly.
    pub json_response: bool,
    /// Optional cancellation token shutting down active HTTP MCP sessions.
    pub cancellation_token: CancellationToken,
    /// Allowed `Host` header values (`None` disables host check for reverse-proxy / test callers;
    /// pass `Some(vec![...])` to restrict to explicit authorities).
    pub allowed_hosts: Option<Vec<String>>,
    /// Maximum HTTP request body size enforced by `RequestBodyLimitLayer` (defaults to 16 MiB).
    pub max_body_bytes: usize,
    /// Allowed CORS origins (`*` when empty; fails closed if all configured entries are invalid).
    pub cors_allowed_origins: Vec<String>,
}

impl Default for McpHttpConfig {
    fn default() -> Self {
        Self {
            mount_path: "/mcp".to_owned(),
            json_response: true,
            cancellation_token: CancellationToken::new(),
            allowed_hosts: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            cors_allowed_origins: Vec::new(),
        }
    }
}

/// `rmcp::ServerHandler` wiring [`CorvusEngine`] with dynamic per-principal tool
/// filtering and CSPRNG prompt-injection spotlighting.
#[derive(Clone)]
pub struct CorvusMcpHandler {
    engine: CorvusEngine,
    principal_source: PrincipalSource,
}

impl CorvusMcpHandler {
    #[must_use]
    pub fn for_static_principal(engine: CorvusEngine, principal: Principal) -> Self {
        Self {
            engine,
            principal_source: PrincipalSource::Static(Box::new(principal)),
        }
    }

    #[must_use]
    pub const fn for_http_requests(engine: CorvusEngine) -> Self {
        Self {
            engine,
            principal_source: PrincipalSource::HttpRequestExtension,
        }
    }

    async fn resolve_workspace(
        &self,
        context: &RequestContext<RoleServer>,
    ) -> Result<ScopedWorkspace, McpError> {
        let principal = match &self.principal_source {
            // P0-11: Re-fetch static stdio principals from storage on every call so revocations,
            // expirations, and policy/scope downgrades take effect immediately.
            PrincipalSource::Static(p) => self
                .engine
                .storage()
                .accounts
                .get_principal(p.id)
                .await
                .map_err(|err| {
                    tracing::error!(
                        principal_id = %p.id,
                        error = %err,
                        "failed to reload static MCP principal from storage"
                    );
                    McpError::internal_error("authentication backend temporarily unavailable", None)
                })?
                .ok_or_else(|| {
                    McpError::invalid_request("authenticated principal no longer exists", None)
                })?,
            PrincipalSource::HttpRequestExtension => {
                let parts = context
                    .extensions
                    .get::<http::request::Parts>()
                    .ok_or_else(|| {
                        McpError::invalid_request(
                            "missing HTTP request context for MCP authentication",
                            None,
                        )
                    })?;

                if let Some(principal) = parts.extensions.get::<Principal>() {
                    principal.clone()
                } else {
                    authenticate_from_parts(&self.engine, parts)
                        .await
                        .map_err(|msg| McpError::invalid_request(msg, None))?
                }
            }
        };

        let now = Utc::now();
        if !principal.is_active(now) {
            return Err(McpError::invalid_request(
                "authenticated principal is revoked or expired",
                None,
            ));
        }

        Ok(self.engine.scope(&principal))
    }
}

impl ServerHandler for CorvusMcpHandler {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().build();
        let mut info = ServerConfig::new(capabilities);
        info.server_info = Implementation::new("corvus-mcp", env!("CARGO_PKG_VERSION"));
        info.instructions = Some(
            "Corvus MCP Server: tools are dynamically filtered by caller EffectivePermissions. \
             All untrusted email content is wrapped in per-response CSPRNG UNTRUSTED_EMAIL_DATA \
             spotlighting delimiters."
                .to_owned(),
        );
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let workspace = self.resolve_workspace(&context).await?;
        let tools = list_permitted_tools(&workspace)
            .await
            .map_err(|err| McpError::internal_error(err.to_string(), None))?;
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let workspace = self.resolve_workspace(&context).await?;
        let result = invoke_tool(&workspace, request.name.as_ref(), request.arguments).await?;
        Ok(CallToolResponse::Complete(result))
    }
}

/// Runs the Corvus MCP server over process `stdin` / `stdout` bound to `principal`.
pub async fn run_stdio_server(
    engine: CorvusEngine,
    principal: Principal,
) -> Result<(), crate::McpServerError> {
    let (stdin, stdout) = transport::io::stdio();
    run_stdio_server_on_io(engine, principal, stdin, stdout).await
}

/// Runs the Corvus MCP server over arbitrary async `reader`/`writer` streams
/// (ideal for pipes, sockets, and deterministic integration tests).
pub async fn run_stdio_server_on_io<R, W>(
    engine: CorvusEngine,
    principal: Principal,
    reader: R,
    writer: W,
) -> Result<(), crate::McpServerError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let handler = CorvusMcpHandler::for_static_principal(engine, principal);
    let running = handler
        .serve((reader, writer))
        .await
        .map_err(|err| crate::McpServerError::Transport(err.to_string()))?;
    let _ = running
        .waiting()
        .await
        .map_err(|err| crate::McpServerError::Transport(err.to_string()))?;
    Ok(())
}

/// Builds an Axum Streamable HTTP MCP [`Router`] mounted at `/mcp` using default [`McpHttpConfig`].
pub fn mcp_http_router(engine: CorvusEngine) -> Router {
    mcp_http_router_with_config(engine, McpHttpConfig::default())
}

/// Builds an Axum Streamable HTTP MCP [`Router`] enforcing Bearer authentication
/// and per-principal dynamic tool filtering at `config.mount_path`.
pub fn mcp_http_router_with_config(engine: CorvusEngine, config: McpHttpConfig) -> Router {
    let handler_engine = engine.clone();
    let mut http_cfg = StreamableHttpServerConfig::default();
    http_cfg.legacy_session_mode = false;
    http_cfg.json_response = config.json_response;
    http_cfg.cancellation_token = config.cancellation_token;
    http_cfg.allowed_hosts = config.allowed_hosts.unwrap_or_default();

    let service: StreamableHttpService<CorvusMcpHandler, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(CorvusMcpHandler::for_http_requests(handler_engine.clone())),
            Arc::new(LocalSessionManager::default()),
            http_cfg,
        );

    let mount_path = if config.mount_path.starts_with('/') {
        config.mount_path
    } else {
        format!("/{}", config.mount_path)
    };
    let max_body_bytes = config.max_body_bytes;
    let cors = build_cors_layer(&config.cors_allowed_origins);
    let x_request_id = HeaderName::from_static(REQUEST_ID_HEADER);
    let trace_layer = TraceLayer::new_for_http().make_span_with(|req: &Request| {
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

    Router::new()
        .nest_service(&mount_path, service)
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            mcp_body_limit_middleware(max_body_bytes, req, next)
        }))
        .layer(middleware::from_fn_with_state(
            engine,
            mcp_bearer_auth_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(max_body_bytes))
        .layer(cors)
        .layer(trace_layer)
        .layer(PropagateRequestIdLayer::new(x_request_id.clone()))
        .layer(SetRequestIdLayer::new(x_request_id, MakeRequestUuid))
}

async fn mcp_body_limit_middleware(max_body_bytes: usize, req: Request, next: Next) -> Response {
    if let Some(len) = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && len > max_body_bytes as u64
    {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
    }
    if req.body().size_hint().lower() > max_body_bytes as u64 {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
    }

    if req.method() == Method::POST {
        let (parts, body) = req.into_parts();
        match axum::body::to_bytes(body, max_body_bytes).await {
            Ok(bytes) => {
                let rebuilt = Request::from_parts(parts, Body::from(bytes));
                return next.run(rebuilt).await;
            }
            Err(err) => {
                if err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("length limit exceeded")
                {
                    return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
                        .into_response();
                }
                return (StatusCode::BAD_REQUEST, "failed to read MCP request body")
                    .into_response();
            }
        }
    }

    next.run(req).await
}

fn build_cors_layer(origins: &[String]) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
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
                    "ignoring invalid CORS allowed origin entry on MCP router"
                );
            }
        }
    }
    if parsed.is_empty() {
        tracing::warn!(
            configured_count = origins.len(),
            "all configured MCP cors_allowed_origins were invalid; failing closed"
        );
    }
    base.allow_origin(parsed)
}

async fn mcp_bearer_auth_middleware(
    State(engine): State<CorvusEngine>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(token) = extract_bearer_from_headers(req.headers()) else {
        return unauthorized_response("missing or malformed Authorization Bearer token");
    };

    match authenticate_bearer_token(&engine, &token).await {
        Ok(principal) => {
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
        Err(AuthFailure::Unauthorized(msg)) => unauthorized_response(msg),
        Err(AuthFailure::BackendUnavailable) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "authentication backend temporarily unavailable",
        )
            .into_response(),
    }
}

fn unauthorized_response(msg: &'static str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(WWW_AUTHENTICATE, "Bearer realm=\"corvus-mcp\"")],
        msg,
    )
        .into_response()
}

enum AuthFailure {
    Unauthorized(&'static str),
    BackendUnavailable,
}

async fn authenticate_from_parts(
    engine: &CorvusEngine,
    parts: &http::request::Parts,
) -> Result<Principal, &'static str> {
    let token = extract_bearer_from_headers(&parts.headers)
        .ok_or("missing or malformed Authorization Bearer token")?;
    authenticate_bearer_token(engine, &token)
        .await
        .map_err(|err| match err {
            AuthFailure::Unauthorized(msg) => msg,
            AuthFailure::BackendUnavailable => "authentication backend temporarily unavailable",
        })
}

async fn authenticate_bearer_token(
    engine: &CorvusEngine,
    raw_token: &str,
) -> Result<Principal, AuthFailure> {
    let token_hash = hash_bearer_token(raw_token);
    let principal = engine
        .storage()
        .accounts
        .get_principal_by_token_hash(&token_hash)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "MCP bearer token lookup failed");
            AuthFailure::BackendUnavailable
        })?
        .ok_or(AuthFailure::Unauthorized("bearer token is not recognized"))?;

    let now = Utc::now();
    if !principal.is_active(now) {
        return Err(AuthFailure::Unauthorized(
            "bearer token is revoked or expired",
        ));
    }
    Ok(principal)
}

pub use engine::hash_bearer_token;

fn extract_bearer_from_headers(headers: &http::HeaderMap) -> Option<String> {
    let mut all = headers.get_all(AUTHORIZATION).iter();
    let val = all.next()?.to_str().ok()?;
    // Reject ambiguous duplicate Authorization headers.
    if all.next().is_some() {
        return None;
    }
    let mut split = val.splitn(2, char::is_whitespace);
    let scheme = split.next()?;
    let creds = split.next()?.trim();
    if scheme.eq_ignore_ascii_case("bearer")
        && !creds.is_empty()
        && creds.len() <= 512
        && creds.bytes().all(|b| b.is_ascii_graphic())
    {
        Some(creds.to_owned())
    } else {
        None
    }
}
