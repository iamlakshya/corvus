//! `rmcp` `ServerHandler` implementation and Axum Streamable HTTP (`/mcp`) + stdio transports.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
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
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::tools::{invoke_tool, list_permitted_tools};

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
}

impl Default for McpHttpConfig {
    fn default() -> Self {
        Self {
            mount_path: "/mcp".to_owned(),
            json_response: true,
            cancellation_token: CancellationToken::new(),
            allowed_hosts: None,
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
            PrincipalSource::Static(p) => p.as_ref().clone(),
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
    let handler = CorvusMcpHandler::for_static_principal(engine, principal);
    let running = handler
        .serve(transport::io::stdio())
        .await
        .map_err(|err| crate::McpServerError::Transport(err.to_string()))?;
    let _ = running
        .waiting()
        .await
        .map_err(|err| crate::McpServerError::Transport(err.to_string()))?;
    Ok(())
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
    if let Some(hosts) = config.allowed_hosts {
        http_cfg.allowed_hosts = hosts;
    } else {
        http_cfg.allowed_hosts = Vec::new();
    }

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

    Router::new()
        .nest_service(&mount_path, service)
        .layer(middleware::from_fn_with_state(
            engine,
            mcp_bearer_auth_middleware,
        ))
}

async fn mcp_bearer_auth_middleware(
    State(engine): State<CorvusEngine>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = match extract_bearer_from_headers(req.headers()) {
        Some(t) => t,
        None => {
            return unauthorized_response("missing or malformed Authorization Bearer token");
        }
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

/// Computes the canonical `sha256:<hex>` token lookup hash matching `api-http`.
#[must_use]
pub fn hash_bearer_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    format!("sha256:{}", hex::encode(digest))
}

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
