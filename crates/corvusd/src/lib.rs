#![forbid(unsafe_code)]

//! `crates/corvusd` — Composition root daemon for Corvus.
//!
//! Strictly the **only** crate wiring concrete storage adapters (`storage-sqlite` and
//! `storage-postgres`) from `DATABASE_URL`, `blob-cas` (`LocalPosixCas` / `ObjectStoreCas`),
//! `KeyringVault`, `EndpointRuntime`, `CorvusEngine`, `api-http`, and background workers.

pub mod bootstrap;
pub mod config;
pub mod demo;
mod incoming_mail;
pub mod storage;
pub mod worker;

use std::future::Future;
use std::sync::Arc;

use api_http::{ApiConfig, AppState, EventBroadcaster, build_router};
use api_mcp::{McpHttpConfig, mcp_http_router_with_config, run_stdio_server};
use axum::Router;
use chrono::Utc;
use core_model::Principal;
use drivers_cloud_mail::{HttpTransport, restore_gmail_drivers_from_storage};
use engine::{CorvusEngine, DriverRegistry, hash_bearer_token, is_valid_bearer_token};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::info;

pub use bootstrap::{BootstrapAdmin, ensure_bootstrap_admin, write_bootstrap_token_file};
pub use config::{
    CasBackendConfig, ConfigError, CorvusConfig, CorvusRole, DatabaseKind, McpTransport,
};
pub use demo::{
    DEMO_VAULT_KEY_HEX, DemoSandboxDir, DemoSeedSummary, build_demo_config, format_demo_banner,
    print_demo_banner, seed_demo_workspace,
};
pub use storage::{OpenedStorage, StorageInitError, open_storage};
pub use worker::{WorkerLoop, WorkerTickReport};

/// Top-level startup or runtime error for `corvusd`.
#[derive(Debug, Error)]
pub enum CorvusdError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    StorageInit(#[from] StorageInitError),
    #[error("storage error: {0}")]
    Storage(#[from] storage_core::StorageError),
    #[error("engine error: {0}")]
    Engine(#[from] core_model::CorvusError),
    #[error("network runtime initialization failed: {0}")]
    RuntimeNet(#[from] runtime_net::NetError),
    #[error("HTTP server I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Mcp(#[from] api_mcp::McpServerError),
    #[error("MCP authentication error: {0}")]
    McpAuth(String),
}

/// Fully wired daemon runtime ready to serve HTTP and/or drive background workers.
pub struct CorvusDaemon {
    pub config: CorvusConfig,
    pub engine: CorvusEngine,
    pub broadcaster: Arc<EventBroadcaster>,
    pub bootstrap_admin: Option<BootstrapAdmin>,
    opened: OpenedStorage,
    gmail_http_transport: HttpTransport,
}

impl CorvusDaemon {
    /// Initializes storage, CAS, vault, runtime, engine, persisted Gmail drivers,
    /// and optional bootstrap admin token.
    pub async fn init(config: CorvusConfig) -> Result<Self, CorvusdError> {
        Self::init_with_gmail_transport(config, HttpTransport::RuntimeSsrf).await
    }

    /// Initializes the daemon with an explicit outbound [`HttpTransport`] for Gmail OAuth/REST
    /// calls (intended for loopback mock-server integration tests).
    pub async fn init_with_gmail_transport(
        config: CorvusConfig,
        gmail_http_transport: HttpTransport,
    ) -> Result<Self, CorvusdError> {
        let opened = open_storage(&config).await?;
        let bootstrap_admin =
            ensure_bootstrap_admin(&opened.bundle, config.bootstrap_token.as_deref()).await?;

        let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default())?);
        let drivers = Arc::new(DriverRegistry::new());
        let engine = CorvusEngine::with_instance_policy(
            opened.bundle.clone(),
            drivers,
            runtime,
            config.initial_policy.clone(),
        );
        let restored_gmail =
            restore_gmail_drivers_from_storage(&engine, gmail_http_transport.clone()).await?;
        if restored_gmail > 0 {
            info!(
                restored_gmail,
                "restored persisted GmailRest drivers from storage"
            );
        }
        let broadcaster = Arc::new(EventBroadcaster::default());

        Ok(Self {
            config,
            engine,
            broadcaster,
            bootstrap_admin,
            opened,
            gmail_http_transport,
        })
    }

    /// Runs the configured [`CorvusRole`] until `shutdown` resolves, then gracefully drains tasks.
    pub async fn run(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), CorvusdError> {
        let cancel = CancellationToken::new();
        self.opened
            .spawn_outbox_bridge(Arc::clone(&self.broadcaster), cancel.clone());

        let shutdown_cancel = cancel.clone();
        tokio::spawn(async move {
            shutdown.await;
            shutdown_cancel.cancel();
        });

        let worker_handle = if matches!(self.config.role, CorvusRole::All | CorvusRole::Worker) {
            let worker = Arc::new(
                WorkerLoop::new(
                    self.engine.clone(),
                    Arc::clone(&self.broadcaster),
                    self.config.worker_id.clone(),
                    self.config.worker_interval,
                )
                .with_mail_sync_interval(self.config.mail_sync_interval),
            );
            let worker_cancel = cancel.clone();
            Some(tokio::spawn(async move {
                worker.run_until_cancelled(worker_cancel).await;
            }))
        } else {
            None
        };

        match self.config.role {
            CorvusRole::All | CorvusRole::Server => {
                let api_cfg = ApiConfig {
                    cors_allowed_origins: self.config.cors_allowed_origins.clone(),
                    ..ApiConfig::default()
                };
                let state = AppState::with_config(
                    self.engine.clone(),
                    Arc::clone(&self.broadcaster),
                    api_cfg,
                )
                .with_gmail_http_transport(self.gmail_http_transport.clone());
                let router = build_router(state).merge(self.build_mcp_router(cancel.clone()));
                self.serve_router(
                    router,
                    cancel.clone(),
                    "corvusd HTTP API listening (Scalar docs at /docs, MCP at /mcp)",
                )
                .await?;
            }
            CorvusRole::Worker => {
                info!(
                    worker_id = %self.config.worker_id,
                    backend = ?self.opened.kind,
                    "corvusd running in worker-only mode"
                );
                cancel.cancelled().await;
            }
            CorvusRole::Mcp => match self.config.mcp_transport {
                McpTransport::Http => {
                    let router = self.build_mcp_router(cancel.clone());
                    self.serve_router(
                        router,
                        cancel.clone(),
                        "corvusd Streamable HTTP MCP server listening at /mcp",
                    )
                    .await?;
                }
                McpTransport::Stdio => {
                    let principal = self.resolve_mcp_stdio_principal().await?;
                    info!(
                        principal_id = %principal.id,
                        backend = ?self.opened.kind,
                        "corvusd stdio MCP server started"
                    );
                    let stdio_cancel = cancel.clone();
                    tokio::select! {
                        res = run_stdio_server(self.engine, principal) => {
                            res?;
                        }
                        _ = stdio_cancel.cancelled() => {
                            info!("corvusd stdio MCP server cancelled by shutdown signal");
                        }
                    }
                }
            },
        }

        cancel.cancel();
        if let Some(handle) = worker_handle {
            let _ = handle.await;
        }
        info!("corvusd shutdown complete");
        Ok(())
    }

    fn build_mcp_router(&self, cancel: CancellationToken) -> Router {
        mcp_http_router_with_config(
            self.engine.clone(),
            McpHttpConfig {
                mount_path: "/mcp".to_owned(),
                cancellation_token: cancel,
                max_body_bytes: api_http::DEFAULT_MAX_BODY_BYTES,
                cors_allowed_origins: self.config.cors_allowed_origins.clone(),
                ..McpHttpConfig::default()
            },
        )
    }

    async fn serve_router(
        &self,
        router: Router,
        cancel: CancellationToken,
        startup_message: &str,
    ) -> Result<(), CorvusdError> {
        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        info!(
            %local_addr,
            role = ?self.config.role,
            backend = ?self.opened.kind,
            "{startup_message}"
        );
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                cancel.cancelled().await;
            })
            .await?;
        Ok(())
    }

    /// Resolves and validates the active [`Principal`] for `CORVUS_ROLE=mcp` over `stdio`
    /// from `CORVUS_MCP_TOKEN` or `CORVUS_MCP_TOKEN_FILE`.
    pub async fn resolve_mcp_stdio_principal(&self) -> Result<Principal, CorvusdError> {
        let raw_token = if let Some(tok) = self
            .config
            .mcp_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            tok.to_owned()
        } else if let Some(path) = self.config.mcp_token_file.as_ref() {
            let contents = tokio::fs::read_to_string(path).await.map_err(|err| {
                CorvusdError::McpAuth(format!(
                    "failed to read CORVUS_MCP_TOKEN_FILE '{}': {err}",
                    path.display()
                ))
            })?;
            let trimmed = contents.trim();
            if trimmed.is_empty() {
                return Err(CorvusdError::McpAuth(format!(
                    "CORVUS_MCP_TOKEN_FILE '{}' is empty",
                    path.display()
                )));
            }
            trimmed.to_owned()
        } else {
            return Err(CorvusdError::McpAuth(
                "CORVUS_MCP_TOKEN or CORVUS_MCP_TOKEN_FILE is required for stdio MCP transport"
                    .to_owned(),
            ));
        };

        if !is_valid_bearer_token(&raw_token) {
            return Err(CorvusdError::McpAuth(
                "MCP bearer token contains invalid characters or exceeds maximum length".to_owned(),
            ));
        }

        let token_hash = hash_bearer_token(&raw_token);
        let principal = self
            .engine
            .storage()
            .accounts
            .get_principal_by_token_hash(&token_hash)
            .await?
            .ok_or_else(|| {
                CorvusdError::McpAuth("MCP bearer token is not recognized".to_owned())
            })?;

        if !principal.is_active(Utc::now()) {
            return Err(CorvusdError::McpAuth(
                "MCP bearer token belongs to a revoked or expired principal".to_owned(),
            ));
        }

        Ok(principal)
    }
}
