#![forbid(unsafe_code)]

//! `crates/corvusd` — Composition root daemon for Corvus.
//!
//! Strictly the **only** crate wiring concrete storage adapters (`storage-sqlite` and
//! `storage-postgres`) from `DATABASE_URL`, `blob-cas` (`LocalPosixCas` / `ObjectStoreCas`),
//! `KeyringVault`, `EndpointRuntime`, `CorvusEngine`, `api-http`, and background workers.

pub mod bootstrap;
pub mod config;
pub mod storage;
pub mod worker;

use std::future::Future;
use std::sync::Arc;

use api_http::{ApiConfig, AppState, EventBroadcaster, build_router};
use drivers_cloud_mail::{HttpTransport, restore_gmail_drivers_from_storage};
use engine::{CorvusEngine, DriverRegistry};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::info;

pub use bootstrap::{BootstrapAdmin, ensure_bootstrap_admin, write_bootstrap_token_file};
pub use config::{CasBackendConfig, ConfigError, CorvusConfig, CorvusRole, DatabaseKind};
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
    #[error("network runtime initialization failed: {0}")]
    RuntimeNet(#[from] runtime_net::NetError),
    #[error("HTTP server I/O error: {0}")]
    Io(#[from] std::io::Error),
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
            let worker = Arc::new(WorkerLoop::new(
                self.engine.clone(),
                Arc::clone(&self.broadcaster),
                self.config.worker_id.clone(),
                self.config.worker_interval,
            ));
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
                let router = build_router(state);
                let listener = TcpListener::bind(self.config.bind_addr).await?;
                let local_addr = listener.local_addr()?;
                info!(
                    %local_addr,
                    role = ?self.config.role,
                    backend = ?self.opened.kind,
                    "corvusd HTTP API listening (Scalar docs at /docs)"
                );
                let server_cancel = cancel.clone();
                axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        server_cancel.cancelled().await;
                    })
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
            CorvusRole::Mcp => {
                info!(
                    backend = ?self.opened.kind,
                    "corvusd running in MCP role standby mode (awaiting shutdown signal)"
                );
                cancel.cancelled().await;
            }
        }

        cancel.cancel();
        if let Some(handle) = worker_handle {
            let _ = handle.await;
        }
        info!("corvusd shutdown complete");
        Ok(())
    }
}
