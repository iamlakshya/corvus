#![forbid(unsafe_code)]

//! Zero-daemon embedded SQLite storage adapter for Corvus.
//!
//! Implements all 11 [`storage_core`] storage traits over a single unified WAL-mode
//! SQLite database (`FTS5`, cosine vector RRF `K = 60`, atomic fenced leases & jobs,
//! monotonic outbox, and `blob-cas` vault/CAS integration).

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use blob_cas::{CasBackend, KeyringVault};
use core_model::{AccountId, ResourceDomain};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{ConnectOptions, SqliteConnection, SqlitePool};
use storage_core::{BackendCapabilities, StorageBundle, StorageError, StorageResult};
use tokio::sync::broadcast;

mod accounts;
mod accounts_audit;
mod calendar;
mod cas_vault;
mod codec;
mod contacts;
mod db;
mod files;
mod leases;
mod mail;
mod mail_aux;
mod outbox;
mod search;
mod search_query;
mod workflows;

pub use cas_vault::{DEFAULT_MAX_BLOB_BYTES, SqliteBlobCasStore, VaultAdapter};

/// Current forward-only schema version embedded in `migrations/`.
pub const SCHEMA_VERSION: u32 = 4;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Shared handle to an initialized SQLite storage backend and its in-process wakeup channels.
#[derive(Clone)]
pub struct SqliteStorage {
    pool: SqlitePool,
    /// Keeps an in-memory database alive. SQLite drops it with its last connection, and the pool
    /// may close its own when a request is cancelled.
    _anchor: Option<Arc<SqliteConnection>>,
    capabilities: BackendCapabilities,
    sync_wakeup_tx: broadcast::Sender<(AccountId, ResourceDomain)>,
    outbox_seq_tx: broadcast::Sender<u64>,
}

impl SqliteStorage {
    /// Opens (or creates) a unified SQLite database, applies WAL/FK/timeout PRAGMAs and
    /// embedded migrations, and returns a wired [`StorageBundle`].
    ///
    /// Supports `"sqlite::memory:"` / `":memory:"` for zero-setup tests and file paths or
    /// `sqlite://...` URLs for zero-daemon homelab deployments.
    pub async fn open(
        url_or_path: &str,
        vault: Arc<KeyringVault>,
        cas_backend: Arc<dyn CasBackend>,
    ) -> StorageResult<StorageBundle> {
        let storage = Self::open_handle(url_or_path).await?;
        Ok(storage.into_bundle(vault, cas_backend))
    }

    /// Opens the SQLite pool and runs forward-only migrations, returning the raw [`SqliteStorage`]
    /// handle so callers can inspect the pool or subscribe to in-process wakeup channels.
    pub async fn open_handle(url_or_path: &str) -> StorageResult<Self> {
        let is_memory = is_in_memory_target(url_or_path);
        let connect_str = normalize_sqlite_url(url_or_path);

        let mut opts = SqliteConnectOptions::from_str(&connect_str)
            .map_err(|err| StorageError::InvalidInput {
                detail: format!("invalid sqlite target '{url_or_path}': {err}"),
            })?
            .create_if_missing(true)
            .foreign_keys(true)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_millis(10_000));

        if !is_memory {
            opts = opts.journal_mode(SqliteJournalMode::Wal);
        }

        let anchor = if is_memory {
            Some(Arc::new(opts.connect().await.map_err(codec::map_sqlx)?))
        } else {
            None
        };
        // Connections to the same in-memory database fail instead of waiting for each other.
        let max_conns = if is_memory { 1 } else { 8 };
        let pool = SqlitePoolOptions::new()
            .max_connections(max_conns)
            .min_connections(1)
            .connect_with(opts)
            .await
            .map_err(codec::map_sqlx)?;

        MIGRATOR
            .run(&pool)
            .await
            .map_err(|err| StorageError::Internal {
                detail: format!("sqlite migration failed: {err}"),
            })?;

        let capabilities = BackendCapabilities {
            native_vector_index: false,
            cross_process_notify: false,
            multi_writer_leases: true,
        };
        let (sync_wakeup_tx, _) = broadcast::channel(256);
        let (outbox_seq_tx, _) = broadcast::channel(256);

        Ok(Self {
            pool,
            _anchor: anchor,
            capabilities,
            sync_wakeup_tx,
            outbox_seq_tx,
        })
    }

    /// Returns the underlying `sqlx::SqlitePool`.
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Subscribes to in-process sync wake-up notifications emitted by `bump_wakeup_seq`.
    #[must_use]
    pub fn subscribe_sync_wakeups(&self) -> broadcast::Receiver<(AccountId, ResourceDomain)> {
        self.sync_wakeup_tx.subscribe()
    }

    /// Subscribes to in-process outbox event sequence notifications emitted by `append_event`.
    #[must_use]
    pub fn subscribe_outbox_events(&self) -> broadcast::Receiver<u64> {
        self.outbox_seq_tx.subscribe()
    }

    /// Wires all 10 `storage-core` storage traits into a [`StorageBundle`].
    #[must_use]
    pub fn into_bundle(
        &self,
        vault: Arc<KeyringVault>,
        cas_backend: Arc<dyn CasBackend>,
    ) -> StorageBundle {
        let shared = Arc::new(self.clone());
        StorageBundle {
            capabilities: self.capabilities,
            accounts: shared.clone(),
            mail: shared.clone(),
            search: shared.clone(),
            calendar: shared.clone(),
            contacts: shared.clone(),
            files: shared.clone(),
            workflows: shared.clone(),
            outbox: shared.clone(),
            vault: Arc::new(VaultAdapter::new(vault)),
            blobs: Arc::new(SqliteBlobCasStore::new(
                self.pool.clone(),
                cas_backend,
                DEFAULT_MAX_BLOB_BYTES,
            )),
        }
    }
}

fn is_in_memory_target(target: &str) -> bool {
    let trimmed = target.trim();
    trimmed == ":memory:" || trimmed == "sqlite::memory:" || trimmed.contains("mode=memory")
}

fn normalize_sqlite_url(target: &str) -> String {
    let trimmed = target.trim();
    if trimmed == ":memory:" {
        "sqlite::memory:".to_owned()
    } else if trimmed.starts_with("sqlite:") {
        trimmed.to_owned()
    } else {
        format!("sqlite://{trimmed}")
    }
}
