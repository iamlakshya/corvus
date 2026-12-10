//! Composition root storage wiring: selects `SqliteStorage` vs `PostgresStorage` strictly
//! from `DATABASE_URL`, initializes `LocalPosixCas` or `ObjectStoreCas` (S3), loads
//! `KeyringVault`, and bridges DB outbox notifications into `api_http::EventBroadcaster`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use api_http::EventBroadcaster;
use blob_cas::{
    CasBackend, KeyringVault, LocalPosixCas, MASTER_KEY_LEN, ObjectStoreCas,
    parse_master_key_base64, parse_master_key_hex,
};
use rand::RngCore;
use storage_core::StorageBundle;
use storage_postgres::{PostgresConfig, PostgresStorage};
use storage_sqlite::SqliteStorage;
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::{CasBackendConfig, CorvusConfig, DatabaseKind};

/// Errors produced during storage, CAS, or vault initialization.
#[derive(Debug, Error)]
pub enum StorageInitError {
    #[error("failed to initialize data directory: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault initialization failed: {0}")]
    Vault(#[from] blob_cas::VaultError),
    #[error("CAS backend initialization failed: {0}")]
    Cas(#[from] blob_cas::CasError),
    #[error("storage backend initialization failed: {0}")]
    Storage(#[from] storage_core::StorageError),
}

enum OutboxNotifier {
    Sqlite(SqliteStorage),
    Postgres(PostgresStorage),
}

/// Initialized database-agnostic [`StorageBundle`] paired with its backend-native wakeup bridge.
pub struct OpenedStorage {
    pub kind: DatabaseKind,
    pub bundle: StorageBundle,
    notifier: OutboxNotifier,
}

impl OpenedStorage {
    /// Spawns a background task forwarding backend-native outbox wakeups (SQLite in-process
    /// broadcast or PostgreSQL `LISTEN corvus_events`) into `broadcaster`.
    pub fn spawn_outbox_bridge(
        &self,
        broadcaster: Arc<EventBroadcaster>,
        cancel: CancellationToken,
    ) {
        let outbox = Arc::clone(&self.bundle.outbox);
        match &self.notifier {
            OutboxNotifier::Sqlite(sqlite) => {
                let mut rx = sqlite.subscribe_outbox_events();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            recv = rx.recv() => {
                                match recv {
                                    Ok(_seq) => {
                                        let _ = broadcaster.sync_from_outbox(outbox.as_ref()).await;
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                        let _ = broadcaster.sync_from_outbox(outbox.as_ref()).await;
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                }
                            }
                        }
                    }
                });
            }
            OutboxNotifier::Postgres(pg) => {
                let pg = pg.clone();
                tokio::spawn(async move {
                    let mut stream = match pg.subscribe_outbox_notifications().await {
                        Ok(s) => s,
                        Err(err) => {
                            warn!(%err, "failed to open Postgres LISTEN corvus_events; relying on SSE/WS polling fallback");
                            return;
                        }
                    };
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            note = stream.next_notification() => {
                                match note {
                                    Ok(_) => {
                                        let _ = broadcaster.sync_from_outbox(outbox.as_ref()).await;
                                    }
                                    Err(err) => {
                                        warn!(%err, "Postgres outbox listener error");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}

/// Opens the runtime-selected database backend (`SQLite` or `PostgreSQL`), CAS backend
/// (`LocalPosixCas` or `ObjectStoreCas`), and `KeyringVault`.
pub async fn open_storage(config: &CorvusConfig) -> Result<OpenedStorage, StorageInitError> {
    if !is_in_memory_sqlite(&config.database_url) {
        tokio::fs::create_dir_all(&config.data_dir).await?;
    }

    let vault = Arc::new(load_or_init_vault(config).await?);
    let cas = build_cas_backend(&config.cas).await?;

    let kind = config.database_kind();
    match kind {
        DatabaseKind::Sqlite => {
            if let Some(parent) = sqlite_file_parent(&config.database_url) {
                tokio::fs::create_dir_all(parent).await?;
            }
            let sqlite = SqliteStorage::open_handle(&config.database_url).await?;
            let bundle = sqlite.into_bundle(vault, cas);
            info!(backend = "sqlite", "opened SQLite storage backend");
            Ok(OpenedStorage {
                kind,
                bundle,
                notifier: OutboxNotifier::Sqlite(sqlite),
            })
        }
        DatabaseKind::Postgres => {
            let pg = PostgresStorage::connect_with_config(
                &config.database_url,
                vault,
                cas,
                PostgresConfig::default(),
            )
            .await?;
            let bundle = pg.clone().into_storage_bundle();
            info!(
                backend = "postgres",
                native_vector = bundle.capabilities.native_vector_index,
                "opened PostgreSQL storage backend"
            );
            Ok(OpenedStorage {
                kind,
                bundle,
                notifier: OutboxNotifier::Postgres(pg),
            })
        }
    }
}

async fn build_cas_backend(
    cfg: &CasBackendConfig,
) -> Result<Arc<dyn CasBackend>, StorageInitError> {
    match cfg {
        CasBackendConfig::Local { root } => {
            let cas = LocalPosixCas::open(root).await?;
            Ok(Arc::new(cas))
        }
        CasBackendConfig::S3(s3_cfg) => {
            let cas = ObjectStoreCas::from_s3_config(s3_cfg.clone())?;
            Ok(Arc::new(cas))
        }
    }
}

async fn load_or_init_vault(config: &CorvusConfig) -> Result<KeyringVault, StorageInitError> {
    if let Some(hex_key) = config.vault_key_hex.as_deref() {
        let secret = parse_master_key_hex(hex_key)?;
        return Ok(KeyringVault::new(
            config.vault_key_id.clone(),
            secret,
            HashMap::new(),
        )?);
    }
    if let Some(b64_key) = config.vault_key_base64.as_deref() {
        let secret = parse_master_key_base64(b64_key)?;
        return Ok(KeyringVault::new(
            config.vault_key_id.clone(),
            secret,
            HashMap::new(),
        )?);
    }

    // For ephemeral in-memory runs, use a fresh ephemeral CSPRNG master key.
    if is_in_memory_sqlite(&config.database_url) {
        let mut raw = [0u8; MASTER_KEY_LEN];
        rand::rng().fill_bytes(&mut raw);
        return Ok(KeyringVault::from_raw_keys(
            config.vault_key_id.clone(),
            raw,
            HashMap::new(),
        )?);
    }

    // Persist a local auto-generated key file in `<data_dir>/vault.key` for zero-ops local dev.
    let key_path = config.data_dir.join("vault.key");
    if tokio::fs::try_exists(&key_path).await? {
        let contents = tokio::fs::read_to_string(&key_path).await?;
        let secret = parse_master_key_hex(contents.trim())?;
        return Ok(KeyringVault::new(
            config.vault_key_id.clone(),
            secret,
            HashMap::new(),
        )?);
    }

    let mut raw = [0u8; MASTER_KEY_LEN];
    rand::rng().fill_bytes(&mut raw);
    let hex_str = encode_hex(&raw);
    write_restricted_file(&key_path, &hex_str).await?;
    info!(path = %key_path.display(), "generated local vault master key");
    Ok(KeyringVault::from_raw_keys(
        config.vault_key_id.clone(),
        raw,
        HashMap::new(),
    )?)
}

/// Creates or truncates `path` with strict `0600` Unix permissions atomically at open time
/// (eliminating TOCTOU exposure before chmod) and writes `contents` followed by a newline.
pub(crate) async fn write_restricted_file(path: &Path, contents: &str) -> std::io::Result<()> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let mut file = opts.open(path).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await?;
    }
    file.write_all(format!("{contents}\n").as_bytes()).await?;
    file.flush().await?;
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_in_memory_sqlite(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed == ":memory:" || trimmed == "sqlite::memory:" || trimmed.contains("mode=memory")
}

fn sqlite_file_parent(url: &str) -> Option<&Path> {
    if is_in_memory_sqlite(url) {
        return None;
    }
    let path_str = url
        .trim()
        .strip_prefix("sqlite://")
        .or_else(|| url.trim().strip_prefix("sqlite:"))
        .unwrap_or(url.trim());
    let path_only = path_str.split('?').next().unwrap_or(path_str);
    let p = Path::new(path_only);
    p.parent().filter(|parent| !parent.as_os_str().is_empty())
}
