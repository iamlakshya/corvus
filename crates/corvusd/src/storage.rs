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
                                    Ok(_)
                                    | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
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

    // Explicit `CORVUS_VAULT_KEY_FILE` takes precedence over ephemeral/default paths.
    let key_path = if let Some(explicit_path) = config.vault_key_file.clone() {
        explicit_path
    } else if is_in_memory_sqlite(&config.database_url) {
        // For ephemeral in-memory runs without an explicit key file, use an ephemeral CSPRNG key.
        let mut raw = [0u8; MASTER_KEY_LEN];
        rand::rng().fill_bytes(&mut raw);
        return Ok(KeyringVault::from_raw_keys(
            config.vault_key_id.clone(),
            raw,
            HashMap::new(),
        )?);
    } else {
        config.data_dir.join("vault.key")
    };
    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent).await?;
    }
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
    let hex_str = core_model::hex_encode(&raw);
    if write_restricted_file_if_absent(&key_path, &hex_str).await? {
        info!(path = %key_path.display(), "generated local vault master key");
        return Ok(KeyringVault::from_raw_keys(
            config.vault_key_id.clone(),
            raw,
            HashMap::new(),
        )?);
    }

    // Another process published `key_path` concurrently; load the winning key instead of overwriting it.
    let contents = tokio::fs::read_to_string(&key_path).await?;
    let secret = parse_master_key_hex(contents.trim())?;
    Ok(KeyringVault::new(
        config.vault_key_id.clone(),
        secret,
        HashMap::new(),
    )?)
}

/// Atomically writes `contents` to `path` with `0600` Unix permissions only if `path` does not
/// already exist. Returns `Ok(true)` if this call created `path`, or `Ok(false)` if another
/// process created `path` first.
async fn write_restricted_file_if_absent(path: &Path, contents: &str) -> std::io::Result<bool> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault.key"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);
    write_restricted_file(&tmp_path, contents).await?;

    let link_res = tokio::fs::hard_link(&tmp_path, path).await;
    let _ = tokio::fs::remove_file(&tmp_path).await;
    match link_res {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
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

fn is_in_memory_sqlite(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed == ":memory:" || trimmed == "sqlite::memory:" || trimmed.contains("mode=memory")
}

fn sqlite_file_parent(url: &str) -> Option<&Path> {
    if is_in_memory_sqlite(url) {
        return None;
    }
    let trimmed = url.trim();
    let path_str = trimmed
        .strip_prefix("sqlite://")
        .or_else(|| trimmed.strip_prefix("sqlite:"))
        .unwrap_or(trimmed);
    let path_only = path_str.split('?').next().unwrap_or(path_str);
    let p = Path::new(path_only);
    p.parent().filter(|parent| !parent.as_os_str().is_empty())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use core_model::{PermissionPreset, PolicyLayer};

    use super::*;
    use crate::config::{CorvusRole, McpTransport};

    #[tokio::test]
    async fn vault_key_file_persists_and_reloads_master_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let key_path = dir.path().join("secrets/custom-vault.key");
        let cfg = CorvusConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            database_url: "sqlite::memory:".to_string(),
            data_dir: dir.path().to_path_buf(),
            role: CorvusRole::All,
            cas: CasBackendConfig::Local {
                root: dir.path().join("blobs"),
            },
            vault_key_id: "k1".to_string(),
            vault_key_hex: None,
            vault_key_base64: None,
            vault_key_file: Some(key_path.clone()),
            initial_policy: PolicyLayer::from_preset(PermissionPreset::Standard),
            bootstrap_token: None,
            bootstrap_token_file: None,
            print_bootstrap_token: false,
            worker_interval: Duration::from_secs(60),
            mail_sync_interval: Duration::from_secs(60),
            worker_id: "test-worker".to_string(),
            cors_allowed_origins: Vec::new(),
            mcp_transport: McpTransport::Http,
            mcp_token: None,
            mcp_token_file: None,
        };

        let first = load_or_init_vault(&cfg).await?;
        assert!(key_path.exists());
        let sealed = first.seal(b"secret-token", "acct_1", "oauth")?;

        let reloaded = load_or_init_vault(&cfg).await?;
        let opened = reloaded.open(&sealed, "acct_1", "oauth")?;
        assert_eq!(opened.as_slice(), b"secret-token");
        Ok(())
    }
}
