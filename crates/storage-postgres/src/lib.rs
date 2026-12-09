#![forbid(unsafe_code)]

//! PostgreSQL 17 / Neon Serverless SOLID storage adapter implementing all 10
//! segregated ports from [`storage_core`].
//!
//! Features:
//! - Embedded forward-only SQL migrations (`sqlx::migrate!("./migrations")`).
//! - PostgreSQL 17 native `COMPRESSION lz4` TOAST storage for `message_bodies`.
//! - Weighted `tsvector` + `pg_trgm` GIN indexes fused with `pgvector` `halfvec`
//!   HNSW cosine search via [`storage_core::compute_rrf_fusion`].
//! - Multi-worker `FOR UPDATE SKIP LOCKED` claiming for scheduled automations and
//!   webhook deliveries, plus fenced `SyncLease` coordination preserving wakeup sequences.
//! - Cross-process `LISTEN / NOTIFY` (`corvus_events`) for sub-2 ms SSE/WebSocket wakeup.

use std::sync::Arc;
use std::time::Duration;

use blob_cas::{CasBackend, KeyringVault};
use chrono::{DateTime, Utc};
use core_model::PageCursor;
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Row};
use storage_core::{BackendCapabilities, StorageBundle, StorageError, StorageResult};
use uuid::Uuid;

pub mod accounts;
pub mod accounts_audit;
pub mod calendar;
pub mod cas_vault;
pub mod contacts;
pub mod files;
pub mod mail;
pub mod mail_aux;
pub mod mail_messages;
pub mod outbox;
pub mod search;
pub mod search_sql;
pub mod workflows;
pub mod workflows_leases;

pub use cas_vault::{DEFAULT_MAX_BLOB_BYTES, PostgresBlobCasStore, VaultStoreAdapter};
pub use outbox::{OUTBOX_NOTIFY_CHANNEL, OutboxNotification, OutboxNotificationStream};
pub use search_sql::{
    SearchParam, SearchQueryPlan, build_lexical_search_plan, cosine_similarity,
    format_pgvector_literal,
};

/// Embedded forward-only PostgreSQL migrations compiled directly into the binary.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Raw SQL text of the initial schema migration (useful for inspection and unit validation).
pub const INITIAL_MIGRATION_SQL: &str = include_str!("../migrations/0001_initial_schema.sql");

/// Current schema version applied by [`MIGRATOR`].
pub const SCHEMA_VERSION: u32 = 1;

/// Connection pool tuning parameters for [`PostgresStorage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresConfig {
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_lifetime: Option<Duration>,
    pub run_migrations: bool,
    pub max_blob_bytes: u64,
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self {
            max_connections: 16,
            min_connections: 1,
            acquire_timeout: Duration::from_secs(10),
            idle_timeout: Some(Duration::from_secs(300)),
            max_lifetime: Some(Duration::from_secs(1800)),
            run_migrations: true,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
        }
    }
}

/// Detected PostgreSQL runtime extension capabilities.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PgExtensionFlags {
    pub has_pgvector: bool,
    pub has_halfvec: bool,
    pub has_pg_trgm: bool,
}

/// Concrete PostgreSQL 17 / Neon Serverless storage adapter.
///
/// Cheaply cloneable (`Arc`-backed `PgPool`, `KeyringVault`, and `CasBackend`) and
/// convertible into a [`StorageBundle`] implementing all 10 `storage-core` traits.
#[derive(Clone)]
pub struct PostgresStorage {
    pool: PgPool,
    vault: Arc<VaultStoreAdapter>,
    blobs: Arc<PostgresBlobCasStore>,
    extensions: PgExtensionFlags,
}

impl PostgresStorage {
    /// Connects to PostgreSQL (`database_url`), runs embedded migrations, probes
    /// `pgvector`/`halfvec`/`pg_trgm`, and returns a ready [`StorageBundle`].
    pub async fn connect(
        database_url: &str,
        vault: Arc<KeyringVault>,
        cas_backend: Arc<dyn CasBackend>,
    ) -> StorageResult<StorageBundle> {
        let storage =
            Self::connect_with_config(database_url, vault, cas_backend, PostgresConfig::default())
                .await?;
        Ok(storage.into_storage_bundle())
    }

    /// Connects to PostgreSQL with explicit pool/migration configuration, returning the
    /// concrete [`PostgresStorage`] handle (for calling PostgreSQL-specific helpers such as
    /// [`Self::subscribe_outbox_notifications`] alongside [`Self::into_storage_bundle`]).
    pub async fn connect_with_config(
        database_url: &str,
        vault: Arc<KeyringVault>,
        cas_backend: Arc<dyn CasBackend>,
        config: PostgresConfig,
    ) -> StorageResult<Self> {
        let connect_opts: PgConnectOptions =
            database_url
                .parse()
                .map_err(|err| StorageError::InvalidInput {
                    detail: format!("invalid PostgreSQL connection URL: {err}"),
                })?;

        let mut pool_opts = PgPoolOptions::new()
            .max_connections(config.max_connections)
            .min_connections(config.min_connections)
            .acquire_timeout(config.acquire_timeout);

        if let Some(idle) = config.idle_timeout {
            pool_opts = pool_opts.idle_timeout(idle);
        }
        if let Some(lifetime) = config.max_lifetime {
            pool_opts = pool_opts.max_lifetime(lifetime);
        }

        let pool = pool_opts
            .connect_with(connect_opts)
            .await
            .map_err(|err| map_sqlx_error(err, "postgres_pool", "connect"))?;

        Self::from_pool(
            pool,
            vault,
            cas_backend,
            config.run_migrations,
            config.max_blob_bytes,
        )
        .await
    }

    /// Wraps an existing [`PgPool`], optionally runs embedded migrations, and detects
    /// available PostgreSQL extensions (`vector`, `halfvec`, `pg_trgm`).
    pub async fn from_pool(
        pool: PgPool,
        vault: Arc<KeyringVault>,
        cas_backend: Arc<dyn CasBackend>,
        run_migrations: bool,
        max_blob_bytes: u64,
    ) -> StorageResult<Self> {
        if run_migrations {
            MIGRATOR
                .run(&pool)
                .await
                .map_err(|err| StorageError::Internal {
                    detail: format!("failed to run PostgreSQL migrations: {err}"),
                })?;
        }

        let extensions = probe_extensions(&pool).await?;
        let vault_adapter = Arc::new(VaultStoreAdapter::new(vault));
        let blob_store = Arc::new(PostgresBlobCasStore::new(
            pool.clone(),
            cas_backend,
            max_blob_bytes,
        ));

        Ok(Self {
            pool,
            vault: vault_adapter,
            blobs: blob_store,
            extensions,
        })
    }

    /// Returns a reference to the underlying [`PgPool`].
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Returns the detected PostgreSQL extension flags.
    #[must_use]
    pub const fn extensions(&self) -> PgExtensionFlags {
        self.extensions
    }

    /// Returns the [`BackendCapabilities`] advertised by this PostgreSQL instance.
    #[must_use]
    pub const fn capabilities(&self) -> BackendCapabilities {
        capabilities_for_extensions(self.extensions)
    }

    /// Wires all 10 segregated `storage-core` ports into a [`StorageBundle`].
    #[must_use]
    pub fn into_storage_bundle(self) -> StorageBundle {
        let capabilities = self.capabilities();
        let vault = Arc::clone(&self.vault);
        let blobs = Arc::clone(&self.blobs);
        let shared = Arc::new(self);

        StorageBundle {
            capabilities,
            accounts: shared.clone(),
            mail: shared.clone(),
            search: shared.clone(),
            calendar: shared.clone(),
            contacts: shared.clone(),
            files: shared.clone(),
            workflows: shared.clone(),
            outbox: shared,
            vault,
            blobs,
        }
    }
}

/// Computes [`BackendCapabilities`] from detected PostgreSQL extension flags.
#[must_use]
pub const fn capabilities_for_extensions(extensions: PgExtensionFlags) -> BackendCapabilities {
    BackendCapabilities {
        native_vector_index: extensions.has_pgvector,
        cross_process_notify: true,
        multi_writer_leases: true,
    }
}

async fn probe_extensions(pool: &PgPool) -> StorageResult<PgExtensionFlags> {
    let row = sqlx::query(
        r"
        SELECT
            EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'vector') AS has_pgvector,
            EXISTS(SELECT 1 FROM pg_type WHERE typname = 'halfvec') AS has_halfvec,
            EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') AS has_pg_trgm
        ",
    )
    .fetch_one(pool)
    .await
    .map_err(|err| map_sqlx_error(err, "pg_extension", "probe"))?;

    Ok(PgExtensionFlags {
        has_pgvector: row.try_get("has_pgvector").unwrap_or(false),
        has_halfvec: row.try_get("has_halfvec").unwrap_or(false),
        has_pg_trgm: row.try_get("has_pg_trgm").unwrap_or(false),
    })
}

/// Maps a PostgreSQL SQLSTATE code and message into a canonical [`StorageError`].
#[must_use]
pub fn map_pg_code(code: Option<&str>, message: &str) -> StorageError {
    match code {
        Some("23505" | "23P01" | "40001" | "40P01") => StorageError::Conflict {
            detail: message.to_owned(),
        },
        Some("23502" | "23503" | "23514" | "22P02" | "22003" | "22007" | "22023") => {
            StorageError::InvalidInput {
                detail: message.to_owned(),
            }
        }
        Some("08000" | "08003" | "08006" | "53300" | "57P01" | "57P02" | "57P03") => {
            StorageError::Unavailable {
                detail: message.to_owned(),
            }
        }
        _ => StorageError::Internal {
            detail: message.to_owned(),
        },
    }
}

/// Maps any [`sqlx::Error`] into a canonical [`StorageError`].
#[must_use]
pub fn map_sqlx_error(
    err: sqlx::Error,
    entity: &'static str,
    id: impl Into<String>,
) -> StorageError {
    match err {
        sqlx::Error::RowNotFound => StorageError::NotFound {
            entity,
            id: id.into(),
        },
        sqlx::Error::Database(db_err) => {
            let code = db_err.code();
            map_pg_code(code.as_deref(), db_err.message())
        }
        sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::Io(_)
        | sqlx::Error::Tls(_) => StorageError::Unavailable {
            detail: err.to_string(),
        },
        sqlx::Error::Decode(_) | sqlx::Error::ColumnDecode { .. } => StorageError::Serialization {
            detail: err.to_string(),
        },
        other => StorageError::Internal {
            detail: other.to_string(),
        },
    }
}

pub(crate) fn col<'r, T>(
    row: &'r sqlx::postgres::PgRow,
    name: &str,
    entity: &'static str,
) -> StorageResult<T>
where
    T: sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    row.try_get(name)
        .map_err(|e| map_sqlx_error(e, entity, name))
}

pub(crate) fn u64_to_i64(value: u64, field: &str) -> StorageResult<i64> {
    i64::try_from(value).map_err(|_| StorageError::InvalidInput {
        detail: format!("{field} exceeds PostgreSQL BIGINT range: {value}"),
    })
}

pub(crate) fn i64_to_u64(value: i64, field: &str) -> StorageResult<u64> {
    u64::try_from(value).map_err(|_| StorageError::Serialization {
        detail: format!("negative value {value} read for unsigned field {field}"),
    })
}

pub(crate) fn u32_to_i32(value: u32, field: &str) -> StorageResult<i32> {
    i32::try_from(value).map_err(|_| StorageError::InvalidInput {
        detail: format!("{field} exceeds PostgreSQL INTEGER range: {value}"),
    })
}

pub(crate) fn i32_to_u32(value: i32, field: &str) -> StorageResult<u32> {
    u32::try_from(value).map_err(|_| StorageError::Serialization {
        detail: format!("negative value {value} read for unsigned field {field}"),
    })
}

pub(crate) fn i32_to_u16(value: i32, field: &str) -> StorageResult<u16> {
    u16::try_from(value).map_err(|_| StorageError::Serialization {
        detail: format!("out-of-range value {value} read for u16 field {field}"),
    })
}

pub(crate) fn enum_to_str<T: Serialize>(value: &T, field: &str) -> StorageResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => Ok(s),
        Ok(other) => Err(StorageError::Serialization {
            detail: format!("expected string enum serialization for {field}, got {other}"),
        }),
        Err(err) => Err(StorageError::Serialization {
            detail: format!("failed to serialize {field}: {err}"),
        }),
    }
}

pub(crate) fn enum_from_str<T: for<'de> Deserialize<'de>>(
    raw: &str,
    field: &str,
) -> StorageResult<T> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).map_err(|err| {
        StorageError::Serialization {
            detail: format!("invalid enum value '{raw}' for {field}: {err}"),
        }
    })
}

pub(crate) fn to_json_value<T: Serialize>(
    value: &T,
    field: &str,
) -> StorageResult<serde_json::Value> {
    serde_json::to_value(value).map_err(|err| StorageError::Serialization {
        detail: format!("failed to serialize {field} to JSONB: {err}"),
    })
}

pub(crate) fn from_json_value<T: for<'de> Deserialize<'de>>(
    value: serde_json::Value,
    field: &str,
) -> StorageResult<T> {
    serde_json::from_value(value).map_err(|err| StorageError::Serialization {
        detail: format!("failed to deserialize {field} from JSONB: {err}"),
    })
}

#[derive(Serialize, Deserialize)]
struct TimeKeysetCursor {
    ts: DateTime<Utc>,
    id: Uuid,
}

#[derive(Serialize, Deserialize)]
struct NameKeysetCursor {
    name: String,
    id: Uuid,
}

/// Encodes a `(timestamp, uuid)` keyset pagination cursor.
pub(crate) fn encode_time_cursor(ts: DateTime<Utc>, id: Uuid) -> StorageResult<PageCursor> {
    let raw = serde_json::to_string(&TimeKeysetCursor { ts, id }).map_err(|err| {
        StorageError::Serialization {
            detail: format!("failed to encode time cursor: {err}"),
        }
    })?;
    Ok(PageCursor::new(raw))
}

/// Decodes a `(timestamp, uuid)` keyset pagination cursor.
pub(crate) fn decode_time_cursor(cursor: &PageCursor) -> StorageResult<(DateTime<Utc>, Uuid)> {
    let parsed: TimeKeysetCursor =
        serde_json::from_str(cursor.as_str()).map_err(|err| StorageError::InvalidInput {
            detail: format!("invalid time pagination cursor: {err}"),
        })?;
    Ok((parsed.ts, parsed.id))
}

/// Encodes a `(name, uuid)` keyset pagination cursor.
pub(crate) fn encode_name_cursor(name: &str, id: Uuid) -> StorageResult<PageCursor> {
    let raw = serde_json::to_string(&NameKeysetCursor {
        name: name.to_owned(),
        id,
    })
    .map_err(|err| StorageError::Serialization {
        detail: format!("failed to encode name cursor: {err}"),
    })?;
    Ok(PageCursor::new(raw))
}

/// Decodes a `(name, uuid)` keyset pagination cursor.
pub(crate) fn decode_name_cursor(cursor: &PageCursor) -> StorageResult<(String, Uuid)> {
    let parsed: NameKeysetCursor =
        serde_json::from_str(cursor.as_str()).map_err(|err| StorageError::InvalidInput {
            detail: format!("invalid name pagination cursor: {err}"),
        })?;
    Ok((parsed.name, parsed.id))
}

/// Escapes `%`, `_`, and `\` for PostgreSQL `ILIKE ... ESCAPE '\'` patterns.
#[must_use]
pub(crate) fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('%');
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out.push('%');
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn migration_sql_contains_required_postgres_17_and_neon_features() {
        assert!(INITIAL_MIGRATION_SQL.contains("CREATE EXTENSION IF NOT EXISTS pg_trgm;"));
        assert!(INITIAL_MIGRATION_SQL.contains("CREATE EXTENSION IF NOT EXISTS vector;"));
        assert!(INITIAL_MIGRATION_SQL.contains("COMPRESSION lz4"));
        assert!(INITIAL_MIGRATION_SQL.contains("TSVECTOR GENERATED ALWAYS AS"));
        assert!(INITIAL_MIGRATION_SQL.contains("USING GIN"));
        assert!(INITIAL_MIGRATION_SQL.contains("gin_trgm_ops"));
        assert!(INITIAL_MIGRATION_SQL.contains("halfvec_cosine_ops"));
        assert!(INITIAL_MIGRATION_SQL.contains("USING hnsw"));
        assert!(INITIAL_MIGRATION_SQL.contains("seq BIGSERIAL PRIMARY KEY"));
        assert!(INITIAL_MIGRATION_SQL.contains("pg_notify"));
        assert!(INITIAL_MIGRATION_SQL.contains("'corvus_events'"));
        assert!(!MIGRATOR.migrations.is_empty());
        assert_eq!(MIGRATOR.migrations[0].version, 1);
    }

    #[test]
    fn pg_sqlstate_error_mapping_covers_conflict_invalid_unavailable_internal() {
        assert!(matches!(
            map_pg_code(Some("23505"), "duplicate key"),
            StorageError::Conflict { .. }
        ));
        assert!(matches!(
            map_pg_code(Some("40001"), "serialization failure"),
            StorageError::Conflict { .. }
        ));
        assert!(matches!(
            map_pg_code(Some("40P01"), "deadlock detected"),
            StorageError::Conflict { .. }
        ));
        assert!(matches!(
            map_pg_code(Some("23503"), "fk violation"),
            StorageError::InvalidInput { .. }
        ));
        assert!(matches!(
            map_pg_code(Some("22P02"), "invalid uuid"),
            StorageError::InvalidInput { .. }
        ));
        assert!(matches!(
            map_pg_code(Some("57P01"), "admin shutdown"),
            StorageError::Unavailable { .. }
        ));
        assert!(matches!(
            map_pg_code(Some("XX000"), "internal error"),
            StorageError::Internal { .. }
        ));
        assert!(matches!(
            map_pg_code(None, "unknown"),
            StorageError::Internal { .. }
        ));
        assert!(matches!(
            map_sqlx_error(sqlx::Error::RowNotFound, "draft", "dft_1"),
            StorageError::NotFound {
                entity: "draft",
                ..
            }
        ));
    }

    #[test]
    fn capabilities_reflect_pgvector_presence_and_always_advertise_notify_and_leases() {
        let with_vec = capabilities_for_extensions(PgExtensionFlags {
            has_pgvector: true,
            has_halfvec: true,
            has_pg_trgm: true,
        });
        assert!(with_vec.native_vector_index);
        assert!(with_vec.cross_process_notify);
        assert!(with_vec.multi_writer_leases);

        let without_vec = capabilities_for_extensions(PgExtensionFlags {
            has_pgvector: false,
            has_halfvec: false,
            has_pg_trgm: true,
        });
        assert!(!without_vec.native_vector_index);
        assert!(without_vec.cross_process_notify);
        assert!(without_vec.multi_writer_leases);
    }

    #[test]
    fn keyset_cursors_roundtrip_and_reject_malformed_tokens() {
        let now = Utc::now();
        let id = Uuid::now_v7();

        let tc = encode_time_cursor(now, id).unwrap();
        let (ts_out, id_out) = decode_time_cursor(&tc).unwrap();
        assert_eq!(ts_out, now);
        assert_eq!(id_out, id);

        let nc = encode_name_cursor("Alice Smith", id).unwrap();
        let (name_out, nid_out) = decode_name_cursor(&nc).unwrap();
        assert_eq!(name_out, "Alice Smith");
        assert_eq!(nid_out, id);

        assert!(matches!(
            decode_time_cursor(&PageCursor::new("not-json")),
            Err(StorageError::InvalidInput { .. })
        ));
        assert!(matches!(
            decode_name_cursor(&PageCursor::new("{}")),
            Err(StorageError::InvalidInput { .. })
        ));
    }

    #[test]
    fn escape_like_pattern_neutralizes_wildcards() {
        assert_eq!(
            escape_like_pattern("100%_done\\ok"),
            "%100\\%\\_done\\\\ok%"
        );
    }
}
