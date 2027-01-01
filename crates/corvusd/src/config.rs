//! Environment and runtime configuration for `corvusd` (role selection, `DATABASE_URL`
//! backend detection, CAS backend selection, vault key configuration, and initial L1 policy).

use std::env;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use blob_cas::S3CasConfig;
use core_model::{PermissionPreset, PolicyLayer};
use thiserror::Error;

use crate::worker::DEFAULT_MAIL_SYNC_INTERVAL;

/// Execution role selected via `CORVUS_ROLE=all|server|worker|mcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CorvusRole {
    /// Run HTTP/SSE/WS server + background worker loop in a single binary (homelab default).
    #[default]
    All,
    /// Run only the stateless HTTP/SSE/WS API server (horizontally scalable behind Postgres).
    Server,
    /// Run only the background sync, snooze, reminder, and webhook delivery worker loop.
    Worker,
    /// Run dedicated MCP server mode (`CORVUS_MCP_TRANSPORT=http|stdio`).
    Mcp,
}

/// Transport selected via `CORVUS_MCP_TRANSPORT=http|stdio` when `CORVUS_ROLE=mcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum McpTransport {
    /// Serve Streamable HTTP MCP at `/mcp` on `CORVUS_BIND_ADDR` (default).
    #[default]
    Http,
    /// Serve MCP over process `stdin` / `stdout` bound to the configured Bearer token principal.
    Stdio,
}

impl McpTransport {
    /// Parses `CORVUS_MCP_TRANSPORT` case-insensitively.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" | "" => Ok(Self::Http),
            "stdio" => Ok(Self::Stdio),
            other => Err(ConfigError::InvalidValue {
                key: "CORVUS_MCP_TRANSPORT",
                detail: format!("unknown MCP transport '{other}'; expected http or stdio"),
            }),
        }
    }
}

impl CorvusRole {
    /// Parses `CORVUS_ROLE` case-insensitively.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "" => Ok(Self::All),
            "server" => Ok(Self::Server),
            "worker" => Ok(Self::Worker),
            "mcp" => Ok(Self::Mcp),
            other => Err(ConfigError::InvalidValue {
                key: "CORVUS_ROLE",
                detail: format!("unknown role '{other}'; expected one of all, server, worker, mcp"),
            }),
        }
    }
}

/// Persistence adapter chosen strictly at runtime by inspecting `DATABASE_URL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseKind {
    Sqlite,
    Postgres,
}

impl DatabaseKind {
    /// Selects SQLite vs PostgreSQL solely from the `DATABASE_URL` scheme.
    #[must_use]
    pub fn from_database_url(url: &str) -> Self {
        let lower = url.trim().to_ascii_lowercase();
        if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
            Self::Postgres
        } else {
            Self::Sqlite
        }
    }
}

/// Content-addressed blob storage backend configuration (`local` POSIX or S3-compatible).
#[derive(Debug, Clone)]
pub enum CasBackendConfig {
    Local { root: PathBuf },
    S3(S3CasConfig),
}

/// Configuration errors returned when parsing environment variables.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid configuration for {key}: {detail}")]
    InvalidValue { key: &'static str, detail: String },
}

/// Complete composition-root runtime configuration for `corvusd`.
#[derive(Clone)]
pub struct CorvusConfig {
    pub bind_addr: SocketAddr,
    pub database_url: String,
    pub data_dir: PathBuf,
    pub role: CorvusRole,
    pub cas: CasBackendConfig,
    pub vault_key_id: String,
    pub vault_key_hex: Option<String>,
    pub vault_key_base64: Option<String>,
    /// Optional path to a `0600` file containing a 64-char hex master key (`CORVUS_VAULT_KEY_FILE`).
    /// Defaults to `<data_dir>/vault.key` when omitted.
    pub vault_key_file: Option<PathBuf>,
    /// Initial L1 instance policy (defaults to [`PermissionPreset::Standard`]).
    pub initial_policy: PolicyLayer,
    /// Optional deterministic bootstrap admin token (`CORVUS_BOOTSTRAP_TOKEN`).
    pub bootstrap_token: Option<String>,
    /// Optional restricted (`0600`) file path to write an auto-generated bootstrap admin token.
    pub bootstrap_token_file: Option<PathBuf>,
    /// Whether `corvusd` may emit an auto-generated bootstrap token once to stderr (`CORVUS_PRINT_BOOTSTRAP_TOKEN`).
    pub print_bootstrap_token: bool,
    /// Background worker poll interval.
    pub worker_interval: Duration,
    /// Time between scheduled syncs of a mail account that is up to date
    /// (`CORVUS_MAIL_SYNC_INTERVAL_SECS`).
    pub mail_sync_interval: Duration,
    /// Unique worker node identifier for fenced leases & delivery claims.
    pub worker_id: String,
    /// Allowed CORS origins (`*` when empty).
    pub cors_allowed_origins: Vec<String>,
    /// MCP transport mode used when `role == CorvusRole::Mcp` (`CORVUS_MCP_TRANSPORT`).
    pub mcp_transport: McpTransport,
    /// Optional Bearer token authenticating `CORVUS_ROLE=mcp` over `stdio` (`CORVUS_MCP_TOKEN`).
    pub mcp_token: Option<String>,
    /// Optional file path containing a Bearer token for `stdio` MCP (`CORVUS_MCP_TOKEN_FILE`).
    pub mcp_token_file: Option<PathBuf>,
}

impl fmt::Debug for CorvusConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CorvusConfig")
            .field("bind_addr", &self.bind_addr)
            .field("database_kind", &self.database_kind())
            .field("data_dir", &self.data_dir)
            .field("role", &self.role)
            .field("vault_key_id", &self.vault_key_id)
            .field(
                "vault_key_hex",
                &self.vault_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "vault_key_base64",
                &self.vault_key_base64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("vault_key_file", &self.vault_key_file)
            .field("initial_policy", &self.initial_policy)
            .field(
                "bootstrap_token",
                &self.bootstrap_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bootstrap_token_file", &self.bootstrap_token_file)
            .field("print_bootstrap_token", &self.print_bootstrap_token)
            .field("worker_interval", &self.worker_interval)
            .field("mail_sync_interval", &self.mail_sync_interval)
            .field("worker_id", &self.worker_id)
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field("mcp_transport", &self.mcp_transport)
            .field("mcp_token", &self.mcp_token.as_ref().map(|_| "[REDACTED]"))
            .field("mcp_token_file", &self.mcp_token_file)
            .finish()
    }
}

impl CorvusConfig {
    /// Loads configuration from environment variables with zero-ops homelab defaults.
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_raw = env::var("CORVUS_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
        let bind_addr: SocketAddr = bind_raw.parse().map_err(|err| ConfigError::InvalidValue {
            key: "CORVUS_BIND_ADDR",
            detail: format!("invalid socket address '{bind_raw}': {err}"),
        })?;

        let data_dir = env::var("CORVUS_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./data"));

        let database_url = env::var("DATABASE_URL").unwrap_or_else(|_| {
            let db_path = data_dir.join("corvus.db");
            format!("sqlite://{}", db_path.display())
        });

        let role = match env::var("CORVUS_ROLE") {
            Ok(raw) => CorvusRole::parse(&raw)?,
            Err(_) => CorvusRole::All,
        };

        let cas_kind = env::var("CORVUS_CAS_BACKEND").unwrap_or_else(|_| "local".to_owned());
        let cas = match cas_kind.trim().to_ascii_lowercase().as_str() {
            "local" | "" => {
                let root = env::var("CORVUS_CAS_DIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| data_dir.join("blobs"));
                CasBackendConfig::Local { root }
            }
            "s3" => {
                let bucket =
                    env::var("CORVUS_S3_BUCKET").map_err(|_| ConfigError::InvalidValue {
                        key: "CORVUS_S3_BUCKET",
                        detail: "CORVUS_S3_BUCKET is required when CORVUS_CAS_BACKEND=s3"
                            .to_owned(),
                    })?;
                let region =
                    env::var("CORVUS_S3_REGION").unwrap_or_else(|_| "us-east-1".to_owned());
                let endpoint = env::var("CORVUS_S3_ENDPOINT").ok();
                let access_key_id = env::var("CORVUS_S3_ACCESS_KEY_ID").ok();
                let secret_access_key =
                    env::var("CORVUS_S3_SECRET_ACCESS_KEY").ok().map(Into::into);
                let allow_http = parse_env_bool("CORVUS_S3_ALLOW_HTTP", false);
                let virtual_hosted_style_request =
                    parse_env_bool("CORVUS_S3_VIRTUAL_HOSTED", false);
                let key_prefix = env::var("CORVUS_S3_PREFIX")
                    .unwrap_or_else(|_| blob_cas::DEFAULT_OBJECT_PREFIX.to_owned());
                CasBackendConfig::S3(S3CasConfig {
                    bucket,
                    region,
                    endpoint,
                    access_key_id,
                    secret_access_key,
                    allow_http,
                    virtual_hosted_style_request,
                    key_prefix,
                })
            }
            other => {
                return Err(ConfigError::InvalidValue {
                    key: "CORVUS_CAS_BACKEND",
                    detail: format!("unknown CAS backend '{other}'; expected local or s3"),
                });
            }
        };

        let vault_key_id = env::var("CORVUS_VAULT_KEY_ID").unwrap_or_else(|_| "k1".to_owned());
        let vault_key_hex = env::var("CORVUS_VAULT_KEY_HEX").ok();
        let vault_key_base64 = env::var("CORVUS_VAULT_KEY_BASE64").ok();
        let vault_key_file = env::var("CORVUS_VAULT_KEY_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);

        let initial_preset = match env::var("CORVUS_INITIAL_PRESET") {
            Ok(raw) => parse_initial_preset(&raw)?,
            Err(_) => PermissionPreset::Standard,
        };

        let worker_interval_ms = env::var("CORVUS_WORKER_INTERVAL_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(2_000)
            .max(100);
        let mail_sync_interval = env::var("CORVUS_MAIL_SYNC_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map_or(DEFAULT_MAIL_SYNC_INTERVAL, |secs| {
                Duration::from_secs(secs.clamp(5, 86_400))
            });

        let worker_id = env::var("CORVUS_WORKER_ID")
            .unwrap_or_else(|_| format!("corvusd-{}", uuid::Uuid::now_v7()));

        let cors_allowed_origins = env::var("CORVUS_CORS_ORIGINS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let bootstrap_token = env::var("CORVUS_BOOTSTRAP_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let bootstrap_token_file = env::var("CORVUS_BOOTSTRAP_TOKEN_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let default_print = bootstrap_token.is_none() && bootstrap_token_file.is_none();
        let print_bootstrap_token = parse_env_bool("CORVUS_PRINT_BOOTSTRAP_TOKEN", default_print);

        let mcp_transport = match env::var("CORVUS_MCP_TRANSPORT") {
            Ok(raw) => McpTransport::parse(&raw)?,
            Err(_) => McpTransport::Http,
        };
        let mcp_token = env::var("CORVUS_MCP_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let mcp_token_file = env::var("CORVUS_MCP_TOKEN_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);

        Ok(Self {
            bind_addr,
            database_url,
            data_dir,
            role,
            cas,
            vault_key_id,
            vault_key_hex,
            vault_key_base64,
            vault_key_file,
            initial_policy: PolicyLayer::from_preset(initial_preset),
            bootstrap_token,
            bootstrap_token_file,
            print_bootstrap_token,
            worker_interval: Duration::from_millis(worker_interval_ms),
            mail_sync_interval,
            worker_id,
            cors_allowed_origins,
            mcp_transport,
            mcp_token,
            mcp_token_file,
        })
    }

    /// Detects the active database backend from `self.database_url`.
    #[must_use]
    pub fn database_kind(&self) -> DatabaseKind {
        DatabaseKind::from_database_url(&self.database_url)
    }
}

fn parse_env_bool(key: &str, default: bool) -> bool {
    match env::var(key) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        Err(_) => default,
    }
}

fn parse_initial_preset(raw: &str) -> Result<PermissionPreset, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "full" => Ok(PermissionPreset::Full),
        "standard" | "" => Ok(PermissionPreset::Standard),
        "triage_and_draft" => Ok(PermissionPreset::TriageAndDraft),
        "triage_only" => Ok(PermissionPreset::TriageOnly),
        "read_only" => Ok(PermissionPreset::ReadOnly),
        "agent_mail_only" => Ok(PermissionPreset::AgentMailOnly),
        "custom" => Ok(PermissionPreset::Custom),
        other => Err(ConfigError::InvalidValue {
            key: "CORVUS_INITIAL_PRESET",
            detail: format!("unknown preset '{other}'"),
        }),
    }
}
