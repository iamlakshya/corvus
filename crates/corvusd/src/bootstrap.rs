//! Initial bootstrap admin token creation when a fresh database has zero principals.

use std::fmt;
use std::path::Path;

use api_http::{generate_bearer_token, hash_bearer_token};
use chrono::Utc;
use core_model::{
    ActorKind, ContentFraming, E2eePolicy, GuardrailConfig, PermissionPreset, PolicyLayer,
    Principal, PrincipalId, ResourceScope, SendMode,
};
use storage_core::{StorageBundle, StorageError};

use crate::storage::write_restricted_file;

/// Outcome returned when `corvusd` creates an initial bootstrap admin principal.
#[derive(Clone)]
pub struct BootstrapAdmin {
    pub principal: Principal,
    pub raw_token: String,
}

impl fmt::Debug for BootstrapAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapAdmin")
            .field("principal_id", &self.principal.id)
            .field("raw_token", &"[REDACTED]")
            .finish()
    }
}

/// Persists the bootstrap admin Bearer token to `path` with strict `0600` Unix permissions
/// (avoiding TOCTOU permission exposure and keeping secrets out of stdout/stderr logs).
pub async fn write_bootstrap_token_file(path: &Path, raw_token: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent).await?;
    }
    write_restricted_file(path, raw_token).await
}

/// Checks whether any [`Principal`] exists; if zero exist, creates an initial `Human` admin
/// principal (`PermissionPreset::Full`, `SendMode::Autonomous`) and returns its one-time token.
pub async fn ensure_bootstrap_admin(
    storage: &StorageBundle,
    explicit_token: Option<&str>,
) -> Result<Option<BootstrapAdmin>, StorageError> {
    let existing = storage.accounts.list_principals().await?;
    if !existing.is_empty() {
        return Ok(None);
    }

    let (raw_token, token_hash) = match explicit_token.map(str::trim).filter(|s| !s.is_empty()) {
        Some(provided) => (provided.to_owned(), hash_bearer_token(provided)),
        None => generate_bearer_token(),
    };

    let now = Utc::now();
    let principal = Principal {
        id: PrincipalId::new_v7(),
        name: "bootstrap-admin".to_owned(),
        actor_kind: ActorKind::Human,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        scope: ResourceScope::default(),
        send_mode: SendMode::Autonomous,
        e2ee_policy: E2eePolicy::DecryptIfConfigured,
        content_framing: ContentFraming::StructuredJson,
        guardrails: GuardrailConfig {
            require_idempotency_key: false,
            ..GuardrailConfig::default()
        },
        token_hash,
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };

    storage.accounts.upsert_principal(&principal).await?;
    Ok(Some(BootstrapAdmin {
        principal,
        raw_token,
    }))
}
