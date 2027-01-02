//! Vault-backed Gmail OAuth credential storage, token refresh, profile verification,
//! and runtime driver lifecycle management (`activate`, `restore`, `build`).

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use core_model::{
    AccountId, AccountStatus, BindingId, EndpointBinding, ProtocolKind, ResourceDomain,
};
use engine::{CorvusEngine, DriverCtx, DriverError, DriverResult};
use runtime_net::{NetError, OAuthTokenGrant, TokenBroker, TokenRefreshBackend};
use storage_core::{
    SealedSecret, SecretAad, SecretPurpose, SecretVaultStore, StorageBundle, StorageError,
};
use tracing::{info, warn};

use crate::common::HttpTransport;
use crate::gmail::oauth::{
    GmailOAuthCredentials, gmail_scopes_to_grant_ceiling, refresh_google_access_token,
};
use crate::gmail::sync::GmailUserProfile;
use crate::gmail::{GMAIL_API_BASE_URL, GMAIL_TOKEN_AUDIENCE, GmailConfig, GmailRestDriver};

/// Vault AAD key name for sealed Gmail OAuth credentials.
const GMAIL_OAUTH_KEY_NAME: &str = "gmail_oauth";

#[derive(Clone, Copy)]
enum BindingFilter {
    Any,
    EnabledOnly,
}

/// Seals [`GmailOAuthCredentials`] into `vault`, returning `"<key_id>:<ciphertext>"`.
pub async fn seal_gmail_credentials(
    vault: &dyn SecretVaultStore,
    account_id: AccountId,
    creds: &GmailOAuthCredentials,
) -> Result<String, StorageError> {
    let aad = gmail_oauth_aad(account_id);
    let json = serde_json::to_vec(creds).map_err(|err| StorageError::Internal {
        detail: format!("failed to serialize Gmail OAuth credentials: {err}"),
    })?;
    let sealed = vault.seal(&aad, &json).await?;
    Ok(format!("{}:{}", sealed.key_id, sealed.ciphertext))
}

/// Unseals [`GmailOAuthCredentials`] from a `"<key_id>:<ciphertext>"` credential reference.
pub async fn unseal_gmail_credentials(
    vault: &dyn SecretVaultStore,
    account_id: AccountId,
    credential_ref: &str,
) -> Result<GmailOAuthCredentials, StorageError> {
    let (key_id, ciphertext) =
        credential_ref
            .split_once(':')
            .ok_or_else(|| StorageError::InvalidInput {
                detail: "malformed sealed Gmail OAuth credential_ref".to_owned(),
            })?;
    let aad = gmail_oauth_aad(account_id);
    let plaintext = vault
        .unseal(
            &aad,
            &SealedSecret {
                key_id: key_id.to_owned(),
                ciphertext: ciphertext.to_owned(),
            },
        )
        .await?;
    serde_json::from_slice(&plaintext).map_err(|err| StorageError::Internal {
        detail: format!("failed to deserialize Gmail OAuth credentials: {err}"),
    })
}

fn gmail_oauth_aad(account_id: AccountId) -> SecretAad {
    SecretAad {
        account_id: Some(account_id),
        purpose: SecretPurpose::OAuthToken,
        key_name: GMAIL_OAUTH_KEY_NAME.to_owned(),
    }
}

async fn find_gmail_binding(
    storage: &StorageBundle,
    account_id: AccountId,
    filter: BindingFilter,
) -> Result<Option<EndpointBinding>, StorageError> {
    let bindings = storage
        .accounts
        .list_bindings_for_account(account_id)
        .await?;
    Ok(bindings.into_iter().find(|b| {
        b.domain == ResourceDomain::Mail
            && b.protocol == ProtocolKind::GmailRest
            && match filter {
                BindingFilter::Any => true,
                BindingFilter::EnabledOnly => b.enabled,
            }
    }))
}

async fn construct_gmail_driver(
    engine: &CorvusEngine,
    account_id: AccountId,
    endpoint_url: &str,
    user_id: &str,
    initial_grant: Option<OAuthTokenGrant>,
    transport: HttpTransport,
    refresh_skew: Option<ChronoDuration>,
) -> DriverResult<GmailRestDriver<VaultBackedGoogleTokenBackend>> {
    let backend = Arc::new(VaultBackedGoogleTokenBackend::new(
        account_id,
        engine.storage().clone(),
        Arc::clone(engine.runtime()),
        transport.clone(),
    ));
    let broker = Arc::new(match refresh_skew {
        Some(skew) => TokenBroker::with_refresh_skew(backend, skew),
        None => TokenBroker::new(backend),
    });
    let account_key = account_id.to_string();
    if let Some(grant) = initial_grant {
        broker
            .seed_token(&account_key, GMAIL_TOKEN_AUDIENCE, grant)
            .await;
    }

    let base_url = endpoint_url.trim();
    let effective_base_url = if base_url.is_empty() {
        GMAIL_API_BASE_URL
    } else {
        base_url
    };
    let trimmed_user = user_id.trim();
    let effective_user = if trimmed_user.is_empty() {
        "me"
    } else {
        trimmed_user
    };

    let cfg = GmailConfig::new(account_key)
        .with_base_url(effective_base_url)
        .with_user_id(effective_user);

    match transport {
        HttpTransport::RuntimeSsrf => GmailRestDriver::new(cfg, broker),
        HttpTransport::Custom(client) => GmailRestDriver::with_http_client(cfg, broker, client),
    }
}

/// [`TokenRefreshBackend`] backed by Corvus's [`SecretVaultStore`] and persisted
/// [`EndpointBinding`]s for Google OAuth 2.0 refresh tokens.
pub struct VaultBackedGoogleTokenBackend {
    account_id: AccountId,
    storage: StorageBundle,
    runtime: Arc<runtime_net::EndpointRuntime>,
    transport: HttpTransport,
}

impl VaultBackedGoogleTokenBackend {
    /// Creates a new vault-backed Google OAuth 2.0 refresh backend for `account_id`.
    #[must_use]
    pub fn new(
        account_id: AccountId,
        storage: StorageBundle,
        runtime: Arc<runtime_net::EndpointRuntime>,
        transport: HttpTransport,
    ) -> Self {
        Self {
            account_id,
            storage,
            runtime,
            transport,
        }
    }

    async fn load_gmail_binding(&self) -> Result<EndpointBinding, NetError> {
        find_gmail_binding(&self.storage, self.account_id, BindingFilter::EnabledOnly)
            .await
            .map_err(|err| {
                NetError::OAuthError(format!("failed to load endpoint bindings: {err}"))
            })?
            .ok_or_else(|| {
                NetError::OAuthError(format!(
                    "no enabled GmailRest endpoint binding for account '{}'",
                    self.account_id
                ))
            })
    }

    async fn sync_grant_ceiling_if_changed(&self, new_scopes: &[String]) {
        let new_ceiling = gmail_scopes_to_grant_ceiling(new_scopes);
        match self.storage.accounts.get_account(self.account_id).await {
            Ok(Some(mut account)) if account.grant_ceiling != new_ceiling => {
                account.grant_ceiling = new_ceiling;
                account.updated_at = Utc::now();
                if let Err(err) = self.storage.accounts.upsert_account(&account).await {
                    warn!(
                        account_id = %self.account_id,
                        %err,
                        "failed to update account grant_ceiling after Gmail OAuth scope refresh"
                    );
                }
            }
            Ok(_) => {}
            Err(err) => {
                warn!(
                    account_id = %self.account_id,
                    %err,
                    "failed to load account while syncing Gmail OAuth grant_ceiling"
                );
            }
        }
    }

    async fn persist_rotated_credentials(
        &self,
        binding: &mut EndpointBinding,
        creds: &GmailOAuthCredentials,
    ) {
        match seal_gmail_credentials(self.storage.vault.as_ref(), self.account_id, creds).await {
            Ok(new_ref) => {
                binding.credential_ref = Some(new_ref);
                binding.updated_at = Utc::now();
                if let Err(err) = self.storage.accounts.upsert_binding(binding).await {
                    warn!(
                        account_id = %self.account_id,
                        %err,
                        "failed to persist rotated Gmail OAuth refresh token"
                    );
                }
            }
            Err(err) => {
                warn!(
                    account_id = %self.account_id,
                    %err,
                    "failed to re-seal rotated Gmail OAuth credentials"
                );
            }
        }
    }
}

#[async_trait]
impl TokenRefreshBackend for VaultBackedGoogleTokenBackend {
    async fn refresh_token(
        &self,
        _account_key: &str,
        _audience_key: &str,
    ) -> Result<OAuthTokenGrant, NetError> {
        let mut binding = self.load_gmail_binding().await?;
        let cred_ref = binding.credential_ref.as_deref().ok_or_else(|| {
            NetError::OAuthError(format!(
                "GmailRest binding '{}' has no sealed credential_ref",
                binding.id
            ))
        })?;
        let mut creds =
            unseal_gmail_credentials(self.storage.vault.as_ref(), self.account_id, cred_ref)
                .await
                .map_err(|err| {
                    NetError::OAuthError(format!("failed to unseal Gmail OAuth credentials: {err}"))
                })?;

        let grant = refresh_google_access_token(
            self.runtime.as_ref(),
            &self.transport,
            &creds.token_endpoint,
            &creds.client_id,
            creds.client_secret.as_deref(),
            &creds.refresh_token,
        )
        .await?;

        let mut changed = false;
        if let Some(ref rotated) = grant.rotated_refresh_token
            && !rotated.trim().is_empty()
            && rotated != &creds.refresh_token
        {
            creds.refresh_token = rotated.clone();
            changed = true;
        }
        if !grant.granted_scopes.is_empty() {
            let new_scopes: Vec<String> = grant.granted_scopes.iter().cloned().collect();
            if new_scopes != creds.granted_scopes {
                creds.granted_scopes.clone_from(&new_scopes);
                changed = true;
            }
            self.sync_grant_ceiling_if_changed(&new_scopes).await;
        }
        if changed {
            self.persist_rotated_credentials(&mut binding, &creds).await;
        }

        Ok(grant)
    }
}

/// Verifies Gmail API connectivity using an ephemeral driver and returns the authenticated
/// [`GmailUserProfile`] without persisting bindings, mutating account policy, or registering
/// a driver on `engine.drivers()`.
pub async fn verify_gmail_credentials_and_profile(
    engine: &CorvusEngine,
    account_id: AccountId,
    endpoint_url: &str,
    user_id: &str,
    initial_grant: Option<OAuthTokenGrant>,
    transport: HttpTransport,
) -> DriverResult<GmailUserProfile> {
    let driver = construct_gmail_driver(
        engine,
        account_id,
        endpoint_url,
        user_id,
        initial_grant,
        transport,
        Some(ChronoDuration::zero()),
    )
    .await?;
    let ctx = DriverCtx::new(account_id, Arc::clone(engine.runtime()));
    driver.forget_login_refusals(&ctx);
    driver.fetch_profile(&ctx).await
}

/// Builds a [`GmailRestDriver`] wired with vault-backed OAuth refresh and storage sync persistence,
/// registers it on `engine.drivers()` for `account_id`, and optionally seeds an initial access token.
pub async fn activate_gmail_driver(
    engine: &CorvusEngine,
    account_id: AccountId,
    endpoint_url: &str,
    user_id: &str,
    initial_grant: Option<OAuthTokenGrant>,
    transport: HttpTransport,
) -> DriverResult<Arc<GmailRestDriver<VaultBackedGoogleTokenBackend>>> {
    let driver = Arc::new(
        construct_gmail_driver(
            engine,
            account_id,
            endpoint_url,
            user_id,
            initial_grant,
            transport,
            None,
        )
        .await?
        .with_storage(engine.storage().clone()),
    );

    let mut existing = engine
        .drivers()
        .account_drivers(account_id)
        .unwrap_or_default();
    existing.mail = Some(Arc::clone(&driver) as Arc<dyn engine::MailDriver>);
    engine.drivers().register_account(account_id, existing);

    Ok(driver)
}

/// Persists a sealed `GmailRest` [`EndpointBinding`] for `account_id`, replacing any prior
/// `GmailRest` mail binding on that account.
pub async fn upsert_gmail_binding(
    storage: &StorageBundle,
    account_id: AccountId,
    endpoint_url: &str,
    creds: &GmailOAuthCredentials,
) -> Result<EndpointBinding, StorageError> {
    let sealed_ref = seal_gmail_credentials(storage.vault.as_ref(), account_id, creds).await?;
    let existing_gmail = find_gmail_binding(storage, account_id, BindingFilter::Any).await?;
    let now = Utc::now();
    let base_url = if endpoint_url.trim().is_empty() {
        GMAIL_API_BASE_URL.to_owned()
    } else {
        endpoint_url.trim().trim_end_matches('/').to_owned()
    };
    let use_tls = base_url.starts_with("https://");
    let binding = EndpointBinding {
        id: existing_gmail
            .as_ref()
            .map_or_else(BindingId::new_v7, |b| b.id),
        account_id,
        domain: ResourceDomain::Mail,
        protocol: ProtocolKind::GmailRest,
        endpoint_url: base_url,
        port: None,
        use_tls,
        credential_ref: Some(sealed_ref),
        proxy_id: None,
        quirk_profile: Some("gmail".to_owned()),
        enabled: true,
        created_at: existing_gmail.map_or(now, |b| b.created_at),
        updated_at: now,
    };
    storage.accounts.upsert_binding(&binding).await?;
    Ok(binding)
}

/// Restores all enabled `GmailRest` [`EndpointBinding`]s from storage into `engine.drivers()`
/// during daemon boot, returning the count of restored Gmail mail drivers.
pub async fn restore_gmail_drivers_from_storage(
    engine: &CorvusEngine,
    transport: HttpTransport,
) -> Result<usize, StorageError> {
    let accounts = engine.storage().accounts.list_accounts(None).await?;
    let mut restored = 0usize;

    for account in accounts {
        if account.status != AccountStatus::Active {
            continue;
        }
        let Some(gmail_binding) =
            find_gmail_binding(engine.storage(), account.id, BindingFilter::EnabledOnly).await?
        else {
            continue;
        };
        let Some(ref cred_ref) = gmail_binding.credential_ref else {
            warn!(account_id = %account.id, "skipping GmailRest binding without credential_ref");
            continue;
        };
        let user_id = match unseal_gmail_credentials(
            engine.storage().vault.as_ref(),
            account.id,
            cred_ref,
        )
        .await
        {
            Ok(creds) => creds.user_id,
            Err(err) => {
                warn!(
                    account_id = %account.id,
                    %err,
                    "failed to unseal Gmail OAuth credentials on startup; skipping driver activation"
                );
                continue;
            }
        };

        match activate_gmail_driver(
            engine,
            account.id,
            &gmail_binding.endpoint_url,
            &user_id,
            None,
            transport.clone(),
        )
        .await
        {
            Ok(_) => {
                restored = restored.saturating_add(1);
                info!(account_id = %account.id, "restored GmailRest mail driver from storage");
            }
            Err(err) => {
                warn!(account_id = %account.id, %err, "failed to activate persisted GmailRest driver");
            }
        }
    }

    Ok(restored)
}

/// Builds a fresh [`GmailRestDriver`] handle for an already-enrolled Gmail account
/// (used for Gmail-specific operations like `users.watch`).
pub async fn build_gmail_driver_for_account(
    engine: &CorvusEngine,
    account_id: AccountId,
    transport: HttpTransport,
) -> DriverResult<GmailRestDriver<VaultBackedGoogleTokenBackend>> {
    let binding = find_gmail_binding(engine.storage(), account_id, BindingFilter::EnabledOnly)
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to load endpoint bindings: {err}"),
        })?
        .ok_or_else(|| DriverError::NotFound {
            resource: "gmail_binding",
            id: account_id.to_string(),
        })?;
    let cred_ref = binding
        .credential_ref
        .as_deref()
        .ok_or_else(|| DriverError::AuthRequired {
            detail: format!("Gmail binding for '{account_id}' is missing credentials"),
        })?;
    let creds = unseal_gmail_credentials(engine.storage().vault.as_ref(), account_id, cred_ref)
        .await
        .map_err(|err| DriverError::AuthRequired {
            detail: format!("failed to unseal Gmail credentials: {err}"),
        })?;

    let driver = construct_gmail_driver(
        engine,
        account_id,
        &binding.endpoint_url,
        &creds.user_id,
        None,
        transport,
        None,
    )
    .await?
    .with_storage(engine.storage().clone());

    Ok(driver)
}
