//! Google OAuth 2.0 protocol support for Gmail REST API v1:
//!
//! - Official Google OAuth 2.0 authorization (`https://accounts.google.com/o/oauth2/v2/auth`),
//!   token exchange & refresh (`https://oauth2.googleapis.com/token`), and revocation
//!   (`https://oauth2.googleapis.com/revoke`) endpoints.
//! - RFC 7636 PKCE `S256`, `access_type=offline`, and `prompt=consent` URL builder.
//! - Gmail OAuth 2.0 scope -> Corvus L3 `grant_ceiling` (`PermissionSet`) mapping.
//! - Vault-backed [`VaultBackedGoogleTokenBackend`] implementing [`TokenRefreshBackend`]
//!   with automatic rotated refresh-token re-sealing into [`EndpointBinding`].
//! - Runtime driver activation and startup restoration from persisted [`EndpointBinding`]s.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, BindingId, EndpointBinding, PermissionSet, ProtocolKind,
    ResourceDomain,
};
use engine::{CorvusEngine, DriverError, DriverResult};
use reqwest::Method;
use runtime_net::http_util::{read_bounded_bytes, read_truncated_bytes};
use runtime_net::{
    AuthorizationUrlParams, EndpointRuntime, NetError, OAuthTokenGrant, TokenBroker,
    TokenRefreshBackend, build_authorization_url, generate_oauth_state, generate_pkce_s256,
};
use serde::{Deserialize, Serialize};
use storage_core::{
    SealedSecret, SecretAad, SecretPurpose, SecretVaultStore, StorageBundle, StorageError,
};
use tracing::{info, warn};
use url::Url;

use crate::common::{HttpTransport, truncate_body_snippet};
use crate::gmail::{GMAIL_API_BASE_URL, GMAIL_TOKEN_AUDIENCE, GmailConfig, GmailRestDriver};

/// Official Google OAuth 2.0 authorization endpoint.
pub const GOOGLE_OAUTH_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";

/// Official Google OAuth 2.0 token exchange and refresh endpoint.
pub const GOOGLE_OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// Official Google OAuth 2.0 token revocation endpoint.
pub const GOOGLE_OAUTH_REVOKE_URL: &str = "https://oauth2.googleapis.com/revoke";

/// Official Gmail API v1 OAuth 2.0 scope URIs.
pub const GMAIL_SCOPE_FULL: &str = "https://mail.google.com/";
pub const GMAIL_SCOPE_MODIFY: &str = "https://www.googleapis.com/auth/gmail.modify";
pub const GMAIL_SCOPE_READONLY: &str = "https://www.googleapis.com/auth/gmail.readonly";
pub const GMAIL_SCOPE_SEND: &str = "https://www.googleapis.com/auth/gmail.send";
pub const GMAIL_SCOPE_COMPOSE: &str = "https://www.googleapis.com/auth/gmail.compose";
pub const GMAIL_SCOPE_LABELS: &str = "https://www.googleapis.com/auth/gmail.labels";
pub const GMAIL_SCOPE_METADATA: &str = "https://www.googleapis.com/auth/gmail.metadata";
pub const GMAIL_SCOPE_SETTINGS_BASIC: &str = "https://www.googleapis.com/auth/gmail.settings.basic";

/// Default Gmail OAuth scope requested when none is specified (`gmail.modify`).
pub const DEFAULT_GMAIL_SCOPES: &[&str] = &[GMAIL_SCOPE_MODIFY];

/// Maximum OAuth JSON response body size accepted from Google's token endpoint (1 MiB).
const MAX_OAUTH_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum OAuth error body size read for diagnostics (16 KiB).
const MAX_OAUTH_ERROR_BYTES: usize = 16 * 1024;
/// Default HTTP timeout for Google OAuth token exchange / refresh calls.
const OAUTH_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

/// Vault AAD key name for sealed Gmail OAuth credentials.
const GMAIL_OAUTH_KEY_NAME: &str = "gmail_oauth";

/// Prepared Google OAuth 2.0 PKCE `S256` authorization session parameters.
#[derive(Clone, Serialize, Deserialize)]
pub struct GoogleOAuthStart {
    pub authorization_url: String,
    pub state: String,
    pub code_verifier: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scopes: Vec<String>,
    pub redirect_uri: String,
}

impl fmt::Debug for GoogleOAuthStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOAuthStart")
            .field("authorization_url", &self.authorization_url)
            .field("state", &self.state)
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &self.code_challenge)
            .field("code_challenge_method", &self.code_challenge_method)
            .field("scopes", &self.scopes)
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

/// Sealed OAuth 2.0 credentials persisted inside [`SecretVaultStore`] for a Gmail account.
#[derive(Clone, Serialize, Deserialize)]
pub struct GmailOAuthCredentials {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub refresh_token: String,
    #[serde(default = "default_google_token_url")]
    pub token_endpoint: String,
    #[serde(default = "default_gmail_user_id")]
    pub user_id: String,
    #[serde(default)]
    pub granted_scopes: Vec<String>,
}

fn default_google_token_url() -> String {
    GOOGLE_OAUTH_TOKEN_URL.to_owned()
}

fn default_gmail_user_id() -> String {
    "me".to_owned()
}

impl fmt::Debug for GmailOAuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GmailOAuthCredentials")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("refresh_token", &"[REDACTED]")
            .field("token_endpoint", &self.token_endpoint)
            .field("user_id", &self.user_id)
            .field("granted_scopes", &self.granted_scopes)
            .finish()
    }
}

/// Builds a Google OAuth 2.0 PKCE `S256` authorization URL requesting offline access
/// (`access_type=offline`, `prompt=consent`) so Google issues a long-lived `refresh_token`.
pub fn prepare_google_oauth_start(
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    login_hint: Option<&str>,
    authorization_endpoint: Option<&str>,
) -> Result<GoogleOAuthStart, NetError> {
    let client_id = client_id.trim();
    if client_id.is_empty() {
        return Err(NetError::OAuthError(
            "Google OAuth client_id must not be empty".to_owned(),
        ));
    }
    let redirect_uri = redirect_uri.trim();
    if redirect_uri.is_empty() {
        return Err(NetError::OAuthError(
            "Google OAuth redirect_uri must not be empty".to_owned(),
        ));
    }
    let effective_scopes: Vec<String> = if scopes.is_empty() {
        DEFAULT_GMAIL_SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    } else {
        scopes
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let scope_refs: Vec<&str> = effective_scopes.iter().map(String::as_str).collect();
    let pkce = generate_pkce_s256();
    let state = generate_oauth_state();
    let endpoint = authorization_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(GOOGLE_OAUTH_AUTH_URL);

    let url = build_authorization_url(&AuthorizationUrlParams {
        authorization_endpoint: endpoint,
        client_id,
        redirect_uri,
        scopes: &scope_refs,
        state: &state,
        nonce: None,
        pkce_challenge: &pkce.challenge,
        login_hint: login_hint.map(str::trim).filter(|s| !s.is_empty()),
        prompt: Some("consent"),
        include_granted_scopes: Some(true),
        access_type: Some("offline"),
    })?;

    Ok(GoogleOAuthStart {
        authorization_url: url.to_string(),
        state,
        code_verifier: pkce.verifier,
        code_challenge: pkce.challenge,
        code_challenge_method: pkce.method.to_owned(),
        scopes: effective_scopes,
        redirect_uri: redirect_uri.to_owned(),
    })
}

/// Parameters for exchanging a Google OAuth 2.0 authorization code for tokens.
#[derive(Clone)]
pub struct GoogleAuthCodeExchange<'a> {
    pub token_endpoint: &'a str,
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    pub auth_code: &'a str,
    pub redirect_uri: &'a str,
    pub code_verifier: Option<&'a str>,
}

/// Exchanges a Google OAuth 2.0 authorization code at `token_endpoint`
/// (`grant_type=authorization_code`), returning an [`OAuthTokenGrant`].
pub async fn exchange_google_auth_code(
    runtime: &EndpointRuntime,
    transport: &HttpTransport,
    req: &GoogleAuthCodeExchange<'_>,
) -> Result<OAuthTokenGrant, NetError> {
    let url = Url::parse(req.token_endpoint)
        .map_err(|err| NetError::InvalidUrl(format!("invalid Google token endpoint: {err}")))?;
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", req.auth_code.trim()),
        ("client_id", req.client_id.trim()),
        ("redirect_uri", req.redirect_uri.trim()),
    ];
    if let Some(secret) = req.client_secret.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("client_secret", secret));
    }
    if let Some(verifier) = req.code_verifier.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("code_verifier", verifier));
    }
    post_google_token_form(runtime, transport, &url, &form).await
}

/// Refreshes a Google OAuth 2.0 access token via `grant_type=refresh_token`.
pub async fn refresh_google_access_token(
    runtime: &EndpointRuntime,
    transport: &HttpTransport,
    token_endpoint: &str,
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
) -> Result<OAuthTokenGrant, NetError> {
    let url = Url::parse(token_endpoint)
        .map_err(|err| NetError::InvalidUrl(format!("invalid Google token endpoint: {err}")))?;
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("client_id", client_id.trim()),
        ("refresh_token", refresh_token.trim()),
    ];
    if let Some(secret) = client_secret.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("client_secret", secret));
    }
    post_google_token_form(runtime, transport, &url, &form).await
}

/// Best-effort revocation of a Google OAuth 2.0 refresh or access token.
pub async fn revoke_google_token(
    runtime: &EndpointRuntime,
    transport: &HttpTransport,
    revoke_endpoint: &str,
    token: &str,
) -> Result<(), NetError> {
    let url = Url::parse(revoke_endpoint)
        .map_err(|err| NetError::InvalidUrl(format!("invalid Google revoke endpoint: {err}")))?;
    let builder = match transport {
        HttpTransport::RuntimeSsrf => runtime.http_client().request(Method::POST, &url)?,
        HttpTransport::Custom(client) => client.request(Method::POST, url),
    };
    let resp = builder
        .timeout(OAUTH_HTTP_TIMEOUT)
        .form(&[("token", token.trim())])
        .send()
        .await
        .map_err(|err| {
            NetError::ConnectionFailed(format!("Google token revoke failed: {}", err.without_url()))
        })?;
    if resp.status().is_success() {
        Ok(())
    } else {
        let status = resp.status();
        let body = read_truncated_bytes(resp, MAX_OAUTH_ERROR_BYTES).await;
        Err(NetError::OAuthError(format!(
            "Google token revoke returned HTTP {}: {}",
            status.as_u16(),
            truncate_body_snippet(&body).unwrap_or_default()
        )))
    }
}

async fn post_google_token_form(
    runtime: &EndpointRuntime,
    transport: &HttpTransport,
    url: &Url,
    form: &[(&str, &str)],
) -> Result<OAuthTokenGrant, NetError> {
    let builder = match transport {
        HttpTransport::RuntimeSsrf => runtime.http_client().request(Method::POST, url)?,
        HttpTransport::Custom(client) => client.request(Method::POST, url.clone()),
    };

    let resp = builder
        .timeout(OAUTH_HTTP_TIMEOUT)
        .form(form)
        .send()
        .await
        .map_err(|err| {
            NetError::ConnectionFailed(format!(
                "Google OAuth token request failed: {}",
                err.without_url()
            ))
        })?;

    let status = resp.status();
    if !status.is_success() {
        let body = read_truncated_bytes(resp, MAX_OAUTH_ERROR_BYTES).await;
        return Err(NetError::OAuthError(format!(
            "Google OAuth token endpoint returned HTTP {}: {}",
            status.as_u16(),
            truncate_body_snippet(&body).unwrap_or_default()
        )));
    }

    let bytes = read_bounded_bytes(resp, MAX_OAUTH_RESPONSE_BYTES)
        .await
        .map_err(|err| {
            NetError::OAuthError(format!("failed to read Google OAuth response: {err}"))
        })?;
    let body_str = std::str::from_utf8(&bytes)
        .map_err(|err| NetError::OAuthError(format!("non-UTF-8 Google OAuth response: {err}")))?;
    OAuthTokenGrant::from_token_response_json(body_str, Utc::now())
}

/// Maps Google OAuth 2.0 granted scopes onto Corvus's L3 `grant_ceiling` (`PermissionSet`).
///
/// Fails closed (`PermissionSet::empty()`) when no scopes are provided. Otherwise, non-mail
/// Corvus workflow/event/webhook/admin capabilities are preserved so local features remain
/// available, while mail/calendar/contacts/rules capabilities are strictly bounded by the
/// scopes actually granted by Google.
#[must_use]
pub fn gmail_scopes_to_grant_ceiling(scopes: &[String]) -> PermissionSet {
    if !scopes.iter().any(|s| !s.trim().is_empty()) {
        return PermissionSet::empty();
    }

    let mut ceiling = PermissionSet::WORKFLOWS_WRITE
        | PermissionSet::AI_USE
        | PermissionSet::EVENTS_READ
        | PermissionSet::WEBHOOKS_MANAGE
        | PermissionSet::WEBHOOKS_CONTEXT
        | PermissionSet::ADMIN;

    for raw in scopes {
        let scope = raw.trim();
        match scope {
            GMAIL_SCOPE_FULL => {
                ceiling |= PermissionSet::MAIL_READ
                    | PermissionSet::MAIL_MARK
                    | PermissionSet::MAIL_MOVE
                    | PermissionSet::MAIL_LABEL
                    | PermissionSet::MAIL_TRASH
                    | PermissionSet::MAIL_PURGE
                    | PermissionSet::MAIL_DRAFT_OWN
                    | PermissionSet::MAIL_DRAFT_ANY
                    | PermissionSet::MAIL_SEND
                    | PermissionSet::MAIL_CONTAINERS_WRITE;
            }
            GMAIL_SCOPE_MODIFY => {
                ceiling |= PermissionSet::MAIL_READ
                    | PermissionSet::MAIL_MARK
                    | PermissionSet::MAIL_MOVE
                    | PermissionSet::MAIL_LABEL
                    | PermissionSet::MAIL_TRASH
                    | PermissionSet::MAIL_DRAFT_OWN
                    | PermissionSet::MAIL_DRAFT_ANY
                    | PermissionSet::MAIL_SEND
                    | PermissionSet::MAIL_CONTAINERS_WRITE;
            }
            GMAIL_SCOPE_READONLY | GMAIL_SCOPE_METADATA => {
                ceiling |= PermissionSet::MAIL_READ;
            }
            GMAIL_SCOPE_SEND => {
                ceiling |= PermissionSet::MAIL_SEND;
            }
            GMAIL_SCOPE_COMPOSE => {
                ceiling |= PermissionSet::MAIL_DRAFT_OWN
                    | PermissionSet::MAIL_DRAFT_ANY
                    | PermissionSet::MAIL_SEND;
            }
            GMAIL_SCOPE_LABELS => {
                ceiling |= PermissionSet::MAIL_LABEL | PermissionSet::MAIL_CONTAINERS_WRITE;
            }
            GMAIL_SCOPE_SETTINGS_BASIC => {
                ceiling |= PermissionSet::RULES_READ | PermissionSet::RULES_WRITE;
            }
            "https://www.googleapis.com/auth/calendar"
            | "https://www.googleapis.com/auth/calendar.events" => {
                ceiling |= PermissionSet::CALENDAR_READ | PermissionSet::CALENDAR_WRITE;
            }
            "https://www.googleapis.com/auth/calendar.readonly" => {
                ceiling |= PermissionSet::CALENDAR_READ;
            }
            "https://www.googleapis.com/auth/contacts" => {
                ceiling |= PermissionSet::CONTACTS_READ | PermissionSet::CONTACTS_WRITE;
            }
            "https://www.googleapis.com/auth/contacts.readonly" => {
                ceiling |= PermissionSet::CONTACTS_READ;
            }
            _ => {}
        }
    }

    ceiling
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

/// [`TokenRefreshBackend`] backed by Corvus's [`SecretVaultStore`] and persisted
/// [`EndpointBinding`]s for Google OAuth 2.0 refresh tokens.
pub struct VaultBackedGoogleTokenBackend {
    account_id: AccountId,
    storage: StorageBundle,
    runtime: Arc<EndpointRuntime>,
    transport: HttpTransport,
}

impl VaultBackedGoogleTokenBackend {
    /// Creates a new vault-backed Google OAuth 2.0 refresh backend for `account_id`.
    #[must_use]
    pub fn new(
        account_id: AccountId,
        storage: StorageBundle,
        runtime: Arc<EndpointRuntime>,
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
        let bindings = self
            .storage
            .accounts
            .list_bindings_for_account(self.account_id)
            .await
            .map_err(|err| {
                NetError::OAuthError(format!("failed to load endpoint bindings: {err}"))
            })?;
        bindings
            .into_iter()
            .find(|b| {
                b.domain == ResourceDomain::Mail
                    && b.protocol == ProtocolKind::GmailRest
                    && b.enabled
            })
            .ok_or_else(|| {
                NetError::OAuthError(format!(
                    "no enabled GmailRest endpoint binding for account '{}'",
                    self.account_id
                ))
            })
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

        // Persist rotated refresh tokens or newly discovered scopes immediately.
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
            let new_ceiling = gmail_scopes_to_grant_ceiling(&new_scopes);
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
        if changed {
            match seal_gmail_credentials(self.storage.vault.as_ref(), self.account_id, &creds).await
            {
                Ok(new_ref) => {
                    binding.credential_ref = Some(new_ref);
                    binding.updated_at = Utc::now();
                    if let Err(err) = self.storage.accounts.upsert_binding(&binding).await {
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

        Ok(grant)
    }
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
    let backend = Arc::new(VaultBackedGoogleTokenBackend::new(
        account_id,
        engine.storage().clone(),
        Arc::clone(engine.runtime()),
        transport.clone(),
    ));
    let broker = Arc::new(TokenBroker::new(backend));
    let account_key = account_id.to_string();
    if let Some(grant) = initial_grant {
        broker
            .seed_token(&account_key, GMAIL_TOKEN_AUDIENCE, grant)
            .await;
    }

    let base_url = if endpoint_url.trim().is_empty() {
        GMAIL_API_BASE_URL
    } else {
        endpoint_url.trim()
    };
    let effective_user = if user_id.trim().is_empty() {
        "me"
    } else {
        user_id.trim()
    };
    let cfg = GmailConfig::new(account_key)
        .with_base_url(base_url)
        .with_user_id(effective_user);

    let driver = match transport {
        HttpTransport::RuntimeSsrf => GmailRestDriver::new(cfg, broker)?,
        HttpTransport::Custom(client) => GmailRestDriver::with_http_client(cfg, broker, client)?,
    }
    .with_storage(engine.storage().clone());

    let driver = Arc::new(driver);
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
    let existing = storage
        .accounts
        .list_bindings_for_account(account_id)
        .await?;
    let existing_gmail = existing
        .into_iter()
        .find(|b| b.domain == ResourceDomain::Mail && b.protocol == ProtocolKind::GmailRest);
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
        let bindings = engine
            .storage()
            .accounts
            .list_bindings_for_account(account.id)
            .await?;
        let Some(gmail_binding) = bindings.into_iter().find(|b| {
            b.domain == ResourceDomain::Mail && b.protocol == ProtocolKind::GmailRest && b.enabled
        }) else {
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
    let bindings = engine
        .storage()
        .accounts
        .list_bindings_for_account(account_id)
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to load endpoint bindings: {err}"),
        })?;
    let binding = bindings
        .into_iter()
        .find(|b| {
            b.domain == ResourceDomain::Mail && b.protocol == ProtocolKind::GmailRest && b.enabled
        })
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

    let backend = Arc::new(VaultBackedGoogleTokenBackend::new(
        account_id,
        engine.storage().clone(),
        Arc::clone(engine.runtime()),
        transport.clone(),
    ));
    let broker = Arc::new(TokenBroker::new(backend));
    let cfg = GmailConfig::new(account_id.to_string())
        .with_base_url(&binding.endpoint_url)
        .with_user_id(&creds.user_id);
    let driver = match transport {
        HttpTransport::RuntimeSsrf => GmailRestDriver::new(cfg, broker)?,
        HttpTransport::Custom(client) => GmailRestDriver::with_http_client(cfg, broker, client)?,
    }
    .with_storage(engine.storage().clone());

    Ok(driver)
}
