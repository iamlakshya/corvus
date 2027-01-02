//! Google OAuth 2.0 protocol support for Gmail REST API v1:
//!
//! - Official Google OAuth 2.0 authorization (`https://accounts.google.com/o/oauth2/v2/auth`),
//!   token exchange & refresh (`https://oauth2.googleapis.com/token`), and revocation
//!   (`https://oauth2.googleapis.com/revoke`) endpoints.
//! - RFC 7636 PKCE `S256`, `access_type=offline`, and `prompt=consent` URL builder.
//! - Gmail OAuth 2.0 scope -> Corvus L3 `grant_ceiling` (`PermissionSet`) mapping.
//!
//! Vault credential sealing and runtime driver activation live in [`super::lifecycle`].

use std::fmt;
use std::time::Duration;

use chrono::Utc;
use core_model::PermissionSet;
use reqwest::{Method, StatusCode};
use runtime_net::http_util::{read_bounded_bytes, read_truncated_bytes};
use runtime_net::{
    AuthorizationUrlParams, EndpointRuntime, NetError, OAuthEndpointPolicy, OAuthTokenGrant,
    build_authorization_url_with_policy, generate_oauth_state, generate_pkce_s256,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::common::{HttpTransport, truncate_body_snippet};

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

/// Capabilities granted by `gmail.modify` (and shared by `https://mail.google.com/` plus `MAIL_PURGE`).
const GMAIL_MODIFY_PERMS: PermissionSet = PermissionSet::MAIL_READ
    .union(PermissionSet::MAIL_MARK)
    .union(PermissionSet::MAIL_MOVE)
    .union(PermissionSet::MAIL_LABEL)
    .union(PermissionSet::MAIL_TRASH)
    .union(PermissionSet::MAIL_DRAFT_OWN)
    .union(PermissionSet::MAIL_DRAFT_ANY)
    .union(PermissionSet::MAIL_SEND)
    .union(PermissionSet::MAIL_CONTAINERS_WRITE);

/// Maximum OAuth JSON response body size accepted from Google's token endpoint (1 MiB).
const MAX_OAUTH_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum OAuth error body size read for diagnostics (16 KiB).
const MAX_OAUTH_ERROR_BYTES: usize = 16 * 1024;
/// Default HTTP timeout for Google OAuth token exchange / refresh calls.
const OAUTH_HTTP_TIMEOUT: Duration = Duration::from_secs(20);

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

/// Sealed OAuth 2.0 credentials persisted inside [`storage_core::SecretVaultStore`] for a Gmail account.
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
/// (`access_type=offline`, `prompt=consent`) under strict `https://` endpoint enforcement.
pub fn prepare_google_oauth_start(
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    login_hint: Option<&str>,
    authorization_endpoint: Option<&str>,
) -> Result<GoogleOAuthStart, NetError> {
    prepare_google_oauth_start_with_policy(
        client_id,
        redirect_uri,
        scopes,
        login_hint,
        authorization_endpoint,
        OAuthEndpointPolicy::HttpsOnly,
    )
}

/// Builds a Google OAuth 2.0 PKCE `S256` authorization URL requesting offline access
/// (`access_type=offline`, `prompt=consent`) under an explicit [`OAuthEndpointPolicy`].
pub fn prepare_google_oauth_start_with_policy(
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    login_hint: Option<&str>,
    authorization_endpoint: Option<&str>,
    policy: OAuthEndpointPolicy,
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

    let url = build_authorization_url_with_policy(
        &AuthorizationUrlParams {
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
        },
        policy,
    )?;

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
    let _ = post_google_form(
        runtime,
        transport,
        &url,
        &[("token", token.trim())],
        "Google token revoke",
    )
    .await?;
    Ok(())
}

async fn post_google_form(
    runtime: &EndpointRuntime,
    transport: &HttpTransport,
    url: &Url,
    form: &[(&str, &str)],
    operation: &str,
) -> Result<reqwest::Response, NetError> {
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
            NetError::ConnectionFailed(format!("{operation} failed: {}", err.without_url()))
        })?;

    let status = resp.status();
    if !status.is_success() {
        let body = read_truncated_bytes(resp, MAX_OAUTH_ERROR_BYTES).await;
        let detail = format!(
            "{operation} returned HTTP {}: {}",
            status.as_u16(),
            truncate_body_snippet(&body).unwrap_or_default()
        );
        // Trouble at Google says nothing about the login, so it must not look like an expired one.
        let is_temporary = status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS;
        return Err(if is_temporary {
            NetError::ConnectionFailed(detail)
        } else {
            NetError::OAuthError(detail)
        });
    }

    Ok(resp)
}

async fn post_google_token_form(
    runtime: &EndpointRuntime,
    transport: &HttpTransport,
    url: &Url,
    form: &[(&str, &str)],
) -> Result<OAuthTokenGrant, NetError> {
    let resp =
        post_google_form(runtime, transport, url, form, "Google OAuth token endpoint").await?;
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
        match raw.trim() {
            GMAIL_SCOPE_FULL => {
                ceiling |= GMAIL_MODIFY_PERMS | PermissionSet::MAIL_PURGE;
            }
            GMAIL_SCOPE_MODIFY => {
                ceiling |= GMAIL_MODIFY_PERMS;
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
