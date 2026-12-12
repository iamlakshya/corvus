//! OAuth 2.0 PKCE `S256`, 3-path homelab callback parsing (including headless SSH
//! URL paste-back), XOAUTH2 SASL initial-response builder, and multi-audience
//! single-flight [`TokenBroker`].

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, PoisonError, RwLock};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as AsyncMutex;
use url::{Host, Url};

use crate::error::NetError;

/// Default proactive token refresh lead time before expiration (120 seconds).
pub const DEFAULT_REFRESH_SKEW_SECS: i64 = 120;

/// Maximum accepted OAuth `expires_in` lifetime (10 years) to prevent `chrono` overflow.
const MAX_TOKEN_TTL_SECS: i64 = 10 * 365 * 24 * 60 * 60;

/// Supported homelab OAuth completion paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthFlowPath {
    /// Browser redirects directly to the server's public/Tailscale HTTPS callback URL.
    DirectHttpsCallback,
    /// Local CLI opens an ephemeral `127.0.0.1:<port>` listener and relays `{code, state}`.
    LoopbackRelay,
    /// Headless SSH session where the operator pastes the final browser callback URL.
    HeadlessPasteBack,
}

/// Generated RFC 7636 PKCE `S256` verifier/challenge pair.
#[derive(Clone, PartialEq, Eq)]
pub struct PkcePair {
    /// High-entropy base64url-encoded code verifier (43 characters from 32 random bytes).
    pub verifier: String,
    /// `BASE64URL-ENCODE(SHA256(ASCII(verifier)))`.
    pub challenge: String,
    /// Always `"S256"`.
    pub method: &'static str,
}

impl std::fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkcePair")
            .field("verifier", &"[REDACTED]")
            .field("challenge", &self.challenge)
            .field("method", &self.method)
            .finish()
    }
}

/// Generate a fresh RFC 7636 PKCE `S256` verifier and challenge pair.
#[must_use]
pub fn generate_pkce_s256() -> PkcePair {
    let verifier = generate_random_base64url(32);
    let challenge = compute_pkce_s256_challenge(&verifier);
    PkcePair {
        verifier,
        challenge,
        method: "S256",
    }
}

/// Compute the RFC 7636 `S256` code challenge for an existing verifier.
#[must_use]
pub fn compute_pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generate a cryptographically random URL-safe `state` token (256 bits of entropy).
#[must_use]
pub fn generate_oauth_state() -> String {
    generate_random_base64url(32)
}

/// Generate a cryptographically random OIDC `nonce` token (256 bits of entropy).
#[must_use]
pub fn generate_oidc_nonce() -> String {
    generate_random_base64url(32)
}

/// Generate `byte_len` cryptographically random bytes encoded as unpadded Base64URL.
#[must_use]
pub fn generate_random_base64url(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(&bytes)
}

/// Parameters for constructing an OAuth 2.0 / OIDC authorization URL.
#[derive(Debug, Clone)]
pub struct AuthorizationUrlParams<'a> {
    /// Provider authorization endpoint (e.g. `https://accounts.google.com/o/oauth2/v2/auth`).
    pub authorization_endpoint: &'a str,
    /// OAuth client ID.
    pub client_id: &'a str,
    /// Redirect URI matching one of the 3 completion paths.
    pub redirect_uri: &'a str,
    /// Requested scopes (space-joined in the query string).
    pub scopes: &'a [&'a str],
    /// CSRF `state` token.
    pub state: &'a str,
    /// Optional OIDC `nonce`.
    pub nonce: Option<&'a str>,
    /// PKCE `S256` challenge.
    pub pkce_challenge: &'a str,
    /// Optional `login_hint` email address.
    pub login_hint: Option<&'a str>,
    /// Optional `prompt` value (e.g. `"consent"`).
    pub prompt: Option<&'a str>,
    /// Optional `include_granted_scopes` (`true` for incremental upgrades, `false` for downgrades).
    pub include_granted_scopes: Option<bool>,
    /// Optional `access_type` (e.g. `"offline"` for Google refresh tokens).
    pub access_type: Option<&'a str>,
}

/// Transport security policy for OAuth 2.0 / OIDC authorization endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OAuthEndpointPolicy {
    /// Strictly require `https://` (required for all production flows).
    #[default]
    HttpsOnly,
    /// Permit `https://` or loopback `http://` (`localhost`, `127.0.0.0/8`, `::1`)
    /// exclusively for local mocks or loopback test harnesses.
    AllowLoopbackHttp,
}

/// Build an RFC 6749 + RFC 7636 PKCE `S256` authorization URL, strictly requiring `https://`.
pub fn build_authorization_url(params: &AuthorizationUrlParams<'_>) -> Result<Url, NetError> {
    build_authorization_url_with_policy(params, OAuthEndpointPolicy::HttpsOnly)
}

/// Build an RFC 6749 + RFC 7636 PKCE `S256` authorization URL with an explicit [`OAuthEndpointPolicy`].
///
/// Production callers MUST use [`build_authorization_url`] ([`OAuthEndpointPolicy::HttpsOnly`]),
/// which rejects plaintext `http://` and all non-HTTPS schemes (`javascript:`, `file:`, etc.).
/// [`OAuthEndpointPolicy::AllowLoopbackHttp`] permits `http://` **only** when the endpoint host
/// is a loopback address (`localhost`, `127.0.0.0/8`, or `::1`), rejecting remote plaintext
/// endpoints and all non-HTTP(S) schemes.
pub fn build_authorization_url_with_policy(
    params: &AuthorizationUrlParams<'_>,
    policy: OAuthEndpointPolicy,
) -> Result<Url, NetError> {
    let mut url = Url::parse(params.authorization_endpoint)
        .map_err(|e| NetError::InvalidUrl(format!("invalid authorization endpoint: {e}")))?;

    let Some(host) = url.host() else {
        return Err(NetError::InvalidUrl(
            "authorization endpoint must specify a host".to_owned(),
        ));
    };

    match url.scheme() {
        "https" => {}
        "http" if policy == OAuthEndpointPolicy::AllowLoopbackHttp => {
            if !is_loopback_host(&host) {
                return Err(NetError::InvalidUrl(format!(
                    "plaintext http authorization endpoint is only permitted for loopback hosts, got '{host}'"
                )));
            }
        }
        other => {
            return Err(NetError::InvalidUrl(format!(
                "authorization endpoint must use https scheme, got '{other}'"
            )));
        }
    }

    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", params.client_id);
        pairs.append_pair("redirect_uri", params.redirect_uri);
        if !params.scopes.is_empty() {
            pairs.append_pair("scope", &params.scopes.join(" "));
        }
        pairs.append_pair("state", params.state);
        pairs.append_pair("code_challenge", params.pkce_challenge);
        pairs.append_pair("code_challenge_method", "S256");

        if let Some(nonce) = params.nonce {
            pairs.append_pair("nonce", nonce);
        }
        if let Some(hint) = params.login_hint {
            pairs.append_pair("login_hint", hint);
        }
        if let Some(prompt) = params.prompt {
            pairs.append_pair("prompt", prompt);
        }
        if let Some(include_granted) = params.include_granted_scopes {
            pairs.append_pair(
                "include_granted_scopes",
                if include_granted { "true" } else { "false" },
            );
        }
        if let Some(access_type) = params.access_type {
            pairs.append_pair("access_type", access_type);
        }
    }

    Ok(url)
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(v4) => v4.is_loopback(),
        Host::Ipv6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Host::Domain(domain) => domain
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost"),
    }
}

/// Parsed OAuth authorization redirect callback.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthCallbackResult {
    /// Authorization code ready for token exchange.
    pub code: String,
    /// Verified CSRF state parameter.
    pub state: String,
    /// Optional scope string returned on the redirect (if provider includes it).
    pub granted_scopes: BTreeSet<String>,
}

impl std::fmt::Debug for OAuthCallbackResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthCallbackResult")
            .field("code", &"[REDACTED]")
            .field("state", &self.state)
            .field("granted_scopes", &self.granted_scopes)
            .finish()
    }
}

/// Parse an OAuth redirect URL from any of the 3 completion paths (direct HTTPS callback,
/// localhost relay, or headless SSH terminal paste-back) and verify CSRF `state`.
pub fn parse_callback_url(
    raw_input: &str,
    expected_state: &str,
) -> Result<OAuthCallbackResult, NetError> {
    if expected_state.is_empty() {
        return Err(NetError::OAuthError(
            "expected OAuth 'state' must not be empty".to_string(),
        ));
    }

    let cleaned = raw_input.trim().trim_matches('"').trim_matches('\'').trim();

    let url = Url::parse(cleaned)
        .map_err(|e| NetError::OAuthError(format!("invalid OAuth callback URL: {e}")))?;

    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(NetError::OAuthError(format!(
                "unsupported callback URL scheme '{other}'"
            )));
        }
    }

    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut scope: Option<String> = None;
    let mut error_code: Option<String> = None;
    let mut error_desc: Option<String> = None;

    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "scope" => scope = Some(v.into_owned()),
            "error" => error_code = Some(v.into_owned()),
            "error_description" => error_desc = Some(v.into_owned()),
            _ => {}
        }
    }

    if let Some(err) = error_code {
        let detail = error_desc.map(|d| format!("{err}: {d}")).unwrap_or(err);
        return Err(NetError::OAuthError(format!(
            "OAuth provider returned error: {detail}"
        )));
    }

    let received_state = state.ok_or_else(|| {
        NetError::OAuthError("callback URL missing 'state' parameter".to_string())
    })?;

    if !constant_time_eq_str(&received_state, expected_state) {
        return Err(NetError::OAuthError(
            "OAuth callback 'state' mismatch (possible CSRF or stale session)".to_string(),
        ));
    }

    let auth_code = code
        .filter(|c| !c.is_empty())
        .ok_or_else(|| NetError::OAuthError("callback URL missing 'code' parameter".to_string()))?;

    let granted_scopes = scope
        .as_deref()
        .map(parse_granted_scopes)
        .unwrap_or_default();

    Ok(OAuthCallbackResult {
        code: auth_code,
        state: received_state,
        granted_scopes,
    })
}

/// Parse an OAuth 2.0 space-delimited `scope` string (RFC 6749 Section 3.3) into a
/// normalized set of actually granted scopes.
#[must_use]
pub fn parse_granted_scopes(scope_str: &str) -> BTreeSet<String> {
    scope_str
        .split_ascii_whitespace()
        .map(ToString::to_string)
        .collect()
}

/// Build the raw unencoded SASL XOAUTH2 initial client response bytes:
/// `user={user}\x01auth=Bearer {access_token}\x01\x01`.
///
/// Rejects empty inputs or any occurrence of `\r`, `\n`, or `\x01` (SOH) to prevent
/// SASL/IMAP/SMTP protocol injection.
pub fn build_xoauth2_raw_bytes(user: &str, access_token: &str) -> Result<Vec<u8>, NetError> {
    if user.is_empty() {
        return Err(NetError::InvalidXoauth2Input(
            "XOAUTH2 user must not be empty".to_string(),
        ));
    }
    if access_token.is_empty() {
        return Err(NetError::InvalidXoauth2Input(
            "XOAUTH2 access token must not be empty".to_string(),
        ));
    }
    if contains_forbidden_xoauth2_byte(user) {
        return Err(NetError::InvalidXoauth2Input(
            "XOAUTH2 user contains forbidden CR, LF, or SOH (0x01) byte".to_string(),
        ));
    }
    if contains_forbidden_xoauth2_byte(access_token) {
        return Err(NetError::InvalidXoauth2Input(
            "XOAUTH2 access token contains forbidden CR, LF, or SOH (0x01) byte".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(user.len() + access_token.len() + 20);
    out.extend_from_slice(b"user=");
    out.extend_from_slice(user.as_bytes());
    out.push(0x01);
    out.extend_from_slice(b"auth=Bearer ");
    out.extend_from_slice(access_token.as_bytes());
    out.push(0x01);
    out.push(0x01);
    Ok(out)
}

/// Build the Base64-encoded SASL XOAUTH2 initial response suitable for IMAP `AUTHENTICATE XOAUTH2`
/// or SMTP `AUTH XOAUTH2`. Rejects `\r`, `\n`, and `\x01`.
pub fn build_xoauth2_initial_response(user: &str, access_token: &str) -> Result<String, NetError> {
    let raw = build_xoauth2_raw_bytes(user, access_token)?;
    Ok(BASE64_STANDARD.encode(&raw))
}

fn contains_forbidden_xoauth2_byte(s: &str) -> bool {
    s.bytes()
        .any(|b| b == 0x00 || b == b'\r' || b == b'\n' || b == 0x01)
}

/// Standard OAuth 2.0 JSON token endpoint response payload.
#[derive(Clone, Deserialize, Serialize)]
pub struct OAuthTokenResponsePayload {
    /// Issued bearer access token.
    pub access_token: String,
    /// Lifetime in seconds from issuance.
    pub expires_in: Option<i64>,
    /// Space-delimited list of actually granted scopes (reflecting granular consent checkboxes).
    pub scope: Option<String>,
    /// Optional rotated refresh token.
    pub refresh_token: Option<String>,
    /// Token type (typically `"Bearer"`).
    pub token_type: Option<String>,
}

impl std::fmt::Debug for OAuthTokenResponsePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokenResponsePayload")
            .field("access_token", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_type", &self.token_type)
            .finish()
    }
}

/// Cached OAuth access token grant with parsed actually-granted scopes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenGrant {
    /// Active access token string.
    pub access_token: String,
    /// UTC timestamp when the token expires.
    pub expires_at: DateTime<Utc>,
    /// Parsed set of scopes actually granted by the identity provider.
    pub granted_scopes: BTreeSet<String>,
    /// Optional rotated refresh token returned by the provider.
    pub rotated_refresh_token: Option<String>,
}

impl std::fmt::Debug for OAuthTokenGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokenGrant")
            .field("access_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("granted_scopes", &self.granted_scopes)
            .field(
                "rotated_refresh_token",
                &self.rotated_refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl OAuthTokenGrant {
    /// Construct a grant from raw fields, parsing space-delimited `scope_str`.
    #[must_use]
    pub fn from_raw(
        access_token: impl Into<String>,
        expires_at: DateTime<Utc>,
        scope_str: Option<&str>,
        rotated_refresh_token: Option<String>,
    ) -> Self {
        Self {
            access_token: access_token.into(),
            expires_at,
            granted_scopes: scope_str.map(parse_granted_scopes).unwrap_or_default(),
            rotated_refresh_token,
        }
    }

    /// Parse a standard OAuth 2.0 JSON token response into an [`OAuthTokenGrant`].
    pub fn from_token_response_json(json_body: &str, now: DateTime<Utc>) -> Result<Self, NetError> {
        let payload: OAuthTokenResponsePayload = serde_json::from_str(json_body)
            .map_err(|e| NetError::OAuthError(format!("failed to parse OAuth token JSON: {e}")))?;
        if payload.access_token.is_empty() {
            return Err(NetError::OAuthError(
                "OAuth token response contained empty access_token".to_string(),
            ));
        }
        let ttl = payload
            .expires_in
            .unwrap_or(3600)
            .clamp(0, MAX_TOKEN_TTL_SECS);
        let expires_at = now + ChronoDuration::seconds(ttl);
        Ok(Self::from_raw(
            payload.access_token,
            expires_at,
            payload.scope.as_deref(),
            payload.refresh_token,
        ))
    }

    /// Check whether a specific OAuth scope was actually granted.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.granted_scopes.contains(scope)
    }

    /// Return true if the token is still fresh relative to `now` and `refresh_skew`.
    #[must_use]
    pub fn is_fresh_at(&self, now: DateTime<Utc>, refresh_skew: ChronoDuration) -> bool {
        now + refresh_skew < self.expires_at
    }
}

/// Composite cache key partitioning tokens by both account and target resource audience
/// (e.g., Microsoft Entra's `https://outlook.office.com` vs `https://graph.microsoft.com`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TokenCacheKey {
    /// Stable canonical account identifier (e.g. `acc_01...`).
    pub account_key: String,
    /// Target resource/audience identifier (e.g. `"outlook.office.com"` or `"graph.microsoft.com"`).
    pub audience_key: String,
}

impl TokenCacheKey {
    /// Construct a new composite cache key.
    #[must_use]
    pub fn new(account_key: impl Into<String>, audience_key: impl Into<String>) -> Self {
        Self {
            account_key: account_key.into(),
            audience_key: audience_key.into(),
        }
    }
}

/// Backend trait implemented by provider OAuth adapters to mint or refresh an access token
/// for a specific `(account_key, audience_key)` pair.
#[async_trait]
pub trait TokenRefreshBackend: Send + Sync {
    /// Refresh and return a fresh [`OAuthTokenGrant`] for `(account_key, audience_key)`.
    async fn refresh_token(
        &self,
        account_key: &str,
        audience_key: &str,
    ) -> Result<OAuthTokenGrant, NetError>;
}

#[derive(Debug, Default)]
struct TokenSlot {
    /// Non-blocking read-heavy cache so concurrent readers of a fresh token never
    /// serialize behind the async refresh mutex.
    cached: RwLock<Option<OAuthTokenGrant>>,
    /// Single-flight gate serializing refreshes and conditional invalidations per key.
    refresh_lock: AsyncMutex<()>,
}

impl TokenSlot {
    fn read_fresh(&self, now: DateTime<Utc>, skew: ChronoDuration) -> Option<OAuthTokenGrant> {
        let guard = self.cached.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .as_ref()
            .filter(|grant| grant.is_fresh_at(now, skew))
            .cloned()
    }

    fn store(&self, grant: Option<OAuthTokenGrant>) {
        let mut guard = self.cached.write().unwrap_or_else(PoisonError::into_inner);
        *guard = grant;
    }
}

/// Multi-audience, single-flight in-memory OAuth token broker.
///
/// - Caches tokens keyed by `(account_key, audience_key)` so separate Microsoft Entra
///   resource audiences (`outlook.office.com` vs `graph.microsoft.com`) never collide.
/// - Serves fresh cached tokens concurrently via a per-key `RwLock` (zero async lock
///   contention on the hot path).
/// - Serializes refreshes per `(account_key, audience_key)` using a per-key
///   `tokio::sync::Mutex`: concurrent callers hitting expiry (`expires_at - 120s`) or
///   post-401 invalidation trigger **exactly one** upstream refresh RPC.
/// - `invalidate_if_matches` prevents a stale `401` from an older in-flight request from
///   evicting a newer token already refreshed by another task.
#[derive(Debug)]
pub struct TokenBroker<B: TokenRefreshBackend> {
    backend: Arc<B>,
    refresh_skew: ChronoDuration,
    slots: RwLock<HashMap<TokenCacheKey, Arc<TokenSlot>>>,
}

impl<B: TokenRefreshBackend> TokenBroker<B> {
    /// Create a new [`TokenBroker`] with the default 120-second proactive refresh skew.
    #[must_use]
    pub fn new(backend: Arc<B>) -> Self {
        Self::with_refresh_skew(backend, ChronoDuration::seconds(DEFAULT_REFRESH_SKEW_SECS))
    }

    /// Create a new [`TokenBroker`] with a custom proactive refresh skew.
    #[must_use]
    pub fn with_refresh_skew(backend: Arc<B>, refresh_skew: ChronoDuration) -> Self {
        Self {
            backend,
            refresh_skew,
            slots: RwLock::new(HashMap::new()),
        }
    }

    /// Pre-populate (seed) the cache for `(account_key, audience_key)`.
    pub async fn seed_token(&self, account_key: &str, audience_key: &str, grant: OAuthTokenGrant) {
        let slot = self.get_or_create_slot(TokenCacheKey::new(account_key, audience_key));
        let _guard = slot.refresh_lock.lock().await;
        slot.store(Some(grant));
    }

    /// Obtain a fresh [`OAuthTokenGrant`] for `(account_key, audience_key)` at `Utc::now()`,
    /// performing at most one concurrent refresh per key.
    pub async fn get_token(
        &self,
        account_key: &str,
        audience_key: &str,
    ) -> Result<OAuthTokenGrant, NetError> {
        self.get_token_at(account_key, audience_key, Utc::now())
            .await
    }

    /// Variant of [`Self::get_token`] accepting an explicit UTC clock timestamp (for tests).
    pub async fn get_token_at(
        &self,
        account_key: &str,
        audience_key: &str,
        now: DateTime<Utc>,
    ) -> Result<OAuthTokenGrant, NetError> {
        let slot = self.get_or_create_slot(TokenCacheKey::new(account_key, audience_key));

        // Lock-free async fast path: concurrent readers of a fresh token never contend.
        if let Some(fresh) = slot.read_fresh(now, self.refresh_skew) {
            return Ok(fresh);
        }

        // Single-flight slow path: serialize refresh per (account_key, audience_key).
        let _refresh_guard = slot.refresh_lock.lock().await;
        if let Some(fresh) = slot.read_fresh(now, self.refresh_skew) {
            return Ok(fresh);
        }

        let refreshed = self
            .backend
            .refresh_token(account_key, audience_key)
            .await?;
        slot.store(Some(refreshed.clone()));
        Ok(refreshed)
    }

    /// Conditionally invalidate the cached token for `(account_key, audience_key)` **only if**
    /// the cached `access_token` matches `rejected_token`.
    ///
    /// Returns `true` if a matching cached token was evicted, `false` otherwise.
    pub async fn invalidate_if_matches(
        &self,
        account_key: &str,
        audience_key: &str,
        rejected_token: &str,
    ) -> bool {
        let key = TokenCacheKey::new(account_key, audience_key);
        let slot = self
            .slots
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned();

        let Some(slot) = slot else {
            return false;
        };

        let _refresh_guard = slot.refresh_lock.lock().await;
        let mut cached = slot.cached.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = cached.as_ref()
            && constant_time_eq_str(&existing.access_token, rejected_token)
        {
            *cached = None;
            return true;
        }
        false
    }

    /// Invalidate and immediately refresh in a single serialized step when a caller receives
    /// `401 Unauthorized` for `rejected_token`. Concurrent callers passing the same
    /// `rejected_token` coalesce onto a single refresh.
    pub async fn refresh_after_rejection(
        &self,
        account_key: &str,
        audience_key: &str,
        rejected_token: &str,
    ) -> Result<OAuthTokenGrant, NetError> {
        self.refresh_after_rejection_at(account_key, audience_key, rejected_token, Utc::now())
            .await
    }

    /// Deterministic clock variant of [`Self::refresh_after_rejection`].
    pub async fn refresh_after_rejection_at(
        &self,
        account_key: &str,
        audience_key: &str,
        rejected_token: &str,
        now: DateTime<Utc>,
    ) -> Result<OAuthTokenGrant, NetError> {
        let slot = self.get_or_create_slot(TokenCacheKey::new(account_key, audience_key));
        let _refresh_guard = slot.refresh_lock.lock().await;

        {
            let mut cached = slot.cached.write().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = cached.as_ref() {
                if constant_time_eq_str(&existing.access_token, rejected_token) {
                    *cached = None;
                } else if existing.is_fresh_at(now, self.refresh_skew) {
                    // Another task already rotated past `rejected_token`.
                    return Ok(existing.clone());
                }
            }
        }

        let refreshed = self
            .backend
            .refresh_token(account_key, audience_key)
            .await?;
        slot.store(Some(refreshed.clone()));
        Ok(refreshed)
    }

    /// Evict all cached audiences for a disconnected/purged account.
    pub fn evict_account(&self, account_key: &str) {
        let mut guard = self.slots.write().unwrap_or_else(PoisonError::into_inner);
        guard.retain(|k, _| k.account_key != account_key);
    }

    fn get_or_create_slot(&self, key: TokenCacheKey) -> Arc<TokenSlot> {
        if let Some(slot) = self
            .slots
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
        {
            return Arc::clone(slot);
        }
        let mut write_guard = self.slots.write().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            write_guard
                .entry(key)
                .or_insert_with(|| Arc::new(TokenSlot::default())),
        )
    }
}

/// Object-safe OAuth access-token provider shared across protocol drivers.
#[async_trait]
pub trait OAuthTokenProvider: Send + Sync {
    /// Returns a valid bearer access token for `(account_key, audience_key)`.
    async fn get_access_token(
        &self,
        account_key: &str,
        audience_key: &str,
    ) -> Result<String, NetError>;

    /// Invalidates `rejected_token` (if still cached) and mints a replacement token.
    async fn refresh_after_rejection(
        &self,
        account_key: &str,
        audience_key: &str,
        rejected_token: &str,
    ) -> Result<String, NetError>;
}

#[async_trait]
impl<B: TokenRefreshBackend> OAuthTokenProvider for TokenBroker<B> {
    async fn get_access_token(
        &self,
        account_key: &str,
        audience_key: &str,
    ) -> Result<String, NetError> {
        let grant = self.get_token(account_key, audience_key).await?;
        Ok(grant.access_token)
    }

    async fn refresh_after_rejection(
        &self,
        account_key: &str,
        audience_key: &str,
        rejected_token: &str,
    ) -> Result<String, NetError> {
        let grant =
            TokenBroker::refresh_after_rejection(self, account_key, audience_key, rejected_token)
                .await?;
        Ok(grant.access_token)
    }
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;
    use crate::proxy_tunnel::ProxyCredentials;

    #[test]
    fn oauth_and_proxy_debug_impls_redact_secrets() {
        let payload = OAuthTokenResponsePayload {
            access_token: "tok-secret-access".to_owned(),
            expires_in: Some(3600),
            scope: Some("mail.read".to_owned()),
            refresh_token: Some("tok-secret-refresh".to_owned()),
            token_type: Some("Bearer".to_owned()),
        };
        let payload_dbg = format!("{payload:?}");
        assert!(!payload_dbg.contains("tok-secret-access"));
        assert!(!payload_dbg.contains("tok-secret-refresh"));
        assert!(payload_dbg.contains("[REDACTED]"));

        let grant = OAuthTokenGrant::from_raw(
            "grant-secret-access",
            Utc::now(),
            Some("mail.read"),
            Some("grant-secret-refresh".to_owned()),
        );
        let grant_dbg = format!("{grant:?}");
        assert!(!grant_dbg.contains("grant-secret-access"));
        assert!(!grant_dbg.contains("grant-secret-refresh"));

        let proxy = ProxyCredentials {
            username: "proxy-user".to_owned(),
            password: "proxy-secret-password".to_owned(),
        };
        let proxy_dbg = format!("{proxy:?}");
        assert!(proxy_dbg.contains("proxy-user"));
        assert!(!proxy_dbg.contains("proxy-secret-password"));
        assert!(proxy_dbg.contains("[REDACTED]"));

        let pkce = PkcePair {
            verifier: "pkce-secret-verifier".to_owned(),
            challenge: "public-challenge".to_owned(),
            method: "S256",
        };
        let pkce_dbg = format!("{pkce:?}");
        assert!(!pkce_dbg.contains("pkce-secret-verifier"));
        assert!(pkce_dbg.contains("public-challenge"));
        assert!(pkce_dbg.contains("[REDACTED]"));

        let cb = OAuthCallbackResult {
            code: "oauth-secret-code".to_owned(),
            state: "csrf-state".to_owned(),
            granted_scopes: BTreeSet::new(),
        };
        let cb_dbg = format!("{cb:?}");
        assert!(!cb_dbg.contains("oauth-secret-code"));
        assert!(cb_dbg.contains("csrf-state"));
        assert!(cb_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn xoauth2_rejects_nul_bytes_in_user_or_token() {
        assert!(build_xoauth2_raw_bytes("user\0evil", "tok").is_err());
        assert!(build_xoauth2_raw_bytes("user@example.com", "tok\0evil").is_err());
        assert!(build_xoauth2_initial_response("user@example.com", "tok\0evil").is_err());
    }
}
