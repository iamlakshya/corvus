//! Wire-level DTOs for Google OAuth 2.0 and Gmail REST API v1 enrollment, sync, watch, and Pub/Sub wakeup routes.

use std::fmt;

use chrono::{DateTime, Utc};
use drivers_cloud_mail::{GmailWatchResponse, GoogleOAuthStart};
use engine::SyncPassOutcome;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Request payload for `POST /v1/providers/google/oauth/start`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GoogleOAuthStartRequest {
    /// Google Cloud OAuth 2.0 Client ID.
    pub client_id: String,
    /// Redirect URI registered in your Google Cloud OAuth 2.0 client.
    pub redirect_uri: String,
    /// Requested OAuth scopes (defaults to `["https://www.googleapis.com/auth/gmail.modify"]`).
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Optional email address passed as `login_hint`.
    #[serde(default)]
    pub login_hint: Option<String>,
    /// Optional authorization endpoint override (defaults to `https://accounts.google.com/o/oauth2/v2/auth`).
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
}

/// Response payload for `POST /v1/providers/google/oauth/start`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct GoogleOAuthStartResponse {
    pub authorization_url: String,
    pub state: String,
    pub code_verifier: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scopes: Vec<String>,
    pub redirect_uri: String,
}

impl fmt::Debug for GoogleOAuthStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOAuthStartResponse")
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

impl From<GoogleOAuthStart> for GoogleOAuthStartResponse {
    fn from(start: GoogleOAuthStart) -> Self {
        Self {
            authorization_url: start.authorization_url,
            state: start.state,
            code_verifier: start.code_verifier,
            code_challenge: start.code_challenge,
            code_challenge_method: start.code_challenge_method,
            scopes: start.scopes,
            redirect_uri: start.redirect_uri,
        }
    }
}

/// Request payload for `POST /v1/accounts/{acc}/gmail/connect`.
///
/// Supply either `auth_code` + `redirect_uri` (with optional `code_verifier` for PKCE S256)
/// so `corvusd` exchanges the code directly at Google's token endpoint, or an existing
/// long-lived `refresh_token`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct GmailConnectRequest {
    /// Google Cloud OAuth 2.0 Client ID.
    pub client_id: String,
    /// Google Cloud OAuth 2.0 Client Secret (required for Web clients; optional for PKCE native clients).
    #[serde(default)]
    pub client_secret: Option<String>,
    /// One-time OAuth 2.0 authorization code returned by Google's consent screen.
    #[serde(default)]
    pub auth_code: Option<String>,
    /// Redirect URI used during the authorization request (required with `auth_code`).
    #[serde(default)]
    pub redirect_uri: Option<String>,
    /// RFC 7636 PKCE `S256` code verifier (pass the verifier returned by `/v1/providers/google/oauth/start`).
    #[serde(default)]
    pub code_verifier: Option<String>,
    /// Existing Google OAuth 2.0 refresh token (alternative to `auth_code`).
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Optional granted scope list (used when connecting via direct `refresh_token`).
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Gmail user path identifier (defaults to `"me"`).
    #[serde(default)]
    pub user_id: Option<String>,
    /// Optional Gmail REST API base URL override (defaults to `https://gmail.googleapis.com/gmail/v1`).
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Optional Google OAuth token endpoint override (defaults to `https://oauth2.googleapis.com/token`).
    #[serde(default)]
    pub token_endpoint: Option<String>,
    /// Whether to verify the connection immediately via `GET /users/{userId}/profile` (default `true`).
    #[serde(default)]
    pub verify: Option<bool>,
    /// Whether to execute an initial mail delta sync immediately after connecting (default `true`).
    #[serde(default)]
    pub sync_now: Option<bool>,
}

impl fmt::Debug for GmailConnectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GmailConnectRequest")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("auth_code", &self.auth_code.as_ref().map(|_| "[REDACTED]"))
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scopes", &self.scopes)
            .field("user_id", &self.user_id)
            .field("api_base_url", &self.api_base_url)
            .field("token_endpoint", &self.token_endpoint)
            .field("verify", &self.verify)
            .field("sync_now", &self.sync_now)
            .finish()
    }
}

/// Summary returned after an on-demand or initial mail delta sync pass (`POST /v1/accounts/{acc}/sync`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SyncOutcomeDto {
    pub account_id: String,
    pub synced: bool,
    pub passes_executed: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_checkpoint: Option<String>,
    pub processed_wakeup_seq: u64,
    pub pending_wakeup_seq: u64,
}

impl SyncOutcomeDto {
    /// Converts an optional [`SyncPassOutcome`] into a wire DTO, producing a `synced: false`
    /// placeholder when another worker currently holds the account sync lease.
    #[must_use]
    pub fn from_option(
        account_id: core_model::AccountId,
        outcome: Option<SyncPassOutcome>,
    ) -> Self {
        match outcome {
            Some(o) => Self::from(o),
            None => Self {
                account_id: account_id.to_string(),
                synced: false,
                passes_executed: 0,
                final_checkpoint: None,
                processed_wakeup_seq: 0,
                pending_wakeup_seq: 0,
            },
        }
    }
}

impl From<SyncPassOutcome> for SyncOutcomeDto {
    fn from(o: SyncPassOutcome) -> Self {
        Self {
            account_id: o.account_id.to_string(),
            synced: true,
            passes_executed: o.passes_executed,
            final_checkpoint: o.final_checkpoint,
            processed_wakeup_seq: o.processed_wakeup_seq,
            pending_wakeup_seq: o.pending_wakeup_seq,
        }
    }
}

/// Response payload for `POST /v1/accounts/{acc}/gmail/connect`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GmailConnectResponse {
    pub account_id: String,
    pub binding_id: String,
    pub connected: bool,
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history_id: Option<String>,
    pub granted_scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_sync: Option<SyncOutcomeDto>,
}

/// Response payload for `DELETE /v1/accounts/{acc}/gmail/disconnect`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GmailDisconnectResponse {
    pub account_id: String,
    pub disconnected: bool,
    pub remote_revoked: bool,
}

/// Request payload for `POST /v1/accounts/{acc}/gmail/watch`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GmailWatchApiRequest {
    /// Full Google Cloud Pub/Sub topic name (`projects/<project>/topics/<topic>`).
    pub topic_name: String,
    /// Optional Gmail label IDs to include or exclude (for example `["INBOX"]`).
    #[serde(default)]
    pub label_ids: Vec<String>,
    /// `"include"` (default) or `"exclude"`.
    #[serde(default)]
    pub label_filter_behavior: Option<String>,
}

/// Response payload for `POST /v1/accounts/{acc}/gmail/watch`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GmailWatchApiResponse {
    pub account_id: String,
    pub history_id: String,
    pub expiration: DateTime<Utc>,
}

impl GmailWatchApiResponse {
    #[must_use]
    pub fn from_watch(account_id: String, resp: GmailWatchResponse) -> Self {
        Self {
            account_id,
            history_id: resp.history_id,
            expiration: resp.expiration,
        }
    }
}

/// Google Cloud Pub/Sub message body nested inside [`GmailPubSubPushRequest`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GmailPubSubMessageDto {
    /// Base64-encoded JSON notification (`{"emailAddress":"...","historyId":"..."}`).
    pub data: String,
    #[serde(rename = "messageId", default)]
    pub message_id: Option<String>,
    #[serde(rename = "publishTime", default)]
    pub publish_time: Option<DateTime<Utc>>,
}

/// Request payload for `POST /v1/accounts/{acc}/gmail/pubsub`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GmailPubSubPushRequest {
    pub message: GmailPubSubMessageDto,
    #[serde(default)]
    pub subscription: Option<String>,
}

/// Response payload for `POST /v1/accounts/{acc}/gmail/pubsub`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GmailPubSubAckResponse {
    pub accepted: bool,
    pub account_id: String,
    pub email_address: String,
    pub history_id: String,
    pub wakeup_seq: u64,
}
