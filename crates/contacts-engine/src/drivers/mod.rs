//! Four upstream [`engine::ContactsDriver`] implementations backed by `runtime-net`:
//!
//! - [`carddav::CardDavDriver`] — RFC 6352 / RFC 6578 CardDAV (`PROPFIND`, `REPORT`
//!   `sync-collection` & `addressbook-multiget`, `PUT` with `If-Match`, `DELETE`).
//! - [`google_people::GooglePeopleDriver`] — Google People API v1 (`connections` +
//!   `syncToken` / `410 Gone`, `contactGroups`, `createContact`, `updateContact`,
//!   `deleteContact`, `otherContacts`).
//! - [`graph_contacts::GraphContactsDriver`] — Microsoft Graph Contacts (`/me/contactFolders`,
//!   `/me/contacts/delta`, `POST`/`PATCH`/`DELETE`, `photo/$value`).
//! - [`jmap_contacts::JmapContactsDriver`] — JMAP Contacts RFC 9610 + JSContact RFC 9553
//!   (`AddressBook/get`, `ContactCard/changes`, `ContactCard/get`, `ContactCard/set`).

pub mod carddav;
mod carddav_xml;
pub mod google_people;
mod google_people_model;
pub mod graph_contacts;
mod graph_contacts_model;
pub mod jmap_contacts;
pub mod jscontact;

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode};
use runtime_net::{NetError, TokenBroker, TokenRefreshBackend, parse_retry_after};
use url::Url;

pub use carddav::{
    CardDavConfig, CardDavDriver, CardDavPutOutcome, CardDavSyncItem, CardDavSyncResult,
    DiscoveredAddressBook,
};
pub use google_people::{
    GoogleContactGroup, GooglePeopleConfig, GooglePeopleDriver, GooglePeopleSyncResult,
};
pub use graph_contacts::{
    GraphContactFolder, GraphContactsConfig, GraphContactsDriver, GraphContactsSyncResult,
};
pub use jmap_contacts::{
    JmapAddressBook, JmapContactsConfig, JmapContactsDriver, JmapContactsSession,
    JmapContactsSyncResult, JsContactCard,
};

/// Object-safe bridge to [`runtime_net::TokenBroker`] for single-flight OAuth token refresh.
#[async_trait]
pub trait ContactsTokenProvider: Send + Sync {
    async fn get_access_token(
        &self,
        account_key: &str,
        audience_key: &str,
    ) -> Result<String, NetError>;

    async fn refresh_after_rejection(
        &self,
        account_key: &str,
        audience_key: &str,
        rejected_token: &str,
    ) -> Result<String, NetError>;
}

#[async_trait]
impl<B: TokenRefreshBackend + 'static> ContactsTokenProvider for TokenBroker<B> {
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

/// Authentication strategy shared across all four contacts drivers.
#[derive(Clone)]
pub enum ContactsAuth {
    Bearer(String),
    Basic {
        username: String,
        password: String,
    },
    OAuth {
        broker: Arc<dyn ContactsTokenProvider>,
        account_key: String,
        audience_key: String,
    },
}

impl std::fmt::Debug for ContactsAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("ContactsAuth::Bearer(<redacted>)"),
            Self::Basic { username, .. } => f
                .debug_struct("ContactsAuth::Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::OAuth {
                account_key,
                audience_key,
                ..
            } => f
                .debug_struct("ContactsAuth::OAuth")
                .field("account_key", account_key)
                .field("audience_key", audience_key)
                .finish(),
        }
    }
}

impl ContactsAuth {
    pub(crate) async fn authorization_header(&self) -> DriverResult<(HeaderValue, Option<String>)> {
        let (raw, oauth_token) = match self {
            Self::Bearer(tok) => (format!("Bearer {tok}"), None),
            Self::Basic { username, password } => {
                let b64 = BASE64_STANDARD.encode(format!("{username}:{password}"));
                (format!("Basic {b64}"), None)
            }
            Self::OAuth {
                broker,
                account_key,
                audience_key,
            } => {
                let tok = broker
                    .get_access_token(account_key, audience_key)
                    .await
                    .map_err(map_net_error)?;
                (format!("Bearer {tok}"), Some(tok))
            }
        };
        let header = HeaderValue::from_str(&raw).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid Authorization header value: {err}"),
        })?;
        Ok((header, oauth_token))
    }

    pub(crate) async fn refresh_oauth(&self, rejected_token: &str) -> DriverResult<HeaderValue> {
        match self {
            Self::OAuth {
                broker,
                account_key,
                audience_key,
            } => {
                let fresh = broker
                    .refresh_after_rejection(account_key, audience_key, rejected_token)
                    .await
                    .map_err(map_net_error)?;
                HeaderValue::from_str(&format!("Bearer {fresh}")).map_err(|err| {
                    DriverError::InvalidInput {
                        detail: format!("invalid refreshed Authorization header: {err}"),
                    }
                })
            }
            _ => Err(DriverError::AuthRequired {
                detail: "upstream rejected credentials with 401 Unauthorized".to_owned(),
            }),
        }
    }
}

/// Pluggable HTTP transport allowing SSRF-enforced [`RuntimeNetContactsTransport`] in
/// production and explicit loopback clients in local mock-server tests.
pub trait ContactsHttpTransport: Send + Sync {
    fn build_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder>;
}

/// Default production transport delegating strictly to `ctx.runtime.http_client()`
/// (full SSRF URL/IP validation, connect-time DNS resolution, no redirects, rustls).
#[derive(Debug, Default, Clone, Copy)]
pub struct RuntimeNetContactsTransport;

impl ContactsHttpTransport for RuntimeNetContactsTransport {
    fn build_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder> {
        ctx.runtime
            .http_client()
            .request(method, url)
            .map_err(map_net_error)
    }
}

/// Direct `reqwest::Client` transport for controlled loopback mock-server tests.
#[derive(Debug, Clone)]
pub struct DirectReqwestContactsTransport {
    client: reqwest::Client,
}

impl DirectReqwestContactsTransport {
    #[must_use]
    pub const fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl ContactsHttpTransport for DirectReqwestContactsTransport {
    fn build_request(
        &self,
        _ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder> {
        validate_http_url(url)?;
        Ok(self.client.request(method, url.clone()))
    }
}

pub(crate) fn validate_http_url(url: &Url) -> DriverResult<()> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(DriverError::InvalidInput {
            detail: format!("disallowed URL scheme '{}'", url.scheme()),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DriverError::InvalidInput {
            detail: "embedded credentials in URL are forbidden".to_owned(),
        });
    }
    if url.host().is_none() {
        return Err(DriverError::InvalidInput {
            detail: "URL is missing a host".to_owned(),
        });
    }
    Ok(())
}

/// Verifies that a server-supplied pagination/endpoint URL shares the exact origin
/// (`scheme` + `host` + effective port) of `base_url` and contains no embedded credentials.
pub(crate) fn ensure_same_origin(base_url: &Url, candidate: &Url) -> DriverResult<()> {
    validate_http_url(candidate)?;
    if base_url.scheme() != candidate.scheme()
        || base_url.host_str() != candidate.host_str()
        || base_url.port_or_known_default() != candidate.port_or_known_default()
    {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "refusing cross-origin upstream link '{}' (expected origin '{}')",
                candidate,
                base_url.origin().ascii_serialization()
            ),
        });
    }
    Ok(())
}

pub(crate) fn validate_path_segment(segment: &str, label: &str) -> DriverResult<String> {
    let trimmed = segment.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid {label} path segment '{segment}'"),
        });
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(DriverError::InvalidInput {
            detail: format!("{label} segment contains disallowed delimiter characters"),
        });
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn check_cancelled(ctx: &DriverCtx) -> DriverResult<()> {
    if ctx.cancel.is_cancelled() {
        return Err(DriverError::Transient {
            detail: "contacts operation cancelled".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn map_net_error(err: NetError) -> DriverError {
    match err {
        NetError::SsrfBlocked { reason } | NetError::InvalidUrl(reason) => {
            DriverError::InvalidInput { detail: reason }
        }
        NetError::CircuitOpen {
            endpoint,
            retry_after_secs,
        } => DriverError::RateLimited {
            detail: format!("circuit breaker open for '{endpoint}'"),
            retry_after_secs: Some(retry_after_secs),
        },
        NetError::OAuthError(detail) => DriverError::AuthRequired { detail },
        NetError::AuthLockedOut {
            endpoint,
            retry_after_secs,
        } => DriverError::AuthRequired {
            detail: format!(
                "auth lockout active for '{endpoint}' (retry after {retry_after_secs}s)"
            ),
        },
        other => DriverError::Transport {
            detail: other.to_string(),
        },
    }
}

pub(crate) fn map_http_status(
    status: StatusCode,
    headers: &HeaderMap,
    detail: String,
    resource: &'static str,
    id: &str,
) -> DriverError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => DriverError::AuthRequired { detail },
        StatusCode::NOT_FOUND => DriverError::NotFound {
            resource,
            id: id.to_owned(),
        },
        StatusCode::CONFLICT => DriverError::Conflict { detail },
        StatusCode::PRECONDITION_FAILED => DriverError::PreconditionFailed { detail },
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
            let retry_after_secs = headers
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| parse_retry_after(s, Utc::now()))
                .map(|d| d.base_delay.as_secs().max(1));
            DriverError::RateLimited {
                detail,
                retry_after_secs,
            }
        }
        s if s.is_server_error() => DriverError::Transient { detail },
        _ => DriverError::InvalidInput { detail },
    }
}

/// Sends an authenticated HTTP request with circuit-breaker checks and single-flight
/// `401` OAuth refresh retry (bounded to 1 attempt).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_authenticated(
    transport: &dyn ContactsHttpTransport,
    auth: &ContactsAuth,
    endpoint_key: &str,
    ctx: &DriverCtx,
    method: Method,
    url: &Url,
    headers: &[(&str, &str)],
    body: Option<bytes::Bytes>,
) -> DriverResult<reqwest::Response> {
    check_cancelled(ctx)?;
    let breaker = ctx.runtime.circuit_breaker(endpoint_key);
    breaker.check_allowed().map_err(map_net_error)?;

    let (mut auth_header, oauth_token) = auth.authorization_header().await?;
    let mut refreshed = false;

    loop {
        check_cancelled(ctx)?;
        let mut req = transport
            .build_request(ctx, method.clone(), url)?
            .header(reqwest::header::AUTHORIZATION, auth_header.clone());
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some(payload) = &body {
            req = req.body(payload.clone());
        }

        let resp = req.send().await.map_err(|err| {
            breaker.record_failure();
            DriverError::Transport {
                detail: format!("contacts HTTP transport error: {err}"),
            }
        })?;

        if resp.status() == StatusCode::UNAUTHORIZED
            && !refreshed
            && let Some(ref rejected) = oauth_token
        {
            refreshed = true;
            auth_header = auth.refresh_oauth(rejected).await?;
            continue;
        }

        if resp.status().is_success() {
            breaker.record_success();
        } else if resp.status() == StatusCode::UNAUTHORIZED {
            let _ = breaker.record_auth_refusal();
        } else if resp.status().is_server_error() {
            breaker.record_failure();
        }

        return Ok(resp);
    }
}
