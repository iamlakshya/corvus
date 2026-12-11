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

use chrono::Utc;
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode};
use runtime_net::http_util::{self, HttpUtilError};
use runtime_net::parse_retry_after;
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
pub use runtime_net::OAuthTokenProvider as ContactsTokenProvider;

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
        match self {
            Self::Bearer(tok) => Ok((
                http_util::build_bearer_auth_header_value(tok).map_err(map_http_util_error)?,
                None,
            )),
            Self::Basic { username, password } => Ok((
                http_util::build_basic_auth_header_value(username, password)
                    .map_err(map_http_util_error)?,
                None,
            )),
            Self::OAuth {
                broker,
                account_key,
                audience_key,
            } => {
                let tok = broker
                    .get_access_token(account_key, audience_key)
                    .await
                    .map_err(DriverError::from)?;
                let header =
                    http_util::build_bearer_auth_header_value(&tok).map_err(map_http_util_error)?;
                Ok((header, Some(tok)))
            }
        }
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
                    .map_err(DriverError::from)?;
                http_util::build_bearer_auth_header_value(&fresh).map_err(map_http_util_error)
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
            .map_err(DriverError::from)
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

/// Hard cap on JSON / XML / vCard upstream API response bodies (32 MiB).
pub(crate) const MAX_API_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Hard cap on downloaded contact photo binary responses (`photo/$value`, 16 MiB).
pub(crate) const MAX_PHOTO_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Hard cap on non-success error response bodies (64 KiB) to prevent OOM or status masking.
pub(crate) const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Maximum characters preserved from upstream error response bodies in `DriverError`.
const MAX_ERROR_DETAIL_CHARS: usize = 512;

fn map_http_util_error(err: HttpUtilError) -> DriverError {
    match err {
        HttpUtilError::Transport(detail) => DriverError::Transport { detail },
        other => DriverError::InvalidInput {
            detail: other.to_string(),
        },
    }
}

async fn read_bounded_vec(
    resp: reqwest::Response,
    max_bytes: usize,
    context: &str,
) -> DriverResult<Vec<u8>> {
    http_util::read_bounded_bytes(resp, max_bytes)
        .await
        .map_err(|err| match err {
            HttpUtilError::Transport(detail) => DriverError::Transport {
                detail: format!("failed reading {context} response body: {detail}"),
            },
            other => DriverError::InvalidInput {
                detail: format!("{context}: {other}"),
            },
        })
}

/// Reads an HTTP response body while enforcing a strict streaming byte cap (`max_bytes`).
pub(crate) async fn read_bounded_bytes(
    resp: reqwest::Response,
    max_bytes: usize,
    context: &str,
) -> DriverResult<bytes::Bytes> {
    read_bounded_vec(resp, max_bytes, context)
        .await
        .map(bytes::Bytes::from)
}

/// Reads a UTF-8 HTTP response body while enforcing a strict streaming byte cap (`max_bytes`).
pub(crate) async fn read_bounded_text(
    resp: reqwest::Response,
    max_bytes: usize,
    context: &str,
) -> DriverResult<String> {
    let bytes = read_bounded_vec(resp, max_bytes, context).await?;
    String::from_utf8(bytes).map_err(|err| DriverError::InvalidInput {
        detail: format!("{context} response is not valid UTF-8: {err}"),
    })
}

/// Streams up to [`MAX_ERROR_BODY_BYTES`] from a non-success response body as lossy UTF-8 text.
pub(crate) async fn read_truncated_error_text(resp: reqwest::Response) -> String {
    let bytes = http_util::read_truncated_bytes(resp, MAX_ERROR_BODY_BYTES).await;
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Checks HTTP status BEFORE reading the body: returns bounded success bytes on `2xx`, or reads a
/// truncated error body and maps it via [`map_http_status`].
pub(crate) async fn read_bytes_or_error(
    resp: reqwest::Response,
    max_bytes: usize,
    context: &str,
    resource: &'static str,
    id: &str,
) -> DriverResult<bytes::Bytes> {
    let status = resp.status();
    if status.is_success() {
        return read_bounded_bytes(resp, max_bytes, context).await;
    }
    let headers = resp.headers().clone();
    let text = read_truncated_error_text(resp).await;
    Err(map_http_status(status, &headers, text, resource, id))
}

/// Checks HTTP status BEFORE reading the body: returns bounded UTF-8 text on `2xx`, or reads a
/// truncated error body and maps it via [`map_http_status`].
pub(crate) async fn read_text_or_error(
    resp: reqwest::Response,
    max_bytes: usize,
    context: &str,
    resource: &'static str,
    id: &str,
) -> DriverResult<String> {
    let status = resp.status();
    if status.is_success() {
        return read_bounded_text(resp, max_bytes, context).await;
    }
    let headers = resp.headers().clone();
    let text = read_truncated_error_text(resp).await;
    Err(map_http_status(status, &headers, text, resource, id))
}

/// Truncates and strips control characters from upstream error response snippets.
pub(crate) fn sanitize_error_detail(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= MAX_ERROR_DETAIL_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

pub(crate) fn validate_http_url(url: &Url) -> DriverResult<()> {
    http_util::validate_http_url(url).map_err(map_http_util_error)
}

/// Verifies that a server-supplied pagination/endpoint URL shares the exact origin
/// (`scheme` + `host` + effective port) of `base_url` and contains no embedded credentials.
pub(crate) fn ensure_same_origin(base_url: &Url, candidate: &Url) -> DriverResult<()> {
    http_util::validate_same_origin(base_url, candidate).map_err(map_http_util_error)
}

pub(crate) fn validate_path_segment(segment: &str, label: &'static str) -> DriverResult<String> {
    let trimmed = segment.trim();
    if trimmed.contains(['?', '#']) || trimmed.to_ascii_lowercase().contains("%2e") {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "{label} segment contains disallowed delimiter or traversal characters"
            ),
        });
    }
    http_util::validate_path_segment(label, trimmed).map_err(map_http_util_error)?;
    Ok(trimmed.to_owned())
}

/// Rejects dot-segments (`.` / `..`), backslashes, control characters, and percent-encoded
/// traversal sequences in a raw relative or absolute URL path BEFORE `Url::join` normalizes them.
pub(crate) fn validate_href_no_traversal(href: &str, label: &'static str) -> DriverResult<()> {
    let trimmed = href.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) || trimmed.contains('\\') {
        return Err(DriverError::InvalidInput {
            detail: format!("unsafe {label} href '{href}'"),
        });
    }
    let without_query = trimmed.split(['?', '#']).next().unwrap_or("");
    let path_part = if let Some((_, after_scheme)) = without_query.split_once("://") {
        after_scheme
            .find('/')
            .map_or("", |slash_idx| &after_scheme[slash_idx..])
    } else if let Some(after_proto_rel) = without_query.strip_prefix("//") {
        after_proto_rel
            .find('/')
            .map_or("", |slash_idx| &after_proto_rel[slash_idx..])
    } else {
        without_query
    };
    for seg in path_part.split('/').filter(|s| !s.is_empty()) {
        http_util::validate_path_segment(label, seg).map_err(map_http_util_error)?;
    }
    Ok(())
}

/// Appends raw path segments onto `base` with proper RFC 3986 path-segment percent encoding
/// and verifies the resulting URL stays strictly on the same origin.
pub(crate) fn append_path_segments(base: &Url, segments: &[&str]) -> DriverResult<Url> {
    let mut url = base.clone();
    {
        let mut segs = url
            .path_segments_mut()
            .map_err(|()| DriverError::InvalidInput {
                detail: "base URL cannot be a base for path segments".to_owned(),
            })?;
        segs.pop_if_empty();
        for seg in segments {
            segs.push(seg);
        }
    }
    ensure_same_origin(base, &url)?;
    Ok(url)
}

pub(crate) fn map_http_status(
    status: StatusCode,
    headers: &HeaderMap,
    detail: String,
    resource: &'static str,
    id: &str,
) -> DriverError {
    let detail = sanitize_error_detail(&detail);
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

/// Outbound HTTP request descriptor passed to [`send_authenticated`].
pub(crate) struct AuthHttpRequest<'a> {
    pub method: Method,
    pub url: &'a Url,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Option<bytes::Bytes>,
}

/// Sends an authenticated HTTP request with circuit-breaker checks and single-flight
/// `401` OAuth refresh retry (bounded to 1 attempt).
pub(crate) async fn send_authenticated(
    transport: &dyn ContactsHttpTransport,
    auth: &ContactsAuth,
    endpoint_key: &str,
    ctx: &DriverCtx,
    request: AuthHttpRequest<'_>,
) -> DriverResult<reqwest::Response> {
    ctx.check_cancelled()?;
    let breaker = ctx.runtime.circuit_breaker(endpoint_key);
    breaker.check_allowed().map_err(DriverError::from)?;

    let mut validated_headers = Vec::with_capacity(request.headers.len());
    for (k, v) in request.headers {
        let name = reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
            DriverError::InvalidInput {
                detail: format!("invalid contacts HTTP header name '{k}': {err}"),
            }
        })?;
        http_util::validate_header_value("contacts header", v).map_err(|err| {
            DriverError::InvalidInput {
                detail: err.to_string(),
            }
        })?;
        let val = HeaderValue::from_str(v).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid contacts HTTP header value for '{k}': {err}"),
        })?;
        validated_headers.push((name, val));
    }

    let (mut auth_header, oauth_token) = auth.authorization_header().await?;
    let mut refreshed = false;

    loop {
        ctx.check_cancelled()?;
        let mut req = transport
            .build_request(ctx, request.method.clone(), request.url)?
            .header(reqwest::header::AUTHORIZATION, auth_header.clone());
        for (name, val) in &validated_headers {
            req = req.header(name.clone(), val.clone());
        }
        if let Some(payload) = &request.body {
            req = req.body(payload.clone());
        }

        let resp = req.send().await.map_err(|err| {
            if err.is_builder() {
                return DriverError::InvalidInput {
                    detail: format!("invalid contacts HTTP request: {}", err.without_url()),
                };
            }
            breaker.record_failure();
            DriverError::Transport {
                detail: format!("contacts HTTP transport error: {}", err.without_url()),
            }
        })?;

        if resp.status() == StatusCode::UNAUTHORIZED
            && !refreshed
            && let Some(ref rejected) = oauth_token
        {
            refreshed = true;
            auth_header = auth.refresh_oauth(rejected).await.inspect_err(|_| {
                let _ = breaker.record_auth_refusal();
            })?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use runtime_net::NetError;

    struct StaticOAuthProvider;

    #[async_trait]
    impl ContactsTokenProvider for StaticOAuthProvider {
        async fn get_access_token(
            &self,
            _account_key: &str,
            _audience_key: &str,
        ) -> Result<String, NetError> {
            Ok("initial_tok".to_owned())
        }

        async fn refresh_after_rejection(
            &self,
            _account_key: &str,
            _audience_key: &str,
            _rejected_token: &str,
        ) -> Result<String, NetError> {
            Ok("refreshed_tok".to_owned())
        }
    }

    #[tokio::test]
    async fn contacts_auth_basic_enforces_rfc7617_and_rejects_control_chars() {
        let valid = ContactsAuth::Basic {
            username: "alice".to_owned(),
            password: "secret:with:colon".to_owned(),
        };
        let (hdr, oauth) = valid.authorization_header().await.unwrap();
        assert!(hdr.is_sensitive());
        assert!(hdr.to_str().unwrap().starts_with("Basic "));
        assert!(oauth.is_none());

        let bearer = ContactsAuth::Bearer("tok_valid".to_owned());
        let (bearer_hdr, bearer_oauth) = bearer.authorization_header().await.unwrap();
        assert!(bearer_hdr.is_sensitive());
        assert_eq!(bearer_hdr.to_str().unwrap(), "Bearer tok_valid");
        assert!(bearer_oauth.is_none());

        let oauth_auth = ContactsAuth::OAuth {
            broker: Arc::new(StaticOAuthProvider),
            account_key: "acct".to_owned(),
            audience_key: "aud".to_owned(),
        };
        let (oauth_hdr, tok) = oauth_auth.authorization_header().await.unwrap();
        assert!(oauth_hdr.is_sensitive());
        assert_eq!(oauth_hdr.to_str().unwrap(), "Bearer initial_tok");
        assert_eq!(tok.as_deref(), Some("initial_tok"));

        let refreshed_hdr = oauth_auth.refresh_oauth("initial_tok").await.unwrap();
        assert!(refreshed_hdr.is_sensitive());
        assert_eq!(refreshed_hdr.to_str().unwrap(), "Bearer refreshed_tok");

        for (user, pass) in [
            ("", "pass"),
            ("alice:bob", "pass"),
            ("alice\r\nX-Evil: 1", "pass"),
            ("alice\0", "pass"),
            ("alice", "pass\r\n"),
            ("alice", "pass\0"),
        ] {
            let auth = ContactsAuth::Basic {
                username: user.to_owned(),
                password: pass.to_owned(),
            };
            assert!(
                matches!(
                    auth.authorization_header().await,
                    Err(DriverError::InvalidInput { .. })
                ),
                "expected InvalidInput for user={user:?}, pass={pass:?}"
            );
        }

        for bad_tok in ["", "tok with space", "tok\r\nX: 1", "tok\0"] {
            let auth = ContactsAuth::Bearer(bad_tok.to_owned());
            assert!(
                matches!(
                    auth.authorization_header().await,
                    Err(DriverError::InvalidInput { .. })
                ),
                "expected InvalidInput for bearer={bad_tok:?}"
            );
        }
    }
}
