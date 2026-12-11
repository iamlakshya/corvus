//! JMAP authentication strategies (`Bearer`, `Basic`, `runtime-net` OAuth [`TokenBroker`]),
//! `Last-Event-ID` header sanitization, and pluggable SSRF-hardened HTTP transports.

use std::sync::Arc;

use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::Method;
use reqwest::header::HeaderValue;
use runtime_net::http_util::{build_basic_auth_header, build_bearer_auth_header};
use url::Url;

use crate::session::validate_http_url;

/// Maximum permitted byte length for an HTTP `Last-Event-ID` header value.
pub const MAX_LAST_EVENT_ID_BYTES: usize = 4096;

/// Object-safe bridge to [`runtime_net::TokenBroker`] for single-flight OAuth token refresh.
pub use runtime_net::OAuthTokenProvider as JmapTokenProvider;

/// Authentication strategy for JMAP HTTP and EventSource requests.
#[derive(Clone)]
pub enum JmapAuth {
    /// Static OAuth / Fastmail API Bearer token.
    Bearer(String),
    /// HTTP Basic credentials (RFC 7617), common on Cyrus and Stalwart deployments.
    Basic { username: String, password: String },
    /// Managed OAuth 2.0 credentials backed by `runtime-net` [`TokenBroker`].
    OAuth {
        broker: Arc<dyn JmapTokenProvider>,
        account_key: String,
        audience_key: String,
    },
}

impl std::fmt::Debug for JmapAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("JmapAuth::Bearer(<redacted>)"),
            Self::Basic { username, .. } => f
                .debug_struct("JmapAuth::Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::OAuth {
                account_key,
                audience_key,
                ..
            } => f
                .debug_struct("JmapAuth::OAuth")
                .field("account_key", account_key)
                .field("audience_key", audience_key)
                .finish(),
        }
    }
}

impl JmapAuth {
    /// Builds the HTTP `Authorization` header value and returns the raw OAuth token (if any)
    /// for single-flight `401` invalidation.
    pub(crate) async fn build_header(&self) -> DriverResult<(HeaderValue, Option<String>)> {
        let (header_str, oauth_token) = match self {
            Self::Bearer(token) => (
                build_bearer_auth_header(token).map_err(|err| DriverError::InvalidInput {
                    detail: err.to_string(),
                })?,
                None,
            ),
            Self::Basic { username, password } => (
                build_basic_auth_header(username, password).map_err(|err| {
                    DriverError::InvalidInput {
                        detail: err.to_string(),
                    }
                })?,
                None,
            ),
            Self::OAuth {
                broker,
                account_key,
                audience_key,
            } => {
                let token = broker
                    .get_access_token(account_key, audience_key)
                    .await
                    .map_err(DriverError::from)?;
                let header =
                    build_bearer_auth_header(&token).map_err(|err| DriverError::InvalidInput {
                        detail: err.to_string(),
                    })?;
                (header, Some(token))
            }
        };
        let value =
            HeaderValue::from_str(&header_str).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid JMAP Authorization header value: {err}"),
            })?;
        Ok((value, oauth_token))
    }
}

/// Validates and converts an SSE `Last-Event-ID` value into a safe HTTP [`HeaderValue`],
/// blocking CR/LF header injection, NUL/control bytes, oversized values, and invalid header bytes.
pub fn validate_last_event_id_header(raw: &str) -> DriverResult<HeaderValue> {
    if raw.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "Last-Event-ID header must not be empty".to_owned(),
        });
    }
    if raw.len() > MAX_LAST_EVENT_ID_BYTES {
        return Err(DriverError::InvalidInput {
            detail: format!("Last-Event-ID exceeds {MAX_LAST_EVENT_ID_BYTES} byte limit"),
        });
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f || !b.is_ascii()) {
        return Err(DriverError::InvalidInput {
            detail: "Last-Event-ID contains forbidden control, CR/LF, or non-ASCII bytes"
                .to_owned(),
        });
    }
    HeaderValue::from_str(raw).map_err(|err| DriverError::InvalidInput {
        detail: format!("invalid Last-Event-ID header value: {err}"),
    })
}

/// Pluggable HTTP request builder abstraction enabling SSRF-enforced [`RuntimeNetTransport`]
/// in production and explicit loopback clients in local mock-server integration tests.
pub trait JmapHttpTransport: Send + Sync {
    /// Pre-validates a discovered or expanded URL against this transport's SSRF/URL policy.
    fn validate_url(&self, _ctx: &DriverCtx, url: &Url) -> DriverResult<()> {
        validate_http_url(url, "endpoint")
    }

    /// Builds an authenticated-ready `reqwest::RequestBuilder` for `(method, url)`.
    fn build_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder>;
}

/// Default production transport delegating strictly to `ctx.runtime.http_client()`
/// (full SSRF URL/IP validation, connect-time DNS validation, redirect disabled, rustls).
#[derive(Debug, Default, Clone, Copy)]
pub struct RuntimeNetTransport;

impl JmapHttpTransport for RuntimeNetTransport {
    fn validate_url(&self, ctx: &DriverCtx, url: &Url) -> DriverResult<()> {
        ctx.runtime
            .policy()
            .verify_url(url)
            .map_err(DriverError::from)
    }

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

/// Explicit `reqwest::Client` transport for controlled loopback/mock testing environments.
#[derive(Debug, Clone)]
pub struct DirectReqwestTransport {
    client: reqwest::Client,
}

impl DirectReqwestTransport {
    /// Wraps a caller-supplied `reqwest::Client`.
    #[must_use]
    pub const fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl JmapHttpTransport for DirectReqwestTransport {
    fn build_request(
        &self,
        _ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder> {
        validate_http_url(url, "endpoint")?;
        Ok(self.client.request(method, url.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn basic_auth_enforces_rfc7617_and_rejects_control_chars() {
        let (hdr, oauth) = JmapAuth::Basic {
            username: "alice".to_owned(),
            password: "s3cr3t".to_owned(),
        }
        .build_header()
        .await
        .expect("valid Basic credentials should succeed");
        assert_eq!(hdr.to_str().unwrap(), "Basic YWxpY2U6czNjcjN0");
        assert!(oauth.is_none());

        for (username, password) in [
            ("alice:bob", "pass"),
            ("", "pass"),
            ("alice\r\nX-Injected: 1", "pass"),
            ("alice\0", "pass"),
            ("alice", "pass\r\nX-Injected: 1"),
            ("alice", "pass\0"),
        ] {
            let err = JmapAuth::Basic {
                username: username.to_owned(),
                password: password.to_owned(),
            }
            .build_header()
            .await
            .expect_err("invalid Basic credentials must be rejected");
            assert!(
                matches!(err, DriverError::InvalidInput { .. }),
                "expected InvalidInput for ({username:?}, {password:?}), got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn bearer_auth_rejects_empty_whitespace_and_control_chars() {
        let (hdr, oauth) = JmapAuth::Bearer("tok_123".to_owned())
            .build_header()
            .await
            .expect("valid Bearer token should succeed");
        assert_eq!(hdr.to_str().unwrap(), "Bearer tok_123");
        assert!(oauth.is_none());

        for bad in ["", "tok with space", "tok\r\nX-Evil: 1", "tok\0"] {
            let err = JmapAuth::Bearer(bad.to_owned())
                .build_header()
                .await
                .expect_err("invalid Bearer token must be rejected");
            assert!(
                matches!(err, DriverError::InvalidInput { .. }),
                "expected InvalidInput for Bearer({bad:?}), got {err:?}"
            );
        }
    }
}
