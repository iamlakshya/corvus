//! Shared SSRF-hardened HTTP transport, authentication header builders,
//! URL/path helpers, and `NetError`/`StatusCode` -> `DriverError` mapping.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use engine::{DriverCtx, DriverError, DriverResult};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Method, RequestBuilder, StatusCode};
use runtime_net::NetError;
use sha2::{Digest, Sha256};
use url::Url;

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Outbound HTTP transport selector.
///
/// Production drivers MUST use [`RulesHttpTransport::RuntimeSsrf`], routing
/// every request through `ctx.runtime.http_client()` (`SsrfSafeHttpClient`).
#[derive(Clone, Default)]
pub enum RulesHttpTransport {
    /// Enforce socket-level SSRF checks, connect-time DNS validation, and
    /// redirect blocking via `ctx.runtime.http_client()`.
    #[default]
    RuntimeSsrf,
    /// Explicit `reqwest::Client` override for controlled loopback mock-server tests.
    Custom(reqwest::Client),
}

impl std::fmt::Debug for RulesHttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RuntimeSsrf => f.write_str("RulesHttpTransport::RuntimeSsrf"),
            Self::Custom(_) => f.write_str("RulesHttpTransport::Custom(..)"),
        }
    }
}

impl RulesHttpTransport {
    /// Validates `url` against the active transport policy (strict SSRF in production).
    pub fn validate_url(&self, ctx: &DriverCtx, url: &Url) -> DriverResult<()> {
        match self {
            Self::RuntimeSsrf => ctx.runtime.policy().verify_url(url).map_err(map_net_error),
            Self::Custom(_) => validate_http_scheme(url),
        }
    }

    /// Prepares an HTTP request, verifying `url` before dispatch.
    pub fn prepare_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<RequestBuilder> {
        match self {
            Self::RuntimeSsrf => ctx
                .runtime
                .http_client()
                .request(method, url)
                .map_err(map_net_error),
            Self::Custom(client) => {
                validate_http_scheme(url)?;
                Ok(client.request(method, url.clone()))
            }
        }
    }
}

/// Authentication strategy for HTTP-based rules, OOO, and cloud-link drivers.
#[derive(Clone)]
pub enum HttpAuth {
    /// OAuth 2.0 or API Bearer token.
    Bearer(String),
    /// RFC 7617 HTTP Basic credentials (used by Nextcloud/OwnCloud and Cyrus/Stalwart JMAP).
    Basic { username: String, password: String },
}

impl std::fmt::Debug for HttpAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("HttpAuth::Bearer(<redacted>)"),
            Self::Basic { username, .. } => f
                .debug_struct("HttpAuth::Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

impl HttpAuth {
    /// Attaches the `Authorization` header to `builder`, rejecting control-char injection.
    pub fn apply(&self, builder: RequestBuilder) -> DriverResult<RequestBuilder> {
        let raw = match self {
            Self::Bearer(token) => format!("Bearer {token}"),
            Self::Basic { username, password } => {
                let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
                format!("Basic {encoded}")
            }
        };
        let value = HeaderValue::from_str(&raw).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid Authorization header value: {err}"),
        })?;
        Ok(builder.header(AUTHORIZATION, value))
    }
}

/// Validates that `url` uses `http` or `https` and has a host with no embedded credentials.
pub fn validate_http_scheme(url: &Url) -> DriverResult<()> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(DriverError::InvalidInput {
            detail: format!("disallowed URL scheme '{}'", url.scheme()),
        });
    }
    if url.host().is_none() {
        return Err(DriverError::InvalidInput {
            detail: "URL is missing a host".to_owned(),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DriverError::InvalidInput {
            detail: "embedded URL credentials are forbidden".to_owned(),
        });
    }
    Ok(())
}

/// Checks cancellation token before starting or continuing I/O.
pub fn check_cancelled(ctx: &DriverCtx) -> DriverResult<()> {
    if ctx.cancel.is_cancelled() {
        return Err(DriverError::Transient {
            detail: "driver operation cancelled".to_owned(),
        });
    }
    Ok(())
}

/// Maps a [`runtime_net::NetError`] into a canonical [`engine::DriverError`].
#[must_use]
pub fn map_net_error(err: NetError) -> DriverError {
    match err {
        NetError::CircuitOpen {
            endpoint,
            retry_after_secs,
        } => DriverError::RateLimited {
            detail: format!("circuit breaker open for '{endpoint}'"),
            retry_after_secs: Some(retry_after_secs),
        },
        NetError::AuthLockedOut {
            endpoint,
            retry_after_secs,
        } => DriverError::AuthRequired {
            detail: format!(
                "authentication locked out for '{endpoint}'; retry after {retry_after_secs}s"
            ),
        },
        NetError::OAuthError(detail) | NetError::InvalidXoauth2Input(detail) => {
            DriverError::AuthRequired { detail }
        }
        NetError::InvalidUrl(detail) => DriverError::InvalidInput { detail },
        NetError::SsrfBlocked { reason } => DriverError::InvalidInput {
            detail: format!("SSRF policy blocked request: {reason}"),
        },
        NetError::PreTlsInjectionDetected { trailing_bytes } => DriverError::Transport {
            detail: format!(
                "CVE-2021-3618 pre-STARTTLS buffer injection detected ({trailing_bytes} unread bytes)"
            ),
        },
        NetError::QuotaExhausted(detail) => DriverError::RateLimited {
            detail,
            retry_after_secs: None,
        },
        NetError::Timeout(detail) => DriverError::Transient {
            detail: format!("request timed out: {detail}"),
        },
        other => DriverError::Transport {
            detail: other.to_string(),
        },
    }
}

/// Maps a non-2xx HTTP response status into a canonical [`DriverError`].
#[must_use]
pub fn map_http_status(
    status: StatusCode,
    body: &[u8],
    resource: &'static str,
    resource_id: &str,
) -> DriverError {
    let snippet = String::from_utf8_lossy(&body[..body.len().min(512)]).into_owned();
    match status {
        StatusCode::UNAUTHORIZED => DriverError::AuthRequired { detail: snippet },
        StatusCode::FORBIDDEN => DriverError::AuthRequired {
            detail: format!("forbidden ({status}): {snippet}"),
        },
        StatusCode::NOT_FOUND => DriverError::NotFound {
            resource,
            id: resource_id.to_owned(),
        },
        StatusCode::CONFLICT => DriverError::Conflict { detail: snippet },
        StatusCode::PRECONDITION_FAILED => DriverError::PreconditionFailed { detail: snippet },
        StatusCode::TOO_MANY_REQUESTS => DriverError::RateLimited {
            detail: snippet,
            retry_after_secs: None,
        },
        s if s.is_client_error() => DriverError::InvalidInput {
            detail: format!("upstream returned HTTP {s}: {snippet}"),
        },
        s => DriverError::Transient {
            detail: format!("upstream returned HTTP {s}: {snippet}"),
        },
    }
}

/// Percent-encodes a single URL path segment per RFC 3986.
#[must_use]
pub fn encode_path_segment(segment: &str) -> String {
    utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string()
}

/// Joins a relative path onto `base` without stripping `base`'s path prefix.
pub fn join_base_url(base: &Url, relative_path: &str) -> DriverResult<Url> {
    let mut joined = base.clone();
    let base_path = joined.path().trim_end_matches('/').to_owned();
    let rel = relative_path.trim_start_matches('/');
    if rel.is_empty() {
        joined.set_path(if base_path.is_empty() {
            "/"
        } else {
            &base_path
        });
    } else if base_path.is_empty() {
        joined.set_path(&format!("/{rel}"));
    } else {
        joined.set_path(&format!("{base_path}/{rel}"));
    }
    Ok(joined)
}

/// Computes lowercase hexadecimal SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}
