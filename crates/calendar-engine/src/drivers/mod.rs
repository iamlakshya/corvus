//! Four upstream [`engine::CalendarDriver`] implementations:
//! - [`caldav::CalDavDriver`] (RFC 4791 + RFC 6578 sync-collection + RFC 6638 schedule-outbox)
//! - [`google_hybrid::GoogleCalendarHybridDriver`] (Google Calendar REST API v3)
//! - [`graph_cal::GraphCalendarDriver`] (Microsoft Graph Calendar `/me/calendars` + delta + RSVP)
//! - [`jmap_cal::JmapCalendarDriver`] (RFC 8984 / JMAP Calendars)

pub mod caldav;
pub mod google_hybrid;
pub mod graph_cal;
mod graph_models;
pub mod jmap_cal;

use core_model::{AccountId, CalendarId, EventId};
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::{Method, StatusCode};
use runtime_net::NetError;
use sha2::{Digest, Sha256};
use url::{Origin, Url};
use uuid::Uuid;

/// Maximum response body size (16 MiB) read from upstream calendar servers to prevent OOM DoS.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum error response body size (64 KiB) read when formatting HTTP diagnostics.
pub const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

pub use caldav::{
    CalDavAuth, CalDavConfig, CalDavDiscovery, CalDavDriver, CalDavEventRecord, CalDavSyncOutcome,
};
pub use google_hybrid::{
    GOOGLE_CALENDAR_BASE_URL, GoogleCalendarConfig, GoogleCalendarHybridDriver,
    GoogleCalendarSyncOutcome, GoogleSendUpdates,
};
pub use graph_cal::{
    GRAPH_CALENDAR_BASE_URL, GraphCalendarConfig, GraphCalendarDriver, GraphCalendarSyncOutcome,
    GraphRsvpAction,
};
pub use jmap_cal::{JmapCalendarConfig, JmapCalendarDriver, JmapCalendarSyncOutcome};

/// Outbound HTTP transport mode for calendar drivers.
///
/// Defaults to [`HttpTransport::RuntimeSsrf`], routing requests through
/// `ctx.runtime.http_client()` (`SsrfSafeHttpClient`).
#[derive(Clone, Default)]
pub enum HttpTransport {
    /// Production SSRF-safe HTTP client managed by [`runtime_net::EndpointRuntime`].
    #[default]
    RuntimeSsrf,
    /// Explicit `reqwest::Client` override for loopback mock-server tests.
    Custom(reqwest::Client),
}

impl std::fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RuntimeSsrf => f.write_str("HttpTransport::RuntimeSsrf"),
            Self::Custom(_) => f.write_str("HttpTransport::Custom(..)"),
        }
    }
}

impl HttpTransport {
    /// Prepares a `reqwest::RequestBuilder` for `(method, url)`.
    pub fn prepare_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder> {
        match self {
            Self::RuntimeSsrf => ctx
                .runtime
                .http_client()
                .request(method, url)
                .map_err(map_net_error),
            Self::Custom(client) => Ok(client.request(method, url.clone())),
        }
    }
}

/// Checks cancellation token on `ctx`.
pub fn check_cancelled(ctx: &DriverCtx) -> DriverResult<()> {
    if ctx.cancel.is_cancelled() {
        return Err(DriverError::Transient {
            detail: "calendar driver operation cancelled".to_owned(),
        });
    }
    Ok(())
}

/// Maps a [`runtime_net::NetError`] to [`DriverError`].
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
            detail: format!("auth locked out for '{endpoint}' ({retry_after_secs}s)"),
        },
        NetError::OAuthError(detail) | NetError::InvalidXoauth2Input(detail) => {
            DriverError::AuthRequired { detail }
        }
        NetError::InvalidUrl(detail) => DriverError::InvalidInput { detail },
        NetError::SsrfBlocked { reason } => DriverError::InvalidInput {
            detail: format!("SSRF policy blocked request: {reason}"),
        },
        NetError::QuotaExhausted(detail) => DriverError::RateLimited {
            detail,
            retry_after_secs: None,
        },
        NetError::Timeout(detail) => DriverError::Transient { detail },
        other => DriverError::Transport {
            detail: other.to_string(),
        },
    }
}

/// Validates and parses an HTTP(S) base URL without embedded credentials.
pub fn parse_base_url(provider: &str, raw: &str) -> DriverResult<Url> {
    let url = Url::parse(raw).map_err(|err| DriverError::InvalidInput {
        detail: format!("invalid {provider} base URL '{raw}': {err}"),
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(DriverError::InvalidInput {
            detail: format!("{provider} base URL must use http or https with host"),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DriverError::InvalidInput {
            detail: format!("{provider} base URL must not contain embedded userinfo"),
        });
    }
    Ok(url)
}

/// Rejects cross-origin or userinfo-bearing pagination/delta URLs to prevent credential leaks.
pub fn validate_same_origin(base_url: &Url, candidate: &Url) -> DriverResult<()> {
    if !candidate.username().is_empty() || candidate.password().is_some() {
        return Err(DriverError::InvalidInput {
            detail: "refusing upstream URL with embedded credentials".to_owned(),
        });
    }
    let base_origin = base_url.origin();
    let cand_origin = candidate.origin();
    if matches!(base_origin, Origin::Opaque(_))
        || matches!(cand_origin, Origin::Opaque(_))
        || base_origin != cand_origin
    {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "refusing cross-origin URL '{}' (expected '{}')",
                candidate,
                base_origin.ascii_serialization()
            ),
        });
    }
    Ok(())
}

/// Validates that a single URL path segment (calendar ID, event ID, shared mailbox) is
/// non-empty and cannot cause path traversal or header/control-char injection.
pub fn validate_path_segment(label: &str, segment: &str) -> DriverResult<()> {
    if segment.trim().is_empty() {
        return Err(DriverError::InvalidInput {
            detail: format!("{label} must not be empty"),
        });
    }
    if segment
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(DriverError::InvalidInput {
            detail: format!("{label} contains disallowed path or control characters"),
        });
    }
    let decoded = percent_decode_ascii_lossy(segment);
    if segment == "."
        || segment == ".."
        || decoded == "."
        || decoded == ".."
        || decoded.contains('/')
        || decoded.contains('\\')
    {
        return Err(DriverError::InvalidInput {
            detail: format!("refusing dot-segment or traversal in {label}"),
        });
    }
    Ok(())
}

/// Validates and resolves a CalDAV href (relative path or same-origin absolute URL),
/// rejecting dot-segments (raw or percent-encoded), backslashes, control characters,
/// embedded userinfo, and cross-origin targets.
pub fn validate_caldav_href(base_url: &Url, href: &str) -> DriverResult<Url> {
    let trimmed = href.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(DriverError::InvalidInput {
            detail: "invalid CalDAV href: empty or contains disallowed characters".to_owned(),
        });
    }
    check_no_dot_segments_in_raw_path(trimmed)?;
    let url = base_url
        .join(trimmed)
        .map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid CalDAV href '{trimmed}': {err}"),
        })?;
    validate_same_origin(base_url, &url)?;
    Ok(url)
}

/// Builds a same-origin API URL from `base_url`, relative path `rel`, and `query` pairs.
pub fn build_api_url(base_url: &Url, rel: &str, query: &[(&str, &str)]) -> DriverResult<Url> {
    let base = base_url.as_str().trim_end_matches('/');
    let full = format!("{base}/{}", rel.trim_start_matches('/'));
    let mut url = Url::parse(&full).map_err(|err| DriverError::InvalidInput {
        detail: format!("invalid API URL '{full}': {err}"),
    })?;
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query {
            pairs.append_pair(k, v);
        }
    }
    validate_same_origin(base_url, &url)?;
    Ok(url)
}

/// Validates that an outbound HTTP header value contains no CR, LF, or control characters.
pub fn validate_header_value(label: &str, value: &str) -> DriverResult<()> {
    if value.trim().is_empty() || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid {label} header value"),
        });
    }
    Ok(())
}

/// Reads an HTTP response body up to `max_bytes`, aborting early if `Content-Length` or
/// streamed chunk accumulation exceeds the bound (preventing OOM DoS).
pub async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
    context: &str,
) -> DriverResult<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(DriverError::Transport {
            detail: format!("{context} response exceeded {max_bytes}-byte limit ({len} bytes)"),
        });
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| DriverError::Transport {
        detail: format!("{context} body error: {err}"),
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DriverError::Transport {
                detail: format!("{context} response exceeded {max_bytes}-byte limit"),
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn check_no_dot_segments_in_raw_path(raw_href: &str) -> DriverResult<()> {
    let before_query = raw_href.split(['?', '#']).next().unwrap_or(raw_href);
    let raw_path = if let Some((_, after_scheme)) = before_query.split_once("://") {
        after_scheme
            .find('/')
            .map_or("", |idx| &after_scheme[idx..])
    } else {
        before_query
    };
    for seg in raw_path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(DriverError::InvalidInput {
                detail: format!("refusing dot-segment in href '{raw_href}'"),
            });
        }
        let decoded = percent_decode_ascii_lossy(seg);
        if decoded == "." || decoded == ".." || decoded.contains('/') || decoded.contains('\\') {
            return Err(DriverError::InvalidInput {
                detail: format!("refusing encoded traversal segment in href '{raw_href}'"),
            });
        }
    }
    Ok(())
}

fn percent_decode_ascii_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-encodes a single URL path segment (RFC 3986 unreserved set + dot-segment guard).
#[must_use]
pub fn encode_path_segment(segment: &str) -> String {
    if segment == "." {
        return "%2E".to_owned();
    }
    if segment == ".." {
        return "%2E%2E".to_owned();
    }
    let mut encoded = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Maps HTTP status codes to [`DriverError`].
#[must_use]
pub fn map_http_status(
    status: StatusCode,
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
        StatusCode::PRECONDITION_FAILED | StatusCode::GONE => {
            DriverError::PreconditionFailed { detail }
        }
        StatusCode::TOO_MANY_REQUESTS => DriverError::RateLimited {
            detail,
            retry_after_secs: None,
        },
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            DriverError::InvalidInput { detail }
        }
        s if s.is_server_error() => DriverError::Transient { detail },
        _ => DriverError::Transport { detail },
    }
}

/// Derives a deterministic [`CalendarId`] from `(provider, account_id, remote_id)`.
#[must_use]
pub fn deterministic_calendar_id(
    provider: &str,
    account_id: AccountId,
    remote_id: &str,
) -> CalendarId {
    CalendarId::from_uuid(derive_v5_uuid(provider, account_id, "cal", remote_id))
}

/// Derives a deterministic [`EventId`] from `(provider, account_id, remote_id)`.
#[must_use]
pub fn deterministic_event_id(provider: &str, account_id: AccountId, remote_id: &str) -> EventId {
    EventId::from_uuid(derive_v5_uuid(provider, account_id, "evt", remote_id))
}

fn derive_v5_uuid(provider: &str, account_id: AccountId, kind: &str, remote_id: &str) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(provider.as_bytes());
    hasher.update(b":");
    hasher.update(kind.as_bytes());
    hasher.update(b":");
    hasher.update(account_id.as_uuid().as_bytes());
    hasher.update(b":");
    hasher.update(remote_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// Extracts a bounded UTF-8 error snippet (<= 256 chars) from an HTTP response body.
#[must_use]
pub fn body_snippet(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "empty response body".to_owned()
    } else {
        trimmed.chars().take(256).collect()
    }
}
