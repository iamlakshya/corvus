//! Four upstream [`engine::CalendarDriver`] implementations:
//! - [`caldav::CalDavDriver`] (RFC 4791 + RFC 6578 sync-collection + RFC 6638 schedule-outbox)
//! - [`google_hybrid::GoogleCalendarHybridDriver`] (Google Calendar REST API v3)
//! - [`graph_cal::GraphCalendarDriver`] (Microsoft Graph Calendar `/me/calendars` + delta + RSVP)
//! - [`jmap_cal::JmapCalendarDriver`] (RFC 8984 / JMAP Calendars)

pub mod caldav;
mod caldav_xml;
pub mod google_hybrid;
mod google_models;
pub mod graph_cal;
mod graph_models;
pub mod jmap_cal;

use core_model::{AccountId, CalendarId, EventId};
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::header::AUTHORIZATION;
use reqwest::{Method, StatusCode};
use runtime_net::http_util::{self, HttpUtilError};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

pub use runtime_net::http_util::encode_path_segment;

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
                .map_err(DriverError::from),
            Self::Custom(client) => Ok(client.request(method, url.clone())),
        }
    }
}

/// Validates and attaches a sensitive RFC 7617 HTTP Basic `Authorization` header.
pub(crate) fn apply_basic_auth(
    req: reqwest::RequestBuilder,
    username: &str,
    password: &str,
) -> DriverResult<reqwest::RequestBuilder> {
    let val = http_util::build_basic_auth_header_value(username, password)
        .map_err(map_http_util_error)?;
    Ok(req.header(AUTHORIZATION, val))
}

/// Validates and attaches a sensitive HTTP Bearer `Authorization` header.
pub(crate) fn apply_bearer_auth(
    req: reqwest::RequestBuilder,
    token: &str,
) -> DriverResult<reqwest::RequestBuilder> {
    let val = http_util::build_bearer_auth_header_value(token).map_err(map_http_util_error)?;
    Ok(req.header(AUTHORIZATION, val))
}

/// Sends an HTTP request guarded by `ctx`'s cancellation token and per-endpoint
/// [`runtime_net::CircuitBreaker`].
///
/// Outcome recording:
/// - Transport error -> `record_failure()`
/// - `401 Unauthorized` -> `record_auth_refusal()`
/// - `5xx` -> `record_failure()`
/// - `2xx` or `207 Multi-Status` -> `record_success()`
/// - Other `4xx` -> neutral
pub(crate) async fn send_with_breaker(
    ctx: &DriverCtx,
    endpoint_key: &str,
    req: reqwest::RequestBuilder,
    op: &str,
) -> DriverResult<reqwest::Response> {
    ctx.check_cancelled()?;
    let breaker = ctx.runtime.circuit_breaker(endpoint_key);
    breaker.check_allowed().map_err(DriverError::from)?;

    let resp = req.send().await.map_err(|err| {
        if err.is_builder() {
            return DriverError::InvalidInput {
                detail: format!("invalid {op} HTTP request: {}", err.without_url()),
            };
        }
        breaker.record_failure();
        DriverError::Transport {
            detail: format!("{op} transport error: {}", err.without_url()),
        }
    })?;

    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED {
        let _ = breaker.record_auth_refusal();
    } else if status.is_server_error() {
        breaker.record_failure();
    } else if status.is_success() || status == StatusCode::MULTI_STATUS {
        breaker.record_success();
    }

    Ok(resp)
}

/// Validates and parses an HTTP(S) base URL without embedded credentials.
pub fn parse_base_url(provider: &str, raw: &str) -> DriverResult<Url> {
    http_util::parse_http_base_url(raw).map_err(|err| DriverError::InvalidInput {
        detail: format!("{provider} base URL rejected: {err}"),
    })
}

fn map_http_util_error(err: HttpUtilError) -> DriverError {
    match err {
        HttpUtilError::ResponseTooLarge { .. } | HttpUtilError::Transport(_) => {
            DriverError::Transport {
                detail: err.to_string(),
            }
        }
        HttpUtilError::InvalidUrl(_)
        | HttpUtilError::CrossOrigin(_)
        | HttpUtilError::InvalidPathSegment { .. }
        | HttpUtilError::InvalidHeaderValue { .. } => DriverError::InvalidInput {
            detail: err.to_string(),
        },
    }
}

/// Rejects cross-origin or userinfo-bearing pagination/delta URLs to prevent credential leaks.
pub fn validate_same_origin(base_url: &Url, candidate: &Url) -> DriverResult<()> {
    http_util::validate_same_origin(base_url, candidate).map_err(map_http_util_error)
}

/// Validates that a single URL path segment (calendar ID, event ID, shared mailbox) is
/// non-empty and cannot cause path traversal or header/control-char injection.
pub fn validate_path_segment(label: &'static str, segment: &str) -> DriverResult<()> {
    http_util::validate_path_segment(label, segment).map_err(map_http_util_error)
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

/// Validates an outbound HTTP header value (rejecting empty, control, and non-ASCII bytes)
/// and returns a ready-to-attach [`reqwest::header::HeaderValue`].
pub fn validate_header_value(
    label: &'static str,
    value: &str,
) -> DriverResult<reqwest::header::HeaderValue> {
    http_util::build_header_value(label, value).map_err(map_http_util_error)
}

/// Reads an HTTP response body up to `max_bytes`, aborting early if `Content-Length` or
/// streamed chunk accumulation exceeds the bound (preventing OOM DoS).
pub async fn read_bounded_bytes(
    resp: reqwest::Response,
    max_bytes: usize,
    context: &str,
) -> DriverResult<Vec<u8>> {
    http_util::read_bounded_bytes(resp, max_bytes)
        .await
        .map_err(|err| DriverError::Transport {
            detail: format!("{context}: {err}"),
        })
}

/// Inspects the HTTP status code BEFORE reading the response body:
/// - Success statuses (`2xx`, plus `207 Multi-Status` when `allow_multistatus` is `true`) are
///   read via [`read_bounded_bytes`] up to `max_bytes`.
/// - Non-success error bodies are read via [`http_util::read_truncated_bytes`] up to
///   [`MAX_ERROR_BODY_BYTES`] so oversized upstream error pages cannot OOM or mask the status.
pub async fn read_body_by_status(
    resp: reqwest::Response,
    max_bytes: usize,
    allow_multistatus: bool,
    context: &str,
) -> DriverResult<(StatusCode, Vec<u8>)> {
    let status = resp.status();
    let is_ok = status.is_success() || (allow_multistatus && status == StatusCode::MULTI_STATUS);
    let bytes = if is_ok {
        read_bounded_bytes(resp, max_bytes, context).await?
    } else {
        http_util::read_truncated_bytes(resp, MAX_ERROR_BODY_BYTES).await
    };
    Ok((status, bytes))
}

/// Checks the HTTP status BEFORE reading the body, returning bounded success bytes or mapping a
/// truncated non-success error body via [`map_http_status`].
pub async fn read_response_or_error(
    resp: reqwest::Response,
    max_bytes: usize,
    allow_multistatus: bool,
    context: &str,
    resource: &'static str,
    id: &str,
) -> DriverResult<Vec<u8>> {
    let (status, bytes) = read_body_by_status(resp, max_bytes, allow_multistatus, context).await?;
    if status.is_success() || (allow_multistatus && status == StatusCode::MULTI_STATUS) {
        return Ok(bytes);
    }
    Err(map_http_status(
        status,
        format!("{context} HTTP {status}: {}", body_snippet(&bytes)),
        resource,
        id,
    ))
}

/// Reads a truncated diagnostic snippet from a non-success response and maps it via
/// [`map_http_status`].
pub async fn read_error_response(
    resp: reqwest::Response,
    op: &str,
    resource: &'static str,
    id: &str,
) -> DriverError {
    let status = resp.status();
    let bytes = http_util::read_truncated_bytes(resp, MAX_ERROR_BODY_BYTES).await;
    map_http_status(
        status,
        format!("{op} HTTP {status}: {}", body_snippet(&bytes)),
        resource,
        id,
    )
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
    for seg in raw_path.split('/').filter(|s| !s.is_empty()) {
        validate_path_segment("CalDAV href", seg)?;
    }
    Ok(())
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
    let digest: [u8; 32] = hasher.finalize().into();
    core_model::uuid_v5_from_sha256(&digest)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_helpers_mark_authorization_header_sensitive() {
        let client = reqwest::Client::new();

        let basic_req = apply_basic_auth(client.get("https://example.com/"), "alice", "s3cr3t")
            .expect("valid basic auth")
            .build()
            .expect("build basic request");
        let basic_hdr = basic_req
            .headers()
            .get(AUTHORIZATION)
            .expect("Authorization header present");
        assert!(basic_hdr.is_sensitive());
        assert!(basic_hdr.to_str().unwrap().starts_with("Basic "));

        let bearer_req = apply_bearer_auth(client.get("https://example.com/"), "tok_123")
            .expect("valid bearer auth")
            .build()
            .expect("build bearer request");
        let bearer_hdr = bearer_req
            .headers()
            .get(AUTHORIZATION)
            .expect("Authorization header present");
        assert!(bearer_hdr.is_sensitive());
        assert_eq!(bearer_hdr.to_str().unwrap(), "Bearer tok_123");
    }
}
