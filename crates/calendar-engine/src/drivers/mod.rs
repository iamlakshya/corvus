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
