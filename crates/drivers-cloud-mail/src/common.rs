//! Shared transport, retry/backoff, deterministic ID derivation, and URL helpers
//! used by both the Gmail REST and Microsoft Graph mail drivers.

use std::io::Cursor;
use std::time::Duration;

use bytes::Bytes;
use core_model::{AccountId, ContainerId};
use engine::{BoxAsyncRead, DriverCtx, DriverError, DriverResult};
use reqwest::header::HeaderMap;
use runtime_net::NetError;
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

/// Outbound HTTP client selection for cloud mail drivers.
///
/// Production drivers ALWAYS default to [`HttpTransport::RuntimeSsrf`], routing
/// every request through [`runtime_net::EndpointRuntime::http_client`] so socket-level
/// SSRF checks, connect-time DNS validation, and TLS policies apply uniformly.
#[derive(Clone, Default)]
pub enum HttpTransport {
    /// Use `ctx.runtime.http_client()` (`SsrfSafeHttpClient`).
    #[default]
    RuntimeSsrf,
    /// Explicit `reqwest::Client` override (intended for in-process mock-server tests
    /// bound to loopback or operator-managed local reverse proxies).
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
    /// Prepare a `reqwest::RequestBuilder` for `(method, url)`, validating `url`
    /// through `ctx.runtime.http_client()` when running in `RuntimeSsrf` mode.
    pub fn prepare_request(
        &self,
        ctx: &DriverCtx,
        method: reqwest::Method,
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

/// Retry and inline-sleep policy for idempotent cloud API requests.
///
/// Non-idempotent outbound sends (`messages/send`, `sendMail`, `drafts/send`)
/// NEVER use automatic retry after dispatch; any ambiguous post-dispatch failure
/// is surfaced immediately as [`DriverError::AmbiguousSend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Maximum retry attempts after an initial throttled (`429`/`403`/`503`) or transient `5xx` error.
    pub max_retries: u32,
    /// Upper bound on how long the driver will sleep inline before returning
    /// [`DriverError::RateLimited`] so the caller/supervisor can reschedule cleanly.
    pub max_inline_sleep: Duration,
    /// Base delay for transient `5xx` exponential backoff (when no `Retry-After` is present).
    pub transient_base_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 2,
            max_inline_sleep: Duration::from_secs(5),
            transient_base_delay: Duration::from_millis(250),
        }
    }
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

/// Checks `ctx.cancel` and returns a transient error if the invocation has been cancelled.
pub fn check_cancelled(ctx: &DriverCtx) -> DriverResult<()> {
    if ctx.cancel.is_cancelled() {
        return Err(DriverError::Transient {
            detail: "driver operation cancelled".to_owned(),
        });
    }
    Ok(())
}

/// Extracts the raw `Retry-After` HTTP header value if present and valid ASCII/UTF-8.
#[must_use]
pub fn extract_retry_after(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Sleeps for `delay` unless `ctx.cancel` fires first.
pub async fn sleep_cancellable(ctx: &DriverCtx, delay: Duration) -> DriverResult<()> {
    if delay.is_zero() {
        return check_cancelled(ctx);
    }
    tokio::select! {
        () = ctx.cancel.cancelled() => Err(DriverError::Transient {
            detail: "driver operation cancelled during backoff".to_owned(),
        }),
        () = tokio::time::sleep(delay) => Ok(()),
    }
}

/// Derives a stable, deterministic [`ContainerId`] for a remote container coordinate
/// `(provider_namespace, account_id, remote_id)` using SHA-256 -> RFC 4122 UUID v5-shaped bytes.
#[must_use]
pub fn deterministic_container_id(
    provider_namespace: &str,
    account_id: AccountId,
    remote_id: &str,
) -> ContainerId {
    let mut hasher = Sha256::new();
    hasher.update(provider_namespace.as_bytes());
    hasher.update(b":");
    hasher.update(account_id.as_uuid().as_bytes());
    hasher.update(b":");
    hasher.update(remote_id.as_bytes());
    let digest = hasher.finalize();

    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 and variant 1 bits for canonical UUID formatting.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    ContainerId::from_uuid(Uuid::from_bytes(bytes))
}

/// Percent-encodes a single URL path segment per RFC 3986 unreserved characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`), preventing path traversal or query injection
/// from arbitrary upstream container/message IDs.
#[must_use]
pub fn encode_path_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Wraps an in-memory [`Bytes`] payload as a `Send`-safe [`BoxAsyncRead`].
#[must_use]
pub fn bytes_to_async_read(bytes: Bytes) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

/// Validates that a server-supplied pagination/delta link shares the exact same origin
/// (`scheme`, `host`, and effective `port`) as the configured API `base_url` so an
/// attacker-controlled or misconfigured link can never exfiltrate Bearer tokens.
pub fn validate_same_origin(base_url: &Url, candidate: &Url) -> DriverResult<()> {
    if base_url.scheme() != candidate.scheme()
        || base_url.host_str() != candidate.host_str()
        || base_url.port_or_known_default() != candidate.port_or_known_default()
    {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "refusing cross-origin upstream pagination URL '{}' (expected origin '{}')",
                candidate,
                base_url.origin().ascii_serialization()
            ),
        });
    }
    Ok(())
}

/// Classifies a `reqwest::Error` raised during outbound mail transmission.
///
/// Only connection-refused errors prior to writing request bytes are unambiguously
/// unsent ([`DriverError::Transport`]); timeouts, broken pipes, EOFs, or response
/// decode failures after connection establishment are treated as [`DriverError::AmbiguousSend`]
/// so the engine transitions to `AutomationState::MaybeSent` instead of risking duplicates.
#[must_use]
pub fn classify_outbound_send_error(err: &reqwest::Error) -> DriverError {
    if err.is_connect() {
        DriverError::Transport {
            detail: format!("failed to connect before sending outbound message: {err}"),
        }
    } else {
        DriverError::AmbiguousSend {
            reason: format!("transport failed after dispatching outbound message: {err}"),
        }
    }
}

/// Computes a bounded exponential backoff delay for transient `5xx` retries.
#[must_use]
pub fn transient_backoff_delay(base: Duration, attempt: u32, cap: Duration) -> Duration {
    let multiplier = 1u32.checked_shl(attempt.min(6)).unwrap_or(64);
    base.saturating_mul(multiplier).min(cap)
}
