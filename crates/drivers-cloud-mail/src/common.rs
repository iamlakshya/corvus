//! Shared transport, retry/backoff, deterministic ID derivation, URL safety,
//! and RFC 3834 outbound header helpers used by both the Gmail REST and
//! Microsoft Graph mail drivers.

use std::io::Cursor;
use std::time::Duration;

use bytes::Bytes;
use core_model::{AccountId, ContainerId};
use engine::{BoxAsyncRead, DriverCtx, DriverError, DriverResult};
use reqwest::StatusCode;
use reqwest::header::HeaderMap;
use runtime_net::NetError;
use sha2::{Digest, Sha256};
use url::{Origin, Url};
use uuid::Uuid;

/// Default upper bound on consecutive pagination pages followed in a single sync pass.
pub const DEFAULT_MAX_PAGINATION_PAGES: usize = 500;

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

/// Converts a rate-limit backoff [`Duration`] into whole retry-after seconds,
/// rounding sub-second non-zero waits up to `1` second.
#[must_use]
pub const fn rate_limit_retry_after_secs(base_delay: Duration) -> u64 {
    let secs = base_delay.as_secs();
    if secs == 0 && base_delay.subsec_nanos() > 0 {
        1
    } else {
        secs
    }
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
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`), and explicitly percent-encodes
/// dot-segments (`"."` -> `"%2E"`, `".."` -> `"%2E%2E"`) so upstream IDs can
/// never trigger RFC 3986 path traversal or query/fragment injection.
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

/// Validates that a remote identifier path segment is non-empty after trimming
/// and is not an RFC 3986 / WHATWG dot-segment (`"."` or `".."`), which `Url::parse`
/// would collapse even when percent-encoded as `%2E` / `%2E%2E`.
pub fn require_non_empty_segment<'a>(
    resource_kind: &str,
    segment: &'a str,
) -> DriverResult<&'a str> {
    let trimmed = segment.trim();
    if trimmed.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: format!("{resource_kind} identifier must not be empty"),
        });
    }
    if trimmed == "." || trimmed == ".." {
        return Err(DriverError::InvalidInput {
            detail: format!("{resource_kind} identifier must not be a dot-segment ('{trimmed}')"),
        });
    }
    Ok(trimmed)
}

/// Validates and parses an HTTP(S) API base URL, rejecting non-HTTP schemes,
/// missing hosts, or embedded `userinfo` credentials.
pub fn parse_api_base_url(provider: &str, raw: &str) -> DriverResult<Url> {
    let url = Url::parse(raw).map_err(|err| DriverError::InvalidInput {
        detail: format!("invalid {provider} base URL '{raw}': {err}"),
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(DriverError::InvalidInput {
            detail: format!("{provider} base URL '{raw}' must use http or https with a valid host"),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DriverError::InvalidInput {
            detail: format!("{provider} base URL must not contain embedded userinfo credentials"),
        });
    }
    Ok(url)
}

/// Constructs a scoped endpoint URL beneath `base_url` with properly encoded query pairs.
pub fn build_scoped_url(
    provider: &str,
    base_url: &Url,
    scoped_path: &str,
    query_pairs: &[(&str, &str)],
) -> DriverResult<Url> {
    let base = base_url.as_str().trim_end_matches('/');
    let rel = scoped_path.trim_start_matches('/');
    let full = if rel.is_empty() {
        base.to_owned()
    } else {
        format!("{base}/{rel}")
    };
    let mut url = Url::parse(&full).map_err(|err| DriverError::InvalidInput {
        detail: format!("failed to construct {provider} URL '{full}': {err}"),
    })?;
    if !query_pairs.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query_pairs {
            pairs.append_pair(k, v);
        }
    }
    Ok(url)
}

/// Wraps an in-memory [`Bytes`] payload as a `Send`-safe [`BoxAsyncRead`].
#[must_use]
pub fn bytes_to_async_read(bytes: Bytes) -> BoxAsyncRead {
    Box::pin(Cursor::new(bytes))
}

/// Validates that a server-supplied pagination, delta, or upload URL shares the
/// exact same origin (`scheme`, `host`, and effective `port`) as the configured
/// API `base_url` and contains no embedded userinfo, preventing Bearer token
/// exfiltration to attacker-controlled hosts.
pub fn validate_same_origin(base_url: &Url, candidate: &Url) -> DriverResult<()> {
    if !candidate.username().is_empty() || candidate.password().is_some() {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "refusing upstream URL with embedded credentials (expected origin '{}')",
                base_url.origin().ascii_serialization()
            ),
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
                "refusing cross-origin upstream URL '{}' (expected origin '{}')",
                candidate,
                base_origin.ascii_serialization()
            ),
        });
    }
    Ok(())
}

/// Classifies a `reqwest::Error` raised during outbound mail transmission.
///
/// Only non-timeout connection-refused errors prior to writing request bytes are
/// unambiguously unsent ([`DriverError::Transport`]); timeouts, broken pipes, EOFs,
/// or response decode failures are mapped strictly to [`DriverError::AmbiguousSend`]
/// so the engine transitions to `AutomationState::MaybeSent` instead of risking duplicates.
#[must_use]
pub fn classify_outbound_send_error(err: &reqwest::Error) -> DriverError {
    if err.is_connect() && !err.is_timeout() {
        DriverError::Transport {
            detail: format!("failed to connect before sending outbound message: {err}"),
        }
    } else {
        DriverError::AmbiguousSend {
            reason: format!("transport failed after dispatching outbound message: {err}"),
        }
    }
}

/// Idempotently stamps RFC 3834 `Auto-Submitted: auto-generated` into the header
/// block of an RFC 5322 raw MIME message if no `Auto-Submitted` header is present.
#[must_use]
pub fn ensure_auto_submitted_header(raw_mime: Bytes) -> Bytes {
    let raw = raw_mime.as_ref();
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len());
    let header_block = String::from_utf8_lossy(&raw[..header_end]);
    let already_present = header_block.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("Auto-Submitted"))
    });
    if already_present {
        return raw_mime;
    }
    let mut stamped = Vec::with_capacity(raw.len() + 32);
    stamped.extend_from_slice(b"Auto-Submitted: auto-generated\r\n");
    stamped.extend_from_slice(raw);
    Bytes::from(stamped)
}

/// Computes a bounded exponential backoff delay for transient `5xx` retries.
#[must_use]
pub fn transient_backoff_delay(base: Duration, attempt: u32, cap: Duration) -> Duration {
    let multiplier = 1u32 << attempt.min(6);
    base.saturating_mul(multiplier).min(cap)
}

/// Strips NUL and CR/LF control characters from search query fragments.
#[must_use]
pub(crate) fn strip_control_chars(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\0' | '\r' | '\n'))
        .collect()
}

/// Returns `true` when a string flag value represents a boolean false (`false`, `0`, `no`, `off`).
#[must_use]
pub fn is_falsy_flag(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "false" | "0" | "no" | "off"
    )
}

/// Extracts a safe, bounded UTF-8 text snippet (<= 256 chars) from an opaque HTTP error body.
#[must_use]
pub fn truncate_body_snippet(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.chars().take(256).collect())
}

/// Maps standard non-rate-limit HTTP error status codes into canonical [`DriverError`] variants.
#[must_use]
pub fn map_common_http_status(
    status: StatusCode,
    detail: String,
    resource_kind: &'static str,
    resource_id: &str,
) -> DriverError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => DriverError::AuthRequired { detail },
        StatusCode::NOT_FOUND => DriverError::NotFound {
            resource: resource_kind,
            id: resource_id.to_owned(),
        },
        StatusCode::CONFLICT => DriverError::Conflict { detail },
        StatusCode::PRECONDITION_FAILED | StatusCode::GONE => {
            DriverError::PreconditionFailed { detail }
        }
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            DriverError::InvalidInput { detail }
        }
        s if s.is_server_error() => DriverError::Transient { detail },
        _ => DriverError::Transport { detail },
    }
}
