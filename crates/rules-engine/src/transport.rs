//! Shared SSRF-hardened HTTP transport, authentication header builders,
//! same-origin & path-segment guards, bounded response reading, secret redaction,
//! and `NetError`/`StatusCode` -> `DriverError` mapping.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use core_model::{AccountId, RuleId};
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue, RETRY_AFTER};
use reqwest::{Method, RequestBuilder, StatusCode};
use runtime_net::NetError;
use runtime_net::http_util::{self, HttpUtilError};
use sha2::{Digest, Sha256};
use storage_core::ServerRuleMirror;
use url::Url;
use uuid::Uuid;

/// Default maximum HTTP response body size read by rules/cloud-link drivers (16 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum Sieve script blob size downloaded over HTTP (1 MiB).
pub const MAX_SIEVE_BLOB_BYTES: usize = 1024 * 1024;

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
        validate_http_scheme(url)?;
        match self {
            Self::RuntimeSsrf => ctx.runtime.policy().verify_url(url).map_err(map_net_error),
            Self::Custom(_) => Ok(()),
        }
    }

    /// Prepares an HTTP request, verifying `url` before dispatch.
    pub fn prepare_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<RequestBuilder> {
        validate_http_scheme(url)?;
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
    /// Attaches the `Authorization` header to `builder`, rejecting control-char or
    /// RFC 7617 delimiter injection.
    pub fn apply(&self, builder: RequestBuilder) -> DriverResult<RequestBuilder> {
        let raw = match self {
            Self::Bearer(token) => {
                if token.is_empty() || token.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                    return Err(DriverError::InvalidInput {
                        detail: "Bearer token is empty or contains forbidden whitespace/control characters"
                            .to_owned(),
                    });
                }
                format!("Bearer {token}")
            }
            Self::Basic { username, password } => {
                if username.contains(':')
                    || username.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
                    || password.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
                {
                    return Err(DriverError::InvalidInput {
                        detail:
                            "HTTP Basic credentials contain forbidden ':' or control characters"
                                .to_owned(),
                    });
                }
                let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
                format!("Basic {encoded}")
            }
        };
        let value = HeaderValue::from_str(&raw).map_err(|_| DriverError::InvalidInput {
            detail: "invalid Authorization header value".to_owned(),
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

/// Validates that a dynamically supplied upstream URL (e.g. JMAP blob URL, Graph
/// `@odata.nextLink`, Google Drive `Location`, OneDrive `uploadUrl`):
/// 1. Uses `http`/`https` with a host and ZERO embedded userinfo credentials
/// 2. Never downgrades `https://` to `http://`
/// 3. Shares the exact same origin (`scheme`, `host`, effective `port`) as `base_url`
pub fn validate_same_origin_url(base_url: &Url, candidate: &Url) -> DriverResult<()> {
    http_util::validate_same_origin(base_url, candidate).map_err(|err| DriverError::InvalidInput {
        detail: err.to_string(),
    })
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

/// Executes a prepared HTTP request and reads the response body bounded strictly to `max_bytes`,
/// redacting any secrets/tokens from transport error messages.
pub async fn send_bounded(
    req: RequestBuilder,
    max_bytes: usize,
    op: &str,
) -> DriverResult<(StatusCode, HeaderMap, Vec<u8>)> {
    let resp = req
        .send()
        .await
        .map_err(|err| sanitize_reqwest_error(op, &err))?;
    let status = resp.status();
    let headers = resp.headers().clone();

    let buf = http_util::read_bounded_bytes(resp, max_bytes)
        .await
        .map_err(|err| match err {
            HttpUtilError::ResponseTooLarge { limit } => DriverError::Transport {
                detail: format!("{op} response body exceeded {limit} byte limit"),
            },
            other => DriverError::Transport {
                detail: format!("{op} failed: {}", redact_secrets(&other.to_string())),
            },
        })?;
    Ok((status, headers, buf))
}

/// Executes a prepared HTTP request with a bounded response body and maps any non-2xx
/// status into a canonical [`DriverError`].
pub(crate) async fn send_checked(
    req: RequestBuilder,
    max_bytes: usize,
    op: &str,
    resource: &'static str,
    resource_id: &str,
) -> DriverResult<(HeaderMap, Vec<u8>)> {
    let (status, headers, body) = send_bounded(req, max_bytes, op).await?;
    if !status.is_success() {
        return Err(map_http_status_with_headers(
            status,
            &headers,
            &body,
            resource,
            resource_id,
        ));
    }
    Ok((headers, body))
}

/// Maps a `reqwest::Error` to [`DriverError::Transport`] without leaking URL query strings
/// (which may carry API keys or pre-signed tokens) or credentials.
#[must_use]
pub fn sanitize_reqwest_error(op: &str, err: &reqwest::Error) -> DriverError {
    let raw = err.to_string();
    let stripped = if let Some(url) = err.url() {
        let safe = format!("{}{}", url.origin().ascii_serialization(), url.path());
        raw.replace(url.as_str(), &safe)
    } else {
        raw
    };
    DriverError::Transport {
        detail: format!("{op} failed: {}", redact_secrets(&stripped)),
    }
}

/// Redacts Bearer/Basic credentials and common secret query/JSON parameter values from
/// error snippets before surfacing them in logs or [`DriverError`] details.
#[must_use]
pub fn redact_secrets(raw: &str) -> String {
    let mut out = raw.to_owned();
    for scheme in ["bearer ", "basic "] {
        redact_after_prefix(&mut out, scheme, false);
    }
    for param in [
        "access_token=",
        "api_key=",
        "client_secret=",
        "password=",
        "secret=",
        "token=",
        "key=",
    ] {
        redact_after_prefix(&mut out, param, param == "key=");
    }
    out
}

fn redact_after_prefix(out: &mut String, prefix: &str, require_boundary: bool) {
    let mut cursor = 0usize;
    while let Some(rel) = out[cursor..].to_ascii_lowercase().find(prefix) {
        let abs = cursor + rel;
        if require_boundary && abs > 0 && out.as_bytes()[abs - 1].is_ascii_alphanumeric() {
            cursor = abs + prefix.len();
            continue;
        }
        let start = abs + prefix.len();
        let end = out[start..]
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | '}' | ']' | ';')
            })
            .map_or(out.len(), |off| start + off);
        if end > start {
            out.replace_range(start..end, "<redacted>");
            cursor = start + "<redacted>".len();
        } else {
            cursor = start;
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
            DriverError::AuthRequired {
                detail: redact_secrets(&detail),
            }
        }
        NetError::InvalidUrl(detail) => DriverError::InvalidInput {
            detail: redact_secrets(&detail),
        },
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
            detail: redact_secrets(&other.to_string()),
        },
    }
}

/// Maps a non-2xx HTTP response status into a canonical [`DriverError`],
/// redacting secrets/tokens from response snippets and honoring `Retry-After`.
#[must_use]
pub fn map_http_status_with_headers(
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
    resource: &'static str,
    resource_id: &str,
) -> DriverError {
    let raw_snippet = String::from_utf8_lossy(&body[..body.len().min(512)]).into_owned();
    let snippet = redact_secrets(&raw_snippet);
    let retry_after_secs = headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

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
            retry_after_secs,
        },
        s if s.is_client_error() => DriverError::InvalidInput {
            detail: format!("upstream returned HTTP {s}: {snippet}"),
        },
        s => DriverError::Transient {
            detail: format!("upstream returned HTTP {s}: {snippet}"),
        },
    }
}

/// Percent-encodes a single URL path segment per RFC 3986, explicitly encoding
/// dot-segments (`"."` -> `"%2E"`, `".."` -> `"%2E%2E"`).
#[must_use]
pub fn encode_path_segment(segment: &str) -> String {
    let encoded = http_util::encode_path_segment(segment);
    if segment == "." || segment == ".." {
        encoded
    } else {
        encoded.replace("%2E", ".")
    }
}

/// Returns `true` if `raw` contains percent-encoded path traversal or control bytes
/// (`%2e`, `%2f`, `%5c`, `%00`) in any ASCII case.
#[must_use]
pub fn contains_encoded_traversal(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00")
}

/// Validates that a single URL path segment is non-empty, contains no slashes, control
/// bytes, RFC 3986 dot-segments (`"."`/`".."`), or percent-encoded traversal sequences,
/// and returns its RFC 3986 percent-encoded form.
pub fn encode_safe_path_segment(resource: &str, segment: &str) -> DriverResult<String> {
    let trimmed = segment.trim();
    http_util::validate_path_segment("path_segment", trimmed).map_err(|err| {
        DriverError::InvalidInput {
            detail: format!("{resource} identifier rejected: {err}"),
        }
    })?;
    Ok(encode_path_segment(trimmed))
}

/// Joins a relative path onto `base` without stripping `base`'s path prefix.
pub fn join_base_url(base: &Url, relative_path: &str) -> DriverResult<Url> {
    validate_http_scheme(base)?;
    let mut joined = base.clone();
    joined.set_query(None);
    joined.set_fragment(None);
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
    core_model::hex_encode(&Sha256::digest(bytes))
}

/// Computes a deterministic UUIDv5-shaped [`RuleId`] for a remote server rule.
#[must_use]
pub fn deterministic_rule_id(namespace: &str, remote_id: &str) -> RuleId {
    let digest = Sha256::digest(format!("{namespace}:{remote_id}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    RuleId::from_uuid(Uuid::from_bytes(bytes))
}

/// Extracts [`ServerRuleMirror`] entries from `# corvus-rule-id: <uuid>` annotations
/// embedded in a Corvus-managed Sieve script.
#[must_use]
pub fn extract_sieve_rule_mirrors(
    account_id: AccountId,
    remote_prefix: &str,
    script_body: &str,
) -> Vec<ServerRuleMirror> {
    let hash = sha256_hex(script_body.as_bytes());
    let now = Utc::now();
    let mut mirrors = Vec::new();
    for line in script_body.lines() {
        if let Some(rest) = line.strip_prefix("# corvus-rule-id: ")
            && let Some(id_token) = rest.split_whitespace().next()
            && let Ok(rule_id) = id_token.parse::<RuleId>()
        {
            mirrors.push(ServerRuleMirror {
                account_id,
                rule_id,
                remote_rule_id: format!("{remote_prefix}:{rule_id}"),
                synced_hash: hash.clone(),
                synced_at: now,
            });
        }
    }
    mirrors
}
