//! Shared SSRF-hardened HTTP transport, authentication header builders,
//! same-origin & path-segment guards, bounded response reading, secret redaction,
//! and `NetError`/`StatusCode` -> `DriverError` mapping.

use chrono::Utc;
use core_model::{AccountId, RuleId};
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::header::{AUTHORIZATION, HeaderMap, RETRY_AFTER};
use reqwest::{Method, RequestBuilder, StatusCode};
use runtime_net::NetError;
use runtime_net::http_util::{self, HttpUtilError};
use sha2::{Digest, Sha256};
use storage_core::ServerRuleMirror;
use url::Url;

/// Default maximum HTTP response body size read by rules/cloud-link drivers (16 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum Sieve script blob size downloaded over HTTP (1 MiB).
pub const MAX_SIEVE_BLOB_BYTES: usize = 1024 * 1024;
/// Maximum diagnostic error response body size read for non-success responses (64 KiB).
const MAX_HTTP_ERROR_BODY_BYTES: usize = 64 * 1024;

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
    /// Attaches a sensitive `Authorization` header to `builder`, rejecting control-char or
    /// RFC 7617 delimiter injection.
    pub fn apply(&self, builder: RequestBuilder) -> DriverResult<RequestBuilder> {
        let value = match self {
            Self::Bearer(token) => http_util::build_bearer_auth_header_value(token),
            Self::Basic { username, password } => {
                http_util::build_basic_auth_header_value(username, password)
            }
        }
        .map_err(|err| DriverError::InvalidInput {
            detail: err.to_string(),
        })?;
        Ok(builder.header(AUTHORIZATION, value))
    }
}

/// Derives a stable per-endpoint circuit-breaker key scoped by driver namespace and URL origin.
#[must_use]
pub(crate) fn endpoint_key_for_url(namespace: &str, url: &Url) -> String {
    format!("{namespace}:{}", url.origin().ascii_serialization())
}

/// Validates that `url` uses `http` or `https` and has a host with no embedded credentials.
pub fn validate_http_scheme(url: &Url) -> DriverResult<()> {
    http_util::validate_http_url(url).map_err(|err| DriverError::InvalidInput {
        detail: err.to_string(),
    })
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

/// Executes a prepared HTTP request gated by cancellation and `ctx.runtime`'s per-endpoint
/// circuit breaker, reading the response body bounded strictly to `max_bytes` and redacting
/// any secrets/tokens from transport error messages.
pub async fn send_bounded(
    ctx: &DriverCtx,
    endpoint_key: &str,
    req: RequestBuilder,
    max_bytes: usize,
    op: &str,
) -> DriverResult<(StatusCode, HeaderMap, Vec<u8>)> {
    ctx.check_cancelled()?;
    let breaker = ctx.runtime.circuit_breaker(endpoint_key);
    breaker.check_allowed().map_err(map_net_error)?;

    let resp = match req.send().await {
        Ok(resp) => resp,
        Err(err) => {
            if err.is_builder() {
                return Err(DriverError::InvalidInput {
                    detail: format!(
                        "{op} request build failed: {}",
                        sanitize_reqwest_detail(&err)
                    ),
                });
            }
            breaker.record_failure();
            return Err(sanitize_reqwest_error(op, &err));
        }
    };
    let status = resp.status();
    let headers = resp.headers().clone();

    let buf = if status.is_success() || status == StatusCode::PERMANENT_REDIRECT {
        let buf = http_util::read_bounded_bytes(resp, max_bytes)
            .await
            .map_err(|err| {
                breaker.record_failure();
                match err {
                    HttpUtilError::ResponseTooLarge { limit } => DriverError::Transport {
                        detail: format!("{op} response body exceeded {limit} byte limit"),
                    },
                    other => DriverError::Transport {
                        detail: format!("{op} failed: {}", redact_secrets(&other.to_string())),
                    },
                }
            })?;
        breaker.record_success();
        buf
    } else {
        if status == StatusCode::UNAUTHORIZED {
            let _ = breaker.record_auth_refusal();
        } else if status.is_server_error() {
            breaker.record_failure();
        }
        http_util::read_truncated_bytes(resp, MAX_HTTP_ERROR_BODY_BYTES).await
    };
    Ok((status, headers, buf))
}

/// Executes a prepared HTTP request gated by `ctx.runtime`'s per-endpoint circuit breaker
/// with a bounded response body and maps any non-2xx status into a canonical [`DriverError`].
pub(crate) async fn send_checked(
    ctx: &DriverCtx,
    endpoint_key: &str,
    req: RequestBuilder,
    max_bytes: usize,
    op: &str,
    resource: &'static str,
    resource_id: &str,
) -> DriverResult<(HeaderMap, Vec<u8>)> {
    let (status, headers, body) = send_bounded(ctx, endpoint_key, req, max_bytes, op).await?;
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

fn sanitize_reqwest_detail(err: &reqwest::Error) -> String {
    let raw = err.to_string();
    let stripped = if let Some(url) = err.url() {
        let safe = format!("{}{}", url.origin().ascii_serialization(), url.path());
        raw.replace(url.as_str(), &safe)
    } else {
        raw
    };
    redact_secrets(&stripped)
}

/// Maps a `reqwest::Error` to [`DriverError::Transport`] without leaking URL query strings
/// (which may carry API keys or pre-signed tokens) or credentials.
#[must_use]
pub fn sanitize_reqwest_error(op: &str, err: &reqwest::Error) -> DriverError {
    DriverError::Transport {
        detail: format!("{op} failed: {}", sanitize_reqwest_detail(err)),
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

/// Maps a [`runtime_net::NetError`] into a canonical [`engine::DriverError`],
/// redacting any secrets from error details.
#[must_use]
pub fn map_net_error(err: NetError) -> DriverError {
    match DriverError::from(err) {
        DriverError::AuthRequired { detail } => DriverError::AuthRequired {
            detail: redact_secrets(&detail),
        },
        DriverError::InvalidInput { detail } => DriverError::InvalidInput {
            detail: redact_secrets(&detail),
        },
        DriverError::RateLimited {
            detail,
            retry_after_secs,
        } => DriverError::RateLimited {
            detail: redact_secrets(&detail),
            retry_after_secs,
        },
        DriverError::Transient { detail } => DriverError::Transient {
            detail: redact_secrets(&detail),
        },
        DriverError::Transport { detail } => DriverError::Transport {
            detail: redact_secrets(&detail),
        },
        other => other,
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
pub use runtime_net::http_util::encode_path_segment;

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
    let digest: [u8; 32] = Sha256::digest(format!("{namespace}:{remote_id}").as_bytes()).into();
    RuleId::from_uuid(core_model::uuid_v5_from_sha256(&digest))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_auth_apply_marks_authorization_header_sensitive() {
        let client = reqwest::Client::new();
        let bearer_req = HttpAuth::Bearer("tok_secret_123".to_owned())
            .apply(client.get("https://example.com"))
            .expect("valid bearer")
            .build()
            .expect("build bearer request");
        let bearer_hdr = bearer_req
            .headers()
            .get(AUTHORIZATION)
            .expect("Authorization header present");
        assert!(bearer_hdr.is_sensitive());
        assert_eq!(bearer_hdr.to_str().unwrap(), "Bearer tok_secret_123");

        let basic_req = HttpAuth::Basic {
            username: "alice".to_owned(),
            password: "s3cr3t".to_owned(),
        }
        .apply(client.get("https://example.com"))
        .expect("valid basic")
        .build()
        .expect("build basic request");
        let basic_hdr = basic_req
            .headers()
            .get(AUTHORIZATION)
            .expect("Authorization header present");
        assert!(basic_hdr.is_sensitive());
        assert_eq!(basic_hdr.to_str().unwrap(), "Basic YWxpY2U6czNjcjN0");
    }
}
