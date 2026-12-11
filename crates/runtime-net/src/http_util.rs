//! Canonical HTTP, URL origin, path-segment, header, and bounded-response
//! validation helpers shared across Corvus protocol drivers.

use std::fmt::Write as _;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use thiserror::Error;
use url::{Origin, Url};

const MAX_PERCENT_DECODE_ROUNDS: usize = 8;

/// Validation or I/O error raised by canonical HTTP/URL helpers.
#[derive(Debug, Error)]
pub enum HttpUtilError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("cross-origin URL rejected: {0}")]
    CrossOrigin(String),
    #[error("invalid path segment for {label}: {detail}")]
    InvalidPathSegment { label: &'static str, detail: String },
    #[error("invalid header value for {label}: {detail}")]
    InvalidHeaderValue { label: &'static str, detail: String },
    #[error("HTTP response exceeded maximum allowed size of {limit} bytes")]
    ResponseTooLarge { limit: usize },
    #[error("HTTP response body read error: {0}")]
    Transport(String),
}

/// Validates that `url` uses `http` or `https`, has a host, and carries no
/// embedded credentials (userinfo).
pub fn validate_http_url(url: &Url) -> Result<(), HttpUtilError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(HttpUtilError::InvalidUrl(format!(
            "unsupported scheme '{}' (only http/https allowed)",
            url.scheme()
        )));
    }
    if url.host_str().is_none() {
        return Err(HttpUtilError::InvalidUrl(
            "URL must include a host".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(HttpUtilError::InvalidUrl(
            "embedded credentials in URL are forbidden".to_owned(),
        ));
    }
    Ok(())
}

/// Parses and validates an HTTP(S) base URL using [`validate_http_url`].
pub fn parse_http_base_url(raw: &str) -> Result<Url, HttpUtilError> {
    let url = Url::parse(raw)
        .map_err(|e| HttpUtilError::InvalidUrl(format!("invalid URL '{raw}': {e}")))?;
    validate_http_url(&url)?;
    Ok(url)
}

/// Validates that `candidate` shares the exact non-opaque HTTP(S) origin of
/// `base`, carries no embedded userinfo, and does not downgrade HTTPS to HTTP.
pub fn validate_same_origin(base: &Url, candidate: &Url) -> Result<(), HttpUtilError> {
    if !matches!(base.scheme(), "http" | "https") {
        return Err(HttpUtilError::InvalidUrl(format!(
            "unsupported base scheme '{}'",
            base.scheme()
        )));
    }
    if !matches!(candidate.scheme(), "http" | "https") {
        return Err(HttpUtilError::CrossOrigin(format!(
            "unsupported scheme '{}'",
            candidate.scheme()
        )));
    }
    if !candidate.username().is_empty() || candidate.password().is_some() {
        return Err(HttpUtilError::CrossOrigin(
            "embedded credentials in URL are forbidden".to_owned(),
        ));
    }
    if base.scheme() == "https" && candidate.scheme() != "https" {
        return Err(HttpUtilError::CrossOrigin(
            "HTTPS to HTTP downgrade is forbidden".to_owned(),
        ));
    }
    let base_origin = base.origin();
    let cand_origin = candidate.origin();
    if matches!(base_origin, Origin::Opaque(_)) || matches!(cand_origin, Origin::Opaque(_)) {
        return Err(HttpUtilError::CrossOrigin(
            "opaque URL origin is forbidden".to_owned(),
        ));
    }
    if base_origin != cand_origin {
        return Err(HttpUtilError::CrossOrigin(format!(
            "origin {:?} does not match expected {:?}",
            cand_origin, base_origin
        )));
    }
    Ok(())
}

/// Validates a single URL path segment against empty strings, dot-segments
/// (`.`, `..`), path separators, control characters, Windows drive prefixes,
/// and multi-round percent-encoded traversal payloads (`%252e%252e`, `%2f`, etc.).
pub fn validate_path_segment(label: &'static str, segment: &str) -> Result<(), HttpUtilError> {
    if segment.trim().is_empty() {
        return Err(HttpUtilError::InvalidPathSegment {
            label,
            detail: "must not be empty".to_owned(),
        });
    }

    let mut current = segment.to_owned();
    for round in 0..=MAX_PERCENT_DECODE_ROUNDS {
        check_raw_segment(label, &current)?;
        match percent_decode_once(&current) {
            Some(decoded) if decoded != current => {
                if round == MAX_PERCENT_DECODE_ROUNDS {
                    return Err(HttpUtilError::InvalidPathSegment {
                        label,
                        detail: "excessive nested percent-encoding".to_owned(),
                    });
                }
                current = decoded;
            }
            _ => break,
        }
    }
    Ok(())
}

fn check_raw_segment(label: &'static str, value: &str) -> Result<(), HttpUtilError> {
    if value == "." || value == ".." {
        return Err(HttpUtilError::InvalidPathSegment {
            label,
            detail: "dot-segment traversal is forbidden".to_owned(),
        });
    }
    if value.contains(['/', '\\']) {
        return Err(HttpUtilError::InvalidPathSegment {
            label,
            detail: "path separators are forbidden".to_owned(),
        });
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(HttpUtilError::InvalidPathSegment {
            label,
            detail: "ASCII control characters are forbidden".to_owned(),
        });
    }
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(HttpUtilError::InvalidPathSegment {
            label,
            detail: "Windows drive prefix is forbidden".to_owned(),
        });
    }
    Ok(())
}

fn percent_decode_once(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                core_model::hex_nibble(bytes[i + 1]),
                core_model::hex_nibble(bytes[i + 2]),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
            changed = true;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    if !changed {
        return None;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Encodes a single URL path segment using RFC 3986 §2.3 unreserved characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`), while encoding exact `"."` and
/// `".."` dot-segments so URL parsers never normalize them.
#[must_use]
pub fn encode_path_segment(segment: &str) -> String {
    if segment == "." {
        return "%2E".to_owned();
    }
    if segment == ".." {
        return "%2E%2E".to_owned();
    }
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Validates an HTTP header value against empty strings and CR/LF/NUL/control
/// characters (allowing horizontal tab `0x09`).
pub fn validate_header_value(label: &'static str, value: &str) -> Result<(), HttpUtilError> {
    if value.trim().is_empty() {
        return Err(HttpUtilError::InvalidHeaderValue {
            label,
            detail: "must not be empty".to_owned(),
        });
    }
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(HttpUtilError::InvalidHeaderValue {
            label,
            detail: "control characters are forbidden".to_owned(),
        });
    }
    Ok(())
}

/// Validates an HTTP header value and constructs a [`reqwest::header::HeaderValue`]
/// (rejecting empty strings, control characters, and non-ASCII bytes).
pub fn build_header_value(
    label: &'static str,
    value: &str,
) -> Result<reqwest::header::HeaderValue, HttpUtilError> {
    validate_header_value(label, value)?;
    reqwest::header::HeaderValue::from_str(value).map_err(|e| HttpUtilError::InvalidHeaderValue {
        label,
        detail: e.to_string(),
    })
}

/// Validates an opaque HTTP authentication token/API key (non-empty visible ASCII `0x21..=0x7e`).
pub fn validate_auth_token(label: &'static str, token: &str) -> Result<(), HttpUtilError> {
    if token.is_empty() {
        return Err(HttpUtilError::InvalidHeaderValue {
            label,
            detail: "must not be empty".to_owned(),
        });
    }
    if token.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(HttpUtilError::InvalidHeaderValue {
            label,
            detail: "only visible ASCII characters are allowed".to_owned(),
        });
    }
    Ok(())
}

/// Validates and encodes an RFC 7617 HTTP Basic `Authorization` header value.
///
/// Rejects empty usernames, `:` inside `username` (RFC 7617 §2 delimiter smuggling),
/// and CR/LF/NUL/control bytes in `username` or `password`.
pub fn build_basic_auth_header(username: &str, password: &str) -> Result<String, HttpUtilError> {
    if username.is_empty() {
        return Err(HttpUtilError::InvalidHeaderValue {
            label: "basic auth username",
            detail: "must not be empty".to_owned(),
        });
    }
    if username.contains(':') {
        return Err(HttpUtilError::InvalidHeaderValue {
            label: "basic auth username",
            detail: "must not contain ':' (RFC 7617)".to_owned(),
        });
    }
    if username.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(HttpUtilError::InvalidHeaderValue {
            label: "basic auth username",
            detail: "control characters are forbidden".to_owned(),
        });
    }
    if password.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(HttpUtilError::InvalidHeaderValue {
            label: "basic auth password",
            detail: "control characters are forbidden".to_owned(),
        });
    }
    Ok(format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    ))
}

/// Validates and formats an HTTP Bearer `Authorization` header value.
///
/// Rejects empty tokens, ASCII whitespace, control bytes, and non-ASCII bytes.
pub fn build_bearer_auth_header(token: &str) -> Result<String, HttpUtilError> {
    validate_auth_token("bearer token", token)?;
    Ok(format!("Bearer {token}"))
}

/// Validates and constructs a sensitive RFC 7617 HTTP Basic `Authorization`
/// [`reqwest::header::HeaderValue`] (marked `set_sensitive(true)` so debug
/// dumps of `HeaderMap` mask the credentials).
pub fn build_basic_auth_header_value(
    username: &str,
    password: &str,
) -> Result<reqwest::header::HeaderValue, HttpUtilError> {
    let raw = build_basic_auth_header(username, password)?;
    let mut val = reqwest::header::HeaderValue::from_str(&raw).map_err(|e| {
        HttpUtilError::InvalidHeaderValue {
            label: "basic auth header",
            detail: e.to_string(),
        }
    })?;
    val.set_sensitive(true);
    Ok(val)
}

/// Validates and constructs a sensitive HTTP Bearer `Authorization`
/// [`reqwest::header::HeaderValue`] (marked `set_sensitive(true)` so debug
/// dumps of `HeaderMap` mask the token).
pub fn build_bearer_auth_header_value(
    token: &str,
) -> Result<reqwest::header::HeaderValue, HttpUtilError> {
    let raw = build_bearer_auth_header(token)?;
    let mut val = reqwest::header::HeaderValue::from_str(&raw).map_err(|e| {
        HttpUtilError::InvalidHeaderValue {
            label: "bearer auth header",
            detail: e.to_string(),
        }
    })?;
    val.set_sensitive(true);
    Ok(val)
}

/// Strips ASCII control characters (`< 0x20` or `0x7f`) from untrusted strings.
#[must_use]
pub fn strip_control_chars(raw: &str) -> String {
    raw.chars().filter(|&c| !c.is_control()).collect()
}

/// Streams an HTTP response body into memory while enforcing a hard byte cap
/// both on `Content-Length` upfront and incrementally per chunk.
pub async fn read_bounded_bytes(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, HttpUtilError> {
    if let Some(len) = response.content_length()
        && usize::try_from(len).map_or(true, |n| n > max_bytes)
    {
        return Err(HttpUtilError::ResponseTooLarge { limit: max_bytes });
    }

    let initial_cap = response
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_bytes).min(64 * 1024));
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| HttpUtilError::Transport(e.without_url().to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(HttpUtilError::ResponseTooLarge { limit: max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Streams up to `max_bytes` from an HTTP response body, truncating cleanly on
/// overflow or transport interruption without returning an error.
///
/// Intended for non-2xx diagnostic/error bodies so oversized upstream error pages
/// never cause OOM or mask the actual HTTP status code.
pub async fn read_truncated_bytes(mut response: reqwest::Response, max_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    while buf.len() < max_bytes {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - buf.len();
                let take = remaining.min(chunk.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_origin_blocks_downgrade_userinfo_and_foreign_hosts() {
        let base = Url::parse("https://api.example.com/v1").unwrap();
        let ok = Url::parse("https://api.example.com/v2/items").unwrap();
        assert!(validate_same_origin(&base, &ok).is_ok());

        let downgrade = Url::parse("http://api.example.com/v2").unwrap();
        assert!(validate_same_origin(&base, &downgrade).is_err());

        let userinfo = Url::parse("https://evil@api.example.com/v2").unwrap();
        assert!(validate_same_origin(&base, &userinfo).is_err());

        let foreign = Url::parse("https://evil.example.com/v2").unwrap();
        assert!(validate_same_origin(&base, &foreign).is_err());
    }

    #[test]
    fn path_segment_blocks_multi_encoded_traversal_and_drive_prefixes() {
        assert!(validate_path_segment("id", "msg_123").is_ok());
        assert!(validate_path_segment("id", "").is_err());
        assert!(validate_path_segment("id", ".").is_err());
        assert!(validate_path_segment("id", "..").is_err());
        assert!(validate_path_segment("id", "%2e%2e").is_err());
        assert!(validate_path_segment("id", "%252e%252e").is_err());
        assert!(validate_path_segment("id", "a/b").is_err());
        assert!(validate_path_segment("id", "a%2fb").is_err());
        assert!(validate_path_segment("id", "C:windows").is_err());
        assert!(validate_path_segment("id", "foo\r\nbar").is_err());
    }

    #[test]
    fn encode_path_segment_preserves_unreserved_dots_and_escapes_dot_segments() {
        assert_eq!(encode_path_segment("abc-123._~"), "abc-123._~");
        assert_eq!(encode_path_segment("."), "%2E");
        assert_eq!(encode_path_segment(".."), "%2E%2E");
        assert_eq!(encode_path_segment("../a b"), "..%2Fa%20b");
        assert_eq!(
            encode_path_segment("ops-shared@contoso.com"),
            "ops-shared%40contoso.com"
        );
    }

    #[test]
    fn validate_http_url_checks_scheme_host_and_userinfo() {
        assert!(parse_http_base_url("https://api.example.com/v1").is_ok());
        assert!(parse_http_base_url("ftp://api.example.com/v1").is_err());
        assert!(parse_http_base_url("https://user:pass@api.example.com/v1").is_err());
    }

    #[test]
    fn header_validation_rejects_crlf_and_nul() {
        assert!(validate_header_value("etag", "\"v1\"").is_ok());
        assert!(validate_header_value("etag", "v1\r\nX-Evil: 1").is_err());
        assert!(validate_header_value("etag", "v1\0").is_err());
        assert!(validate_header_value("etag", "   ").is_err());
    }

    #[test]
    fn auth_header_builders_enforce_rfc7617_and_bearer_rules() {
        assert_eq!(
            build_basic_auth_header("alice", "s3cr3t").ok().as_deref(),
            Some("Basic YWxpY2U6czNjcjN0")
        );
        assert!(build_basic_auth_header("", "pass").is_err());
        assert!(build_basic_auth_header("alice:bob", "pass").is_err());
        assert!(build_basic_auth_header("alice\r\n", "pass").is_err());
        assert!(build_basic_auth_header("alice", "pass\0").is_err());

        assert_eq!(
            build_bearer_auth_header("tok_123").ok().as_deref(),
            Some("Bearer tok_123")
        );
        assert!(build_bearer_auth_header("").is_err());
        assert!(build_bearer_auth_header("tok 123").is_err());
        assert!(build_bearer_auth_header("tok\r\nX: 1").is_err());
        assert!(build_bearer_auth_header("tok-é").is_err());
        assert!(build_header_value("etag", "\"v1-é\"").is_err());

        let basic_val = build_basic_auth_header_value("alice", "s3cr3t").unwrap();
        assert!(basic_val.is_sensitive());
        let bearer_val = build_bearer_auth_header_value("tok_123").unwrap();
        assert!(bearer_val.is_sensitive());
    }
}
