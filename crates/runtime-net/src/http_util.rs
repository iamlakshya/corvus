//! Canonical HTTP, URL origin, path-segment, header, and bounded-response
//! validation helpers shared across Corvus protocol drivers.

use std::fmt::Write as _;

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
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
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

pub(crate) const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes a single URL path segment using strict RFC 3986 percent-encoding,
/// also escaping `.` so WHATWG URL parsers never normalize dot segments.
#[must_use]
pub fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~') {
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
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(HttpUtilError::InvalidHeaderValue {
            label,
            detail: "control characters are forbidden".to_owned(),
        });
    }
    Ok(())
}

/// Strips ASCII control characters (`< 0x20` or `0x7f`) from untrusted strings.
#[must_use]
pub fn strip_control_chars(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && c != '\0')
        .collect()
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
    fn encode_path_segment_escapes_dots_and_slashes() {
        assert_eq!(encode_path_segment("abc-123_~"), "abc-123_~");
        assert_eq!(encode_path_segment("../a b"), "%2E%2E%2Fa%20b");
    }

    #[test]
    fn header_validation_rejects_crlf_and_nul() {
        assert!(validate_header_value("etag", "\"v1\"").is_ok());
        assert!(validate_header_value("etag", "v1\r\nX-Evil: 1").is_err());
        assert!(validate_header_value("etag", "v1\0").is_err());
        assert!(validate_header_value("etag", "   ").is_err());
    }
}
