#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! `mime-context` — Inbound MIME parser, selective section planner, RFC 3676 `format=flowed`,
//! 4-stage HTML DOM sanitizer & context slicer, trust/DSN/ARF/MDN/RFC 8058/loop signals,
//! zero-regex OTP extractor, pure-Rust OpenPGP/MIME (`rPGP`) & S/MIME inspector,
//! RFC 5322 composer, preflight safeguards, and EXIF-stripping photo shrinker.

pub mod crypto;
pub mod dom_scrub;
pub mod dom_slicer;
pub mod flowed;
pub mod inbound;
pub mod mime_plan;
pub mod otp;
pub mod outbound;
pub mod photo_shrink;
pub use photo_shrink::shrink_contact_photo;
pub mod preflight;
pub mod reports;
pub mod signals;

use thiserror::Error;

/// Unified error type returned by `mime-context` operations.
#[derive(Debug, Error)]
pub enum MimeContextError {
    #[error("input size {actual} bytes exceeds maximum limit of {limit} bytes")]
    SizeLimitExceeded { limit: usize, actual: usize },

    #[error("invalid MIME input: {0}")]
    InvalidMime(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("outbound MIME composition failed: {0}")]
    Compose(String),

    #[error("image processing failed: {0}")]
    Image(String),
}

pub(crate) use core_model::hex_encode;

/// Strips CR, LF, and NUL bytes from an untrusted RFC 5322 header value.
#[must_use]
pub fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

/// Returns `true` if the RFC 5322 header block already contains an
/// `Auto-Submitted:` header (ignoring folded continuation lines and message body).
#[must_use]
pub fn has_auto_submitted_header(raw_mime: &[u8]) -> bool {
    let (header_end, _) = find_header_body_split(raw_mime);
    let header_block = &raw_mime[..header_end];

    header_block.split(|&b| b == b'\n').any(|raw_line| {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return false;
        }
        line.get(..15)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"auto-submitted:"))
    })
}

/// Ensures an RFC 5322 message carries an `Auto-Submitted` header (RFC 3834).
///
/// Scans the header block (stopping at the earliest `\r\n\r\n` or `\n\n` boundary
/// and ignoring folded continuation lines) for an existing `Auto-Submitted:`
/// header. If absent, prepends `Auto-Submitted: auto-generated\r\n`.
#[must_use]
pub fn ensure_auto_submitted_header(raw_mime: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if has_auto_submitted_header(raw_mime) {
        return std::borrow::Cow::Borrowed(raw_mime);
    }

    const STAMP: &[u8] = b"Auto-Submitted: auto-generated\r\n";
    let mut out = Vec::with_capacity(STAMP.len() + raw_mime.len());
    out.extend_from_slice(STAMP);
    out.extend_from_slice(raw_mime);
    std::borrow::Cow::Owned(out)
}

/// Returns `(header_end, separator_len)` for the earliest RFC 5322 header/body boundary.
pub(crate) fn find_header_body_split(bytes: &[u8]) -> (usize, usize) {
    core_model::find_rfc5322_header_body_split(bytes)
}

/// Zero-allocation O(n) ASCII case-insensitive substring search.
///
/// `needle` must be pure ASCII so any matched byte offset is a valid UTF-8 char boundary.
pub(crate) fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    debug_assert!(needle.is_ascii());
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() {
        return Some(0);
    }
    haystack
        .as_bytes()
        .windows(needle_bytes.len())
        .position(|w| w.eq_ignore_ascii_case(needle_bytes))
}

/// UTF-8-safe ASCII case-insensitive prefix stripper (never panics on multi-byte boundaries).
pub(crate) fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    debug_assert!(prefix.is_ascii());
    let prefix_bytes = prefix.as_bytes();
    if s.as_bytes()
        .get(..prefix_bytes.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix_bytes))
    {
        Some(&s[prefix_bytes.len()..])
    } else {
        None
    }
}

#[cfg(test)]
mod header_split_tests {
    use super::{ensure_auto_submitted_header, find_header_body_split, has_auto_submitted_header};
    use crate::outbound::strip_bcc_headers;

    #[test]
    fn lf_headers_stop_before_later_crlf_delimiter_in_body() {
        let msg = b"From: a@example.com\nBcc: secret@example.com\n\nAuto-Submitted: no\r\nBcc: keep-in-body\r\n\r\ntrailing";
        let (split, sep_len) = find_header_body_split(msg);
        assert_eq!(sep_len, 2);
        assert_eq!(
            &msg[..split],
            b"From: a@example.com\nBcc: secret@example.com"
        );

        assert!(!has_auto_submitted_header(msg));
        let stamped = ensure_auto_submitted_header(msg);
        assert!(stamped.starts_with(b"Auto-Submitted: auto-generated\r\n"));

        let stripped = strip_bcc_headers(msg);
        let text = String::from_utf8_lossy(&stripped);
        assert!(!text.contains("secret@example.com"));
        assert!(text.contains("Bcc: keep-in-body"));
    }

    #[test]
    fn mixed_line_endings_and_leading_blank_line_cannot_bypass_header_guards() {
        let mixed = b"From: a@example.com\r\nTo: c@example.com\nBcc: secret@example.com\n\r\nAuto-Submitted: no\r\nBody";
        assert!(!has_auto_submitted_header(mixed));
        let stripped = strip_bcc_headers(mixed);
        let text = String::from_utf8_lossy(&stripped);
        assert!(!text.contains("secret@example.com"));
        assert!(text.contains("Auto-Submitted: no"));

        let leading = b"\r\nAuto-Submitted: no\r\nBody";
        assert!(!has_auto_submitted_header(leading));
        assert!(
            ensure_auto_submitted_header(leading)
                .starts_with(b"Auto-Submitted: auto-generated\r\n")
        );
        assert_eq!(strip_bcc_headers(leading), leading);
    }
}
