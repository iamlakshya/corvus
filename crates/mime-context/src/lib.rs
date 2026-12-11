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

/// Lowercase hexadecimal encoder shared across crate modules.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    hex
}

/// Strips CR, LF, and NUL bytes from an untrusted RFC 5322 header value.
#[must_use]
pub fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

/// Ensures an RFC 5322 message carries an `Auto-Submitted` header (RFC 3834).
///
/// Scans the header block (stopping at the first `\r\n\r\n` or `\n\n` boundary
/// and ignoring folded continuation lines) for an existing `Auto-Submitted:`
/// header. If absent, prepends `Auto-Submitted: auto-generated\r\n`.
#[must_use]
pub fn ensure_auto_submitted_header(raw_mime: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let header_end = raw_mime
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw_mime.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw_mime.len());
    let header_block = &raw_mime[..header_end];

    let has_header = header_block.split(|&b| b == b'\n').any(|raw_line| {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return false;
        }
        line.get(..15)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"auto-submitted:"))
    });
    if has_header {
        return std::borrow::Cow::Borrowed(raw_mime);
    }

    const STAMP: &[u8] = b"Auto-Submitted: auto-generated\r\n";
    let mut out = Vec::with_capacity(STAMP.len() + raw_mime.len());
    out.extend_from_slice(STAMP);
    out.extend_from_slice(raw_mime);
    std::borrow::Cow::Owned(out)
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
