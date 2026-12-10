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
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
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
