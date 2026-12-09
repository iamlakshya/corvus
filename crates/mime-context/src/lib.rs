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
