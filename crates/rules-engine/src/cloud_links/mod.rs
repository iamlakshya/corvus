//! SSRF-safe Cloud Share Links (`Google Drive`, `OneDrive / SharePoint`, `Nextcloud / OwnCloud`).
//!
//! Every external share-link creation method requires an unforgeable compile-time
//! [`engine::VerifiedOutbound<ShareLinkRequest>`] witness minted by
//! [`engine::GuardrailGate::verify_share_link_outbound`].

pub mod gdrive;
pub mod nextcloud;
pub mod onedrive;

use async_trait::async_trait;
use bytes::Bytes;
use core_model::{CloudShareLink, CloudShareProvider};
use engine::{DriverCtx, DriverError, DriverResult, ShareLinkRequest, VerifiedOutbound};

use crate::transport::contains_encoded_traversal;

pub use gdrive::{GoogleDriveConfig, GoogleDriveLinkProvider};
pub use nextcloud::{NextcloudConfig, NextcloudLinkProvider};
pub use onedrive::{OneDriveConfig, OneDriveLinkProvider};

/// Default chunk size for resumable cloud uploads (8 MiB, multiple of 256 KiB).
pub const DEFAULT_UPLOAD_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// SSRF-hardened cloud attachment / drive share-link provider trait.
#[async_trait]
pub trait CloudLinkProvider: Send + Sync {
    /// Returns the canonical [`CloudShareProvider`] identifier.
    fn provider_kind(&self) -> CloudShareProvider;

    /// Uploads `payload` via the provider's native resumable/WebDAV endpoint and mints
    /// an externally accessible [`CloudShareLink`].
    ///
    /// Strictly consumes a compile-time [`VerifiedOutbound<ShareLinkRequest>`] witness.
    async fn upload_and_create_share_link(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<ShareLinkRequest>,
        content_type: &str,
        payload: Bytes,
    ) -> DriverResult<CloudShareLink>;

    /// Revokes a previously created share link.
    async fn revoke_share_link(&self, ctx: &DriverCtx, link_id: &str) -> DriverResult<()>;
}

/// Validates and sanitizes an outbound share filename (preventing path traversal,
/// percent-encoded traversal, slashes, and control characters).
pub(crate) fn sanitize_filename(raw: &str) -> DriverResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        || contains_encoded_traversal(trimmed)
    {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid share filename '{raw}'"),
        });
    }
    Ok(trimmed.to_owned())
}

/// Validates a relative cloud folder or prefix path into clean, traversal-free segments.
///
/// Rejects NUL/control bytes, backslashes, empty segments (`//`), `.`/`..` dot-segments,
/// and case-insensitive percent-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`).
pub(crate) fn sanitize_relative_folder_path(raw: &str) -> DriverResult<Vec<String>> {
    if raw.contains('\\')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
        || contains_encoded_traversal(raw)
    {
        return Err(DriverError::InvalidInput {
            detail: "cloud folder path contains forbidden traversal or control characters"
                .to_owned(),
        });
    }
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." || s == ".." || contains_encoded_traversal(s) {
            return Err(DriverError::InvalidInput {
                detail: format!("cloud folder path contains forbidden segment '{seg}'"),
            });
        }
        segments.push(s.to_owned());
    }
    Ok(segments)
}

/// Computes `(start, end_inclusive)` byte slices for chunked resumable upload.
pub(crate) fn compute_chunks(total_len: usize, chunk_size: usize) -> Vec<(usize, usize)> {
    if total_len == 0 {
        return Vec::new();
    }
    let step = chunk_size.max(1);
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    while offset < total_len {
        let end = (offset + step).min(total_len) - 1;
        chunks.push((offset, end));
        offset = end + 1;
    }
    chunks
}
