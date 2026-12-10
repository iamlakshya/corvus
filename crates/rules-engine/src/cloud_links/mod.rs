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

/// Validates and sanitizes an outbound share filename (preventing path traversal / control chars).
pub(crate) fn sanitize_filename(raw: &str) -> DriverResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid share filename '{raw}'"),
        });
    }
    Ok(trimmed.to_owned())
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
