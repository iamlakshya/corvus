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
use reqwest::Method;
use reqwest::header::{CONTENT_RANGE, CONTENT_TYPE};
use runtime_net::http_util::validate_path_segment;
use serde::de::DeserializeOwned;
use url::Url;

use crate::transport::{
    HttpAuth, MAX_HTTP_RESPONSE_BYTES, RulesHttpTransport, encode_path_segment,
    map_http_status_with_headers, send_bounded,
};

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
    validate_path_segment("share_filename", trimmed).map_err(|_| DriverError::InvalidInput {
        detail: format!("invalid share filename '{raw}'"),
    })?;
    Ok(trimmed.to_owned())
}

/// Validates a relative cloud folder or prefix path into clean, traversal-free segments.
pub(crate) fn sanitize_relative_folder_path(raw: &str) -> DriverResult<Vec<String>> {
    if raw.contains('\\') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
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
        validate_path_segment("cloud_folder", s).map_err(|_| DriverError::InvalidInput {
            detail: format!("cloud folder path contains forbidden segment '{seg}'"),
        })?;
        segments.push(s.to_owned());
    }
    Ok(segments)
}

pub(crate) fn encode_relative_segments(segments: &[String]) -> String {
    segments
        .iter()
        .map(|seg| encode_path_segment(seg))
        .collect::<Vec<_>>()
        .join("/")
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

pub(crate) fn validate_content_type_header(
    content_type: &str,
) -> DriverResult<reqwest::header::HeaderValue> {
    runtime_net::http_util::build_header_value("Content-Type", content_type).map_err(|err| {
        DriverError::InvalidInput {
            detail: err.to_string(),
        }
    })
}

pub(crate) struct ResumableUploadSpec<'a> {
    pub transport: &'a RulesHttpTransport,
    pub endpoint_key: &'a str,
    pub auth: Option<&'a HttpAuth>,
    pub upload_url: &'a Url,
    pub content_type: &'a reqwest::header::HeaderValue,
    pub chunk_size_bytes: usize,
    pub intermediate_status: u16,
    pub resource: &'static str,
    pub filename: &'a str,
    pub provider_label: &'static str,
}

/// Executes a single-PUT (empty payload) or chunked `Content-Range` resumable PUT upload
/// and deserializes the provider's final metadata JSON response.
pub(crate) async fn upload_resumable_chunks<T: DeserializeOwned>(
    ctx: &DriverCtx,
    spec: &ResumableUploadSpec<'_>,
    payload: Bytes,
) -> DriverResult<T> {
    let total_len = payload.len();
    let chunks = compute_chunks(total_len, spec.chunk_size_bytes);

    if chunks.is_empty() {
        let req = spec
            .transport
            .prepare_request(ctx, Method::PUT, spec.upload_url)?;
        let req = match spec.auth {
            Some(auth) => auth.apply(req)?,
            None => req,
        }
        .header(CONTENT_TYPE, spec.content_type.clone())
        .body(Vec::<u8>::new());

        let (status, headers, bytes) = send_bounded(
            ctx,
            spec.endpoint_key,
            req,
            MAX_HTTP_RESPONSE_BYTES,
            &format!("{} empty upload", spec.provider_label),
        )
        .await?;
        if !status.is_success() {
            return Err(map_http_status_with_headers(
                status,
                &headers,
                &bytes,
                spec.resource,
                spec.filename,
            ));
        }
        return serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
            detail: format!("invalid {} upload JSON: {err}", spec.provider_label),
        });
    }

    let mut final_meta: Option<T> = None;
    for (idx, (start, end)) in chunks.iter().enumerate() {
        ctx.check_cancelled()?;
        let req = spec
            .transport
            .prepare_request(ctx, Method::PUT, spec.upload_url)?;
        let req = match spec.auth {
            Some(auth) => auth.apply(req)?,
            None => req,
        }
        .header(CONTENT_TYPE, spec.content_type.clone())
        .header(CONTENT_RANGE, format!("bytes {start}-{end}/{total_len}"))
        .body(payload.slice(*start..=*end));

        let (status, headers, bytes) = send_bounded(
            ctx,
            spec.endpoint_key,
            req,
            MAX_HTTP_RESPONSE_BYTES,
            &format!("{} chunk upload", spec.provider_label),
        )
        .await?;
        if idx + 1 < chunks.len() && status.as_u16() == spec.intermediate_status {
            continue;
        }
        if !status.is_success() {
            return Err(map_http_status_with_headers(
                status,
                &headers,
                &bytes,
                spec.resource,
                spec.filename,
            ));
        }
        final_meta =
            Some(
                serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                    detail: format!("invalid {} final chunk JSON: {err}", spec.provider_label),
                })?,
            );
    }

    final_meta.ok_or_else(|| DriverError::Transport {
        detail: format!(
            "{} upload completed without item metadata",
            spec.provider_label
        ),
    })
}
