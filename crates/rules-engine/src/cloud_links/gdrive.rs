//! Google Drive resumable upload + permissions create [`CloudLinkProvider`].

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{CloudShareLink, CloudShareProvider};
use engine::{DriverCtx, DriverError, DriverResult, ShareLinkRequest, VerifiedOutbound};
use reqwest::Method;
use reqwest::header::{CONTENT_RANGE, CONTENT_TYPE, LOCATION};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use crate::cloud_links::{
    CloudLinkProvider, DEFAULT_UPLOAD_CHUNK_BYTES, compute_chunks, sanitize_filename,
};
use crate::transport::{
    HttpAuth, RulesHttpTransport, check_cancelled, encode_path_segment, join_base_url,
    map_http_status,
};

/// Configuration for [`GoogleDriveLinkProvider`].
#[derive(Debug, Clone)]
pub struct GoogleDriveConfig {
    /// Google Drive API base URL (default `https://www.googleapis.com`).
    pub api_base_url: Url,
    pub auth: HttpAuth,
    /// Optional target parent folder ID in Google Drive.
    pub parent_folder_id: Option<String>,
    /// Resumable upload chunk size (bytes).
    pub chunk_size_bytes: usize,
    pub transport: RulesHttpTransport,
}

impl GoogleDriveConfig {
    #[must_use]
    pub fn new(api_base_url: Url, auth: HttpAuth) -> Self {
        Self {
            api_base_url,
            auth,
            parent_folder_id: None,
            chunk_size_bytes: DEFAULT_UPLOAD_CHUNK_BYTES,
            transport: RulesHttpTransport::RuntimeSsrf,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveFileResponse {
    id: String,
    #[serde(default)]
    web_view_link: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DrivePermissionResponse {
    id: String,
}

/// Google Drive resumable upload & anyone-reader share-link provider.
#[derive(Debug, Clone)]
pub struct GoogleDriveLinkProvider {
    config: GoogleDriveConfig,
}

impl GoogleDriveLinkProvider {
    #[must_use]
    pub const fn new(config: GoogleDriveConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl CloudLinkProvider for GoogleDriveLinkProvider {
    fn provider_kind(&self) -> CloudShareProvider {
        CloudShareProvider::GoogleDrive
    }

    async fn upload_and_create_share_link(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<ShareLinkRequest>,
        content_type: &str,
        payload: Bytes,
    ) -> DriverResult<CloudShareLink> {
        check_cancelled(ctx)?;
        let req = outbound.into_payload();
        let filename = sanitize_filename(&req.filename)?;
        let total_len = payload.len();

        // Step 1: Initiate resumable upload session.
        let mut init_url = join_base_url(&self.config.api_base_url, "upload/drive/v3/files")?;
        init_url.set_query(Some("uploadType=resumable&fields=id,webViewLink"));

        let mut meta = json!({ "name": filename });
        if let Some(parent) = &self.config.parent_folder_id {
            meta["parents"] = json!([parent]);
        }
        let meta_bytes = serde_json::to_vec(&meta).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize Drive upload metadata: {err}"),
        })?;

        let init_req = self
            .config
            .transport
            .prepare_request(ctx, Method::POST, &init_url)?;
        let init_resp = self
            .config
            .auth
            .apply(init_req)?
            .header(CONTENT_TYPE, "application/json; charset=UTF-8")
            .header("X-Upload-Content-Type", content_type)
            .header("X-Upload-Content-Length", total_len.to_string())
            .body(meta_bytes)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Google Drive upload session init failed: {err}"),
            })?;

        let init_status = init_resp.status();
        let location_header = init_resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let init_body = init_resp
            .bytes()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Google Drive upload init body read error: {err}"),
            })?;
        if !init_status.is_success() {
            return Err(map_http_status(
                init_status,
                &init_body,
                "gdrive_upload",
                &filename,
            ));
        }

        let session_str = location_header.ok_or_else(|| DriverError::Transport {
            detail: "Google Drive resumable upload response missing Location header".to_owned(),
        })?;
        let session_url = Url::parse(&session_str).map_err(|err| DriverError::Transport {
            detail: format!("invalid Google Drive Location session URL: {err}"),
        })?;
        // Enforce SSRF policy on dynamically returned Location URI!
        self.config.transport.validate_url(ctx, &session_url)?;

        // Step 2: Upload chunks to session URI.
        let file_resp = if total_len == 0 {
            let put = self
                .config
                .transport
                .prepare_request(ctx, Method::PUT, &session_url)?;
            let resp = self
                .config
                .auth
                .apply(put)?
                .header(CONTENT_TYPE, content_type)
                .body(Vec::<u8>::new())
                .send()
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("Google Drive empty upload failed: {err}"),
                })?;
            let status = resp.status();
            let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
                detail: format!("Google Drive upload read error: {err}"),
            })?;
            if !status.is_success() {
                return Err(map_http_status(status, &bytes, "gdrive_upload", &filename));
            }
            serde_json::from_slice::<DriveFileResponse>(&bytes).map_err(|err| {
                DriverError::Transport {
                    detail: format!("invalid Google Drive upload JSON: {err}"),
                }
            })?
        } else {
            let chunks = compute_chunks(total_len, self.config.chunk_size_bytes);
            let mut final_file: Option<DriveFileResponse> = None;
            for (idx, (start, end)) in chunks.iter().enumerate() {
                check_cancelled(ctx)?;
                let slice = payload.slice(*start..=*end);
                let range = format!("bytes {start}-{end}/{total_len}");
                let put = self
                    .config
                    .transport
                    .prepare_request(ctx, Method::PUT, &session_url)?;
                let resp = self
                    .config
                    .auth
                    .apply(put)?
                    .header(CONTENT_TYPE, content_type)
                    .header(CONTENT_RANGE, range)
                    .body(slice)
                    .send()
                    .await
                    .map_err(|err| DriverError::Transport {
                        detail: format!("Google Drive chunk upload failed: {err}"),
                    })?;
                let status = resp.status();
                let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
                    detail: format!("Google Drive chunk response read error: {err}"),
                })?;
                if idx + 1 < chunks.len() && status.as_u16() == 308 {
                    continue;
                }
                if !status.is_success() {
                    return Err(map_http_status(status, &bytes, "gdrive_upload", &filename));
                }
                final_file =
                    Some(
                        serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                            detail: format!("invalid Google Drive final chunk JSON: {err}"),
                        })?,
                    );
            }
            final_file.ok_or_else(|| DriverError::Transport {
                detail: "Google Drive upload completed without file metadata".to_owned(),
            })?
        };

        // Step 3: Create public reader permission.
        let perm_path = format!(
            "drive/v3/files/{}/permissions",
            encode_path_segment(&file_resp.id)
        );
        let mut perm_url = join_base_url(&self.config.api_base_url, &perm_path)?;
        perm_url.set_query(Some("fields=id"));
        let perm_body = serde_json::to_vec(&json!({
            "role": "reader",
            "type": "anyone",
        }))
        .map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize Drive permission: {err}"),
        })?;
        let perm_req = self
            .config
            .transport
            .prepare_request(ctx, Method::POST, &perm_url)?;
        let perm_resp = self
            .config
            .auth
            .apply(perm_req)?
            .header(CONTENT_TYPE, "application/json")
            .body(perm_body)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Google Drive permissions create failed: {err}"),
            })?;
        let perm_status = perm_resp.status();
        let perm_bytes = perm_resp
            .bytes()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Google Drive permissions read error: {err}"),
            })?;
        if !perm_status.is_success() {
            return Err(map_http_status(
                perm_status,
                &perm_bytes,
                "gdrive_permission",
                &file_resp.id,
            ));
        }
        let perm: DrivePermissionResponse =
            serde_json::from_slice(&perm_bytes).map_err(|err| DriverError::Transport {
                detail: format!("invalid Google Drive permission JSON: {err}"),
            })?;

        let share_url = file_resp.web_view_link.unwrap_or_else(|| {
            format!(
                "https://drive.google.com/file/d/{}/view?usp=sharing",
                file_resp.id
            )
        });

        Ok(CloudShareLink {
            id: format!("{}:{}", file_resp.id, perm.id),
            account_id: ctx.account_id,
            provider: CloudShareProvider::GoogleDrive,
            file_node_id: Some(req.node_id),
            filename,
            size_bytes: total_len as u64,
            url: share_url,
            password_protected: false,
            expires_at: req.expires_at,
            revoked: false,
            created_at: Utc::now(),
        })
    }

    async fn revoke_share_link(&self, ctx: &DriverCtx, link_id: &str) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let (file_id, perm_id) = link_id.split_once(':').ok_or_else(|| {
            DriverError::InvalidInput {
                detail: format!(
                    "expected Google Drive link_id in '<file_id>:<perm_id>' format, got '{link_id}'"
                ),
            }
        })?;
        let path = format!(
            "drive/v3/files/{}/permissions/{}",
            encode_path_segment(file_id),
            encode_path_segment(perm_id)
        );
        let url = join_base_url(&self.config.api_base_url, &path)?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::DELETE, &url)?;
        let resp =
            self.config
                .auth
                .apply(req)?
                .send()
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("Google Drive revoke permission failed: {err}"),
                })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("Google Drive revoke permission read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(
                status,
                &bytes,
                "gdrive_permission",
                link_id,
            ));
        }
        Ok(())
    }
}
