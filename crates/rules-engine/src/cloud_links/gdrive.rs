//! Google Drive resumable upload + permissions create [`CloudLinkProvider`].

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{CloudShareLink, CloudShareProvider};
use engine::{DriverCtx, DriverError, DriverResult, ShareLinkRequest, VerifiedOutbound};
use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, LOCATION};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use crate::cloud_links::{
    CloudLinkProvider, DEFAULT_UPLOAD_CHUNK_BYTES, ResumableUploadSpec, sanitize_filename,
    upload_resumable_chunks,
};
use crate::transport::{
    HttpAuth, MAX_HTTP_RESPONSE_BYTES, RulesHttpTransport, encode_safe_path_segment,
    endpoint_key_for_url, join_base_url, send_checked, validate_same_origin_url,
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
        ctx.check_cancelled()?;
        let req = outbound.into_payload();
        let filename = sanitize_filename(&req.filename)?;
        let total_len = payload.len();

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
        let content_type_hdr = super::validate_content_type_header(content_type)?;
        let authed_init = self
            .config
            .auth
            .apply(init_req)?
            .header(CONTENT_TYPE, "application/json; charset=UTF-8")
            .header("X-Upload-Content-Type", content_type_hdr.clone())
            .header("X-Upload-Content-Length", total_len.to_string())
            .body(meta_bytes);
        let endpoint_key = endpoint_key_for_url("gdrive", &self.config.api_base_url);
        let (init_headers, _) = send_checked(
            ctx,
            &endpoint_key,
            authed_init,
            MAX_HTTP_RESPONSE_BYTES,
            "Google Drive upload session init",
            "gdrive_upload",
            &filename,
        )
        .await?;

        let session_str = init_headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| DriverError::Transport {
                detail: "Google Drive resumable upload response missing Location header".to_owned(),
            })?;
        let session_url = Url::parse(session_str).map_err(|err| DriverError::Transport {
            detail: format!("invalid Google Drive Location session URL: {err}"),
        })?;
        validate_same_origin_url(&self.config.api_base_url, &session_url)?;
        self.config.transport.validate_url(ctx, &session_url)?;

        let file_resp: DriveFileResponse = upload_resumable_chunks(
            ctx,
            &ResumableUploadSpec {
                transport: &self.config.transport,
                endpoint_key: &endpoint_key,
                auth: Some(&self.config.auth),
                upload_url: &session_url,
                content_type: &content_type_hdr,
                chunk_size_bytes: self.config.chunk_size_bytes,
                intermediate_status: 308,
                resource: "gdrive_upload",
                filename: &filename,
                provider_label: "Google Drive",
            },
            payload,
        )
        .await?;

        let safe_file_id = encode_safe_path_segment("gdrive_file", &file_resp.id)?;
        let perm_path = format!("drive/v3/files/{safe_file_id}/permissions");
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
        let authed_perm = self
            .config
            .auth
            .apply(perm_req)?
            .header(CONTENT_TYPE, "application/json")
            .body(perm_body);
        let (_, perm_bytes) = send_checked(
            ctx,
            &endpoint_key,
            authed_perm,
            MAX_HTTP_RESPONSE_BYTES,
            "Google Drive permissions create",
            "gdrive_permission",
            &file_resp.id,
        )
        .await?;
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
        ctx.check_cancelled()?;
        let (file_id, perm_id) = link_id.split_once(':').ok_or_else(|| {
            DriverError::InvalidInput {
                detail: format!(
                    "expected Google Drive link_id in '<file_id>:<perm_id>' format, got '{link_id}'"
                ),
            }
        })?;
        let safe_file = encode_safe_path_segment("gdrive_file", file_id)?;
        let safe_perm = encode_safe_path_segment("gdrive_permission", perm_id)?;
        let path = format!("drive/v3/files/{safe_file}/permissions/{safe_perm}");
        let url = join_base_url(&self.config.api_base_url, &path)?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::DELETE, &url)?;
        let authed = self.config.auth.apply(req)?;
        let endpoint_key = endpoint_key_for_url("gdrive", &self.config.api_base_url);
        send_checked(
            ctx,
            &endpoint_key,
            authed,
            MAX_HTTP_RESPONSE_BYTES,
            "Google Drive revoke permission",
            "gdrive_permission",
            link_id,
        )
        .await?;
        Ok(())
    }
}
