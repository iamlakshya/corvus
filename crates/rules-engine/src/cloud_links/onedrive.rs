//! OneDrive / SharePoint (`createUploadSession` + `createLink`) [`CloudLinkProvider`].

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{CloudShareLink, CloudShareProvider};
use engine::{DriverCtx, DriverError, DriverResult, ShareLinkRequest, VerifiedOutbound};
use reqwest::Method;
use reqwest::header::{CONTENT_RANGE, CONTENT_TYPE};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use crate::cloud_links::{
    CloudLinkProvider, DEFAULT_UPLOAD_CHUNK_BYTES, compute_chunks, sanitize_filename,
    sanitize_relative_folder_path,
};
use crate::transport::{
    HttpAuth, MAX_HTTP_RESPONSE_BYTES, RulesHttpTransport, check_cancelled, encode_path_segment,
    encode_safe_path_segment, join_base_url, map_http_status_with_headers, send_bounded,
    validate_same_origin_url,
};

/// Configuration for [`OneDriveLinkProvider`].
#[derive(Debug, Clone)]
pub struct OneDriveConfig {
    /// Microsoft Graph base URL (default `https://graph.microsoft.com`).
    pub base_url: Url,
    /// Drive path prefix (`v1.0/me/drive` for OneDrive or `v1.0/sites/{site-id}/drive` for SharePoint).
    pub drive_prefix: String,
    /// Optional target folder inside the drive root (e.g. `"CorvusAttachments"`).
    pub folder_path: Option<String>,
    pub auth: HttpAuth,
    pub chunk_size_bytes: usize,
    pub transport: RulesHttpTransport,
}

impl OneDriveConfig {
    #[must_use]
    pub fn new(base_url: Url, auth: HttpAuth) -> Self {
        Self {
            base_url,
            drive_prefix: "v1.0/me/drive".to_owned(),
            folder_path: None,
            auth,
            chunk_size_bytes: DEFAULT_UPLOAD_CHUNK_BYTES,
            transport: RulesHttpTransport::RuntimeSsrf,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadSessionResponse {
    upload_url: String,
}

#[derive(Debug, Deserialize)]
struct DriveItemResponse {
    id: String,
}

#[derive(Debug, Deserialize)]
struct CreateLinkResponse {
    id: String,
    link: CreateLinkInner,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateLinkInner {
    web_url: String,
}

/// Microsoft OneDrive / SharePoint resumable upload & sharing-link provider.
#[derive(Debug, Clone)]
pub struct OneDriveLinkProvider {
    config: OneDriveConfig,
}

impl OneDriveLinkProvider {
    #[must_use]
    pub const fn new(config: OneDriveConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl CloudLinkProvider for OneDriveLinkProvider {
    fn provider_kind(&self) -> CloudShareProvider {
        CloudShareProvider::OneDrive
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

        let prefix_segments = sanitize_relative_folder_path(&self.config.drive_prefix)?;
        if prefix_segments.is_empty() {
            return Err(DriverError::InvalidInput {
                detail: "OneDrive drive_prefix must not be empty".to_owned(),
            });
        }
        let prefix = prefix_segments
            .iter()
            .map(|seg| encode_path_segment(seg))
            .collect::<Vec<_>>()
            .join("/");

        let folder_segments = match &self.config.folder_path {
            Some(folder) => sanitize_relative_folder_path(folder)?,
            None => Vec::new(),
        };
        let encoded_file = encode_safe_path_segment("onedrive_filename", &filename)?;
        let item_path = if folder_segments.is_empty() {
            encoded_file
        } else {
            let clean = folder_segments
                .iter()
                .map(|seg| encode_path_segment(seg))
                .collect::<Vec<_>>()
                .join("/");
            format!("{clean}/{encoded_file}")
        };

        // Step 1: POST createUploadSession.
        let session_path = format!("{prefix}/root:/{item_path}:/createUploadSession");
        let session_init_url = join_base_url(&self.config.base_url, &session_path)?;

        let init_body = serde_json::to_vec(&json!({
            "item": {
                "@microsoft.graph.conflictBehavior": "rename",
                "name": filename,
            }
        }))
        .map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize OneDrive createUploadSession: {err}"),
        })?;

        let init_req =
            self.config
                .transport
                .prepare_request(ctx, Method::POST, &session_init_url)?;
        let authed_init = self
            .config
            .auth
            .apply(init_req)?
            .header(CONTENT_TYPE, "application/json")
            .body(init_body);
        let (init_status, init_headers, init_bytes) = send_bounded(
            authed_init,
            MAX_HTTP_RESPONSE_BYTES,
            "OneDrive createUploadSession",
        )
        .await?;
        if !init_status.is_success() {
            return Err(map_http_status_with_headers(
                init_status,
                &init_headers,
                &init_bytes,
                "onedrive_upload",
                &filename,
            ));
        }
        let session: UploadSessionResponse =
            serde_json::from_slice(&init_bytes).map_err(|err| DriverError::Transport {
                detail: format!("invalid OneDrive createUploadSession JSON: {err}"),
            })?;
        let upload_url = Url::parse(&session.upload_url).map_err(|err| DriverError::Transport {
            detail: format!("invalid OneDrive uploadUrl: {err}"),
        })?;
        // Enforce same-origin, zero userinfo, no HTTPS->HTTP downgrade, and SSRF policy on uploadUrl!
        validate_same_origin_url(&self.config.base_url, &upload_url)?;
        self.config.transport.validate_url(ctx, &upload_url)?;

        // Step 2: PUT chunks to uploadUrl.
        let chunks = compute_chunks(total_len, self.config.chunk_size_bytes);
        let item_resp = if chunks.is_empty() {
            let put = self
                .config
                .transport
                .prepare_request(ctx, Method::PUT, &upload_url)?
                .header(CONTENT_TYPE, content_type)
                .body(Vec::<u8>::new());
            let (status, headers, bytes) =
                send_bounded(put, MAX_HTTP_RESPONSE_BYTES, "OneDrive empty upload").await?;
            if !status.is_success() {
                return Err(map_http_status_with_headers(
                    status,
                    &headers,
                    &bytes,
                    "onedrive_upload",
                    &filename,
                ));
            }
            serde_json::from_slice::<DriveItemResponse>(&bytes).map_err(|err| {
                DriverError::Transport {
                    detail: format!("invalid OneDrive driveItem JSON: {err}"),
                }
            })?
        } else {
            let mut uploaded: Option<DriveItemResponse> = None;
            for (idx, (start, end)) in chunks.iter().enumerate() {
                check_cancelled(ctx)?;
                let slice = payload.slice(*start..=*end);
                let range = format!("bytes {start}-{end}/{total_len}");
                let put = self
                    .config
                    .transport
                    .prepare_request(ctx, Method::PUT, &upload_url)?
                    .header(CONTENT_TYPE, content_type)
                    .header(CONTENT_RANGE, range)
                    .body(slice);
                let (status, headers, bytes) =
                    send_bounded(put, MAX_HTTP_RESPONSE_BYTES, "OneDrive chunk upload").await?;
                if idx + 1 < chunks.len() && status.as_u16() == 202 {
                    continue;
                }
                if !status.is_success() {
                    return Err(map_http_status_with_headers(
                        status,
                        &headers,
                        &bytes,
                        "onedrive_upload",
                        &filename,
                    ));
                }
                uploaded =
                    Some(
                        serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                            detail: format!("invalid OneDrive final item JSON: {err}"),
                        })?,
                    );
            }
            uploaded.ok_or_else(|| DriverError::Transport {
                detail: "OneDrive upload finished without DriveItem metadata".to_owned(),
            })?
        };

        // Step 3: POST createLink.
        let safe_item_id = encode_safe_path_segment("onedrive_item", &item_resp.id)?;
        let link_path = format!("{prefix}/items/{safe_item_id}/createLink");
        let link_url = join_base_url(&self.config.base_url, &link_path)?;
        let mut link_payload = json!({
            "type": "view",
            "scope": "anonymous",
        });
        if let Some(exp) = req.expires_at {
            link_payload["expirationDateTime"] = json!(exp.to_rfc3339());
        }
        if let Some(pwd) = &req.password {
            link_payload["password"] = json!(pwd);
        }
        let link_body =
            serde_json::to_vec(&link_payload).map_err(|err| DriverError::InvalidInput {
                detail: format!("failed to serialize OneDrive createLink: {err}"),
            })?;

        let link_req = self
            .config
            .transport
            .prepare_request(ctx, Method::POST, &link_url)?;
        let authed_link = self
            .config
            .auth
            .apply(link_req)?
            .header(CONTENT_TYPE, "application/json")
            .body(link_body);
        let (link_status, link_headers, link_bytes) =
            send_bounded(authed_link, MAX_HTTP_RESPONSE_BYTES, "OneDrive createLink").await?;
        if !link_status.is_success() {
            return Err(map_http_status_with_headers(
                link_status,
                &link_headers,
                &link_bytes,
                "onedrive_link",
                &item_resp.id,
            ));
        }
        let created: CreateLinkResponse =
            serde_json::from_slice(&link_bytes).map_err(|err| DriverError::Transport {
                detail: format!("invalid OneDrive createLink JSON: {err}"),
            })?;

        Ok(CloudShareLink {
            id: format!("{}:{}", item_resp.id, created.id),
            account_id: ctx.account_id,
            provider: CloudShareProvider::OneDrive,
            file_node_id: Some(req.node_id),
            filename,
            size_bytes: total_len as u64,
            url: created.link.web_url,
            password_protected: req.password.is_some(),
            expires_at: req.expires_at,
            revoked: false,
            created_at: Utc::now(),
        })
    }

    async fn revoke_share_link(&self, ctx: &DriverCtx, link_id: &str) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let (item_id, perm_id) =
            link_id
                .split_once(':')
                .ok_or_else(|| DriverError::InvalidInput {
                    detail: format!(
                        "expected OneDrive link_id in '<item_id>:<perm_id>' format, got '{link_id}'"
                    ),
                })?;
        let prefix_segments = sanitize_relative_folder_path(&self.config.drive_prefix)?;
        if prefix_segments.is_empty() {
            return Err(DriverError::InvalidInput {
                detail: "OneDrive drive_prefix must not be empty".to_owned(),
            });
        }
        let prefix = prefix_segments
            .iter()
            .map(|seg| encode_path_segment(seg))
            .collect::<Vec<_>>()
            .join("/");
        let safe_item = encode_safe_path_segment("onedrive_item", item_id)?;
        let safe_perm = encode_safe_path_segment("onedrive_permission", perm_id)?;
        let path = format!("{prefix}/items/{safe_item}/permissions/{safe_perm}");
        let url = join_base_url(&self.config.base_url, &path)?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::DELETE, &url)?;
        let authed = self.config.auth.apply(req)?;
        let (status, headers, bytes) =
            send_bounded(authed, MAX_HTTP_RESPONSE_BYTES, "OneDrive revoke link").await?;
        if !status.is_success() {
            return Err(map_http_status_with_headers(
                status,
                &headers,
                &bytes,
                "onedrive_link",
                link_id,
            ));
        }
        Ok(())
    }
}
