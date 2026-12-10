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
};
use crate::transport::{
    HttpAuth, RulesHttpTransport, check_cancelled, encode_path_segment, join_base_url,
    map_http_status,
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

        let item_path = match &self.config.folder_path {
            Some(folder) if !folder.trim().is_empty() => {
                let clean = folder
                    .trim_matches('/')
                    .split('/')
                    .map(encode_path_segment)
                    .collect::<Vec<_>>()
                    .join("/");
                format!("{clean}/{}", encode_path_segment(&filename))
            }
            _ => encode_path_segment(&filename),
        };

        // Step 1: POST createUploadSession.
        let prefix = self.config.drive_prefix.trim_matches('/');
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
        let init_resp = self
            .config
            .auth
            .apply(init_req)?
            .header(CONTENT_TYPE, "application/json")
            .body(init_body)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("OneDrive createUploadSession failed: {err}"),
            })?;
        let init_status = init_resp.status();
        let init_bytes = init_resp
            .bytes()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("OneDrive createUploadSession read error: {err}"),
            })?;
        if !init_status.is_success() {
            return Err(map_http_status(
                init_status,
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
        // Enforce SSRF policy on upstream-returned uploadUrl!
        self.config.transport.validate_url(ctx, &upload_url)?;

        // Step 2: PUT chunks to uploadUrl.
        let chunks = compute_chunks(total_len, self.config.chunk_size_bytes);
        let item_resp = if chunks.is_empty() {
            let put = self
                .config
                .transport
                .prepare_request(ctx, Method::PUT, &upload_url)?;
            let resp = put
                .header(CONTENT_TYPE, content_type)
                .body(Vec::<u8>::new())
                .send()
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("OneDrive empty upload failed: {err}"),
                })?;
            let status = resp.status();
            let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
                detail: format!("OneDrive upload read error: {err}"),
            })?;
            if !status.is_success() {
                return Err(map_http_status(
                    status,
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
                    .prepare_request(ctx, Method::PUT, &upload_url)?;
                let resp = put
                    .header(CONTENT_TYPE, content_type)
                    .header(CONTENT_RANGE, range)
                    .body(slice)
                    .send()
                    .await
                    .map_err(|err| DriverError::Transport {
                        detail: format!("OneDrive chunk upload failed: {err}"),
                    })?;
                let status = resp.status();
                let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
                    detail: format!("OneDrive chunk read error: {err}"),
                })?;
                if idx + 1 < chunks.len() && status.as_u16() == 202 {
                    continue;
                }
                if !status.is_success() {
                    return Err(map_http_status(
                        status,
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
        let link_path = format!(
            "{prefix}/items/{}/createLink",
            encode_path_segment(&item_resp.id)
        );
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
        let link_resp = self
            .config
            .auth
            .apply(link_req)?
            .header(CONTENT_TYPE, "application/json")
            .body(link_body)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("OneDrive createLink failed: {err}"),
            })?;
        let link_status = link_resp.status();
        let link_bytes = link_resp
            .bytes()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("OneDrive createLink read error: {err}"),
            })?;
        if !link_status.is_success() {
            return Err(map_http_status(
                link_status,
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
        let prefix = self.config.drive_prefix.trim_matches('/');
        let path = format!(
            "{prefix}/items/{}/permissions/{}",
            encode_path_segment(item_id),
            encode_path_segment(perm_id)
        );
        let url = join_base_url(&self.config.base_url, &path)?;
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
                    detail: format!("OneDrive revoke link failed: {err}"),
                })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("OneDrive revoke link read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &bytes, "onedrive_link", link_id));
        }
        Ok(())
    }
}
