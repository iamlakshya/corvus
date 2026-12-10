//! Nextcloud / OwnCloud (WebDAV `PUT` + OCS Share API v1) [`CloudLinkProvider`].

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{CloudShareLink, CloudShareProvider};
use engine::{DriverCtx, DriverError, DriverResult, ShareLinkRequest, VerifiedOutbound};
use reqwest::Method;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::cloud_links::{CloudLinkProvider, sanitize_filename};
use crate::transport::{
    HttpAuth, RulesHttpTransport, check_cancelled, encode_path_segment, join_base_url,
    map_http_status,
};

/// Configuration for [`NextcloudLinkProvider`].
#[derive(Debug, Clone)]
pub struct NextcloudConfig {
    /// Nextcloud / OwnCloud server root URL (e.g. `https://cloud.example.com`).
    pub base_url: Url,
    /// Authenticated WebDAV username used in `/remote.php/dav/files/{username}/...`.
    pub username: String,
    /// Optional target directory inside the user's Nextcloud root (e.g. `"CorvusShares"`).
    pub target_folder: Option<String>,
    pub auth: HttpAuth,
    pub transport: RulesHttpTransport,
}

impl NextcloudConfig {
    #[must_use]
    pub fn new(base_url: Url, username: impl Into<String>, auth: HttpAuth) -> Self {
        Self {
            base_url,
            username: username.into(),
            target_folder: None,
            auth,
            transport: RulesHttpTransport::RuntimeSsrf,
        }
    }
}

#[derive(Debug, Deserialize)]
struct OcsEnvelope {
    ocs: OcsBody,
}

#[derive(Debug, Deserialize)]
struct OcsBody {
    meta: OcsMeta,
    data: Option<OcsShareData>,
}

#[derive(Debug, Deserialize)]
struct OcsMeta {
    statuscode: u16,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OcsShareData {
    id: Value,
    url: String,
}

/// Nextcloud / OwnCloud WebDAV `PUT` + OCS Share API `POST /ocs/v2.php/...` provider.
#[derive(Debug, Clone)]
pub struct NextcloudLinkProvider {
    config: NextcloudConfig,
}

impl NextcloudLinkProvider {
    #[must_use]
    pub const fn new(config: NextcloudConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl CloudLinkProvider for NextcloudLinkProvider {
    fn provider_kind(&self) -> CloudShareProvider {
        CloudShareProvider::Nextcloud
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

        let (dav_rel_path, ocs_share_path) = match &self.config.target_folder {
            Some(folder) if !folder.trim().is_empty() => {
                let raw_clean = folder.trim_matches('/');
                let encoded_folder = raw_clean
                    .split('/')
                    .map(encode_path_segment)
                    .collect::<Vec<_>>()
                    .join("/");
                (
                    format!("{encoded_folder}/{}", encode_path_segment(&filename)),
                    format!("/{raw_clean}/{filename}"),
                )
            }
            _ => (encode_path_segment(&filename), format!("/{filename}")),
        };

        // Step 1: WebDAV PUT file bytes.
        let dav_path = format!(
            "remote.php/dav/files/{}/{dav_rel_path}",
            encode_path_segment(&self.config.username)
        );
        let dav_url = join_base_url(&self.config.base_url, &dav_path)?;
        let put_req = self
            .config
            .transport
            .prepare_request(ctx, Method::PUT, &dav_url)?;
        let put_resp = self
            .config
            .auth
            .apply(put_req)?
            .header(CONTENT_TYPE, content_type)
            .body(payload)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Nextcloud WebDAV PUT failed: {err}"),
            })?;
        let put_status = put_resp.status();
        let put_bytes = put_resp
            .bytes()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Nextcloud WebDAV PUT read error: {err}"),
            })?;
        if !put_status.is_success() {
            return Err(map_http_status(
                put_status,
                &put_bytes,
                "nextcloud_file",
                &filename,
            ));
        }

        // Step 2: OCS Share API v1 POST with mandatory `OCS-APIRequest: true`.
        let mut ocs_url = join_base_url(
            &self.config.base_url,
            "ocs/v2.php/apps/files_sharing/api/v1/shares",
        )?;
        ocs_url.set_query(Some("format=json"));

        let mut form_pairs: Vec<(String, String)> = vec![
            ("path".to_owned(), ocs_share_path),
            ("shareType".to_owned(), "3".to_owned()),
            ("permissions".to_owned(), "1".to_owned()),
        ];
        if let Some(pwd) = &req.password {
            form_pairs.push(("password".to_owned(), pwd.clone()));
        }
        if let Some(exp) = req.expires_at {
            form_pairs.push(("expireDate".to_owned(), exp.format("%Y-%m-%d").to_string()));
        }
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .finish();

        let ocs_req = self
            .config
            .transport
            .prepare_request(ctx, Method::POST, &ocs_url)?;
        let ocs_resp = self
            .config
            .auth
            .apply(ocs_req)?
            .header("OCS-APIRequest", "true")
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form_body)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Nextcloud OCS share creation failed: {err}"),
            })?;
        let ocs_status = ocs_resp.status();
        let ocs_bytes = ocs_resp
            .bytes()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Nextcloud OCS share read error: {err}"),
            })?;
        if !ocs_status.is_success() {
            return Err(map_http_status(
                ocs_status,
                &ocs_bytes,
                "nextcloud_share",
                &filename,
            ));
        }

        let envelope: OcsEnvelope =
            serde_json::from_slice(&ocs_bytes).map_err(|err| DriverError::Transport {
                detail: format!("invalid Nextcloud OCS JSON response: {err}"),
            })?;
        if !matches!(envelope.ocs.meta.statuscode, 100 | 200) {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "Nextcloud OCS returned status {}: {}",
                    envelope.ocs.meta.statuscode,
                    envelope.ocs.meta.message.unwrap_or_default()
                ),
            });
        }
        let data = envelope.ocs.data.ok_or_else(|| DriverError::Transport {
            detail: "Nextcloud OCS response missing data object".to_owned(),
        })?;
        let share_id = match data.id {
            Value::String(s) => s,
            Value::Number(n) => n.to_string(),
            other => other.to_string(),
        };

        Ok(CloudShareLink {
            id: share_id,
            account_id: ctx.account_id,
            provider: CloudShareProvider::Nextcloud,
            file_node_id: Some(req.node_id),
            filename,
            size_bytes: total_len as u64,
            url: data.url,
            password_protected: req.password.is_some(),
            expires_at: req.expires_at,
            revoked: false,
            created_at: Utc::now(),
        })
    }

    async fn revoke_share_link(&self, ctx: &DriverCtx, link_id: &str) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let path = format!(
            "ocs/v2.php/apps/files_sharing/api/v1/shares/{}",
            encode_path_segment(link_id)
        );
        let mut url = join_base_url(&self.config.base_url, &path)?;
        url.set_query(Some("format=json"));

        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::DELETE, &url)?;
        let resp = self
            .config
            .auth
            .apply(req)?
            .header("OCS-APIRequest", "true")
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Nextcloud OCS delete share failed: {err}"),
            })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("Nextcloud OCS delete share read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &bytes, "nextcloud_share", link_id));
        }
        Ok(())
    }
}
