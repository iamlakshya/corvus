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

use crate::cloud_links::{
    CloudLinkProvider, encode_relative_segments, sanitize_filename, sanitize_relative_folder_path,
};
use crate::transport::{
    HttpAuth, MAX_HTTP_RESPONSE_BYTES, RulesHttpTransport, encode_safe_path_segment,
    endpoint_key_for_url, join_base_url, send_checked,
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
        ctx.check_cancelled()?;
        let req = outbound.into_payload();
        let filename = sanitize_filename(&req.filename)?;
        let total_len = payload.len();

        let safe_user = encode_safe_path_segment("nextcloud_username", &self.config.username)?;
        let encoded_filename = encode_safe_path_segment("nextcloud_filename", &filename)?;
        let folder_segments = match &self.config.target_folder {
            Some(folder) => sanitize_relative_folder_path(folder)?,
            None => Vec::new(),
        };
        let (dav_rel_path, ocs_share_path) = if folder_segments.is_empty() {
            (encoded_filename, format!("/{filename}"))
        } else {
            let encoded_folder = encode_relative_segments(&folder_segments);
            let clean_folder = folder_segments.join("/");
            (
                format!("{encoded_folder}/{encoded_filename}"),
                format!("/{clean_folder}/{filename}"),
            )
        };

        let content_type_hdr = super::validate_content_type_header(content_type)?;
        let dav_path = format!("remote.php/dav/files/{safe_user}/{dav_rel_path}");
        let dav_url = join_base_url(&self.config.base_url, &dav_path)?;
        let put_req = self
            .config
            .transport
            .prepare_request(ctx, Method::PUT, &dav_url)?;
        let authed_put = self
            .config
            .auth
            .apply(put_req)?
            .header(CONTENT_TYPE, content_type_hdr)
            .body(payload);
        let endpoint_key = endpoint_key_for_url("nextcloud", &self.config.base_url);
        send_checked(
            ctx,
            &endpoint_key,
            authed_put,
            MAX_HTTP_RESPONSE_BYTES,
            "Nextcloud WebDAV PUT",
            "nextcloud_file",
            &filename,
        )
        .await?;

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
        let authed_ocs = self
            .config
            .auth
            .apply(ocs_req)?
            .header("OCS-APIRequest", "true")
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form_body);
        let (_, ocs_bytes) = send_checked(
            ctx,
            &endpoint_key,
            authed_ocs,
            MAX_HTTP_RESPONSE_BYTES,
            "Nextcloud OCS share creation",
            "nextcloud_share",
            &filename,
        )
        .await?;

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
        ctx.check_cancelled()?;
        let safe_id = encode_safe_path_segment("nextcloud_share", link_id)?;
        let path = format!("ocs/v2.php/apps/files_sharing/api/v1/shares/{safe_id}");
        let mut url = join_base_url(&self.config.base_url, &path)?;
        url.set_query(Some("format=json"));

        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::DELETE, &url)?;
        let authed = self
            .config
            .auth
            .apply(req)?
            .header("OCS-APIRequest", "true")
            .header(ACCEPT, "application/json");
        let endpoint_key = endpoint_key_for_url("nextcloud", &self.config.base_url);
        send_checked(
            ctx,
            &endpoint_key,
            authed,
            MAX_HTTP_RESPONSE_BYTES,
            "Nextcloud OCS delete share",
            "nextcloud_share",
            link_id,
        )
        .await?;
        Ok(())
    }
}
