//! RFC 4918 / RFC 3744 / RFC 4331 WebDAV [`engine::FilesDriver`] implementation
//! backed by `runtime-net`'s SSRF-safe HTTP client and `quick-xml`.
//!
//! Supports `PROPFIND` (`Depth: 0|1`, quota, `lockdiscovery`, RFC 3744 ACLs), `MKCOL`,
//! streaming + capped `Range` `GET`, conditional `PUT` (`If-Match` & RFC 4918
//! `If: (<lock-token>)`), same-origin-validated `MOVE`/`COPY` (`Overwrite: F|T`),
//! `DELETE`, `LOCK` (`exclusive`/`write`), and `UNLOCK`.

use std::sync::Arc;

use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use core_model::{AccountId, FileNode, FileNodeKind, FileSpaceId};
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, ETAG, HeaderValue, IF_MATCH};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::drivers::webdav_xml::{
    MAX_WEBDAV_XML_BYTES, WebDavDepth, WebDavEntry, build_lock_xml, build_propfind_xml,
    normalize_lock_token, parse_lock_response_xml, parse_lock_timeout, parse_multistatus_xml,
};
use crate::drivers::{
    ConditionalUpload, ExtendedFilesDriver, FilesAuth, FilesHttpTransport, LockRequest,
    OverwritePolicy, RuntimeNetFilesTransport, map_http_status, read_body_capped,
    read_error_snippet, validate_header_value, validate_http_scheme, validate_lock_token,
};
use crate::path::{
    basename, build_origin_url, derive_node_id, derive_space_id, normalize_relative_path,
    normalize_space_root, resolve_under_root, sha256_hex, strip_root_prefix,
    validate_same_origin_destination,
};

/// Default maximum download stream size cap (256 MiB).
pub const DEFAULT_MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Default maximum buffered upload size cap (128 MiB).
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 128 * 1024 * 1024;

/// Active lock grant returned by [`WebDavFilesDriver::lock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavLockGrant {
    pub path: String,
    pub lock_token: String,
    pub owner: Option<String>,
    pub timeout_secs: Option<u64>,
    pub expires_at: Option<DateTime<Utc>>,
    pub exclusive: bool,
}

/// Configuration for [`WebDavFilesDriver`].
#[derive(Debug, Clone)]
pub struct WebDavConfig {
    /// Base origin/endpoint URL (e.g. `https://cloud.example.com/remote.php/dav/files/alice`).
    pub base_url: String,
    /// Space root path containment boundary (defaults to `base_url`'s path if omitted).
    pub root_path: Option<String>,
    /// Human-readable name for the mounted [`core_model::FileSpace`].
    pub space_name: String,
    /// Authentication strategy (`Basic`, `Bearer`, `OAuth`, or `None`).
    pub auth: FilesAuth,
    /// Maximum allowed download stream bytes.
    pub max_download_bytes: u64,
    /// Maximum allowed upload payload bytes.
    pub max_upload_bytes: u64,
    /// Optional external share endpoint URL (e.g. Nextcloud OCS share API) for share links.
    pub share_base_url: Option<String>,
}

impl WebDavConfig {
    /// Constructs a [`WebDavConfig`] with Basic auth (typical Nextcloud/ownCloud/SabreDAV).
    #[must_use]
    pub fn basic(
        base_url: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            root_path: None,
            space_name: "WebDAV".to_owned(),
            auth: FilesAuth::Basic {
                username: username.into(),
                password: password.into(),
            },
            max_download_bytes: DEFAULT_MAX_DOWNLOAD_BYTES,
            max_upload_bytes: DEFAULT_MAX_UPLOAD_BYTES,
            share_base_url: None,
        }
    }

    /// Constructs a [`WebDavConfig`] with Bearer token auth.
    #[must_use]
    pub fn bearer(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            root_path: None,
            space_name: "WebDAV".to_owned(),
            auth: FilesAuth::Bearer(token.into()),
            max_download_bytes: DEFAULT_MAX_DOWNLOAD_BYTES,
            max_upload_bytes: DEFAULT_MAX_UPLOAD_BYTES,
            share_base_url: None,
        }
    }

    #[must_use]
    pub fn with_space_name(mut self, name: impl Into<String>) -> Self {
        self.space_name = name.into();
        self
    }

    #[must_use]
    pub fn with_root_path(mut self, root_path: impl Into<String>) -> Self {
        self.root_path = Some(root_path.into());
        self
    }

    #[must_use]
    pub const fn with_max_download_bytes(mut self, limit: u64) -> Self {
        self.max_download_bytes = limit;
        self
    }

    #[must_use]
    pub const fn with_max_upload_bytes(mut self, limit: u64) -> Self {
        self.max_upload_bytes = limit;
        self
    }

    #[must_use]
    pub fn with_share_base_url(mut self, url: impl Into<String>) -> Self {
        self.share_base_url = Some(url.into());
        self
    }
}

/// RFC 4918 / RFC 3744 WebDAV driver implementing [`engine::FilesDriver`] and [`ExtendedFilesDriver`].
#[derive(Clone)]
pub struct WebDavFilesDriver {
    pub(crate) base_url: Url,
    pub(crate) root_path: String,
    pub(crate) space_name: String,
    auth: FilesAuth,
    pub(crate) max_download_bytes: u64,
    pub(crate) max_upload_bytes: u64,
    pub(crate) share_base_url: Option<Url>,
    transport: Arc<dyn FilesHttpTransport>,
}

impl std::fmt::Debug for WebDavFilesDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavFilesDriver")
            .field("base_url", &self.base_url)
            .field("root_path", &self.root_path)
            .field("space_name", &self.space_name)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl WebDavFilesDriver {
    /// Creates a production [`WebDavFilesDriver`] backed by `runtime-net`'s SSRF-safe transport.
    pub fn new(config: WebDavConfig) -> DriverResult<Self> {
        Self::with_transport(config, Arc::new(RuntimeNetFilesTransport))
    }

    /// Creates a [`WebDavFilesDriver`] with an explicit [`FilesHttpTransport`].
    pub fn with_transport(
        config: WebDavConfig,
        transport: Arc<dyn FilesHttpTransport>,
    ) -> DriverResult<Self> {
        let base_url = Url::parse(&config.base_url).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid WebDAV base_url '{}': {err}", config.base_url),
        })?;
        validate_http_scheme(&base_url)?;
        let raw_root = config
            .root_path
            .as_deref()
            .unwrap_or_else(|| base_url.path());
        let root_path = normalize_space_root(raw_root)?;
        let share_base_url = config
            .share_base_url
            .as_deref()
            .map(|raw| -> DriverResult<Url> {
                let parsed = Url::parse(raw).map_err(|err| DriverError::InvalidInput {
                    detail: format!("invalid WebDAV share_base_url '{raw}': {err}"),
                })?;
                validate_http_scheme(&parsed)?;
                Ok(parsed)
            })
            .transpose()?;

        Ok(Self {
            base_url,
            root_path,
            space_name: config.space_name,
            auth: config.auth,
            max_download_bytes: config.max_download_bytes,
            max_upload_bytes: config.max_upload_bytes,
            share_base_url,
            transport,
        })
    }

    /// Returns the normalized WebDAV root containment path.
    #[must_use]
    pub fn root_path(&self) -> &str {
        &self.root_path
    }

    /// Deterministically derives the [`FileSpaceId`] for this WebDAV space under `account_id`.
    #[must_use]
    pub fn space_id(&self, account_id: AccountId) -> FileSpaceId {
        derive_space_id(account_id, "webdav", &self.space_key())
    }

    fn space_key(&self) -> String {
        format!(
            "{}://{}:{}{}",
            self.base_url.scheme(),
            self.base_url.host_str().unwrap_or_default(),
            self.base_url.port_or_known_default().unwrap_or(0),
            self.root_path
        )
    }

    pub(crate) fn resolve_target_url(&self, relative_path: &str) -> DriverResult<(String, Url)> {
        let rel = normalize_relative_path(relative_path)?;
        let server_path = resolve_under_root(&self.root_path, &rel)?;
        let url = build_origin_url(&self.base_url, &server_path)?;
        Ok((rel, url))
    }

    /// Executes a WebDAV `PROPFIND` with `Depth: 0` or `Depth: 1`.
    pub async fn propfind(
        &self,
        ctx: &DriverCtx,
        path: &str,
        depth: WebDavDepth,
    ) -> DriverResult<Vec<WebDavEntry>> {
        let (rel, url) = self.resolve_target_url(path)?;
        let method = custom_method("PROPFIND")?;
        let resp = self
            .send_with_auth(ctx, method, &url, |req| {
                req.header("Depth", depth.as_header_str())
                    .header(CONTENT_TYPE, "application/xml; charset=utf-8")
                    .body(build_propfind_xml().to_owned())
            })
            .await?;

        let status = resp.status();
        if status != StatusCode::MULTI_STATUS && !status.is_success() {
            let text = read_error_snippet(resp).await;
            return Err(map_http_status(status, "file_node", &rel, &text));
        }
        let body = read_body_capped(resp, MAX_WEBDAV_XML_BYTES, "WebDAV PROPFIND response").await?;
        parse_multistatus_xml(&body)
    }

    /// Creates a collection (`MKCOL`).
    pub async fn mkcol(&self, ctx: &DriverCtx, path: &str) -> DriverResult<FileNode> {
        let (rel, url) = self.resolve_target_url(path)?;
        if rel == "/" {
            return Err(DriverError::InvalidInput {
                detail: "cannot MKCOL root path '/'".to_owned(),
            });
        }
        let method = custom_method("MKCOL")?;
        let resp = self.send_with_auth(ctx, method, &url, |req| req).await?;
        let status = resp.status();
        if !status.is_success() {
            let text = read_error_snippet(resp).await;
            return Err(map_http_status(status, "file_node", &rel, &text));
        }
        let now = Utc::now();
        Ok(self.build_node(WebDavNodeSpec {
            account_id: ctx.account_id,
            rel_path: &rel,
            kind: FileNodeKind::Directory,
            size_bytes: 0,
            mime_type: None,
            blob_sha256: None,
            etag: None,
            locked_by: None,
            lock_expires_at: None,
            modified_at: now,
        }))
    }

    /// Uploads `body` using `PUT` with optional `If-Match: <etag>` and RFC 4918 `If: (<lock-token>)`.
    pub async fn put_conditional(
        &self,
        ctx: &DriverCtx,
        path: &str,
        body: Bytes,
        cond: &ConditionalUpload,
    ) -> DriverResult<FileNode> {
        if (body.len() as u64) > self.max_upload_bytes {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "upload size {} bytes exceeds WebDAV max_upload_bytes ({})",
                    body.len(),
                    self.max_upload_bytes
                ),
            });
        }
        let (rel, url) = self.resolve_target_url(path)?;
        if rel == "/" {
            return Err(DriverError::InvalidInput {
                detail: "cannot PUT directly to root directory '/'".to_owned(),
            });
        }
        if cond.if_match_etag.is_some() && cond.if_none_match_any {
            return Err(DriverError::InvalidInput {
                detail: "if_match_etag and if_none_match_any are mutually exclusive".to_owned(),
            });
        }
        let digest = sha256_hex(&body);
        let size_bytes = body.len() as u64;
        let if_header = cond
            .lock_token
            .as_deref()
            .map(build_if_lock_header)
            .transpose()?;
        let if_match_hdr = cond
            .if_match_etag
            .as_deref()
            .map(|etag| validate_header_value(etag, "If-Match"))
            .transpose()?;
        let content_type = cond
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let content_type_hdr = validate_header_value(content_type, "Content-Type")?;

        let resp = self
            .send_with_auth(ctx, Method::PUT, &url, |mut req| {
                req = req.header(CONTENT_TYPE, content_type_hdr.clone());
                if let Some(ref etag_hdr) = if_match_hdr {
                    req = req.header(IF_MATCH, etag_hdr.clone());
                } else if cond.if_none_match_any {
                    req = req.header("If-None-Match", "*");
                }
                if let Some(ref if_val) = if_header {
                    req = req.header("If", if_val.clone());
                }
                req.body(body.clone())
            })
            .await?;

        let status = resp.status();
        let response_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        if !status.is_success() {
            let text = read_error_snippet(resp).await;
            return Err(map_http_status(status, "file_node", &rel, &text));
        }

        let now = Utc::now();
        Ok(self.build_node(WebDavNodeSpec {
            account_id: ctx.account_id,
            rel_path: &rel,
            kind: FileNodeKind::File,
            size_bytes,
            mime_type: Some(content_type.to_owned()),
            blob_sha256: Some(digest),
            etag: response_etag,
            locked_by: None,
            lock_expires_at: None,
            modified_at: now,
        }))
    }

    /// Executes `MOVE` or `COPY` with strict same-origin `Destination` validation and `Overwrite: F|T`.
    pub async fn move_or_copy(
        &self,
        ctx: &DriverCtx,
        verb: &'static str,
        source_path: &str,
        dest_path: &str,
        overwrite: OverwritePolicy,
        lock_token: Option<&str>,
    ) -> DriverResult<FileNode> {
        let (src_rel, src_url) = self.resolve_target_url(source_path)?;
        let (dst_rel, raw_dst_url) = self.resolve_target_url(dest_path)?;
        if src_rel == "/" || dst_rel == "/" {
            return Err(DriverError::InvalidInput {
                detail: format!("cannot {verb} root directory '/'"),
            });
        }
        if src_rel == dst_rel {
            return Err(DriverError::InvalidInput {
                detail: format!("cannot {verb} node '{src_rel}' onto itself"),
            });
        }
        let validated_dst =
            validate_same_origin_destination(&self.base_url, &raw_dst_url, &self.root_path)?;
        let dst_hdr = validate_header_value(validated_dst.as_str(), "Destination")?;
        let method = custom_method(verb)?;
        let overwrite_hdr = match overwrite {
            OverwritePolicy::Forbid => "F",
            OverwritePolicy::Allow => "T",
        };
        let if_header = lock_token.map(build_if_lock_header).transpose()?;

        let resp = self
            .send_with_auth(ctx, method, &src_url, |mut req| {
                req = req
                    .header("Destination", dst_hdr.clone())
                    .header("Overwrite", overwrite_hdr);
                if let Some(ref if_val) = if_header {
                    req = req.header("If", if_val.clone());
                }
                req
            })
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let text = read_error_snippet(resp).await;
            return Err(map_http_status(status, "file_node", &src_rel, &text));
        }

        // Probe the destination metadata if possible so callers get fresh ETag/size.
        if let Ok(Some(stat)) = self.stat_node(ctx, &self.root_path, &dst_rel).await {
            let now = Utc::now();
            return Ok(self.build_node(WebDavNodeSpec {
                account_id: ctx.account_id,
                rel_path: &dst_rel,
                kind: stat.kind,
                size_bytes: stat.size_bytes,
                mime_type: stat.mime_type,
                blob_sha256: None,
                etag: stat.etag,
                locked_by: stat.locked_by,
                lock_expires_at: None,
                modified_at: stat.modified_at.unwrap_or(now),
            }));
        }
        let now = Utc::now();
        Ok(self.build_node(WebDavNodeSpec {
            account_id: ctx.account_id,
            rel_path: &dst_rel,
            kind: FileNodeKind::File,
            size_bytes: 0,
            mime_type: None,
            blob_sha256: None,
            etag: None,
            locked_by: None,
            lock_expires_at: None,
            modified_at: now,
        }))
    }

    /// Acquires an RFC 4918 `LOCK` (`exclusive`/`write` or `shared`/`write`) on `path`.
    pub async fn lock(
        &self,
        ctx: &DriverCtx,
        path: &str,
        request: &LockRequest,
    ) -> DriverResult<WebDavLockGrant> {
        let (rel, url) = self.resolve_target_url(path)?;
        if request.owner.len() > 1024 || request.owner.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(DriverError::InvalidInput {
                detail: "WebDAV LOCK owner exceeds length limit or contains control characters"
                    .to_owned(),
            });
        }
        let method = custom_method("LOCK")?;
        let timeout_hdr = format!("Second-{}", request.timeout_secs.max(1));
        let xml = build_lock_xml(&request.owner, request.exclusive);

        let resp = self
            .send_with_auth(ctx, method, &url, |req| {
                req.header("Depth", "0")
                    .header("Timeout", timeout_hdr.as_str())
                    .header(CONTENT_TYPE, "application/xml; charset=utf-8")
                    .body(xml.clone())
            })
            .await?;

        let status = resp.status();
        let header_token = resp
            .headers()
            .get("Lock-Token")
            .and_then(|v| v.to_str().ok())
            .map(normalize_lock_token);
        let header_timeout = resp
            .headers()
            .get("Timeout")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_lock_timeout);
        if !status.is_success() {
            let text = read_error_snippet(resp).await;
            return Err(map_http_status(status, "file_node", &rel, &text));
        }
        let body = read_body_capped(resp, MAX_WEBDAV_XML_BYTES, "WebDAV LOCK response").await?;

        let parsed_lock = parse_lock_response_xml(&body)?;
        let raw_token = header_token
            .or_else(|| parsed_lock.as_ref().and_then(|l| l.lock_token.clone()))
            .filter(|t| !t.is_empty())
            .ok_or_else(|| DriverError::Transient {
                detail: "WebDAV LOCK response omitted Lock-Token header and XML locktoken"
                    .to_owned(),
            })?;
        let lock_token = validate_lock_token(&raw_token)?;
        let timeout_secs = parsed_lock
            .as_ref()
            .and_then(|l| l.timeout_secs)
            .or(header_timeout)
            .or(Some(request.timeout_secs));
        let expires_at = timeout_secs
            .and_then(|s| i64::try_from(s).ok())
            .map(|s| Utc::now() + Duration::seconds(s));

        Ok(WebDavLockGrant {
            path: rel,
            lock_token,
            owner: parsed_lock
                .as_ref()
                .and_then(|l| l.owner.clone())
                .or_else(|| Some(request.owner.clone())),
            timeout_secs,
            expires_at,
            exclusive: parsed_lock.map_or(request.exclusive, |l| l.exclusive),
        })
    }

    /// Releases an RFC 4918 `LOCK` using `UNLOCK` + `Lock-Token: <token>`.
    pub async fn unlock(&self, ctx: &DriverCtx, path: &str, lock_token: &str) -> DriverResult<()> {
        let (rel, url) = self.resolve_target_url(path)?;
        let token = validate_lock_token(lock_token)?;
        let header_val = validate_header_value(&format!("<{token}>"), "Lock-Token")?;
        let method = custom_method("UNLOCK")?;
        let resp = self
            .send_with_auth(ctx, method, &url, |req| {
                req.header("Lock-Token", header_val.clone())
            })
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let text = read_error_snippet(resp).await;
            return Err(map_http_status(status, "file_node", &rel, &text));
        }
        Ok(())
    }

    pub(crate) async fn send_with_auth<F>(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        configure: F,
    ) -> DriverResult<reqwest::Response>
    where
        F: Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    {
        self.transport.validate_url(ctx, url)?;
        let endpoint_key = format!("webdav:{}", self.base_url.host_str().unwrap_or("unknown"));
        let breaker = ctx.runtime.circuit_breaker(&endpoint_key);
        breaker.check_allowed().map_err(DriverError::from)?;

        let auth_info = self.auth.build_header().await?;
        let mut req = self.transport.build_request(ctx, method.clone(), url)?;
        if let Some((ref hdr, _)) = auth_info {
            req = req.header(AUTHORIZATION, hdr.clone());
        }
        let req = configure(req);

        let resp = match req.send().await {
            Ok(resp) => resp,
            Err(err) => {
                if err.is_builder() {
                    return Err(DriverError::InvalidInput {
                        detail: format!(
                            "invalid WebDAV {method} '{}' HTTP request: {}",
                            url.path(),
                            err.without_url()
                        ),
                    });
                }
                breaker.record_failure();
                return Err(DriverError::Transport {
                    detail: format!(
                        "WebDAV {method} '{}' transport error: {}",
                        url.path(),
                        err.without_url()
                    ),
                });
            }
        };

        if resp.status() == StatusCode::UNAUTHORIZED
            && let FilesAuth::OAuth {
                ref broker,
                ref account_key,
                ref audience_key,
            } = self.auth
            && let Some((_, Some(ref rejected))) = auth_info
        {
            let refreshed = broker
                .refresh_after_rejection(account_key, audience_key, rejected)
                .await
                .map_err(|err| {
                    let _ = breaker.record_auth_refusal();
                    DriverError::from(err)
                })?;
            let retry_hdr = runtime_net::http_util::build_bearer_auth_header_value(&refreshed)
                .map_err(|err| DriverError::InvalidInput {
                    detail: format!("invalid refreshed Bearer header: {err}"),
                })?;
            let retry_req = configure(
                self.transport
                    .build_request(ctx, method.clone(), url)?
                    .header(AUTHORIZATION, retry_hdr),
            );
            let retry_resp = retry_req.send().await.map_err(|err| {
                if err.is_builder() {
                    return DriverError::InvalidInput {
                        detail: format!(
                            "invalid WebDAV {method} retry HTTP request: {}",
                            err.without_url()
                        ),
                    };
                }
                breaker.record_failure();
                DriverError::Transport {
                    detail: format!(
                        "WebDAV {method} retry transport error: {}",
                        err.without_url()
                    ),
                }
            })?;
            record_breaker_outcome(&breaker, retry_resp.status());
            return Ok(retry_resp);
        }

        record_breaker_outcome(&breaker, resp.status());
        Ok(resp)
    }

    pub(crate) fn entry_to_node(
        &self,
        account_id: AccountId,
        entry: &WebDavEntry,
    ) -> DriverResult<FileNode> {
        let raw_path = extract_href_path(&self.base_url, &entry.href)?;
        let rel = strip_root_prefix(&self.root_path, &raw_path)?;
        let now = Utc::now();
        let lock_owner = entry.active_lock.as_ref().and_then(|l| l.owner.clone());
        let lock_expires = entry
            .active_lock
            .as_ref()
            .and_then(|l| l.timeout_secs)
            .and_then(|s| i64::try_from(s).ok())
            .map(|s| now + Duration::seconds(s));

        Ok(self.build_node(WebDavNodeSpec {
            account_id,
            rel_path: &rel,
            kind: entry.kind,
            size_bytes: entry.content_length,
            mime_type: entry.content_type.clone(),
            blob_sha256: None,
            etag: entry.etag.clone(),
            locked_by: lock_owner,
            lock_expires_at: lock_expires,
            modified_at: entry.last_modified.unwrap_or(now),
        }))
    }

    fn build_node(&self, spec: WebDavNodeSpec<'_>) -> FileNode {
        let space_id = self.space_id(spec.account_id);
        let id = derive_node_id(spec.account_id, space_id, spec.rel_path);
        let parent_id = if spec.rel_path == "/" {
            None
        } else {
            let parent_path = spec
                .rel_path
                .rsplit_once('/')
                .map_or("/", |(p, _)| if p.is_empty() { "/" } else { p });
            Some(derive_node_id(spec.account_id, space_id, parent_path))
        };
        let name = if spec.rel_path == "/" {
            self.space_name.clone()
        } else {
            basename(spec.rel_path).to_owned()
        };
        FileNode {
            id,
            space_id,
            account_id: spec.account_id,
            parent_id,
            name,
            full_path: spec.rel_path.to_owned(),
            kind: spec.kind,
            mime_type: spec.mime_type,
            size_bytes: spec.size_bytes,
            blob_sha256: spec.blob_sha256,
            etag: spec.etag,
            locked_by: spec.locked_by,
            lock_expires_at: spec.lock_expires_at,
            modified_at: spec.modified_at,
            created_at: spec.modified_at,
        }
    }
}

struct WebDavNodeSpec<'a> {
    account_id: AccountId,
    rel_path: &'a str,
    kind: FileNodeKind,
    size_bytes: u64,
    mime_type: Option<String>,
    blob_sha256: Option<String>,
    etag: Option<String>,
    locked_by: Option<String>,
    lock_expires_at: Option<DateTime<Utc>>,
    modified_at: DateTime<Utc>,
}

fn record_breaker_outcome(breaker: &runtime_net::CircuitBreaker, status: StatusCode) {
    if status == StatusCode::UNAUTHORIZED {
        let _ = breaker.record_auth_refusal();
    } else if status.is_server_error() {
        breaker.record_failure();
    } else if status.is_success() || status == StatusCode::MULTI_STATUS {
        breaker.record_success();
    }
}

/// Validates a lock token against RFC 4918 `If:` clause/header injection and builds a `HeaderValue`.
pub(crate) fn build_if_lock_header(lock_token: &str) -> DriverResult<HeaderValue> {
    let clean = validate_lock_token(lock_token)?;
    validate_header_value(&format!("(<{clean}>)"), "If")
}

fn custom_method(verb: &str) -> DriverResult<Method> {
    Method::from_bytes(verb.as_bytes()).map_err(|err| DriverError::InvalidInput {
        detail: format!("invalid HTTP method '{verb}': {err}"),
    })
}

fn extract_href_path(base_url: &Url, href: &str) -> DriverResult<String> {
    if href.starts_with("//") {
        return Err(DriverError::InvalidInput {
            detail: format!("WebDAV href '{href}' uses forbidden protocol-relative URL"),
        });
    }
    if href.contains("://") {
        let parsed = Url::parse(href).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid WebDAV absolute href '{href}': {err}"),
        })?;
        runtime_net::http_util::validate_same_origin(base_url, &parsed).map_err(|err| {
            DriverError::InvalidInput {
                detail: format!("WebDAV href '{href}' rejected: {err}"),
            }
        })?;
        Ok(parsed.path().to_owned())
    } else {
        Ok(href.to_owned())
    }
}
