//! Files protocol drivers (`webdav`, `jmap_files`), shared SSRF-safe HTTP transport,
//! authentication helpers, and extended protocol operations trait.

pub mod jmap_files;
mod jmap_files_ops;
pub mod webdav;
mod webdav_ops;
pub mod webdav_xml;

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{FileNode, FileNodeKind};
use engine::{BoxAsyncRead, DriverCtx, DriverError, DriverResult, FilesDriver};
use reqwest::header::HeaderValue;
use reqwest::{Method, StatusCode};
use runtime_net::http_util::{self, HttpUtilError};
use serde::{Deserialize, Serialize};
use url::Url;

/// Object-safe bridge to [`runtime_net::TokenBroker`] for single-flight OAuth token refresh.
pub use runtime_net::OAuthTokenProvider as FilesTokenProvider;

pub use jmap_files::{
    CAPABILITY_FILENODE, JmapFileNode, JmapFileNodeChanges, JmapFileNodeQuery, JmapFilesConfig,
    JmapFilesDriver,
};
pub use webdav::{WebDavConfig, WebDavFilesDriver, WebDavLockGrant};
pub use webdav_xml::{WebDavActiveLock, WebDavDepth, WebDavEntry, WebDavPrivileges};

/// Authentication strategy shared across files drivers (WebDAV / JMAP).
#[derive(Clone)]
pub enum FilesAuth {
    /// Unauthenticated endpoint (primarily local or anonymous read-only shares).
    None,
    /// Static HTTP `Authorization: Bearer <token>`.
    Bearer(String),
    /// HTTP Basic credentials (RFC 7617), common on Nextcloud/SabreDAV/ownCloud WebDAV.
    Basic { username: String, password: String },
    /// Managed OAuth 2.0 credentials backed by `runtime-net`'s `TokenBroker`.
    OAuth {
        broker: Arc<dyn FilesTokenProvider>,
        account_key: String,
        audience_key: String,
    },
}

impl std::fmt::Debug for FilesAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("FilesAuth::None"),
            Self::Bearer(_) => f.write_str("FilesAuth::Bearer(<redacted>)"),
            Self::Basic { username, .. } => f
                .debug_struct("FilesAuth::Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::OAuth {
                account_key,
                audience_key,
                ..
            } => f
                .debug_struct("FilesAuth::OAuth")
                .field("account_key", account_key)
                .field("audience_key", audience_key)
                .finish(),
        }
    }
}

impl FilesAuth {
    /// Produces the sensitive HTTP `Authorization` header value (if configured) and optional raw
    /// OAuth token for single-flight 401 refresh.
    pub(crate) async fn build_header(&self) -> DriverResult<Option<(HeaderValue, Option<String>)>> {
        match self {
            Self::None => Ok(None),
            Self::Bearer(token) => {
                let value = http_util::build_bearer_auth_header_value(token).map_err(|err| {
                    DriverError::InvalidInput {
                        detail: err.to_string(),
                    }
                })?;
                Ok(Some((value, None)))
            }
            Self::Basic { username, password } => {
                let value = http_util::build_basic_auth_header_value(username, password).map_err(
                    |err| DriverError::InvalidInput {
                        detail: err.to_string(),
                    },
                )?;
                Ok(Some((value, None)))
            }
            Self::OAuth {
                broker,
                account_key,
                audience_key,
            } => {
                let token = broker
                    .get_access_token(account_key, audience_key)
                    .await
                    .map_err(DriverError::from)?;
                let value = http_util::build_bearer_auth_header_value(&token).map_err(|err| {
                    DriverError::InvalidInput {
                        detail: err.to_string(),
                    }
                })?;
                Ok(Some((value, Some(token))))
            }
        }
    }
}

/// Pluggable HTTP transport enabling SSRF-hardened [`RuntimeNetFilesTransport`] in production
/// and controlled loopback clients in mock-server integration tests.
pub trait FilesHttpTransport: Send + Sync {
    /// Pre-validates a URL against this transport's SSRF / scheme policy.
    fn validate_url(&self, _ctx: &DriverCtx, url: &Url) -> DriverResult<()> {
        validate_http_scheme(url)
    }

    /// Builds a `reqwest::RequestBuilder` for `(method, url)`.
    fn build_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder>;
}

/// Default production transport delegating strictly to `ctx.runtime.http_client()`
/// (SSRF IP/DNS validation, redirects disabled, rustls TLS).
#[derive(Debug, Default, Clone, Copy)]
pub struct RuntimeNetFilesTransport;

impl FilesHttpTransport for RuntimeNetFilesTransport {
    fn validate_url(&self, ctx: &DriverCtx, url: &Url) -> DriverResult<()> {
        ctx.runtime
            .policy()
            .verify_url(url)
            .map_err(DriverError::from)
    }

    fn build_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder> {
        ctx.runtime
            .http_client()
            .request(method, url)
            .map_err(DriverError::from)
    }
}

/// Explicit `reqwest::Client` transport for controlled loopback/mock testing.
#[derive(Debug, Clone)]
pub struct DirectReqwestFilesTransport {
    client: reqwest::Client,
}

impl DirectReqwestFilesTransport {
    #[must_use]
    pub const fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl FilesHttpTransport for DirectReqwestFilesTransport {
    fn build_request(
        &self,
        _ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder> {
        validate_http_scheme(url)?;
        Ok(self.client.request(method, url.clone()))
    }
}

pub(crate) fn validate_http_scheme(url: &Url) -> DriverResult<()> {
    http_util::validate_http_url(url).map_err(|err| DriverError::InvalidInput {
        detail: err.to_string(),
    })
}

/// Maximum bytes read from an upstream HTTP error response body for diagnostic snippets.
const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;

/// Maximum permitted WebDAV lock token byte length.
const MAX_LOCK_TOKEN_BYTES: usize = 1024;

/// Streams an HTTP response body into memory while enforcing a strict `max_bytes` upper bound.
pub(crate) async fn read_body_capped(
    resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> DriverResult<Bytes> {
    http_util::read_bounded_bytes(resp, max_bytes)
        .await
        .map(Bytes::from)
        .map_err(|err| match err {
            HttpUtilError::Transport(detail) => DriverError::Transport {
                detail: format!("failed reading {label}: {detail}"),
            },
            other => DriverError::InvalidInput {
                detail: format!("{label}: {other}"),
            },
        })
}

/// Reads at most 8 KiB of an HTTP error response body as a lossy UTF-8 diagnostic string.
pub(crate) async fn read_error_snippet(resp: reqwest::Response) -> String {
    let out = http_util::read_truncated_bytes(resp, MAX_ERROR_BODY_BYTES).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// Validates a non-empty HTTP header value, rejecting CR/LF/NUL/control bytes up front.
pub(crate) fn validate_header_value(raw: &str, label: &'static str) -> DriverResult<HeaderValue> {
    http_util::validate_header_value(label, raw).map_err(|err| DriverError::InvalidInput {
        detail: err.to_string(),
    })?;
    HeaderValue::from_str(raw).map_err(|err| DriverError::InvalidInput {
        detail: format!("invalid {label} header value: {err}"),
    })
}

/// Validates and normalizes an RFC 4918 WebDAV lock token, blocking header/clause injection
/// (`<`, `>`, `(`, `)`, whitespace, CR/LF, and control characters).
pub(crate) fn validate_lock_token(raw: &str) -> DriverResult<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .map_or(trimmed, str::trim);
    if stripped.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "WebDAV lock token must not be empty".to_owned(),
        });
    }
    if stripped.len() > MAX_LOCK_TOKEN_BYTES {
        return Err(DriverError::InvalidInput {
            detail: format!("WebDAV lock token exceeds {MAX_LOCK_TOKEN_BYTES} bytes"),
        });
    }
    if stripped.bytes().any(|b| {
        !(0x21..=0x7e).contains(&b) || matches!(b, b'<' | b'>' | b'(' | b')' | b'"' | b'\\')
    }) {
        return Err(DriverError::InvalidInput {
            detail: "WebDAV lock token contains forbidden delimiter or control characters"
                .to_owned(),
        });
    }
    Ok(stripped.to_owned())
}

/// Overwrite behavior for `MOVE` / `COPY` file mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverwritePolicy {
    /// Fail with `412 Precondition Failed` if destination already exists (`Overwrite: F`).
    #[default]
    Forbid,
    /// Allow overwriting an existing destination (`Overwrite: T`).
    Allow,
}

/// Conditional upload parameters supporting optimistic ETag CAS and RFC 4918 lock tokens.
#[derive(Debug, Clone, Default)]
pub struct ConditionalUpload {
    pub content_type: Option<String>,
    pub if_match_etag: Option<String>,
    pub if_none_match_any: bool,
    pub lock_token: Option<String>,
}

/// Lock acquisition parameters for WebDAV RFC 4918 `LOCK`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockRequest {
    pub owner: String,
    pub timeout_secs: u64,
    pub exclusive: bool,
}

impl Default for LockRequest {
    fn default() -> Self {
        Self {
            owner: "corvus-files-engine".to_owned(),
            timeout_secs: 600,
            exclusive: true,
        }
    }
}

/// Lightweight remote probe result used by `stat_node` and crash-safe `uncertain` reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteNodeStat {
    pub full_path: String,
    pub kind: FileNodeKind,
    pub size_bytes: u64,
    pub etag: Option<String>,
    pub mime_type: Option<String>,
    pub modified_at: Option<DateTime<Utc>>,
    pub locked_by: Option<String>,
    pub lock_token: Option<String>,
    pub privileges: Option<WebDavPrivileges>,
}

/// Extended protocol operations built on top of [`engine::FilesDriver`] for WebDAV (`MKCOL`,
/// conditional `PUT`, `MOVE`, `COPY`, `LOCK`/`UNLOCK`, `PROPFIND Depth: 0`, `Range GET`)
/// and JMAP `FileNode` (`FileNode/set` folder/move/copy/rename).
#[async_trait]
pub trait ExtendedFilesDriver: FilesDriver {
    /// Probes metadata for a single node (`PROPFIND Depth: 0` / `FileNode/get`), returning
    /// `Ok(None)` when the remote resource does not exist.
    async fn stat_node(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
    ) -> DriverResult<Option<RemoteNodeStat>>;

    /// Creates a directory (`MKCOL` / `FileNode/set` folder).
    async fn mkdir(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
    ) -> DriverResult<FileNode>;

    /// Uploads a byte buffer with optional ETag `If-Match` / WebDAV `If: (<lock-token>)` guards.
    async fn upload_bytes_conditional(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
        body: Bytes,
        cond: &ConditionalUpload,
    ) -> DriverResult<FileNode>;

    /// Moves or renames a file/directory within the same space.
    async fn move_node(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        source_path: &str,
        dest_path: &str,
        overwrite: OverwritePolicy,
        lock_token: Option<&str>,
    ) -> DriverResult<FileNode>;

    /// Copies a file/directory within the same space (WebDAV `COPY` / JMAP `blobId` dedup).
    async fn copy_node(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        source_path: &str,
        dest_path: &str,
        overwrite: OverwritePolicy,
    ) -> DriverResult<FileNode>;

    /// Deletes a node with optional ETag `If-Match` and/or WebDAV `If: (<lock-token>)` guard.
    async fn delete_node_conditional(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
        if_match_etag: Option<&str>,
        lock_token: Option<&str>,
    ) -> DriverResult<()>;

    /// Downloads a byte range (or full stream when `range` is `None`) with an upper size cap.
    async fn download_range_capped(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
        range: Option<(u64, u64)>,
        max_bytes: u64,
    ) -> DriverResult<BoxAsyncRead>;

    /// Acquires an exclusive/shared write lock (WebDAV RFC 4918 `LOCK`).
    async fn lock_node(
        &self,
        _ctx: &DriverCtx,
        _space_remote_id: &str,
        _path: &str,
        _request: &LockRequest,
    ) -> DriverResult<WebDavLockGrant> {
        Err(DriverError::NotSupported {
            detail: "driver does not support file locks".to_owned(),
        })
    }

    /// Releases a previously acquired lock (WebDAV RFC 4918 `UNLOCK`).
    async fn unlock_node(
        &self,
        _ctx: &DriverCtx,
        _space_remote_id: &str,
        _path: &str,
        _lock_token: &str,
    ) -> DriverResult<()> {
        Err(DriverError::NotSupported {
            detail: "driver does not support file locks".to_owned(),
        })
    }
}

/// Maps an unexpected upstream HTTP status into canonical [`DriverError`].
#[must_use]
pub fn map_http_status(
    status: StatusCode,
    resource: &'static str,
    id: &str,
    body: &str,
) -> DriverError {
    let snippet: String = body.chars().take(240).collect();
    match status.as_u16() {
        401 | 403 => DriverError::AuthRequired {
            detail: format!("HTTP {status} for {resource} '{id}': {snippet}"),
        },
        404 => DriverError::NotFound {
            resource,
            id: id.to_owned(),
        },
        405 | 501 => DriverError::NotSupported {
            detail: format!("HTTP {status} for {resource} '{id}': {snippet}"),
        },
        409 | 423 => DriverError::Conflict {
            detail: format!("HTTP {status} for {resource} '{id}': {snippet}"),
        },
        412 => DriverError::PreconditionFailed {
            detail: format!("HTTP 412 precondition failed for {resource} '{id}': {snippet}"),
        },
        413 | 400 | 422 => DriverError::InvalidInput {
            detail: format!("HTTP {status} for {resource} '{id}': {snippet}"),
        },
        429 => DriverError::RateLimited {
            detail: format!("HTTP 429 rate limited for {resource} '{id}'"),
            retry_after_secs: None,
        },
        500..=599 => DriverError::Transient {
            detail: format!("HTTP {status} upstream server error for {resource} '{id}': {snippet}"),
        },
        _ => DriverError::Transport {
            detail: format!("unexpected HTTP {status} for {resource} '{id}': {snippet}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runtime_net::NetError;

    struct StaticOAuthProvider;

    #[async_trait]
    impl FilesTokenProvider for StaticOAuthProvider {
        async fn get_access_token(
            &self,
            _account_key: &str,
            _audience_key: &str,
        ) -> Result<String, NetError> {
            Ok("files_oauth_tok".to_owned())
        }

        async fn refresh_after_rejection(
            &self,
            _account_key: &str,
            _audience_key: &str,
            _rejected_token: &str,
        ) -> Result<String, NetError> {
            Ok("files_oauth_refreshed".to_owned())
        }
    }

    #[tokio::test]
    async fn files_auth_basic_enforces_rfc7617_and_rejects_control_chars() {
        let valid = FilesAuth::Basic {
            username: "alice".to_owned(),
            password: "secret:with:colon".to_owned(),
        };
        let (hdr, oauth) = valid
            .build_header()
            .await
            .expect("valid basic auth")
            .expect("header present");
        assert!(hdr.is_sensitive());
        assert!(hdr.to_str().expect("ascii header").starts_with("Basic "));
        assert!(oauth.is_none());

        let bearer = FilesAuth::Bearer("tok_files".to_owned());
        let (bearer_hdr, bearer_oauth) = bearer
            .build_header()
            .await
            .expect("valid bearer auth")
            .expect("header present");
        assert!(bearer_hdr.is_sensitive());
        assert_eq!(
            bearer_hdr.to_str().expect("ascii header"),
            "Bearer tok_files"
        );
        assert!(bearer_oauth.is_none());

        let oauth_auth = FilesAuth::OAuth {
            broker: Arc::new(StaticOAuthProvider),
            account_key: "acct".to_owned(),
            audience_key: "aud".to_owned(),
        };
        let (oauth_hdr, tok) = oauth_auth
            .build_header()
            .await
            .expect("valid oauth auth")
            .expect("header present");
        assert!(oauth_hdr.is_sensitive());
        assert_eq!(
            oauth_hdr.to_str().expect("ascii header"),
            "Bearer files_oauth_tok"
        );
        assert_eq!(tok.as_deref(), Some("files_oauth_tok"));

        for (user, pass) in [
            ("", "pass"),
            ("alice:bob", "pass"),
            ("alice\r\nX-Evil: 1", "pass"),
            ("alice\0", "pass"),
            ("alice", "pass\r\n"),
            ("alice", "pass\0"),
        ] {
            let auth = FilesAuth::Basic {
                username: user.to_owned(),
                password: pass.to_owned(),
            };
            assert!(
                matches!(
                    auth.build_header().await,
                    Err(DriverError::InvalidInput { .. })
                ),
                "expected InvalidInput for user={user:?}, pass={pass:?}"
            );
        }

        for bad_tok in ["", "tok with space", "tok\r\nX: 1", "tok\0"] {
            let auth = FilesAuth::Bearer(bad_tok.to_owned());
            assert!(
                matches!(
                    auth.build_header().await,
                    Err(DriverError::InvalidInput { .. })
                ),
                "expected InvalidInput for bearer={bad_tok:?}"
            );
        }
    }
}
