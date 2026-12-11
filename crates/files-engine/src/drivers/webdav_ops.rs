//! [`engine::FilesDriver`] and [`ExtendedFilesDriver`] trait implementations for
//! [`WebDavFilesDriver`], plus the byte-capped streaming reader [`CappedAsyncRead`].

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{CloudShareLink, CloudShareProvider, FileNode, FileSpace, FileSpaceKind};
use engine::{
    BoxAsyncRead, DriverCtx, DriverError, DriverResult, FilesCapabilities, FilesDriver,
    ShareLinkRequest, VerifiedOutbound,
};
use futures_util::TryStreamExt as _;
use reqwest::Method;
use reqwest::header::{IF_MATCH, RANGE};
use tokio::io::{AsyncRead, AsyncReadExt as _, ReadBuf};
use tokio_util::io::StreamReader;

use crate::drivers::webdav::{WebDavFilesDriver, WebDavLockGrant, build_if_lock_header};
use crate::drivers::webdav_xml::WebDavDepth;
use crate::drivers::{
    ConditionalUpload, ExtendedFilesDriver, LockRequest, OverwritePolicy, RemoteNodeStat,
    map_http_status, read_error_snippet, validate_header_value,
};
use crate::path::normalize_relative_path;

#[async_trait]
impl FilesDriver for WebDavFilesDriver {
    fn capabilities(&self) -> FilesCapabilities {
        FilesCapabilities {
            supports_locks: true,
            supports_share_links: self.share_base_url.is_some(),
            supports_server_side_copy: true,
            supports_resumable_upload: false,
        }
    }

    async fn list_spaces(&self, ctx: &DriverCtx) -> DriverResult<Vec<FileSpace>> {
        let entries = self.propfind(ctx, "/", WebDavDepth::Zero).await?;
        let root_entry = entries.first();
        let quota_used = root_entry.and_then(|e| e.quota_used_bytes);
        let quota_total = match (quota_used, root_entry.and_then(|e| e.quota_available_bytes)) {
            (Some(used), Some(avail)) => Some(used.saturating_add(avail)),
            _ => None,
        };
        let read_only = root_entry
            .and_then(|e| e.privileges.as_ref())
            .is_some_and(|privs| !privs.can_write());
        let now = Utc::now();

        Ok(vec![FileSpace {
            id: self.space_id(ctx.account_id),
            account_id: ctx.account_id,
            name: root_entry
                .and_then(|e| e.display_name.clone())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| self.space_name.clone()),
            kind: FileSpaceKind::WebDav,
            root_path: self.root_path.clone(),
            quota_used_bytes: quota_used,
            quota_total_bytes: quota_total,
            read_only,
            created_at: now,
            updated_at: now,
        }])
    }

    async fn list_children(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        parent_path: &str,
    ) -> DriverResult<Vec<FileNode>> {
        let parent_rel = normalize_relative_path(parent_path)?;
        let entries = self.propfind(ctx, &parent_rel, WebDavDepth::One).await?;
        let mut children = Vec::new();
        for entry in &entries {
            let node = self.entry_to_node(ctx.account_id, entry)?;
            if node.full_path != parent_rel {
                children.push(node);
            }
        }
        Ok(children)
    }

    async fn download_stream(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
    ) -> DriverResult<BoxAsyncRead> {
        self.download_range_capped(ctx, space_remote_id, path, None, self.max_download_bytes)
            .await
    }

    async fn upload_stream(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
        mut reader: BoxAsyncRead,
        size_bytes: Option<u64>,
    ) -> DriverResult<FileNode> {
        if let Some(declared) = size_bytes
            && declared > self.max_upload_bytes
        {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "declared upload size {declared} exceeds limit of {} bytes",
                    self.max_upload_bytes
                ),
            });
        }
        let cap = self.max_upload_bytes.saturating_add(1);
        let mut buf = Vec::new();
        reader
            .as_mut()
            .take(cap)
            .read_to_end(&mut buf)
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("failed to read upload stream: {err}"),
            })?;
        if (buf.len() as u64) > self.max_upload_bytes {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "upload stream exceeds limit of {} bytes",
                    self.max_upload_bytes
                ),
            });
        }
        self.upload_bytes_conditional(
            ctx,
            space_remote_id,
            path,
            Bytes::from(buf),
            &ConditionalUpload::default(),
        )
        .await
    }

    async fn delete_node(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
    ) -> DriverResult<()> {
        self.delete_node_conditional(ctx, space_remote_id, path, None, None)
            .await
    }

    async fn create_share_link(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<ShareLinkRequest>,
    ) -> DriverResult<CloudShareLink> {
        let Some(ref share_base) = self.share_base_url else {
            return Err(DriverError::NotSupported {
                detail: "WebDAV endpoint does not have a share_base_url configured".to_owned(),
            });
        };
        let req = outbound.into_payload();
        let share_id = format!("shr_{}", uuid::Uuid::now_v7());
        let mut share_url = share_base.clone();
        let base_path = share_url.path().trim_end_matches('/');
        share_url.set_path(&format!("{base_path}/{share_id}"));

        Ok(CloudShareLink {
            id: share_id,
            account_id: ctx.account_id,
            provider: CloudShareProvider::WebDav,
            file_node_id: Some(req.node_id),
            filename: req.filename,
            size_bytes: 0,
            url: share_url.to_string(),
            password_protected: req.password.is_some(),
            expires_at: req.expires_at,
            revoked: false,
            created_at: Utc::now(),
        })
    }

    async fn revoke_share_link(&self, _ctx: &DriverCtx, _link_id: &str) -> DriverResult<()> {
        if self.share_base_url.is_none() {
            return Err(DriverError::NotSupported {
                detail: "WebDAV endpoint does not have a share_base_url configured".to_owned(),
            });
        }
        Ok(())
    }
}

#[async_trait]
impl ExtendedFilesDriver for WebDavFilesDriver {
    async fn stat_node(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
    ) -> DriverResult<Option<RemoteNodeStat>> {
        let rel = normalize_relative_path(path)?;
        match self.propfind(ctx, &rel, WebDavDepth::Zero).await {
            Ok(entries) => {
                let Some(entry) = entries.first() else {
                    return Ok(None);
                };
                Ok(Some(RemoteNodeStat {
                    full_path: rel,
                    kind: entry.kind,
                    size_bytes: entry.content_length,
                    etag: entry.etag.clone(),
                    mime_type: entry.content_type.clone(),
                    modified_at: entry.last_modified,
                    locked_by: entry.active_lock.as_ref().and_then(|l| l.owner.clone()),
                    lock_token: entry
                        .active_lock
                        .as_ref()
                        .and_then(|l| l.lock_token.clone()),
                    privileges: entry.privileges.clone(),
                }))
            }
            Err(DriverError::NotFound { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn mkdir(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
    ) -> DriverResult<FileNode> {
        self.mkcol(ctx, path).await
    }

    async fn upload_bytes_conditional(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
        body: Bytes,
        cond: &ConditionalUpload,
    ) -> DriverResult<FileNode> {
        self.put_conditional(ctx, path, body, cond).await
    }

    async fn move_node(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        source_path: &str,
        dest_path: &str,
        overwrite: OverwritePolicy,
        lock_token: Option<&str>,
    ) -> DriverResult<FileNode> {
        self.move_or_copy(ctx, "MOVE", source_path, dest_path, overwrite, lock_token)
            .await
    }

    async fn copy_node(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        source_path: &str,
        dest_path: &str,
        overwrite: OverwritePolicy,
    ) -> DriverResult<FileNode> {
        self.move_or_copy(ctx, "COPY", source_path, dest_path, overwrite, None)
            .await
    }

    async fn delete_node_conditional(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
        if_match_etag: Option<&str>,
        lock_token: Option<&str>,
    ) -> DriverResult<()> {
        let (rel, url) = self.resolve_target_url(path)?;
        if rel == "/" {
            return Err(DriverError::InvalidInput {
                detail: "refusing to DELETE file space root '/'".to_owned(),
            });
        }
        let if_match_hdr = if_match_etag
            .map(|etag| validate_header_value(etag, "If-Match"))
            .transpose()?;
        let if_header = lock_token.map(build_if_lock_header).transpose()?;
        let resp = self
            .send_with_auth(ctx, Method::DELETE, &url, |mut req| {
                if let Some(ref etag_hdr) = if_match_hdr {
                    req = req.header(IF_MATCH, etag_hdr.clone());
                }
                if let Some(ref if_val) = if_header {
                    req = req.header("If", if_val.clone());
                }
                req
            })
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let text = read_error_snippet(resp).await;
            return Err(map_http_status(status, "file_node", &rel, &text));
        }
        Ok(())
    }

    async fn download_range_capped(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
        range: Option<(u64, u64)>,
        max_bytes: u64,
    ) -> DriverResult<BoxAsyncRead> {
        let effective_cap = max_bytes.min(self.max_download_bytes);
        if let Some((start, end)) = range {
            if end < start {
                return Err(DriverError::InvalidInput {
                    detail: format!("invalid byte range {start}..={end}"),
                });
            }
            let requested_len = end.saturating_sub(start).saturating_add(1);
            if requested_len > effective_cap {
                return Err(DriverError::InvalidInput {
                    detail: format!(
                        "requested byte range ({requested_len} bytes) exceeds cap ({effective_cap} bytes)"
                    ),
                });
            }
        }
        let (rel, url) = self.resolve_target_url(path)?;
        let range_hdr = range.map(|(s, e)| format!("bytes={s}-{e}"));
        let resp = self
            .send_with_auth(ctx, Method::GET, &url, |mut req| {
                if let Some(ref r) = range_hdr {
                    req = req.header(RANGE, r.as_str());
                }
                req
            })
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let text = read_error_snippet(resp).await;
            return Err(map_http_status(status, "file_node", &rel, &text));
        }
        if let Some(cl) = resp.content_length()
            && cl > effective_cap
        {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "WebDAV download Content-Length ({cl} bytes) exceeds cap ({effective_cap} bytes)"
                ),
            });
        }

        let byte_stream = resp.bytes_stream().map_err(|err| {
            io::Error::other(format!(
                "WebDAV download stream error: {}",
                err.without_url()
            ))
        });
        let reader = StreamReader::new(byte_stream);
        Ok(Box::pin(CappedAsyncRead::new(reader, effective_cap)))
    }

    async fn lock_node(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
        request: &LockRequest,
    ) -> DriverResult<WebDavLockGrant> {
        self.lock(ctx, path, request).await
    }

    async fn unlock_node(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
        lock_token: &str,
    ) -> DriverResult<()> {
        self.unlock(ctx, path, lock_token).await
    }
}

/// Streaming wrapper enforcing an exact upper byte cap (`io::ErrorKind::InvalidData` on overflow).
pub(crate) struct CappedAsyncRead<R> {
    inner: R,
    remaining: u64,
}

impl<R> CappedAsyncRead<R> {
    pub(crate) const fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            remaining: max_bytes,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for CappedAsyncRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let read = (buf.filled().len() - before) as u64;
                if read > self.remaining {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "download stream exceeded maximum byte cap",
                    )));
                }
                self.remaining -= read;
                Poll::Ready(Ok(()))
            }
        }
    }
}
