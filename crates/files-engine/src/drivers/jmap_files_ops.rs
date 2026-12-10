//! [`engine::FilesDriver`] and [`ExtendedFilesDriver`] trait implementations for
//! [`JmapFilesDriver`].

use std::io;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{
    CloudShareLink, CloudShareProvider, FileNode, FileNodeKind, FileSpace, FileSpaceKind,
};
use drivers_jmap::Invocation;
use engine::{
    BoxAsyncRead, DriverCtx, DriverError, DriverResult, FilesCapabilities, FilesDriver,
    ShareLinkRequest, VerifiedOutbound,
};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt as _;
use url::Url;

use crate::drivers::jmap_files::{
    CAPABILITY_FILENODE_SHARE, FileNodeSetResp, JmapFileNode, JmapFilesDriver, check_set_errors,
};
use crate::drivers::webdav_ops::CappedAsyncRead;
use crate::drivers::{
    ConditionalUpload, ExtendedFilesDriver, OverwritePolicy, RemoteNodeStat, validate_http_scheme,
};
use crate::path::{normalize_relative_path, sha256_hex, split_parent_and_name};

#[async_trait]
impl FilesDriver for JmapFilesDriver {
    fn capabilities(&self) -> FilesCapabilities {
        let supports_share_links = self.client.cached_session().is_some_and(|s| {
            s.has_capability(CAPABILITY_FILENODE_SHARE)
                || s.accounts.values().any(|a| {
                    a.account_capabilities
                        .contains_key(CAPABILITY_FILENODE_SHARE)
                })
        });
        FilesCapabilities {
            supports_locks: false,
            supports_share_links,
            supports_server_side_copy: true,
            supports_resumable_upload: false,
        }
    }

    async fn list_spaces(&self, ctx: &DriverCtx) -> DriverResult<Vec<FileSpace>> {
        let (session, jmap_acc) = self.resolve_filenode_session(ctx).await?;
        let acct_info = session.accounts.get(&jmap_acc);
        let now = Utc::now();
        Ok(vec![FileSpace {
            id: self.space_id(ctx.account_id, &jmap_acc),
            account_id: ctx.account_id,
            name: acct_info
                .map(|a| a.name.clone())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| self.space_name.clone()),
            kind: FileSpaceKind::Jmap,
            root_path: "/".to_owned(),
            quota_used_bytes: None,
            quota_total_bytes: None,
            read_only: acct_info.is_some_and(|a| a.is_read_only),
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
        let norm_parent = normalize_relative_path(parent_path)?;
        let (_session, jmap_acc, nodes, path_by_id) = self.load_tree_index(ctx).await?;
        let target_parent_id = Self::resolve_parent_id(&nodes, &path_by_id, &norm_parent)?;

        let mut children = Vec::new();
        for node in &nodes {
            if node.name.is_empty() || node.name == "/" {
                continue;
            }
            if node.parent_id == target_parent_id
                && let Some(full_path) = path_by_id.get(&node.id)
            {
                children.push(self.to_core_node(ctx.account_id, &jmap_acc, node, full_path, None));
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
        self.download_range_capped(ctx, space_remote_id, path, None, self.max_upload_bytes)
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
                    "declared JMAP upload size {declared} exceeds cap ({})",
                    self.max_upload_bytes
                ),
            });
        }
        let mut buf = Vec::new();
        reader
            .as_mut()
            .take(self.max_upload_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("failed to read JMAP upload stream: {err}"),
            })?;
        if (buf.len() as u64) > self.max_upload_bytes {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "JMAP upload stream exceeds cap ({} bytes)",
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
        let (session, jmap_acc) = self.resolve_filenode_session(ctx).await?;
        if !session.account_has_capability(&jmap_acc, CAPABILITY_FILENODE_SHARE) {
            return Err(DriverError::NotSupported {
                detail: "JMAP server does not advertise urn:ietf:params:jmap:filenode:share"
                    .to_owned(),
            });
        }
        let req = outbound.into_payload();
        let using = Self::using_caps(&session, &jmap_acc, true);
        let resp = self
            .client
            .call_batch_submission(
                ctx,
                using,
                vec![Invocation::new(
                    "FileNodeShare/set",
                    json!({
                        "accountId": jmap_acc,
                        "create": {
                            "s1": {
                                "fileNodeId": req.node_id.to_string(),
                                "filename": req.filename,
                                "expiresAt": req.expires_at,
                                "passwordProtected": req.password.is_some(),
                            }
                        }
                    }),
                    "sh0",
                )],
            )
            .await?;
        let parsed: FileNodeSetResp = resp.take_method_response("FileNodeShare/set", "sh0")?;
        check_set_errors(&parsed)?;
        let created = parsed
            .created
            .get("s1")
            .ok_or_else(|| DriverError::Transient {
                detail: "FileNodeShare/set did not return created share object".to_owned(),
            })?;
        let share_id = created
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("shr_jmap")
            .to_owned();
        let url = created
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| DriverError::Transient {
                detail: "FileNodeShare/set response missing share url".to_owned(),
            })?
            .to_owned();
        let parsed_url = Url::parse(&url).map_err(|err| DriverError::InvalidInput {
            detail: format!("FileNodeShare/set returned invalid share url '{url}': {err}"),
        })?;
        validate_http_scheme(&parsed_url)?;

        Ok(CloudShareLink {
            id: share_id,
            account_id: ctx.account_id,
            provider: CloudShareProvider::Jmap,
            file_node_id: Some(req.node_id),
            filename: req.filename,
            size_bytes: created
                .get("sizeBytes")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            url,
            password_protected: req.password.is_some(),
            expires_at: req.expires_at,
            revoked: false,
            created_at: Utc::now(),
        })
    }

    async fn revoke_share_link(&self, ctx: &DriverCtx, link_id: &str) -> DriverResult<()> {
        let (session, jmap_acc) = self.resolve_filenode_session(ctx).await?;
        if !session.account_has_capability(&jmap_acc, CAPABILITY_FILENODE_SHARE) {
            return Err(DriverError::NotSupported {
                detail: "JMAP server does not advertise urn:ietf:params:jmap:filenode:share"
                    .to_owned(),
            });
        }
        let using = Self::using_caps(&session, &jmap_acc, true);
        let resp = self
            .client
            .call_batch_submission(
                ctx,
                using,
                vec![Invocation::new(
                    "FileNodeShare/set",
                    json!({
                        "accountId": jmap_acc,
                        "destroy": [link_id],
                    }),
                    "sh1",
                )],
            )
            .await?;
        let parsed: FileNodeSetResp = resp.take_method_response("FileNodeShare/set", "sh1")?;
        check_set_errors(&parsed)?;
        Ok(())
    }
}

#[async_trait]
impl ExtendedFilesDriver for JmapFilesDriver {
    async fn stat_node(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
    ) -> DriverResult<Option<RemoteNodeStat>> {
        let norm = normalize_relative_path(path)?;
        if norm == "/" {
            return Ok(Some(RemoteNodeStat {
                full_path: "/".to_owned(),
                kind: FileNodeKind::Directory,
                size_bytes: 0,
                etag: None,
                mime_type: None,
                modified_at: None,
                locked_by: None,
                lock_token: None,
                privileges: None,
            }));
        }
        let (_session, _acc, found, _) = self.find_node_by_path(ctx, &norm).await?;
        Ok(found.map(|n| RemoteNodeStat {
            full_path: norm,
            kind: if n.is_directory() {
                FileNodeKind::Directory
            } else {
                FileNodeKind::File
            },
            size_bytes: n.size.unwrap_or(0),
            etag: n.etag.or(n.blob_id),
            mime_type: n.mime_type,
            modified_at: n.modified,
            locked_by: None,
            lock_token: None,
            privileges: None,
        }))
    }

    async fn mkdir(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
    ) -> DriverResult<FileNode> {
        let norm = normalize_relative_path(path)?;
        let (parent_path, name) = split_parent_and_name(&norm)?;
        let (session, jmap_acc, nodes, path_by_id) = self.load_tree_index(ctx).await?;
        let parent_id = Self::resolve_parent_id(&nodes, &path_by_id, &parent_path)?;

        let created = self
            .filenode_set(
                ctx,
                &session,
                &jmap_acc,
                Some(json!({
                    "dir0": {
                        "parentId": parent_id,
                        "name": name,
                        "blobId": Value::Null,
                        "type": Value::Null,
                    }
                })),
                None,
                None,
            )
            .await?;

        let new_id = created
            .created
            .get("dir0")
            .and_then(|v| v.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| DriverError::Transient {
                detail: "FileNode/set mkdir did not return created id".to_owned(),
            })?
            .to_owned();
        let now = Utc::now();
        let jmap_node = JmapFileNode {
            id: new_id,
            parent_id,
            blob_id: None,
            size: Some(0),
            name,
            mime_type: None,
            created: Some(now),
            modified: Some(now),
            accessed: None,
            executable: false,
            etag: None,
        };
        Ok(self.to_core_node(ctx.account_id, &jmap_acc, &jmap_node, &norm, None))
    }

    async fn upload_bytes_conditional(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
        body: Bytes,
        cond: &ConditionalUpload,
    ) -> DriverResult<FileNode> {
        if (body.len() as u64) > self.max_upload_bytes {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "JMAP upload size {} bytes exceeds cap ({})",
                    body.len(),
                    self.max_upload_bytes
                ),
            });
        }
        if cond.if_match_etag.is_some() && cond.if_none_match_any {
            return Err(DriverError::InvalidInput {
                detail: "if_match_etag and if_none_match_any are mutually exclusive".to_owned(),
            });
        }
        let norm = normalize_relative_path(path)?;
        let (parent_path, name) = split_parent_and_name(&norm)?;
        let (session, jmap_acc, nodes, path_by_id) = self.load_tree_index(ctx).await?;
        let existing = nodes
            .iter()
            .find(|n| path_by_id.get(&n.id).is_some_and(|p| p == &norm))
            .cloned();

        if let Some(ref expected_etag) = cond.if_match_etag {
            let current_etag = existing
                .as_ref()
                .and_then(|n| n.etag.as_deref().or(n.blob_id.as_deref()));
            if current_etag != Some(expected_etag.as_str()) {
                return Err(DriverError::PreconditionFailed {
                    detail: format!(
                        "JMAP FileNode '{norm}' ETag mismatch (expected '{expected_etag}', got '{current_etag:?}')"
                    ),
                });
            }
        }
        if cond.if_none_match_any && existing.is_some() {
            return Err(DriverError::PreconditionFailed {
                detail: format!("JMAP FileNode '{norm}' already exists"),
            });
        }

        let parent_id = Self::resolve_parent_id(&nodes, &path_by_id, &parent_path)?;
        let content_type = cond
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let digest = sha256_hex(&body);
        let size_bytes = body.len() as u64;
        let blob = self
            .client
            .upload_blob(ctx, &jmap_acc, content_type, body)
            .await?;

        let now = Utc::now();
        let (remote_id, etag) = if let Some(prev) = existing {
            let set_resp = self
                .filenode_set(
                    ctx,
                    &session,
                    &jmap_acc,
                    None,
                    Some(json!({
                        prev.id.clone(): {
                            "blobId": blob.blob_id,
                            "type": content_type,
                            "size": blob.size,
                        }
                    })),
                    None,
                )
                .await?;
            let new_etag = set_resp
                .updated
                .get(&prev.id)
                .and_then(|v| v.get("etag"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| Some(blob.blob_id.clone()));
            (prev.id, new_etag)
        } else {
            let set_resp = self
                .filenode_set(
                    ctx,
                    &session,
                    &jmap_acc,
                    Some(json!({
                        "file0": {
                            "parentId": parent_id,
                            "name": name,
                            "blobId": blob.blob_id,
                            "type": content_type,
                            "size": blob.size,
                        }
                    })),
                    None,
                    None,
                )
                .await?;
            let created_obj =
                set_resp
                    .created
                    .get("file0")
                    .ok_or_else(|| DriverError::Transient {
                        detail: "FileNode/set create did not return created object".to_owned(),
                    })?;
            let id = created_obj
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| DriverError::Transient {
                    detail: "FileNode/set created object missing id".to_owned(),
                })?
                .to_owned();
            let etag = created_obj
                .get("etag")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| Some(blob.blob_id.clone()));
            (id, etag)
        };

        let jmap_node = JmapFileNode {
            id: remote_id,
            parent_id,
            blob_id: Some(blob.blob_id),
            size: Some(size_bytes),
            name,
            mime_type: Some(content_type.to_owned()),
            created: Some(now),
            modified: Some(now),
            accessed: None,
            executable: false,
            etag,
        };
        Ok(self.to_core_node(ctx.account_id, &jmap_acc, &jmap_node, &norm, Some(digest)))
    }

    async fn move_node(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        source_path: &str,
        dest_path: &str,
        overwrite: OverwritePolicy,
        _lock_token: Option<&str>,
    ) -> DriverResult<FileNode> {
        let src_norm = normalize_relative_path(source_path)?;
        let dst_norm = normalize_relative_path(dest_path)?;
        if src_norm == dst_norm {
            return Err(DriverError::InvalidInput {
                detail: format!("cannot move JMAP FileNode '{src_norm}' onto itself"),
            });
        }
        let (dst_parent_path, dst_name) = split_parent_and_name(&dst_norm)?;

        let (session, jmap_acc, nodes, path_by_id) = self.load_tree_index(ctx).await?;
        let src_node = nodes
            .iter()
            .find(|n| path_by_id.get(&n.id).is_some_and(|p| p == &src_norm))
            .cloned()
            .ok_or_else(|| DriverError::NotFound {
                resource: "file_node",
                id: src_norm.clone(),
            })?;
        let existing_dst = nodes
            .iter()
            .find(|n| path_by_id.get(&n.id).is_some_and(|p| p == &dst_norm))
            .cloned();
        if existing_dst.is_some() && overwrite == OverwritePolicy::Forbid {
            return Err(DriverError::PreconditionFailed {
                detail: format!(
                    "destination '{dst_norm}' already exists and overwrite is forbidden"
                ),
            });
        }
        let dst_parent_id = Self::resolve_parent_id(&nodes, &path_by_id, &dst_parent_path)?;
        let destroy = existing_dst.map(|d| vec![d.id]);

        let _ = self
            .filenode_set(
                ctx,
                &session,
                &jmap_acc,
                None,
                Some(json!({
                    src_node.id.clone(): {
                        "parentId": dst_parent_id,
                        "name": dst_name,
                    }
                })),
                destroy,
            )
            .await?;

        let mut moved = src_node;
        moved.parent_id = dst_parent_id;
        moved.name = dst_name;
        moved.modified = Some(Utc::now());
        Ok(self.to_core_node(ctx.account_id, &jmap_acc, &moved, &dst_norm, None))
    }

    async fn copy_node(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        source_path: &str,
        dest_path: &str,
        overwrite: OverwritePolicy,
    ) -> DriverResult<FileNode> {
        let src_norm = normalize_relative_path(source_path)?;
        let dst_norm = normalize_relative_path(dest_path)?;
        if src_norm == dst_norm {
            return Err(DriverError::InvalidInput {
                detail: format!("cannot copy JMAP FileNode '{src_norm}' onto itself"),
            });
        }
        let (dst_parent_path, dst_name) = split_parent_and_name(&dst_norm)?;

        let (session, jmap_acc, nodes, path_by_id) = self.load_tree_index(ctx).await?;
        let src_node = nodes
            .iter()
            .find(|n| path_by_id.get(&n.id).is_some_and(|p| p == &src_norm))
            .cloned()
            .ok_or_else(|| DriverError::NotFound {
                resource: "file_node",
                id: src_norm.clone(),
            })?;
        let blob_id = src_node
            .blob_id
            .clone()
            .ok_or_else(|| DriverError::InvalidInput {
                detail: format!(
                    "JMAP blobId-dedup copy requires a file node, got directory '{src_norm}'"
                ),
            })?;
        let existing_dst = nodes
            .iter()
            .find(|n| path_by_id.get(&n.id).is_some_and(|p| p == &dst_norm))
            .cloned();
        if existing_dst.is_some() && overwrite == OverwritePolicy::Forbid {
            return Err(DriverError::PreconditionFailed {
                detail: format!(
                    "destination '{dst_norm}' already exists and overwrite is forbidden"
                ),
            });
        }
        let dst_parent_id = Self::resolve_parent_id(&nodes, &path_by_id, &dst_parent_path)?;
        let destroy = existing_dst.map(|d| vec![d.id]);

        let set_resp = self
            .filenode_set(
                ctx,
                &session,
                &jmap_acc,
                Some(json!({
                    "copy0": {
                        "parentId": dst_parent_id,
                        "name": dst_name,
                        "blobId": blob_id,
                        "type": src_node.mime_type,
                        "size": src_node.size,
                    }
                })),
                None,
                destroy,
            )
            .await?;

        let new_id = set_resp
            .created
            .get("copy0")
            .and_then(|v| v.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| DriverError::Transient {
                detail: "FileNode/set copy did not return created id".to_owned(),
            })?
            .to_owned();
        let now = Utc::now();
        let copied = JmapFileNode {
            id: new_id,
            parent_id: dst_parent_id,
            blob_id: Some(blob_id),
            size: src_node.size,
            name: dst_name,
            mime_type: src_node.mime_type,
            created: Some(now),
            modified: Some(now),
            accessed: None,
            executable: src_node.executable,
            etag: src_node.etag,
        };
        Ok(self.to_core_node(ctx.account_id, &jmap_acc, &copied, &dst_norm, None))
    }

    async fn delete_node_conditional(
        &self,
        ctx: &DriverCtx,
        _space_remote_id: &str,
        path: &str,
        if_match_etag: Option<&str>,
        _lock_token: Option<&str>,
    ) -> DriverResult<()> {
        let norm = normalize_relative_path(path)?;
        if norm == "/" {
            return Err(DriverError::InvalidInput {
                detail: "refusing to destroy JMAP FileNode root '/'".to_owned(),
            });
        }
        let (session, jmap_acc, found, _) = self.find_node_by_path(ctx, &norm).await?;
        let target = found.ok_or_else(|| DriverError::NotFound {
            resource: "file_node",
            id: norm.clone(),
        })?;
        if let Some(expected_etag) = if_match_etag {
            let current = target.etag.as_deref().or(target.blob_id.as_deref());
            if current != Some(expected_etag) {
                return Err(DriverError::PreconditionFailed {
                    detail: format!(
                        "JMAP FileNode '{norm}' ETag mismatch during delete (expected '{expected_etag}')"
                    ),
                });
            }
        }
        let _ = self
            .filenode_set(ctx, &session, &jmap_acc, None, None, Some(vec![target.id]))
            .await?;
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
        if let Some((start, end)) = range {
            if end < start {
                return Err(DriverError::InvalidInput {
                    detail: format!("invalid byte range {start}..={end}"),
                });
            }
            let len = end.saturating_sub(start).saturating_add(1);
            if len > max_bytes {
                return Err(DriverError::InvalidInput {
                    detail: format!("requested range ({len} bytes) exceeds cap ({max_bytes})"),
                });
            }
        }
        let norm = normalize_relative_path(path)?;
        let (_session, jmap_acc, found, _) = self.find_node_by_path(ctx, &norm).await?;
        let node = found.ok_or_else(|| DriverError::NotFound {
            resource: "file_node",
            id: norm.clone(),
        })?;
        let blob_id = node
            .blob_id
            .as_deref()
            .ok_or_else(|| DriverError::InvalidInput {
                detail: format!("cannot download directory FileNode '{norm}'"),
            })?;
        if let Some(sz) = node.size
            && range.is_none()
            && sz > max_bytes
        {
            return Err(DriverError::InvalidInput {
                detail: format!("JMAP FileNode size ({sz} bytes) exceeds cap ({max_bytes} bytes)"),
            });
        }
        let content_type = node
            .mime_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let mut stream = self
            .client
            .download_blob_stream(ctx, &jmap_acc, blob_id, &node.name, content_type)
            .await?;
        if let Some((start, end)) = range {
            let len = end.saturating_sub(start).saturating_add(1);
            // Discard the prefix without buffering it in memory so large offsets cannot OOM.
            if start > 0 {
                let mut prefix = stream.as_mut().take(start);
                tokio::io::copy(&mut prefix, &mut tokio::io::sink())
                    .await
                    .map_err(|err| DriverError::Transport {
                        detail: format!("failed skipping JMAP blob range prefix: {err}"),
                    })?;
            }
            let mut slice = Vec::new();
            stream
                .as_mut()
                .take(len)
                .read_to_end(&mut slice)
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("failed to read JMAP blob range: {err}"),
                })?;
            return Ok(Box::pin(io::Cursor::new(slice)));
        }
        Ok(Box::pin(CappedAsyncRead::new(stream, max_bytes)))
    }
}
