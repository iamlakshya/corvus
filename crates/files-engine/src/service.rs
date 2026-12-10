//! [`ScopedFiles`] domain orchestrator enforcing capability checks (`FILES_READ`,
//! `FILES_WRITE`, `FILES_SHARE`, plus `MAIL_READ` for virtual mail attachments),
//! strict [`core_model::ResourceScope`] isolation, path-traversal guards, WebDAV lock
//! lifecycle, [`engine::VerifiedOutbound<ShareLinkRequest>`] share-link minting,
//! crash-safe `uncertain` WAL reconciliation, virtual attachment drive browsing & search,
//! and append-only audit logging.

use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AccountId, AttachmentMeta, AuditEntry, AuditId, CloudShareLink, ConnectedAccount, CorvusError,
    EffectivePermissions, EventSeqId, FileNode, FileOpRecord, FileSpace, FileSpaceId,
    FileSpaceKind, PermissionSet, PolicyLayerKind, Principal,
};
use engine::{
    BoxAsyncRead, CorvusEngine, DriverCtx, FilesDriver, GuardrailGate, ScopedWorkspace,
    ShareLinkRequest,
};
use storage_core::NewOutboxEvent;

use crate::attachment_drive::{
    AttachmentIndexReport, AttachmentSearchHit, AttachmentSearchRequest, MailAttachmentDrive,
};
use crate::drivers::{
    ConditionalUpload, ExtendedFilesDriver, LockRequest, OverwritePolicy, RemoteNodeStat,
    WebDavLockGrant,
};
use crate::path::normalize_relative_path;
use crate::recovery::{
    ReconcileOutcome, SafeOpOutcome, WalOpKind, execute_safe_delete, execute_safe_move_or_copy,
    execute_safe_upload, reconcile_uncertain_operations,
};

/// Pre-resolved, policy-enforcing files & attachments service handle bound to a single
/// `(Principal, ConnectedAccount)` pair.
#[derive(Clone)]
pub struct ScopedFiles {
    engine: CorvusEngine,
    principal: Principal,
    account: ConnectedAccount,
    effective: EffectivePermissions,
    extended_driver: Option<Arc<dyn ExtendedFilesDriver>>,
}

impl ScopedFiles {
    /// Opens a [`ScopedFiles`] handle from a [`ScopedWorkspace`], verifying the caller
    /// principal is active, enforcing account visibility (`NotFound` if out of scope),
    /// and computing the four-layer [`EffectivePermissions`] intersection.
    pub async fn open(
        workspace: &ScopedWorkspace,
        account_id: AccountId,
    ) -> Result<Self, CorvusError> {
        let (account, effective) = workspace.resolve_account_permissions(account_id).await?;
        Ok(Self {
            engine: workspace.engine().clone(),
            principal: workspace.principal().clone(),
            account,
            effective,
            extended_driver: None,
        })
    }

    /// Attaches an [`ExtendedFilesDriver`] (such as `WebDavFilesDriver` or `JmapFilesDriver`)
    /// enabling `MKCOL`, conditional `PUT`, `MOVE`, `COPY`, `LOCK`/`UNLOCK`, `stat_node`,
    /// and crash-safe WAL reconciliation.
    #[must_use]
    pub fn with_extended_driver(mut self, driver: Arc<dyn ExtendedFilesDriver>) -> Self {
        self.extended_driver = Some(driver);
        self
    }

    #[must_use]
    pub const fn account(&self) -> &ConnectedAccount {
        &self.account
    }

    #[must_use]
    pub const fn effective_permissions(&self) -> &EffectivePermissions {
        &self.effective
    }

    fn driver_ctx(&self) -> DriverCtx {
        DriverCtx::new(self.account.id, Arc::clone(self.engine.runtime()))
    }

    fn require_base_driver(&self) -> Result<Arc<dyn FilesDriver>, CorvusError> {
        if let Some(ref ext) = self.extended_driver {
            return Ok(Arc::clone(ext) as Arc<dyn FilesDriver>);
        }
        self.engine
            .drivers()
            .files_driver(self.account.id)
            .ok_or_else(|| CorvusError::Validation {
                code: "files.driver_unconfigured".to_owned(),
                detail: format!(
                    "no FilesDriver registered for account '{}'",
                    self.account.id
                ),
            })
    }

    fn require_extended_driver(&self) -> Result<Arc<dyn ExtendedFilesDriver>, CorvusError> {
        self.extended_driver
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| CorvusError::Validation {
                code: "files.extended_driver_required".to_owned(),
                detail: format!(
                    "an ExtendedFilesDriver (WebDAV/JMAP) is required for account '{}'",
                    self.account.id
                ),
            })
    }

    fn attachment_drive(&self) -> MailAttachmentDrive {
        MailAttachmentDrive::new(self.engine.storage().clone())
    }

    /// Lists all mounted [`FileSpace`]s for this account, syncing remote driver spaces
    /// into `FilesStore` and always including the read-only `VirtualAttachments` drive
    /// when `MAIL_READ` is also granted.
    pub async fn list_spaces(&self) -> Result<Vec<FileSpace>, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_READ,
            "files.spaces.list",
            "file_space",
            None,
        )
        .await?;

        let mut spaces: Vec<FileSpace> = Vec::new();
        if let Ok(driver) = self.require_base_driver() {
            let remote_spaces = driver.list_spaces(&self.driver_ctx()).await?;
            for sp in remote_spaces {
                self.engine.storage().files.upsert_file_space(&sp).await?;
                spaces.push(sp);
            }
        } else {
            spaces = self
                .engine
                .storage()
                .files
                .list_file_spaces(self.account.id)
                .await?;
        }

        if self.effective.allows(PermissionSet::MAIL_READ) {
            let vspace = self.attachment_drive().virtual_space(self.account.id);
            if !spaces.iter().any(|s| s.id == vspace.id) {
                spaces.push(vspace);
            }
        }

        self.audit_allowed("files.spaces.list", "file_space", None, "files:read")
            .await?;
        Ok(spaces)
    }

    /// Lists children of `parent_path` inside `space_id` (routing transparently to the
    /// read-only Mail Attachment Virtual Drive or the configured WebDAV/JMAP driver).
    pub async fn list_children(
        &self,
        space_id: FileSpaceId,
        parent_path: &str,
    ) -> Result<Vec<FileNode>, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_READ,
            "files.nodes.list",
            "file_space",
            Some(&space_id.to_string()),
        )
        .await?;
        let norm_path = normalize_relative_path(parent_path)?;

        if space_id == MailAttachmentDrive::space_id(self.account.id) {
            self.require_permission(
                PermissionSet::MAIL_READ,
                "files.attachments.browse",
                "file_space",
                Some(&space_id.to_string()),
            )
            .await?;
            let nodes = self
                .attachment_drive()
                .list_children(&self.principal, self.account.id, &norm_path)
                .await?;
            self.audit_allowed(
                "files.attachments.browse",
                "file_space",
                Some(&norm_path),
                "files:read",
            )
            .await?;
            return Ok(nodes);
        }

        let space = self.load_owned_space(space_id).await?;
        let driver = self.require_base_driver()?;
        let children = driver
            .list_children(&self.driver_ctx(), &space.root_path, &norm_path)
            .await?;
        for node in &children {
            self.engine.storage().files.upsert_file_node(node).await?;
        }
        self.audit_allowed(
            "files.nodes.list",
            "file_space",
            Some(&norm_path),
            "files:read",
        )
        .await?;
        Ok(children)
    }

    /// Probes remote metadata for `path` (`PROPFIND Depth: 0` / JMAP `FileNode/get`).
    pub async fn stat_node(
        &self,
        space_id: FileSpaceId,
        path: &str,
    ) -> Result<Option<RemoteNodeStat>, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_READ,
            "files.nodes.stat",
            "file_node",
            Some(path),
        )
        .await?;
        let norm_path = normalize_relative_path(path)?;
        let space = self.load_owned_space(space_id).await?;
        let driver = self.require_extended_driver()?;
        let stat = driver
            .stat_node(&self.driver_ctx(), &space.root_path, &norm_path)
            .await?;
        Ok(stat)
    }

    /// Downloads a file stream from `space_id` at `path` (supports both virtual mail
    /// attachments and remote WebDAV/JMAP spaces).
    pub async fn download_stream(
        &self,
        space_id: FileSpaceId,
        path: &str,
    ) -> Result<BoxAsyncRead, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_READ,
            "files.nodes.download",
            "file_node",
            Some(path),
        )
        .await?;
        let norm_path = normalize_relative_path(path)?;

        if space_id == MailAttachmentDrive::space_id(self.account.id) {
            self.require_permission(
                PermissionSet::MAIL_READ,
                "files.attachments.download",
                "attachment",
                Some(&norm_path),
            )
            .await?;
            let (_, reader) = self
                .attachment_drive()
                .open_stream_by_path(&self.principal, self.account.id, &norm_path)
                .await?;
            self.audit_allowed(
                "files.attachments.download",
                "attachment",
                Some(&norm_path),
                "files:read",
            )
            .await?;
            return Ok(reader);
        }

        let space = self.load_owned_space(space_id).await?;
        let driver = self.require_base_driver()?;
        let stream = driver
            .download_stream(&self.driver_ctx(), &space.root_path, &norm_path)
            .await?;
        self.audit_allowed(
            "files.nodes.download",
            "file_node",
            Some(&norm_path),
            "files:read",
        )
        .await?;
        Ok(stream)
    }

    /// Creates a directory (`MKCOL` / JMAP folder) inside a writable space.
    pub async fn mkdir(&self, space_id: FileSpaceId, path: &str) -> Result<FileNode, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_WRITE,
            "files.mkdir",
            "file_node",
            Some(path),
        )
        .await?;
        let norm_path = normalize_relative_path(path)?;
        let space = self.load_writable_space(space_id).await?;
        let driver = self.require_extended_driver()?;
        let node = driver
            .mkdir(&self.driver_ctx(), &space.root_path, &norm_path)
            .await?;
        self.engine.storage().files.upsert_file_node(&node).await?;
        self.audit_allowed("files.mkdir", "file_node", Some(&norm_path), "files:write")
            .await?;
        Ok(node)
    }

    /// Performs a crash-safe upload backed by `BlobCasStore` + `WorkflowAndLeaseStore` WAL.
    pub async fn upload_safe(
        &self,
        space_id: FileSpaceId,
        path: &str,
        body: Bytes,
        cond: &ConditionalUpload,
    ) -> Result<SafeOpOutcome<FileNode>, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_WRITE,
            "files.upload",
            "file_node",
            Some(path),
        )
        .await?;
        let norm_path = normalize_relative_path(path)?;
        let space = self.load_writable_space(space_id).await?;
        let driver = self.require_extended_driver()?;
        let ctx = self.driver_ctx();

        let outcome = execute_safe_upload(
            self.engine.storage(),
            driver.as_ref(),
            &ctx,
            space.id,
            &space.root_path,
            &norm_path,
            body,
            cond,
        )
        .await?;

        if let SafeOpOutcome::Completed { ref result, .. } = outcome {
            self.engine.storage().files.upsert_file_node(result).await?;
        }
        self.audit_allowed("files.upload", "file_node", Some(&norm_path), "files:write")
            .await?;
        Ok(outcome)
    }

    /// Performs a crash-safe `MOVE` backed by the durable WAL.
    pub async fn move_safe(
        &self,
        space_id: FileSpaceId,
        source_path: &str,
        dest_path: &str,
        overwrite: OverwritePolicy,
        lock_token: Option<&str>,
    ) -> Result<SafeOpOutcome<FileNode>, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_WRITE,
            "files.move",
            "file_node",
            Some(source_path),
        )
        .await?;
        let norm_src = normalize_relative_path(source_path)?;
        let norm_dst = normalize_relative_path(dest_path)?;
        let space = self.load_writable_space(space_id).await?;
        let driver = self.require_extended_driver()?;
        let ctx = self.driver_ctx();

        let outcome = execute_safe_move_or_copy(
            self.engine.storage(),
            driver.as_ref(),
            &ctx,
            space.id,
            &space.root_path,
            WalOpKind::Move,
            &norm_src,
            &norm_dst,
            overwrite,
            lock_token,
        )
        .await?;

        if let SafeOpOutcome::Completed { ref result, .. } = outcome {
            self.engine.storage().files.upsert_file_node(result).await?;
        }
        self.audit_allowed("files.move", "file_node", Some(&norm_dst), "files:write")
            .await?;
        Ok(outcome)
    }

    /// Performs a crash-safe `COPY` backed by the durable WAL.
    pub async fn copy_safe(
        &self,
        space_id: FileSpaceId,
        source_path: &str,
        dest_path: &str,
        overwrite: OverwritePolicy,
    ) -> Result<SafeOpOutcome<FileNode>, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_WRITE,
            "files.copy",
            "file_node",
            Some(source_path),
        )
        .await?;
        let norm_src = normalize_relative_path(source_path)?;
        let norm_dst = normalize_relative_path(dest_path)?;
        let space = self.load_writable_space(space_id).await?;
        let driver = self.require_extended_driver()?;
        let ctx = self.driver_ctx();

        let outcome = execute_safe_move_or_copy(
            self.engine.storage(),
            driver.as_ref(),
            &ctx,
            space.id,
            &space.root_path,
            WalOpKind::Copy,
            &norm_src,
            &norm_dst,
            overwrite,
            None,
        )
        .await?;

        if let SafeOpOutcome::Completed { ref result, .. } = outcome {
            self.engine.storage().files.upsert_file_node(result).await?;
        }
        self.audit_allowed("files.copy", "file_node", Some(&norm_dst), "files:write")
            .await?;
        Ok(outcome)
    }

    /// Performs a crash-safe `DELETE` backed by the durable WAL.
    ///
    /// Enforces `FILES_WRITE` (governing destructive file deletion), rejects read-only
    /// spaces (including the virtual mail attachment drive), and logs `"files.delete"`.
    pub async fn delete_safe(
        &self,
        space_id: FileSpaceId,
        path: &str,
        if_match_etag: Option<&str>,
        lock_token: Option<&str>,
    ) -> Result<SafeOpOutcome<()>, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_WRITE,
            "files.delete",
            "file_node",
            Some(path),
        )
        .await?;
        let norm_path = normalize_relative_path(path)?;
        let space = self.load_writable_space(space_id).await?;
        let driver = self.require_extended_driver()?;
        let ctx = self.driver_ctx();

        let outcome = execute_safe_delete(
            self.engine.storage(),
            driver.as_ref(),
            &ctx,
            space.id,
            &space.root_path,
            &norm_path,
            if_match_etag,
            lock_token,
        )
        .await?;

        self.audit_allowed("files.delete", "file_node", Some(&norm_path), "files:write")
            .await?;
        Ok(outcome)
    }

    /// Reconciles all `Uncertain` WAL operations for this account/space by probing remote state.
    pub async fn reconcile_uncertain(
        &self,
        space_id: Option<FileSpaceId>,
        allow_safe_retry: bool,
    ) -> Result<Vec<ReconcileOutcome>, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_WRITE,
            "files.recovery.reconcile",
            "file_op",
            None,
        )
        .await?;
        if let Some(sid) = space_id {
            let _ = self.load_owned_space(sid).await?;
        }
        let driver = self.require_extended_driver()?;
        let ctx = self.driver_ctx();
        let outcomes = reconcile_uncertain_operations(
            self.engine.storage(),
            driver.as_ref(),
            &ctx,
            space_id,
            allow_safe_retry,
        )
        .await?;
        self.audit_allowed("files.recovery.reconcile", "file_op", None, "files:write")
            .await?;
        Ok(outcomes)
    }

    /// Acquires a WebDAV RFC 4918 `LOCK` on `path` and updates cached lock metadata in `FilesStore`.
    pub async fn lock_node(
        &self,
        space_id: FileSpaceId,
        path: &str,
        request: &LockRequest,
    ) -> Result<WebDavLockGrant, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_WRITE,
            "files.lock",
            "file_node",
            Some(path),
        )
        .await?;
        let norm_path = normalize_relative_path(path)?;
        let space = self.load_writable_space(space_id).await?;
        let driver = self.require_extended_driver()?;
        let grant = driver
            .lock_node(&self.driver_ctx(), &space.root_path, &norm_path, request)
            .await?;
        self.audit_allowed("files.lock", "file_node", Some(&norm_path), "files:write")
            .await?;
        Ok(grant)
    }

    /// Releases a WebDAV RFC 4918 `LOCK` using `UNLOCK`.
    pub async fn unlock_node(
        &self,
        space_id: FileSpaceId,
        path: &str,
        lock_token: &str,
    ) -> Result<(), CorvusError> {
        self.require_permission(
            PermissionSet::FILES_WRITE,
            "files.unlock",
            "file_node",
            Some(path),
        )
        .await?;
        let norm_path = normalize_relative_path(path)?;
        let space = self.load_writable_space(space_id).await?;
        let driver = self.require_extended_driver()?;
        driver
            .unlock_node(&self.driver_ctx(), &space.root_path, &norm_path, lock_token)
            .await?;
        self.audit_allowed("files.unlock", "file_node", Some(&norm_path), "files:write")
            .await?;
        Ok(())
    }

    /// Mints an external share link guarded by compile-time [`engine::VerifiedOutbound<ShareLinkRequest>`]
    /// via [`GuardrailGate::verify_share_link_outbound`], persists it into `FilesStore`,
    /// and emits a `files.share_link.created` outbox event.
    pub async fn create_share_link(
        &self,
        request: ShareLinkRequest,
    ) -> Result<CloudShareLink, CorvusError> {
        let _ = self.load_owned_space(request.space_id).await?;
        let witness = GuardrailGate::verify_share_link_outbound(
            self.engine.storage(),
            &self.principal,
            self.account.id,
            &self.effective,
            request,
        )
        .await?;
        let driver = self.require_base_driver()?;
        let link = driver
            .create_share_link(&self.driver_ctx(), witness)
            .await?;
        self.engine
            .storage()
            .files
            .upsert_cloud_share_link(&link)
            .await?;
        let _ = self
            .engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "files.share_link.created".to_owned(),
                schema_version: "1".to_owned(),
                account_id: Some(self.account.id),
                resource_kind: "cloud_share_link".to_owned(),
                resource_id: link.id.clone(),
                payload_json: serde_json::json!({
                    "link_id": link.id,
                    "filename": link.filename,
                    "provider": link.provider,
                }),
                occurred_at: Utc::now(),
            })
            .await?;
        Ok(link)
    }

    /// Revokes an existing external share link (`FILES_SHARE`).
    pub async fn revoke_share_link(&self, link_id: &str) -> Result<bool, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_SHARE,
            "files.share_link.revoke",
            "cloud_share_link",
            Some(link_id),
        )
        .await?;
        let Some(existing) = self
            .engine
            .storage()
            .files
            .get_cloud_share_link(link_id)
            .await?
        else {
            return Err(CorvusError::NotFound {
                resource: "cloud_share_link",
                id: link_id.to_owned(),
            });
        };
        if existing.account_id != self.account.id {
            return Err(CorvusError::NotFound {
                resource: "cloud_share_link",
                id: link_id.to_owned(),
            });
        }
        if let Ok(driver) = self.require_base_driver() {
            let _ = driver.revoke_share_link(&self.driver_ctx(), link_id).await;
        }
        let revoked = self
            .engine
            .storage()
            .files
            .revoke_cloud_share_link(link_id)
            .await?;
        self.audit_allowed(
            "files.share_link.revoke",
            "cloud_share_link",
            Some(link_id),
            "files:share",
        )
        .await?;
        Ok(revoked)
    }

    /// Lists tracked asynchronous/WAL file operation records for this account.
    pub async fn list_file_ops(&self, limit: u32) -> Result<Vec<FileOpRecord>, CorvusError> {
        self.require_permission(PermissionSet::FILES_READ, "files.ops.list", "file_op", None)
            .await?;
        Ok(self
            .engine
            .storage()
            .files
            .list_file_ops(self.account.id, limit)
            .await?)
    }

    /// Indexes all scope-visible mail attachments into `SearchAndVectorStore`.
    pub async fn index_attachments(&self) -> Result<AttachmentIndexReport, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_READ | PermissionSet::MAIL_READ,
            "files.attachments.index",
            "attachment",
            None,
        )
        .await?;
        let report = self
            .attachment_drive()
            .index_visible_attachments(&self.principal, self.account.id)
            .await?;
        self.audit_allowed("files.attachments.index", "attachment", None, "files:read")
            .await?;
        Ok(report)
    }

    /// Searches all scope-visible mail attachments by full text and metadata.
    pub async fn search_attachments(
        &self,
        req: &AttachmentSearchRequest,
    ) -> Result<Vec<AttachmentSearchHit>, CorvusError> {
        self.require_permission(
            PermissionSet::FILES_READ | PermissionSet::MAIL_READ,
            "files.attachments.search",
            "attachment",
            None,
        )
        .await?;
        let hits = self
            .attachment_drive()
            .search_attachments(&self.principal, self.account.id, req)
            .await?;
        self.audit_allowed("files.attachments.search", "attachment", None, "files:read")
            .await?;
        Ok(hits)
    }

    /// Opens a virtual attachment stream directly by virtual drive path.
    pub async fn open_attachment(
        &self,
        virtual_path: &str,
    ) -> Result<(AttachmentMeta, BoxAsyncRead), CorvusError> {
        self.require_permission(
            PermissionSet::FILES_READ | PermissionSet::MAIL_READ,
            "files.attachments.read",
            "attachment",
            Some(virtual_path),
        )
        .await?;
        self.attachment_drive()
            .open_stream_by_path(&self.principal, self.account.id, virtual_path)
            .await
    }

    async fn load_owned_space(&self, space_id: FileSpaceId) -> Result<FileSpace, CorvusError> {
        if space_id == MailAttachmentDrive::space_id(self.account.id) {
            return Ok(self.attachment_drive().virtual_space(self.account.id));
        }
        let Some(space) = self.engine.storage().files.get_file_space(space_id).await? else {
            return Err(CorvusError::NotFound {
                resource: "file_space",
                id: space_id.to_string(),
            });
        };
        if space.account_id != self.account.id {
            return Err(CorvusError::NotFound {
                resource: "file_space",
                id: space_id.to_string(),
            });
        }
        Ok(space)
    }

    async fn load_writable_space(&self, space_id: FileSpaceId) -> Result<FileSpace, CorvusError> {
        let space = self.load_owned_space(space_id).await?;
        if space.read_only || space.kind == FileSpaceKind::VirtualAttachments {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Account,
                code: "files.space_read_only".to_owned(),
                required_capability: Some("files:write".to_owned()),
                detail: format!("file space '{}' is read-only", space.name),
                remediation: Some("Target a writable WebDAV or JMAP file space.".to_owned()),
            });
        }
        Ok(space)
    }

    async fn require_permission(
        &self,
        required: PermissionSet,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        if !self.principal.is_active(Utc::now()) {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.principal_inactive".to_owned(),
                required_capability: None,
                detail: "caller principal is revoked or expired".to_owned(),
                remediation: Some("Authenticate with an active principal token.".to_owned()),
            });
        }
        if let Err(layer) = self.effective.require(required) {
            let cap_name = required
                .single_capability_name()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| required.capability_names().join(","));
            let entry = AuditEntry {
                id: AuditId::new_v7(),
                principal_id: self.principal.id,
                actor_kind: self.principal.actor_kind,
                account_id: Some(self.account.id),
                operation: operation.to_owned(),
                resource_kind: resource_kind.to_owned(),
                resource_id: resource_id.map(ToOwned::to_owned),
                allowed: false,
                violated_layer: Some(layer),
                required_capability: Some(cap_name.clone()),
                undoable: false,
                undone_at: None,
                occurred_at: Utc::now(),
            };
            self.engine
                .storage()
                .accounts
                .append_audit(&entry, None)
                .await?;
            return Err(CorvusError::PolicyDenied {
                layer,
                code: format!("policy.{}_denied", operation.replace('.', "_")),
                required_capability: Some(cap_name),
                detail: format!("operation '{operation}' requires capability"),
                remediation: Some(
                    "Grant the required files capability on the blocking layer.".to_owned(),
                ),
            });
        }
        Ok(())
    }

    async fn audit_allowed(
        &self,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
        capability: &str,
    ) -> Result<(), CorvusError> {
        let entry = AuditEntry {
            id: AuditId::new_v7(),
            principal_id: self.principal.id,
            actor_kind: self.principal.actor_kind,
            account_id: Some(self.account.id),
            operation: operation.to_owned(),
            resource_kind: resource_kind.to_owned(),
            resource_id: resource_id.map(ToOwned::to_owned),
            allowed: true,
            violated_layer: None,
            required_capability: Some(capability.to_owned()),
            undoable: false,
            undone_at: None,
            occurred_at: Utc::now(),
        };
        self.engine
            .storage()
            .accounts
            .append_audit(&entry, None)
            .await?;
        Ok(())
    }
}
