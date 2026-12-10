//! Policy, space-ownership, audit-logging, and virtual attachment drive helpers for [`ScopedFiles`].

use chrono::Utc;
use core_model::{
    AttachmentMeta, AuditEntry, AuditId, CorvusError, FileSpace, FileSpaceId, FileSpaceKind,
    PermissionSet, PolicyLayerKind,
};
use engine::BoxAsyncRead;

use crate::attachment_drive::{
    AttachmentIndexReport, AttachmentSearchHit, AttachmentSearchRequest, MailAttachmentDrive,
};
use crate::path::normalize_relative_path;
use crate::service::ScopedFiles;

impl ScopedFiles {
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
        let norm_path = normalize_relative_path(virtual_path)?;
        let opened = self
            .attachment_drive()
            .open_stream_by_path(&self.principal, self.account.id, &norm_path)
            .await?;
        self.audit_allowed(
            "files.attachments.read",
            "attachment",
            Some(&norm_path),
            "files:read",
        )
        .await?;
        Ok(opened)
    }

    pub(crate) async fn load_owned_space(
        &self,
        space_id: FileSpaceId,
    ) -> Result<FileSpace, CorvusError> {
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

    pub(crate) async fn load_writable_space(
        &self,
        space_id: FileSpaceId,
    ) -> Result<FileSpace, CorvusError> {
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

    pub(crate) async fn require_permission(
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

    pub(crate) async fn audit_allowed(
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
