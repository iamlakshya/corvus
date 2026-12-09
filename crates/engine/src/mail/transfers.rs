//! Crash-resumable 3-stage cross-account message transfers (`Fetch -> Upload -> Remove`).
//!
//! Persists stage checkpoints in `MailStore::upsert_transfer_job` and buffers the raw
//! RFC 5322 payload in `BlobCasStore` so interrupted moves never lose or duplicate data.

use std::sync::Arc;

use chrono::Utc;
use core_model::{
    AccountId, ContainerId, CorvusError, MessageId, PermissionSet, TransferId, TransferJob,
    TransferStage, TransferState,
};
use serde::{Deserialize, Serialize};
use storage_core::{LocatorKind, LocatorRecord};

use crate::drivers::DriverCtx;
use crate::mail::ScopedMail;

/// Request payload for copying or moving a message across two accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRequest {
    pub source_message_id: MessageId,
    pub target_account_id: AccountId,
    pub target_container_id: ContainerId,
    pub delete_source: bool,
}

impl ScopedMail {
    /// Initiates and executes a 3-stage cross-account [`TransferJob`] (`Fetch -> Upload -> Remove`).
    pub async fn transfer_message(&self, req: TransferRequest) -> Result<TransferJob, CorvusError> {
        self.validate_transfer_access(
            req.source_message_id,
            req.target_account_id,
            req.target_container_id,
            req.delete_source,
            true,
        )
        .await?;

        let now = Utc::now();
        let job = TransferJob {
            id: TransferId::new_v7(),
            source_account_id: self.account.id,
            source_message_id: req.source_message_id,
            target_account_id: req.target_account_id,
            target_container_id: req.target_container_id,
            delete_source: req.delete_source,
            stage: TransferStage::Fetch,
            state: TransferState::Queued,
            blob_sha256: None,
            target_message_id: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        self.engine.storage().mail.upsert_transfer_job(&job).await?;

        self.execute_transfer_stages(job).await
    }

    /// Resumes a previously interrupted [`TransferJob`] from its persisted [`TransferStage`],
    /// re-validating source & target permissions and container scopes first.
    pub async fn resume_transfer(
        &self,
        transfer_id: TransferId,
    ) -> Result<TransferJob, CorvusError> {
        let job = self
            .engine
            .storage()
            .mail
            .get_transfer_job(transfer_id)
            .await?
            .filter(|j| j.source_account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "transfer",
                id: transfer_id.to_string(),
            })?;

        self.validate_transfer_access(
            job.source_message_id,
            job.target_account_id,
            job.target_container_id,
            job.delete_source,
            job.stage != TransferStage::Remove,
        )
        .await?;

        if matches!(
            job.state,
            TransferState::Completed | TransferState::Cancelled
        ) {
            return Ok(job);
        }

        self.execute_transfer_stages(job).await
    }

    async fn validate_transfer_access(
        &self,
        source_message_id: MessageId,
        target_account_id: AccountId,
        target_container_id: ContainerId,
        delete_source: bool,
        require_source_message_visible: bool,
    ) -> Result<(), CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.transfer.start",
            "message",
            Some(&source_message_id.to_string()),
        )
        .await?;
        if delete_source {
            self.require(
                PermissionSet::MAIL_TRASH,
                "mail.transfer.delete_source",
                "message",
                Some(&source_message_id.to_string()),
            )
            .await?;
        }
        if require_source_message_visible {
            let _ = self.get_message(source_message_id).await?;
        } else if let Some(src_msg) = self
            .engine
            .storage()
            .mail
            .get_message(source_message_id)
            .await?
        {
            let virtual_ids = self.virtual_container_ids().await?;
            self.assert_message_visible(&src_msg, &virtual_ids)?;
        }

        let ws = self.engine.scope(&self.principal);
        let (_, target_effective) = ws.resolve_account_permissions(target_account_id).await?;
        if let Err(layer) = target_effective.require(PermissionSet::MAIL_MOVE) {
            return Err(crate::guardrails::policy_denied_error(
                layer,
                PermissionSet::MAIL_MOVE,
                "mail:move is required on target account for cross-account transfer",
            ));
        }
        if !self
            .principal
            .scope
            .is_container_visible(target_container_id)
        {
            return Err(CorvusError::NotFound {
                resource: "container",
                id: target_container_id.to_string(),
            });
        }

        let target_container_exists = self
            .engine
            .storage()
            .mail
            .get_container(target_container_id)
            .await?
            .is_some_and(|c| c.account_id == target_account_id);
        if !target_container_exists {
            return Err(CorvusError::NotFound {
                resource: "container",
                id: target_container_id.to_string(),
            });
        }
        Ok(())
    }

    async fn execute_transfer_stages(
        &self,
        mut job: TransferJob,
    ) -> Result<TransferJob, CorvusError> {
        job.state = TransferState::Running;
        job.updated_at = Utc::now();
        self.engine.storage().mail.upsert_transfer_job(&job).await?;

        // Stage 1: Fetch raw MIME from source driver into BlobCasStore.
        if job.stage == TransferStage::Fetch {
            let source_driver = self.mail_driver().ok_or_else(|| CorvusError::NotFound {
                resource: "mail_driver",
                id: job.source_account_id.to_string(),
            })?;
            let remote_id = self
                .engine
                .storage()
                .mail
                .get_locator_by_entity(
                    job.source_account_id,
                    LocatorKind::Message,
                    &job.source_message_id.to_string(),
                )
                .await?
                .map(|l| l.remote_id)
                .unwrap_or_else(|| job.source_message_id.to_string());

            let raw_bytes = match source_driver
                .fetch_raw_message(&self.driver_ctx(), &remote_id)
                .await
            {
                Ok(bytes) => bytes,
                Err(err) => {
                    job.state = TransferState::Failed;
                    job.last_error = Some(err.to_string());
                    job.updated_at = Utc::now();
                    self.engine.storage().mail.upsert_transfer_job(&job).await?;
                    return Err(CorvusError::from(err));
                }
            };

            let blob = self.engine.storage().blobs.put_bytes(raw_bytes).await?;
            job.blob_sha256 = Some(blob.sha256);
            job.stage = TransferStage::Upload;
            job.updated_at = Utc::now();
            self.engine.storage().mail.upsert_transfer_job(&job).await?;
        }

        // Stage 2: Upload raw MIME from BlobCasStore to target driver/container.
        if job.stage == TransferStage::Upload {
            let target_driver = self
                .engine
                .drivers()
                .mail_driver(job.target_account_id)
                .ok_or_else(|| CorvusError::NotFound {
                    resource: "mail_driver",
                    id: job.target_account_id.to_string(),
                })?;

            let sha = job
                .blob_sha256
                .as_deref()
                .ok_or_else(|| CorvusError::Internal {
                    detail: "transfer job missing blob_sha256 at Upload stage".to_owned(),
                })?;
            let raw_bytes = self
                .engine
                .storage()
                .blobs
                .get_bytes(sha)
                .await?
                .ok_or_else(|| CorvusError::NotFound {
                    resource: "blob",
                    id: sha.to_owned(),
                })?;

            let target_remote_container = self
                .engine
                .storage()
                .mail
                .get_locator_by_entity(
                    job.target_account_id,
                    LocatorKind::Container,
                    &job.target_container_id.to_string(),
                )
                .await?
                .map(|l| l.remote_id)
                .unwrap_or_else(|| job.target_container_id.to_string());

            let keywords = self
                .engine
                .storage()
                .mail
                .get_message(job.source_message_id)
                .await?
                .map(|m| m.keywords)
                .unwrap_or_default();

            let target_ctx =
                DriverCtx::new(job.target_account_id, Arc::clone(self.engine.runtime()));
            let remote_msg_id = match target_driver
                .append_raw_message(&target_ctx, &target_remote_container, raw_bytes, &keywords)
                .await
            {
                Ok(id) => id,
                Err(err) => {
                    job.state = TransferState::Failed;
                    job.last_error = Some(err.to_string());
                    job.updated_at = Utc::now();
                    self.engine.storage().mail.upsert_transfer_job(&job).await?;
                    return Err(CorvusError::from(err));
                }
            };

            let target_message_id = MessageId::new_v7();
            self.engine
                .storage()
                .mail
                .upsert_locator(&LocatorRecord {
                    account_id: job.target_account_id,
                    kind: LocatorKind::Message,
                    entity_id: target_message_id.to_string(),
                    remote_id: remote_msg_id,
                    secondary_key: Some(target_remote_container),
                    etag_or_modseq: None,
                    updated_at: Utc::now(),
                })
                .await?;
            job.target_message_id = Some(target_message_id);

            if job.delete_source {
                job.stage = TransferStage::Remove;
            } else {
                job.state = TransferState::Completed;
            }
            job.updated_at = Utc::now();
            self.engine.storage().mail.upsert_transfer_job(&job).await?;
        }

        // Stage 3: Remove source message when `delete_source == true`.
        if job.stage == TransferStage::Remove && job.state != TransferState::Completed {
            if let Some(source_driver) = self.mail_driver()
                && let Some(loc) = self
                    .engine
                    .storage()
                    .mail
                    .get_locator_by_entity(
                        job.source_account_id,
                        LocatorKind::Message,
                        &job.source_message_id.to_string(),
                    )
                    .await?
                && let Err(err) = source_driver
                    .purge_message(&self.driver_ctx(), &loc.remote_id)
                    .await
            {
                job.state = TransferState::Failed;
                job.last_error = Some(err.to_string());
                job.updated_at = Utc::now();
                self.engine.storage().mail.upsert_transfer_job(&job).await?;
                return Err(CorvusError::from(err));
            }
            let _ = self
                .engine
                .storage()
                .mail
                .delete_message(job.source_message_id)
                .await?;
            let _ = self
                .engine
                .storage()
                .search
                .remove_message_index(job.source_message_id)
                .await;
            job.state = TransferState::Completed;
            job.updated_at = Utc::now();
            self.engine.storage().mail.upsert_transfer_job(&job).await?;
        }

        self.record_allowed_audit(
            "mail.transfer.complete",
            "transfer",
            Some(&job.id.to_string()),
            Some("mail:move"),
            None,
        )
        .await?;

        Ok(job)
    }
}
