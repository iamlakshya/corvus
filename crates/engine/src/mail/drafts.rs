//! Draft CRUD with atomic CAS principal ownership handoff (`compare_and_swap_draft_owner`).

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AccountId, ContainerId, CorvusError, Draft, DraftId, EmailAddress, MessageId, PermissionSet,
    ThreadId,
};
use serde::{Deserialize, Serialize};
use storage_core::{LocatorKind, LocatorRecord, MessageListFilter};
use tracing::warn;

use crate::drivers::DriverCtx;
use crate::mail::ScopedMail;
use crate::workspace::CorvusEngine;

/// Input for creating a new mutable [`Draft`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DraftInput {
    pub thread_id: Option<ThreadId>,
    pub in_reply_to_message_id: Option<MessageId>,
    pub from: Option<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub subject: String,
    pub body_markdown: String,
    pub body_html: Option<String>,
}

/// Partial update patch for an existing [`Draft`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DraftPatch {
    /// Refuses the change unless the draft still has this version, so that an edit made somewhere
    /// else in the meantime is not lost.
    pub expected_version: Option<u64>,
    pub from: Option<Option<EmailAddress>>,
    pub to: Option<Vec<EmailAddress>>,
    pub cc: Option<Vec<EmailAddress>>,
    pub bcc: Option<Vec<EmailAddress>>,
    pub subject: Option<String>,
    pub body_markdown: Option<String>,
    pub body_html: Option<Option<String>>,
}

impl ScopedMail {
    pub async fn create_draft(&self, input: DraftInput) -> Result<Draft, CorvusError> {
        let required = if self.effective.allows(PermissionSet::MAIL_DRAFT_OWN) {
            PermissionSet::MAIL_DRAFT_OWN
        } else {
            PermissionSet::MAIL_DRAFT_ANY
        };
        self.require(required, "mail.drafts.create", "draft", None)
            .await?;

        let virtual_ids = self.virtual_container_ids().await?;
        if let Some(parent_id) = input.in_reply_to_message_id {
            let parent = self
                .engine
                .storage()
                .mail
                .get_message(parent_id)
                .await?
                .ok_or_else(|| CorvusError::NotFound {
                    resource: "message",
                    id: parent_id.to_string(),
                })?;
            self.assert_message_visible(&parent, &virtual_ids)?;
        }
        if let Some(thread_id) = input.thread_id {
            self.assert_thread_visible_if_exists(thread_id, &virtual_ids)
                .await?;
        }

        let now = Utc::now();
        let draft = Draft {
            id: DraftId::new_v7(),
            account_id: self.account.id,
            thread_id: input.thread_id,
            in_reply_to_message_id: input.in_reply_to_message_id,
            owner_principal: Some(self.principal.id),
            version: 1,
            from: Some(match input.from {
                Some(from) => from,
                None => self.default_sender().await?,
            }),
            to: input.to,
            cc: input.cc,
            bcc: input.bcc,
            subject: input.subject,
            body_markdown: input.body_markdown,
            body_html: input.body_html,
            created_at: now,
            updated_at: now,
        };

        self.engine.storage().mail.upsert_draft(&draft).await?;
        self.sync_draft_to_driver(&draft).await?;

        self.record_allowed_audit(
            "mail.drafts.create",
            "draft",
            Some(&draft.id.to_string()),
            required.single_capability_name(),
            None,
        )
        .await?;
        self.emit_draft_event("draft.created", draft.id).await?;
        Ok(draft)
    }

    pub async fn get_draft(&self, draft_id: DraftId) -> Result<Draft, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.drafts.get",
            "draft",
            Some(&draft_id.to_string()),
        )
        .await?;

        self.visible_draft(draft_id).await
    }

    /// Loads a draft the caller may change, with the permission that allows it.
    pub(crate) async fn writable_draft(
        &self,
        draft_id: DraftId,
        operation: &str,
    ) -> Result<(Draft, PermissionSet), CorvusError> {
        let draft = self.visible_draft(draft_id).await?;
        let required = self.draft_write_permission(&draft);
        self.require(required, operation, "draft", Some(&draft_id.to_string()))
            .await?;
        Ok((draft, required))
    }

    /// Loads a draft, reporting one the caller may not see as missing.
    async fn visible_draft(&self, draft_id: DraftId) -> Result<Draft, CorvusError> {
        let virtual_ids = self.virtual_container_ids().await?;
        let draft = self
            .engine
            .storage()
            .mail
            .get_draft(draft_id)
            .await?
            .filter(|d| d.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "draft",
                id: draft_id.to_string(),
            })?;

        if !self.is_draft_visible(&draft, &virtual_ids).await? {
            return Err(CorvusError::NotFound {
                resource: "draft",
                id: draft_id.to_string(),
            });
        }
        Ok(draft)
    }

    pub async fn list_drafts(&self) -> Result<Vec<Draft>, CorvusError> {
        self.require(PermissionSet::MAIL_READ, "mail.drafts.list", "draft", None)
            .await?;
        let virtual_ids = self.virtual_container_ids().await?;
        let all = self
            .engine
            .storage()
            .mail
            .list_drafts(self.account.id)
            .await?;
        let mut visible = Vec::with_capacity(all.len());
        for draft in all {
            if self.is_draft_visible(&draft, &virtual_ids).await? {
                visible.push(draft);
            }
        }
        Ok(visible)
    }

    /// Updates an existing draft, enforcing `MAIL_DRAFT_OWN` vs `MAIL_DRAFT_ANY` and
    /// atomically executing `compare_and_swap_draft_owner` when another authorized
    /// principal (e.g. a human) takes over an agent's draft.
    pub async fn update_draft(
        &self,
        draft_id: DraftId,
        patch: DraftPatch,
    ) -> Result<Draft, CorvusError> {
        let mail_store = &self.engine.storage().mail;
        let (mut draft, required) = self.writable_draft(draft_id, "mail.drafts.update").await?;
        if let Some(expected) = patch.expected_version
            && expected != draft.version
        {
            return Err(CorvusError::Conflict {
                code: "draft.version_conflict".to_owned(),
                detail: format!(
                    "draft '{draft_id}' is at version {}, not {expected}; reload it first",
                    draft.version
                ),
            });
        }

        // Always fence on `compare_and_swap_draft_owner` (both for cross-principal handoff
        // and as a self-CAS guard against concurrent takeover by another principal).
        let swapped = mail_store
            .compare_and_swap_draft_owner(draft.id, draft.owner_principal, Some(self.principal.id))
            .await?;
        if !swapped {
            return Err(CorvusError::Conflict {
                code: "draft.owner_cas_conflict".to_owned(),
                detail: format!(
                    "draft '{}' ownership changed concurrently; reload and retry",
                    draft.id
                ),
            });
        }
        draft.owner_principal = Some(self.principal.id);

        if let Some(from) = patch.from {
            draft.from = from;
        }
        if let Some(to) = patch.to {
            draft.to = to;
        }
        if let Some(cc) = patch.cc {
            draft.cc = cc;
        }
        if let Some(bcc) = patch.bcc {
            draft.bcc = bcc;
        }
        if let Some(subject) = patch.subject {
            draft.subject = subject;
        }
        if let Some(body_markdown) = patch.body_markdown {
            draft.body_markdown = body_markdown;
        }
        if let Some(body_html) = patch.body_html {
            draft.body_html = body_html;
        }
        draft.version = draft.version.saturating_add(1);
        draft.updated_at = Utc::now();

        mail_store.upsert_draft(&draft).await?;
        self.sync_draft_to_driver(&draft).await?;

        self.record_allowed_audit(
            "mail.drafts.update",
            "draft",
            Some(&draft.id.to_string()),
            required.single_capability_name(),
            None,
        )
        .await?;
        self.emit_draft_event("draft.updated", draft.id).await?;
        Ok(draft)
    }

    pub async fn delete_draft(&self, draft_id: DraftId) -> Result<bool, CorvusError> {
        let (_, required) = self.writable_draft(draft_id, "mail.drafts.delete").await?;
        let deleted = discard_draft(&self.engine, self.account.id, draft_id).await?;
        self.record_allowed_audit(
            "mail.drafts.delete",
            "draft",
            Some(&draft_id.to_string()),
            required.single_capability_name(),
            None,
        )
        .await?;
        self.emit_draft_event("draft.deleted", draft_id).await?;
        Ok(deleted)
    }

    async fn emit_draft_event(
        &self,
        event_type: &str,
        draft_id: DraftId,
    ) -> Result<(), CorvusError> {
        self.emit_event(
            event_type,
            "draft",
            &draft_id.to_string(),
            serde_json::json!({ "draft_id": draft_id }),
        )
        .await
    }

    pub(crate) fn draft_write_permission(&self, draft: &Draft) -> PermissionSet {
        if draft.is_owned_by(self.principal.id)
            && self.effective.allows(PermissionSet::MAIL_DRAFT_OWN)
        {
            PermissionSet::MAIL_DRAFT_OWN
        } else {
            PermissionSet::MAIL_DRAFT_ANY
        }
    }

    async fn is_thread_visible_for_draft(
        &self,
        thread_id: ThreadId,
        virtual_ids: &BTreeSet<ContainerId>,
    ) -> Result<bool, CorvusError> {
        let page = self
            .engine
            .storage()
            .mail
            .list_messages(&MessageListFilter {
                account_ids: vec![self.account.id],
                thread_id: Some(thread_id),
                include_virtual: true,
                limit: 500,
                ..MessageListFilter::default()
            })
            .await?;
        Ok(page.items.is_empty()
            || page.items.iter().any(|m| {
                self.principal
                    .scope
                    .is_message_visible(&m.container_ids, virtual_ids)
            }))
    }

    async fn is_draft_visible(
        &self,
        draft: &Draft,
        virtual_ids: &BTreeSet<ContainerId>,
    ) -> Result<bool, CorvusError> {
        if draft.account_id != self.account.id {
            return Ok(false);
        }
        let mail_store = &self.engine.storage().mail;
        if let Some(parent_id) = draft.in_reply_to_message_id
            && let Some(parent) = mail_store.get_message(parent_id).await?
            && (parent.account_id != self.account.id
                || !self
                    .principal
                    .scope
                    .is_message_visible(&parent.container_ids, virtual_ids))
        {
            return Ok(false);
        }
        if let Some(thread_id) = draft.thread_id
            && !self
                .is_thread_visible_for_draft(thread_id, virtual_ids)
                .await?
        {
            return Ok(false);
        }
        Ok(true)
    }

    async fn assert_thread_visible_if_exists(
        &self,
        thread_id: ThreadId,
        virtual_ids: &BTreeSet<ContainerId>,
    ) -> Result<(), CorvusError> {
        let Some(thread) = self.engine.storage().mail.get_thread(thread_id).await? else {
            return Ok(());
        };
        if thread.account_id != self.account.id
            || !self
                .is_thread_visible_for_draft(thread_id, virtual_ids)
                .await?
        {
            return Err(CorvusError::NotFound {
                resource: "thread",
                id: thread_id.to_string(),
            });
        }
        Ok(())
    }

    async fn sync_draft_to_driver(&self, draft: &Draft) -> Result<(), CorvusError> {
        let Some(driver) = self.mail_driver() else {
            return Ok(());
        };
        if !driver.capabilities().syncs_drafts_to_server {
            return Ok(());
        }

        let mail_store = &self.engine.storage().mail;
        let existing_remote = mail_store
            .get_locator_by_entity(self.account.id, LocatorKind::Draft, &draft.id.to_string())
            .await?
            .map(|l| l.remote_id);

        let from = match &draft.from {
            Some(from) => from.clone(),
            None => self.default_sender().await?,
        };
        let safe_from = mime_context::sanitize_header_value(&from.address);
        let safe_subject = mime_context::sanitize_header_value(&draft.subject);
        let raw_draft = format!(
            "From: {safe_from}\r\nSubject: {safe_subject}\r\n\r\n{}",
            draft.body_markdown
        );

        let uploaded = driver
            .upsert_draft(
                &self.driver_ctx(),
                existing_remote.as_deref(),
                Bytes::from(raw_draft),
            )
            .await?;

        mail_store
            .upsert_locator(&LocatorRecord {
                account_id: self.account.id,
                kind: LocatorKind::Draft,
                entity_id: draft.id.to_string(),
                remote_id: uploaded.remote_id,
                secondary_key: None,
                etag_or_modseq: uploaded.etag_or_modseq,
                updated_at: Utc::now(),
            })
            .await?;
        Ok(())
    }
}

/// Deletes a draft, along with the copy its mail provider keeps.
async fn discard_draft(
    engine: &CorvusEngine,
    account_id: AccountId,
    draft_id: DraftId,
) -> Result<bool, CorvusError> {
    let mail_store = &engine.storage().mail;
    let entity_id = draft_id.to_string();
    if let Some(driver) = engine.drivers().mail_driver(account_id)
        && let Some(copy) = mail_store
            .get_locator_by_entity(account_id, LocatorKind::Draft, &entity_id)
            .await?
    {
        let ctx = DriverCtx::new(account_id, Arc::clone(engine.runtime()));
        driver.delete_draft(&ctx, &copy.remote_id).await?;
        mail_store
            .delete_locator(account_id, LocatorKind::Draft, &entity_id)
            .await?;
    }
    Ok(mail_store.delete_draft(draft_id).await?)
}

/// Discards the draft of a message that has gone out. A failure is only logged, because reporting
/// it as a failed send could make the caller send twice.
pub(crate) async fn discard_sent_draft(
    engine: &CorvusEngine,
    account_id: AccountId,
    draft_id: DraftId,
) {
    if let Err(err) = discard_draft(engine, account_id, draft_id).await {
        warn!(%account_id, %draft_id, %err, "sent message, but its draft remains");
    }
}
