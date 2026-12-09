//! Draft CRUD with atomic CAS principal ownership handoff (`compare_and_swap_draft_owner`).

use std::collections::BTreeSet;

use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AttachmentId, ContainerId, CorvusError, Draft, DraftId, EmailAddress, MessageId, PermissionSet,
    ThreadId,
};
use serde::{Deserialize, Serialize};
use storage_core::{LocatorKind, LocatorRecord, MessageListFilter};

use crate::mail::ScopedMail;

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
    pub attachment_ids: Vec<AttachmentId>,
}

/// Partial update patch for an existing [`Draft`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DraftPatch {
    pub from: Option<Option<EmailAddress>>,
    pub to: Option<Vec<EmailAddress>>,
    pub cc: Option<Vec<EmailAddress>>,
    pub bcc: Option<Vec<EmailAddress>>,
    pub subject: Option<String>,
    pub body_markdown: Option<String>,
    pub body_html: Option<Option<String>>,
    pub attachment_ids: Option<Vec<AttachmentId>>,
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
            from: input.from.or_else(|| {
                Some(EmailAddress::with_name(
                    self.account.display_name.clone(),
                    self.account.primary_email.clone(),
                ))
            }),
            to: input.to,
            cc: input.cc,
            bcc: input.bcc,
            subject: input.subject,
            body_markdown: input.body_markdown,
            body_html: input.body_html,
            attachment_ids: input.attachment_ids,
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
        let virtual_ids = self.virtual_container_ids().await?;
        let mail_store = &self.engine.storage().mail;
        let mut draft = mail_store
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

        let is_owner = draft.is_owned_by(self.principal.id);
        let required = if is_owner {
            if self.effective.allows(PermissionSet::MAIL_DRAFT_OWN) {
                PermissionSet::MAIL_DRAFT_OWN
            } else {
                PermissionSet::MAIL_DRAFT_ANY
            }
        } else {
            PermissionSet::MAIL_DRAFT_ANY
        };

        self.require(
            required,
            "mail.drafts.update",
            "draft",
            Some(&draft_id.to_string()),
        )
        .await?;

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
        if let Some(attachment_ids) = patch.attachment_ids {
            draft.attachment_ids = attachment_ids;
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
        Ok(draft)
    }

    pub async fn delete_draft(&self, draft_id: DraftId) -> Result<bool, CorvusError> {
        let virtual_ids = self.virtual_container_ids().await?;
        let mail_store = &self.engine.storage().mail;
        let draft = mail_store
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

        let required = if draft.is_owned_by(self.principal.id)
            && self.effective.allows(PermissionSet::MAIL_DRAFT_OWN)
        {
            PermissionSet::MAIL_DRAFT_OWN
        } else {
            PermissionSet::MAIL_DRAFT_ANY
        };
        self.require(
            required,
            "mail.drafts.delete",
            "draft",
            Some(&draft_id.to_string()),
        )
        .await?;

        if let Some(driver) = self.mail_driver()
            && driver.capabilities().syncs_drafts_to_server
            && let Some(loc) = mail_store
                .get_locator_by_entity(self.account.id, LocatorKind::Draft, &draft_id.to_string())
                .await?
        {
            driver
                .delete_draft(&self.driver_ctx(), &loc.remote_id)
                .await?;
            let _ = mail_store
                .delete_locator(self.account.id, LocatorKind::Draft, &draft_id.to_string())
                .await;
        }

        let deleted = mail_store.delete_draft(draft_id).await?;
        self.record_allowed_audit(
            "mail.drafts.delete",
            "draft",
            Some(&draft_id.to_string()),
            required.single_capability_name(),
            None,
        )
        .await?;
        Ok(deleted)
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
        if let Some(thread_id) = draft.thread_id {
            let page = mail_store
                .list_messages(&MessageListFilter {
                    account_ids: vec![self.account.id],
                    thread_id: Some(thread_id),
                    include_virtual: true,
                    limit: 500,
                    ..MessageListFilter::default()
                })
                .await?;
            if !page.items.is_empty()
                && !page.items.iter().any(|m| {
                    self.principal
                        .scope
                        .is_message_visible(&m.container_ids, virtual_ids)
                })
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn assert_thread_visible_if_exists(
        &self,
        thread_id: ThreadId,
        virtual_ids: &BTreeSet<ContainerId>,
    ) -> Result<(), CorvusError> {
        let mail_store = &self.engine.storage().mail;
        if let Some(thread) = mail_store.get_thread(thread_id).await? {
            if thread.account_id != self.account.id {
                return Err(CorvusError::NotFound {
                    resource: "thread",
                    id: thread_id.to_string(),
                });
            }
            let page = mail_store
                .list_messages(&MessageListFilter {
                    account_ids: vec![self.account.id],
                    thread_id: Some(thread_id),
                    include_virtual: true,
                    limit: 500,
                    ..MessageListFilter::default()
                })
                .await?;
            if !page.items.is_empty()
                && !page.items.iter().any(|m| {
                    self.principal
                        .scope
                        .is_message_visible(&m.container_ids, virtual_ids)
                })
            {
                return Err(CorvusError::NotFound {
                    resource: "thread",
                    id: thread_id.to_string(),
                });
            }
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

        let from = draft.from.clone().unwrap_or_else(|| {
            EmailAddress::with_name(
                self.account.display_name.clone(),
                self.account.primary_email.clone(),
            )
        });
        let safe_from = sanitize_header_value(&from.address);
        let safe_subject = sanitize_header_value(&draft.subject);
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

fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\0') {
                ' '
            } else {
                c
            }
        })
        .collect()
}
