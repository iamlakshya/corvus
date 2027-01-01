//! Full message content for display, and the files attached to messages and drafts.

use bytes::Bytes;
use core_model::{
    AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta, CorvusError, DraftId,
    MessageId,
};
use mime_context::outbound::{OutboundAttachment, is_safe_mime_type};
use mime_context::sanitize_header_value;

use crate::mail::ScopedMail;

/// Most attachment data one draft may hold. Base64 adds a third in transit, and mail providers
/// commonly refuse messages over 25 MB.
pub const MAX_DRAFT_ATTACHMENT_BYTES: usize = 15 * 1024 * 1024;

/// Everything needed to display one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageContent {
    pub message_id: MessageId,
    /// Sanitized HTML, absent for plain-text mail.
    pub html: Option<String>,
    pub text: String,
    pub attachments: Vec<AttachmentMeta>,
}

/// An attachment together with its data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentFile {
    pub meta: AttachmentMeta,
    pub data: Bytes,
}

/// A file to attach to a draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAttachment {
    pub filename: String,
    pub mime_type: String,
    pub data: Bytes,
}

impl ScopedMail {
    /// Returns the full body of a message and lists its attachments.
    pub async fn get_message_content(
        &self,
        message_id: MessageId,
    ) -> Result<MessageContent, CorvusError> {
        let message = self.get_message(message_id).await?;
        let mail_store = &self.engine.storage().mail;
        let body = mail_store
            .get_message_body(message.id)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "message_body",
                id: message.id.to_string(),
            })?;
        Ok(MessageContent {
            message_id: message.id,
            html: body.sanitized_html,
            text: body.raw_text.unwrap_or(body.latest_text),
            attachments: mail_store.list_attachments_for_message(message.id).await?,
        })
    }

    /// Loads an attachment of any message or draft the caller may read.
    pub async fn get_attachment(
        &self,
        attachment_id: AttachmentId,
    ) -> Result<AttachmentFile, CorvusError> {
        let meta = self
            .engine
            .storage()
            .mail
            .get_attachment_meta(attachment_id)
            .await?
            .ok_or_else(|| attachment_not_found(attachment_id))?;
        match (meta.message_id, meta.draft_id) {
            (Some(message_id), _) => {
                self.get_message(message_id).await?;
            }
            (None, Some(draft_id)) => {
                self.get_draft(draft_id).await?;
            }
            (None, None) => return Err(attachment_not_found(attachment_id)),
        }
        self.load_attachment(meta).await
    }

    pub async fn list_draft_attachments(
        &self,
        draft_id: DraftId,
    ) -> Result<Vec<AttachmentMeta>, CorvusError> {
        let draft = self.get_draft(draft_id).await?;
        let mail_store = &self.engine.storage().mail;
        Ok(mail_store.list_attachments_for_draft(draft.id).await?)
    }

    /// Attaches a file to a draft, to go out when the draft is sent.
    pub async fn add_draft_attachment(
        &self,
        draft_id: DraftId,
        file: NewAttachment,
    ) -> Result<AttachmentMeta, CorvusError> {
        let operation = "mail.drafts.attachments.add";
        let (draft, required) = self.writable_draft(draft_id, operation).await?;
        let filename = sanitize_header_value(&file.filename).trim().to_owned();
        if filename.is_empty() {
            return Err(invalid_attachment("the attachment needs a filename"));
        }
        if !is_safe_mime_type(&file.mime_type) {
            return Err(invalid_attachment(
                "the content type is not a valid type/subtype",
            ));
        }

        let storage = self.engine.storage();
        let attached = storage.mail.list_attachments_for_draft(draft.id).await?;
        let size_bytes = file.data.len() as u64;
        let total = attached.iter().map(|a| a.size_bytes).sum::<u64>() + size_bytes;
        if total > MAX_DRAFT_ATTACHMENT_BYTES as u64 {
            return Err(CorvusError::Validation {
                code: "attachment.too_large".to_owned(),
                detail: format!(
                    "attachments would total {total} bytes; the limit is {MAX_DRAFT_ATTACHMENT_BYTES}"
                ),
            });
        }

        let blob = storage.blobs.put_bytes(file.data).await?;
        let meta = AttachmentMeta {
            id: AttachmentId::new_v7(),
            message_id: None,
            draft_id: Some(draft.id),
            account_id: self.account.id,
            blob_sha256: Some(blob.sha256),
            filename: Some(filename),
            mime_type: file.mime_type,
            size_bytes,
            disposition: "attachment".to_owned(),
            content_id: None,
            location: AttachmentLocation::StandaloneAttachment,
            is_likely_decorative: false,
            availability: AttachmentAvailability::Stored,
        };
        storage.mail.upsert_attachment_meta(&meta).await?;
        self.record_allowed_audit(
            operation,
            "attachment",
            Some(&meta.id.to_string()),
            required.single_capability_name(),
            None,
        )
        .await?;
        Ok(meta)
    }

    pub async fn remove_draft_attachment(
        &self,
        draft_id: DraftId,
        attachment_id: AttachmentId,
    ) -> Result<(), CorvusError> {
        let operation = "mail.drafts.attachments.remove";
        let (draft, required) = self.writable_draft(draft_id, operation).await?;
        let mail_store = &self.engine.storage().mail;
        mail_store
            .get_attachment_meta(attachment_id)
            .await?
            .filter(|meta| meta.draft_id == Some(draft.id))
            .ok_or_else(|| attachment_not_found(attachment_id))?;
        mail_store.delete_attachment_meta(attachment_id).await?;
        self.record_allowed_audit(
            operation,
            "attachment",
            Some(&attachment_id.to_string()),
            required.single_capability_name(),
            None,
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn outbound_draft_attachments(
        &self,
        draft_id: DraftId,
    ) -> Result<Vec<OutboundAttachment>, CorvusError> {
        let mail_store = &self.engine.storage().mail;
        let attached = mail_store.list_attachments_for_draft(draft_id).await?;
        let mut outbound = Vec::with_capacity(attached.len());
        for meta in attached {
            let AttachmentFile { meta, data } = self.load_attachment(meta).await?;
            outbound.push(OutboundAttachment {
                filename: meta.filename.unwrap_or_else(|| meta.id.to_string()),
                mime_type: meta.mime_type,
                bytes: data.into(),
            });
        }
        Ok(outbound)
    }

    async fn load_attachment(&self, meta: AttachmentMeta) -> Result<AttachmentFile, CorvusError> {
        let data = match &meta.blob_sha256 {
            Some(sha256) => self.engine.storage().blobs.get_bytes(sha256).await?,
            None => None,
        };
        let data = data.ok_or_else(|| CorvusError::NotFound {
            resource: "attachment_data",
            id: meta.id.to_string(),
        })?;
        Ok(AttachmentFile { meta, data })
    }
}

fn attachment_not_found(id: AttachmentId) -> CorvusError {
    CorvusError::NotFound {
        resource: "attachment",
        id: id.to_string(),
    }
}

fn invalid_attachment(detail: &str) -> CorvusError {
    CorvusError::Validation {
        code: "attachment.invalid".to_owned(),
        detail: detail.to_owned(),
    }
}
