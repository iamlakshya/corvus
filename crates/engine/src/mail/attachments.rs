//! Full message content for display, and the files attached to messages and drafts.

use bytes::Bytes;
use core_model::{
    AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta, CorvusError, DraftId,
    Message, MessageId, MessageSignals, PermissionSet, ThreadId,
};
use mime_context::outbound::{OutboundAttachment, is_safe_mime_type};
use mime_context::sanitize_header_value;
use storage_core::LocatorKind;

use crate::mail::ScopedMail;

/// Most attachment data one draft may hold. Base64 adds a third in transit, and mail providers
/// commonly refuse messages over 25 MB.
pub const MAX_DRAFT_ATTACHMENT_BYTES: usize = 15 * 1024 * 1024;

/// Everything needed to display one message.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageContent {
    pub message_id: MessageId,
    /// Sanitized HTML, absent for plain-text mail.
    pub html: Option<String>,
    pub text: String,
    pub attachments: Vec<AttachmentMeta>,
    pub signals: MessageSignals,
}

/// A message of a thread together with its content.
#[derive(Debug, Clone, PartialEq)]
pub struct ThreadMessage {
    pub message: Message,
    pub content: MessageContent,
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
        self.content_of(&message).await
    }

    /// Returns every message of a thread with its content, oldest first.
    pub async fn get_thread_messages(
        &self,
        thread_id: ThreadId,
    ) -> Result<Vec<ThreadMessage>, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.threads.messages",
            "thread",
            Some(&thread_id.to_string()),
        )
        .await?;
        let messages = self.thread_messages(thread_id).await?;
        let mut with_content = Vec::with_capacity(messages.len());
        for message in messages {
            let content = self.content_of(&message).await?;
            with_content.push(ThreadMessage { message, content });
        }
        Ok(with_content)
    }

    /// Fetches the original message, headers included, from the mail provider.
    pub async fn get_message_source(&self, message_id: MessageId) -> Result<Bytes, CorvusError> {
        let message = self.get_message(message_id).await?;
        let locator = self
            .engine
            .storage()
            .mail
            .get_locator_by_entity(
                self.account.id,
                LocatorKind::Message,
                &message.id.to_string(),
            )
            .await?;
        let (Some(driver), Some(locator)) = (self.mail_driver(), locator) else {
            return Err(CorvusError::NotFound {
                resource: "message_source",
                id: message.id.to_string(),
            });
        };
        Ok(driver
            .fetch_raw_message(&self.driver_ctx(), &locator.remote_id)
            .await?)
    }

    pub(crate) async fn content_of(
        &self,
        message: &Message,
    ) -> Result<MessageContent, CorvusError> {
        let mail_store = &self.engine.storage().mail;
        // Mail that could not be parsed has no stored body, only the provider's short preview.
        let (html, text) = match mail_store.get_message_body(message.id).await? {
            Some(body) => (
                body.sanitized_html,
                body.raw_text.unwrap_or(body.latest_text),
            ),
            None => (None, message.snippet.clone().unwrap_or_default()),
        };
        Ok(MessageContent {
            message_id: message.id,
            html,
            text,
            attachments: mail_store.list_attachments_for_message(message.id).await?,
            signals: message.signals.clone(),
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
        require_attachments_fit(attached.iter().map(|a| a.size_bytes).sum::<u64>() + size_bytes)?;

        let meta = self
            .store_draft_attachment(draft.id, NewAttachment { filename, ..file })
            .await?;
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

    /// Stores a file that is already known to be acceptable, as part of a draft.
    pub(crate) async fn store_draft_attachment(
        &self,
        draft_id: DraftId,
        file: NewAttachment,
    ) -> Result<AttachmentMeta, CorvusError> {
        let storage = self.engine.storage();
        let size_bytes = file.data.len() as u64;
        let blob = storage.blobs.put_bytes(file.data).await?;
        let meta = AttachmentMeta {
            id: AttachmentId::new_v7(),
            message_id: None,
            draft_id: Some(draft_id),
            account_id: self.account.id,
            blob_sha256: Some(blob.sha256),
            filename: Some(file.filename),
            mime_type: file.mime_type,
            size_bytes,
            disposition: "attachment".to_owned(),
            content_id: None,
            location: AttachmentLocation::StandaloneAttachment,
            is_likely_decorative: false,
            availability: AttachmentAvailability::Stored,
        };
        storage.mail.upsert_attachment_meta(&meta).await?;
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

    pub(crate) async fn load_attachment(
        &self,
        meta: AttachmentMeta,
    ) -> Result<AttachmentFile, CorvusError> {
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

/// Fails if `total_bytes` of files are too much for one draft.
pub(crate) fn require_attachments_fit(total_bytes: u64) -> Result<(), CorvusError> {
    if total_bytes <= MAX_DRAFT_ATTACHMENT_BYTES as u64 {
        return Ok(());
    }
    Err(CorvusError::Validation {
        code: "attachment.too_large".to_owned(),
        detail: format!(
            "attachments would total {total_bytes} bytes; the limit is {MAX_DRAFT_ATTACHMENT_BYTES}"
        ),
    })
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
