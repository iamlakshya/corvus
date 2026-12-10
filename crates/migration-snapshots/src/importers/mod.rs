//! Foreign mail & account importers normalizing via `mime_context::inbound`,
//! storing blobs in `BlobCasStore`, and ingesting idempotently into `MailStore`.

pub mod clients;
pub mod maildir;
pub mod mboxrd;
pub mod zip_archive;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta,
    ContainerId, ContentSegment, ContentSegmentKind, EmailAddress, Keyword, Message, MessageBody,
    MessageId, MessageSignals,
};
use engine::{ThreadResolutionInput, ThreadResolver, normalize_rfc_message_id};
use mime_context::dom_slicer::{CidRewriter, SegmentKind, slice_email_context};
use mime_context::inbound::{
    AttachmentDisposition, EmailAddress as MimeEmailAddress, MAX_RAW_MIME_BYTES, ParsedAttachment,
    parse_raw_mime,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use storage_core::{LocatorKind, LocatorRecord, MessageListFilter, StorageBundle};

use crate::MigrationError;

pub use clients::{
    K9AccountConfig, K9Identity, K9ServerConfig, ParsedEmlx, discover_thunderbird_mboxes,
    import_eml_directory, import_emlx_directory, import_thunderbird_profile, parse_emlx_bytes,
    parse_k9s_settings,
};
pub use maildir::{import_maildir, parse_maildir_flags};
pub use mboxrd::{MboxrdReader, import_mboxrd_file, import_mboxrd_reader};
pub use zip_archive::{ZipImportLimits, import_zip_archive, validate_zip_entry_path};

/// Target account/container and size guard options for foreign mail imports.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    pub account_id: AccountId,
    pub target_container_id: ContainerId,
    pub max_message_bytes: usize,
}

impl ImportOptions {
    #[must_use]
    pub const fn new(account_id: AccountId, target_container_id: ContainerId) -> Self {
        Self {
            account_id,
            target_container_id,
            max_message_bytes: MAX_RAW_MIME_BYTES,
        }
    }
}

/// Structured telemetry summary returned by all foreign mail importers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSummary {
    pub source_format: String,
    pub messages_scanned: usize,
    pub messages_imported: usize,
    pub messages_skipped_duplicate: usize,
    pub attachments_stored: usize,
    pub bytes_ingested: u64,
    pub errors: Vec<String>,
}

impl ImportSummary {
    #[must_use]
    pub fn new(source_format: impl Into<String>) -> Self {
        Self {
            source_format: source_format.into(),
            ..Self::default()
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.messages_scanned += other.messages_scanned;
        self.messages_imported += other.messages_imported;
        self.messages_skipped_duplicate += other.messages_skipped_duplicate;
        self.attachments_stored += other.attachments_stored;
        self.bytes_ingested += other.bytes_ingested;
        self.errors.extend(other.errors.iter().cloned());
    }
}

/// Raw RFC 5322 message payload extracted by any format-specific importer.
#[derive(Debug, Clone)]
pub struct RawImportMessage {
    pub raw_mime: Vec<u8>,
    pub keywords: Vec<Keyword>,
    pub source_hint: String,
    pub received_at_override: Option<DateTime<Utc>>,
}

/// Normalizes a raw RFC 5322 payload via `mime_context::inbound`, stores raw MIME
/// and attachment blobs in `BlobCasStore`, resolves thread membership, and ingests
/// idempotently into `MailStore` (deduplicated by raw MIME SHA-256 locator).
pub async fn ingest_raw_message(
    storage: &StorageBundle,
    opts: &ImportOptions,
    raw: RawImportMessage,
    summary: &mut ImportSummary,
) -> Result<Option<MessageId>, MigrationError> {
    summary.messages_scanned += 1;

    if raw.raw_mime.is_empty() {
        return Ok(None);
    }
    if raw.raw_mime.len() > opts.max_message_bytes {
        return Err(MigrationError::InvalidFormat(format!(
            "message '{}' ({} bytes) exceeds limit of {} bytes",
            raw.source_hint,
            raw.raw_mime.len(),
            opts.max_message_bytes
        )));
    }

    let raw_sha256 = sha256_hex(&raw.raw_mime);
    let remote_locator_id = format!("import:sha256:{raw_sha256}");

    // Idempotency check: skip if this exact raw MIME was already imported into this account.
    if let Some(existing) = storage
        .mail
        .resolve_entity_by_remote_locator(
            opts.account_id,
            LocatorKind::Message,
            &remote_locator_id,
            Some(&raw_sha256),
        )
        .await?
    {
        summary.messages_skipped_duplicate += 1;
        return Ok(existing.entity_id.parse::<MessageId>().ok());
    }

    let parsed = parse_raw_mime(&raw.raw_mime)?;
    let sliced = slice_email_context(
        parsed.html_body.as_deref(),
        parsed.text_body.as_deref(),
        &CidRewriter::default(),
    );

    let raw_len = raw.raw_mime.len() as u64;
    let raw_blob = storage.blobs.put_bytes(Bytes::from(raw.raw_mime)).await?;

    let sent_at = parsed
        .date_rfc2822
        .as_deref()
        .and_then(|d| DateTime::parse_from_rfc2822(d).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let received_at = raw
        .received_at_override
        .or(sent_at)
        .unwrap_or_else(Utc::now);

    let rfc_message_id = parsed
        .message_id
        .as_deref()
        .and_then(normalize_rfc_message_id);
    let in_reply_to: Vec<String> = parsed
        .in_reply_to
        .iter()
        .filter_map(|id| normalize_rfc_message_id(id))
        .collect();
    let references: Vec<String> = parsed
        .references
        .iter()
        .filter_map(|id| normalize_rfc_message_id(id))
        .collect();

    let thread_resolution = ThreadResolver::resolve_and_link(
        storage.mail.as_ref(),
        &ThreadResolutionInput {
            account_id: opts.account_id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: rfc_message_id.clone(),
            in_reply_to: in_reply_to.clone(),
            references: references.clone(),
            subject: parsed.subject.clone(),
            timestamp: sent_at.unwrap_or(received_at),
        },
    )
    .await?;

    let message_id = MessageId::new_v7();
    let has_attachments = !parsed.attachments.is_empty();
    let snippet = build_snippet(&sliced.latest_text);

    let mut keywords = raw.keywords;
    keywords.sort();
    keywords.dedup();

    let message = Message {
        id: message_id,
        account_id: opts.account_id,
        thread_id: thread_resolution.thread_id,
        version: 1,
        container_ids: vec![opts.target_container_id],
        keywords,
        rfc_message_id,
        in_reply_to,
        references,
        subject: parsed.subject.clone(),
        normalized_subject: thread_resolution.normalized_subject,
        from: convert_addresses(&parsed.from),
        sender: parsed.sender.first().map(convert_address),
        to: convert_addresses(&parsed.to),
        cc: convert_addresses(&parsed.cc),
        bcc: convert_addresses(&parsed.bcc),
        reply_to: convert_addresses(&parsed.reply_to),
        sent_at,
        received_at,
        size_bytes: raw_len,
        snippet,
        has_attachments,
        signals: MessageSignals::default(),
    };

    let body = MessageBody {
        message_id,
        latest_markdown: sliced.latest_markdown,
        latest_text: sliced.latest_text,
        segments: sliced
            .segments
            .into_iter()
            .map(|seg| ContentSegment {
                kind: map_segment_kind(seg.kind),
                markdown: seg.markdown,
            })
            .collect(),
        sanitized_html: sliced.sanitized_html,
        raw_text: parsed.text_body,
        clean_fallback_used: sliced.clean_fallback_used,
        projection_version: 1,
    };

    // Ensure thread row exists before inserting message (FK-safe on SQLite/Postgres).
    let existing_thread_msgs = storage
        .mail
        .list_messages(&MessageListFilter {
            account_ids: vec![opts.account_id],
            thread_id: Some(thread_resolution.thread_id),
            include_virtual: true,
            limit: 500,
            ..MessageListFilter::default()
        })
        .await?
        .items;
    let mut thread_msgs = existing_thread_msgs;
    thread_msgs.push(message.clone());
    if let Some(thread) = ThreadResolver::build_thread_summary(
        thread_resolution.thread_id,
        opts.account_id,
        &thread_msgs,
        &[],
    ) {
        storage.mail.upsert_thread(&thread).await?;
    }

    storage.mail.upsert_message(&message).await?;
    storage.mail.upsert_message_body(&body).await?;

    // Store all attachments and inline assets in CAS.
    for att in parsed.attachments.into_iter().chain(parsed.inline_assets) {
        store_parsed_attachment(storage, opts.account_id, message_id, att, summary).await?;
    }

    // Store locator linking `import:sha256:<digest>` -> canonical MessageId (secondary_key holds raw CAS sha256).
    storage
        .mail
        .upsert_locator(&LocatorRecord {
            account_id: opts.account_id,
            kind: LocatorKind::Message,
            entity_id: message_id.to_string(),
            remote_id: remote_locator_id,
            secondary_key: Some(raw_blob.sha256),
            etag_or_modseq: Some(raw.source_hint),
            updated_at: Utc::now(),
        })
        .await?;

    summary.messages_imported += 1;
    summary.bytes_ingested += raw_len;
    Ok(Some(message_id))
}

async fn store_parsed_attachment(
    storage: &StorageBundle,
    account_id: AccountId,
    message_id: MessageId,
    att: ParsedAttachment,
    summary: &mut ImportSummary,
) -> Result<(), MigrationError> {
    let size = att.bytes.len() as u64;
    let blob_meta = storage.blobs.put_bytes(Bytes::from(att.bytes)).await?;
    let (disposition, location) = match att.disposition {
        AttachmentDisposition::Attachment => (
            "attachment".to_owned(),
            AttachmentLocation::StandaloneAttachment,
        ),
        AttachmentDisposition::Inline => ("inline".to_owned(), AttachmentLocation::ActiveBody),
    };

    let meta = AttachmentMeta {
        id: AttachmentId::new_v7(),
        message_id: Some(message_id),
        draft_id: None,
        account_id,
        blob_sha256: Some(blob_meta.sha256),
        filename: att.filename,
        mime_type: att.mime_type,
        size_bytes: size,
        disposition,
        content_id: att.content_id,
        location,
        is_likely_decorative: false,
        availability: AttachmentAvailability::Stored,
    };
    storage.mail.upsert_attachment_meta(&meta).await?;
    summary.attachments_stored += 1;
    Ok(())
}

fn convert_address(addr: &MimeEmailAddress) -> EmailAddress {
    EmailAddress {
        name: addr.name.clone(),
        address: addr.address.clone(),
    }
}

fn convert_addresses(addrs: &[MimeEmailAddress]) -> Vec<EmailAddress> {
    addrs.iter().map(convert_address).collect()
}

fn map_segment_kind(kind: SegmentKind) -> ContentSegmentKind {
    match kind {
        SegmentKind::Reply => ContentSegmentKind::Reply,
        SegmentKind::InlineQuoteContext => ContentSegmentKind::InlineQuoteContext,
        SegmentKind::TrailingQuote => ContentSegmentKind::TrailingQuote,
        SegmentKind::Signature => ContentSegmentKind::Signature,
        SegmentKind::Disclaimer => ContentSegmentKind::Disclaimer,
    }
}

fn build_snippet(text: &str) -> Option<String> {
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let max_chars = 200;
    if collapsed.chars().count() > max_chars {
        let mut s: String = collapsed.chars().take(max_chars).collect();
        s.push('…');
        Some(s)
    } else {
        Some(collapsed)
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
