//! Pure record-building and search-evaluation helpers for [`crate::local_archive::LocalArchiveDriver`].

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta, Container,
    ContainerId, ContainerKind, ContentSegment, ContentSegmentKind, Draft, DraftId, EmailAddress,
    Keyword, Message, MessageBody, MessageId, MessageSignals, SearchExpr, SearchFilterField,
    StandardContainerRole, Thread, ThreadId,
};
use engine::{DriverError, DriverResult, normalize_thread_subject};
use mime_context::inbound::{AttachmentDisposition, ParsedAttachment, ParsedMimeMessage};
use storage_core::StorageError;

pub(crate) struct ArchivedRecordInput<'a> {
    pub account_id: AccountId,
    pub container_id: ContainerId,
    pub message_id: MessageId,
    pub thread_id: ThreadId,
    pub raw_mime: &'a [u8],
    pub parsed: Option<&'a ParsedMimeMessage>,
    pub keywords: &'a [Keyword],
    pub has_attachments: bool,
    pub now: DateTime<Utc>,
}

pub(crate) fn build_archived_records(
    input: ArchivedRecordInput<'_>,
) -> (Thread, Message, MessageBody) {
    let ArchivedRecordInput {
        account_id,
        container_id,
        message_id,
        thread_id,
        raw_mime,
        parsed,
        keywords,
        has_attachments,
        now,
    } = input;
    let subject = parsed.and_then(|p| p.subject.clone());
    let (normalized_subject, _) = normalize_thread_subject(subject.as_deref());
    let from = parsed
        .map(|p| convert_addresses(&p.from))
        .unwrap_or_default();
    let to = parsed.map(|p| convert_addresses(&p.to)).unwrap_or_default();
    let sent_at = parsed
        .and_then(|p| p.date_rfc2822.as_deref())
        .and_then(|d| DateTime::parse_from_rfc2822(d).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let text_body = parsed
        .and_then(|p| p.text_body.clone())
        .unwrap_or_else(|| String::from_utf8_lossy(raw_mime).into_owned());
    let snippet = Some(text_body.chars().take(160).collect::<String>());

    let thread = Thread {
        id: thread_id,
        account_id,
        subject: subject.clone(),
        normalized_subject: normalized_subject.clone(),
        message_ids: vec![message_id],
        draft_ids: Vec::new(),
        participants: from.iter().chain(to.iter()).cloned().collect(),
        container_ids: vec![container_id],
        keywords: keywords.to_vec(),
        snippet: snippet.clone(),
        message_count: 1,
        unread_count: u32::from(!keywords.contains(&Keyword::Seen)),
        has_attachments,
        first_message_at: sent_at.unwrap_or(now),
        last_message_at: sent_at.unwrap_or(now),
    };

    let message = Message {
        id: message_id,
        account_id,
        thread_id,
        version: 1,
        container_ids: vec![container_id],
        keywords: keywords.to_vec(),
        rfc_message_id: parsed.and_then(|p| p.message_id.clone()),
        in_reply_to: parsed.map(|p| p.in_reply_to.clone()).unwrap_or_default(),
        references: parsed.map(|p| p.references.clone()).unwrap_or_default(),
        subject,
        normalized_subject,
        from,
        sender: parsed.and_then(|p| p.sender.first()).map(convert_addr),
        to,
        cc: parsed.map(|p| convert_addresses(&p.cc)).unwrap_or_default(),
        bcc: parsed
            .map(|p| convert_addresses(&p.bcc))
            .unwrap_or_default(),
        reply_to: parsed
            .map(|p| convert_addresses(&p.reply_to))
            .unwrap_or_default(),
        sent_at,
        received_at: now,
        size_bytes: raw_mime.len() as u64,
        snippet,
        has_attachments,
        signals: MessageSignals::default(),
    };

    let body = MessageBody {
        message_id,
        latest_markdown: text_body.clone(),
        latest_text: text_body.clone(),
        segments: vec![ContentSegment {
            kind: ContentSegmentKind::Reply,
            markdown: text_body.clone(),
        }],
        sanitized_html: parsed.and_then(|p| p.html_body.clone()),
        raw_text: Some(text_body),
        clean_fallback_used: parsed.is_none(),
        projection_version: 1,
    };

    (thread, message, body)
}

pub(crate) fn eval_local_search_expr(expr: &SearchExpr, msg: &Message) -> bool {
    match expr {
        SearchExpr::And { children } => children.iter().all(|c| eval_local_search_expr(c, msg)),
        SearchExpr::Or { children } => children.iter().any(|c| eval_local_search_expr(c, msg)),
        SearchExpr::Not { child } => !eval_local_search_expr(child, msg),
        SearchExpr::Term { value } | SearchExpr::Phrase { value } => {
            message_contains_ci(msg, value)
        }
        SearchExpr::Filter { field, value } => {
            let needle = value.to_ascii_lowercase();
            let want_bool = matches!(needle.as_str(), "" | "1" | "true" | "yes");
            match field {
                SearchFilterField::From => msg.from.iter().any(|a| {
                    a.address.to_ascii_lowercase().contains(&needle)
                        || a.name
                            .as_deref()
                            .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
                }),
                SearchFilterField::To => msg
                    .to
                    .iter()
                    .any(|a| a.address.to_ascii_lowercase().contains(&needle)),
                SearchFilterField::Cc => msg
                    .cc
                    .iter()
                    .any(|a| a.address.to_ascii_lowercase().contains(&needle)),
                SearchFilterField::Subject => msg
                    .subject
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&needle)),
                SearchFilterField::IsUnread => {
                    (!msg.keywords.contains(&Keyword::Seen)) == want_bool
                }
                SearchFilterField::IsStarred => {
                    msg.keywords.contains(&Keyword::Flagged) == want_bool
                }
                SearchFilterField::HasAttachment => msg.has_attachments == want_bool,
                _ => message_contains_ci(msg, value),
            }
        }
    }
}

pub(crate) fn message_contains_ci(msg: &Message, needle: &str) -> bool {
    let n = needle.to_ascii_lowercase();
    msg.subject
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains(&n))
        || msg
            .snippet
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains(&n))
        || msg
            .from
            .iter()
            .any(|a| a.address.to_ascii_lowercase().contains(&n))
        || msg
            .to
            .iter()
            .any(|a| a.address.to_ascii_lowercase().contains(&n))
}

pub(crate) fn convert_addr(a: &mime_context::inbound::EmailAddress) -> EmailAddress {
    EmailAddress {
        name: a.name.clone(),
        address: a.address.clone(),
    }
}

pub(crate) fn convert_addresses(
    addrs: &[mime_context::inbound::EmailAddress],
) -> Vec<EmailAddress> {
    addrs.iter().map(convert_addr).collect()
}

pub(crate) fn new_folder_container(
    account_id: AccountId,
    parent_id: Option<ContainerId>,
    name: String,
    full_path: String,
    role: Option<StandardContainerRole>,
    color: Option<String>,
) -> Container {
    Container {
        id: ContainerId::new_v7(),
        account_id,
        parent_id,
        name,
        full_path,
        kind: ContainerKind::Folder,
        role,
        role_override: None,
        is_exclusive: true,
        is_selectable: true,
        sync_enabled: true,
        visible: true,
        oldest_first: false,
        color,
        total_messages: 0,
        unread_messages: 0,
    }
}

pub(crate) fn build_attachment_meta(
    account_id: AccountId,
    message_id: MessageId,
    blob_sha256: String,
    att: &ParsedAttachment,
) -> AttachmentMeta {
    AttachmentMeta {
        id: AttachmentId::new_v7(),
        message_id: Some(message_id),
        draft_id: None,
        account_id,
        blob_sha256: Some(blob_sha256),
        filename: att.filename.clone(),
        mime_type: att.mime_type.clone(),
        size_bytes: att.size_bytes as u64,
        disposition: match att.disposition {
            AttachmentDisposition::Attachment => "attachment".to_owned(),
            AttachmentDisposition::Inline => "inline".to_owned(),
        },
        content_id: att.content_id.clone(),
        location: AttachmentLocation::StandaloneAttachment,
        is_likely_decorative: false,
        availability: AttachmentAvailability::Stored,
    }
}

pub(crate) fn build_draft_record(
    account_id: AccountId,
    draft_id: DraftId,
    parsed: Option<&ParsedMimeMessage>,
    now: DateTime<Utc>,
) -> Draft {
    Draft {
        id: draft_id,
        account_id,
        thread_id: None,
        in_reply_to_message_id: None,
        owner_principal: None,
        version: 1,
        from: parsed.and_then(|p| p.from.first()).map(convert_addr),
        to: parsed.map(|p| convert_addresses(&p.to)).unwrap_or_default(),
        cc: parsed.map(|p| convert_addresses(&p.cc)).unwrap_or_default(),
        bcc: parsed
            .map(|p| convert_addresses(&p.bcc))
            .unwrap_or_default(),
        subject: parsed.and_then(|p| p.subject.clone()).unwrap_or_default(),
        body_markdown: parsed.and_then(|p| p.text_body.clone()).unwrap_or_default(),
        body_html: parsed.and_then(|p| p.html_body.clone()),
        attachment_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    }
}

pub(crate) fn parse_local_draft_id(remote_id: &str) -> DriverResult<DraftId> {
    remote_id
        .strip_prefix("local-draft:")
        .unwrap_or(remote_id)
        .parse::<DraftId>()
        .map_err(|_| DriverError::InvalidInput {
            detail: format!("invalid local archive draft id '{remote_id}'"),
        })
}

pub(crate) fn map_storage_err(err: StorageError) -> DriverError {
    match err {
        StorageError::NotFound { entity, id } => DriverError::NotFound {
            resource: entity,
            id,
        },
        StorageError::Conflict { detail } => DriverError::Conflict { detail },
        StorageError::PreconditionFailed { detail } => DriverError::PreconditionFailed { detail },
        StorageError::InvalidInput { detail } => DriverError::InvalidInput { detail },
        StorageError::Unavailable { detail }
        | StorageError::Serialization { detail }
        | StorageError::Internal { detail } => DriverError::Transient { detail },
    }
}
