//! Gmail REST API v1 -> Corvus [`StorageBundle`] persistence pipeline:
//!
//! - Persists Gmail system & user labels as [`Container`]s with [`LocatorKind::Container`]
//!   locators mapping Corvus `ContainerId` <-> Gmail `labelId`.
//! - Fetches full RFC 5322 payloads (`messages.get?format=raw`), parses via `mime-context`,
//!   slices clean conversational Markdown via `dom_slicer`, stores attachments in `BlobCasStore`,
//!   links threads via `ThreadResolver` (honoring Gmail's native `threadId`), and emits
//!   outbox events (`message.received`, `message.updated`, `message.purged`) for SSE/WS/Webhooks.
//! - Returns affected [`ThreadId`]s so batch sync callers rebuild each dirty thread ONCE
//!   after the batch instead of rebuilding per message.

use std::collections::HashSet;

use bytes::Bytes;
use chrono::{DateTime, TimeZone, Utc};
use core_model::{
    AccountId, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta, Container,
    ContentSegment, ContentSegmentKind, EmailAddress, EventSeqId, Keyword, Message, MessageBody,
    MessageId, MessageSignals, ThreadId,
};
use engine::{
    DriverCtx, DriverError, DriverResult, ThreadResolutionInput, ThreadResolver,
    normalize_rfc_message_id, normalize_thread_subject,
};
use mime_context::dom_scrub::CidRewriter;
use mime_context::dom_slicer::{SegmentKind, slice_email_context};
use mime_context::inbound::{AttachmentDisposition, ParsedMimeMessage, parse_raw_mime};
use reqwest::Method;
use runtime_net::TokenRefreshBackend;
use serde::Deserialize;
use storage_core::{LocatorKind, LocatorRecord, MessageListFilter, NewOutboxEvent, StorageBundle};
use tracing::{debug, warn};

use crate::common::{deterministic_container_id, encode_path_segment, require_non_empty_segment};
use crate::gmail::sync::{GMAIL_CONTAINER_NAMESPACE, decode_base64url_flexible};
use crate::gmail::{GmailClient, GmailQuotaCost, GmailRequest};

/// Gmail `messages.get?format=raw` response carrying metadata + base64url RFC 5322 bytes.
#[derive(Debug, Deserialize)]
struct GmailRawEnvelopeResponse {
    id: String,
    #[serde(rename = "threadId", default)]
    thread_id: Option<String>,
    #[serde(rename = "labelIds", default)]
    label_ids: Vec<String>,
    #[serde(default)]
    snippet: Option<String>,
    #[serde(rename = "internalDate", default)]
    internal_date: Option<String>,
    #[serde(rename = "sizeEstimate", default)]
    size_estimate: Option<u64>,
    #[serde(default)]
    raw: Option<String>,
}

/// Unified outcome of fetching (and optionally persisting) a single Gmail message.
pub(crate) enum MessageFetchOutcome {
    /// Message exists remotely; carries the affected [`ThreadId`] when persisted to storage.
    Present(Option<ThreadId>),
    /// Message returned `404` remotely; carries the affected [`ThreadId`] if a local copy was removed.
    Vanished404(Option<ThreadId>),
}

impl MessageFetchOutcome {
    #[must_use]
    pub(crate) const fn affected_thread_id(&self) -> Option<ThreadId> {
        match *self {
            Self::Present(tid) | Self::Vanished404(tid) => tid,
        }
    }
}

struct ExtractedHeaders {
    subject: Option<String>,
    normalized_subject: String,
    rfc_message_id: Option<String>,
    in_reply_to: Vec<String>,
    references: Vec<String>,
    sent_at: Option<DateTime<Utc>>,
    received_at: DateTime<Utc>,
}

/// Persists a batch of Gmail label containers and their `(ContainerId <-> Gmail labelId)` locators.
pub(crate) async fn persist_gmail_containers(
    storage: &StorageBundle,
    account_id: AccountId,
    pairs: &[(String, Container)],
) -> DriverResult<()> {
    let now = Utc::now();
    for (remote_label_id, container) in pairs {
        storage
            .mail
            .upsert_container(container)
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!(
                    "failed to persist Gmail container '{}': {err}",
                    container.name
                ),
            })?;
        storage
            .mail
            .upsert_locator(&LocatorRecord {
                account_id,
                kind: LocatorKind::Container,
                entity_id: container.id.to_string(),
                remote_id: remote_label_id.clone(),
                secondary_key: None,
                etag_or_modseq: None,
                updated_at: now,
            })
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!(
                    "failed to persist Gmail container locator '{remote_label_id}': {err}"
                ),
            })?;
    }
    Ok(())
}

/// Fetches `messages.get?format=raw` and persists the message, body, attachments, locator,
/// and outbox event into `storage`. Returns the affected [`ThreadId`] inside
/// [`MessageFetchOutcome`] so the caller can rebuild dirty threads once per sync batch.
pub(crate) async fn ingest_gmail_message<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    storage: &StorageBundle,
    remote_id: &str,
) -> DriverResult<MessageFetchOutcome> {
    let msg_id = require_non_empty_segment("Gmail message", remote_id)?;
    let path = format!("messages/{}", encode_path_segment(msg_id));
    let url = client.user_url(&path, &[("format", "raw")])?;

    let envelope: GmailRawEnvelopeResponse = match client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::GET,
                &url,
                GmailQuotaCost::MESSAGES_GET_RAW,
                "message",
                msg_id,
            )
            .background(true),
        )
        .await
    {
        Ok(env) => env,
        Err(DriverError::NotFound { .. }) => {
            let affected_thread = delete_gmail_message(storage, ctx.account_id, msg_id).await?;
            return Ok(MessageFetchOutcome::Vanished404(affected_thread));
        }
        Err(err) => return Err(err),
    };

    let raw_bytes = match envelope.raw.as_deref() {
        Some(encoded) if !encoded.trim().is_empty() => decode_base64url_flexible(encoded)?,
        _ => Vec::new(),
    };
    let parsed = parse_mime_tolerant(&envelope.id, &raw_bytes);
    let headers = extract_headers(&envelope, parsed.as_ref());

    let existing_msg = load_existing_message(storage, ctx.account_id, &envelope.id).await?;
    let is_new = existing_msg.is_none();
    let canonical_id = existing_msg
        .as_ref()
        .map_or_else(MessageId::new_v7, |m| m.id);
    let next_version = existing_msg
        .as_ref()
        .map_or(1, |m| m.version.saturating_add(1));

    let thread_id = if let Some(ref prev) = existing_msg {
        prev.thread_id
    } else {
        let resolution = ThreadResolver::resolve_and_link(
            storage.mail.as_ref(),
            &ThreadResolutionInput {
                account_id: ctx.account_id,
                server_threading: true,
                server_thread_id: envelope.thread_id.clone(),
                rfc_message_id: headers.rfc_message_id.clone(),
                in_reply_to: headers.in_reply_to.clone(),
                references: headers.references.clone(),
                subject: headers.subject.clone(),
                timestamp: headers.sent_at.unwrap_or(headers.received_at),
            },
        )
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to resolve Gmail thread: {err}"),
        })?;
        for merged_tid in resolution.merged_thread_ids {
            rebuild_and_upsert_thread(storage, ctx.account_id, merged_tid).await?;
        }
        resolution.thread_id
    };

    let existing_signals = existing_msg.map(|m| m.signals).unwrap_or_default();
    let message = build_message_from_raw(
        ctx.account_id,
        canonical_id,
        thread_id,
        next_version,
        &envelope,
        parsed.as_ref(),
        raw_bytes.len(),
        headers,
        existing_signals,
    );

    storage
        .mail
        .upsert_message(&message)
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to persist Gmail message '{}': {err}", envelope.id),
        })?;

    if let Some(ref parsed_email) = parsed {
        persist_body_and_attachments(
            storage,
            ctx.account_id,
            canonical_id,
            &envelope.id,
            parsed_email,
            is_new,
        )
        .await?;
    }

    storage
        .mail
        .upsert_locator(&LocatorRecord {
            account_id: ctx.account_id,
            kind: LocatorKind::Message,
            entity_id: canonical_id.to_string(),
            remote_id: envelope.id.clone(),
            secondary_key: envelope.thread_id.clone(),
            etag_or_modseq: None,
            updated_at: Utc::now(),
        })
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to persist Gmail message locator: {err}"),
        })?;

    let event_type = if is_new {
        "message.received"
    } else {
        "message.updated"
    };
    emit_message_outbox_event(
        storage,
        ctx.account_id,
        event_type,
        canonical_id,
        Some(thread_id),
        &envelope.id,
    )
    .await;

    Ok(MessageFetchOutcome::Present(Some(thread_id)))
}

/// Deletes a locally persisted Gmail message (when deleted remotely or vanished with `404`),
/// returning the affected [`ThreadId`] if a local message existed so the caller can rebuild it.
pub(crate) async fn delete_gmail_message(
    storage: &StorageBundle,
    account_id: AccountId,
    remote_id: &str,
) -> DriverResult<Option<ThreadId>> {
    let Some(loc) = storage
        .mail
        .resolve_entity_by_remote_locator(account_id, LocatorKind::Message, remote_id, None)
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to look up deleted Gmail locator: {err}"),
        })?
    else {
        return Ok(None);
    };

    let Ok(msg_id) = loc.entity_id.parse::<MessageId>() else {
        return Ok(None);
    };

    let existing =
        storage
            .mail
            .get_message(msg_id)
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!("failed to fetch message before delete: {err}"),
            })?;

    if let Err(err) = storage.mail.delete_message(msg_id).await {
        warn!(account_id = %account_id, message_id = %msg_id, %err, "failed to delete Gmail message");
    }
    if let Err(err) = storage
        .mail
        .delete_locator(account_id, LocatorKind::Message, &loc.entity_id)
        .await
    {
        warn!(account_id = %account_id, message_id = %msg_id, %err, "failed to delete Gmail message locator");
    }

    emit_message_outbox_event(
        storage,
        account_id,
        "message.purged",
        msg_id,
        None,
        remote_id,
    )
    .await;

    Ok(existing.map(|msg| msg.thread_id))
}

/// Rebuilds (or deletes when empty) every thread in `dirty_threads` once after a sync batch.
pub(crate) async fn rebuild_dirty_threads(
    storage: &StorageBundle,
    account_id: AccountId,
    dirty_threads: &HashSet<ThreadId>,
) -> DriverResult<()> {
    for &thread_id in dirty_threads {
        rebuild_and_upsert_thread(storage, account_id, thread_id).await?;
    }
    Ok(())
}

fn parse_mime_tolerant(gmail_id: &str, raw_bytes: &[u8]) -> Option<ParsedMimeMessage> {
    if raw_bytes.is_empty() {
        return None;
    }
    match parse_raw_mime(raw_bytes) {
        Ok(parsed) => Some(parsed),
        Err(err) => {
            debug!(gmail_id = %gmail_id, %err, "MIME parse failed; storing minimal envelope");
            None
        }
    }
}

fn extract_headers(
    envelope: &GmailRawEnvelopeResponse,
    parsed: Option<&ParsedMimeMessage>,
) -> ExtractedHeaders {
    let received_at =
        parse_internal_date(envelope.internal_date.as_deref()).unwrap_or_else(Utc::now);
    let sent_at = parsed
        .and_then(|p| p.date_rfc2822.as_deref())
        .and_then(|raw| DateTime::parse_from_rfc2822(raw).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let subject = parsed.and_then(|p| p.subject.clone());
    let (normalized_subject, _) = normalize_thread_subject(subject.as_deref());
    let rfc_message_id = parsed
        .and_then(|p| p.message_id.as_deref())
        .and_then(normalize_rfc_message_id);
    let in_reply_to = parsed
        .map(|p| {
            p.in_reply_to
                .iter()
                .filter_map(|s| normalize_rfc_message_id(s))
                .collect()
        })
        .unwrap_or_default();
    let references = parsed
        .map(|p| {
            p.references
                .iter()
                .filter_map(|s| normalize_rfc_message_id(s))
                .collect()
        })
        .unwrap_or_default();

    ExtractedHeaders {
        subject,
        normalized_subject,
        rfc_message_id,
        in_reply_to,
        references,
        sent_at,
        received_at,
    }
}

async fn load_existing_message(
    storage: &StorageBundle,
    account_id: AccountId,
    gmail_id: &str,
) -> DriverResult<Option<Message>> {
    let existing_locator = storage
        .mail
        .resolve_entity_by_remote_locator(account_id, LocatorKind::Message, gmail_id, None)
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to look up message locator: {err}"),
        })?;

    match existing_locator
        .as_ref()
        .and_then(|loc| loc.entity_id.parse::<MessageId>().ok())
    {
        Some(id) => storage
            .mail
            .get_message(id)
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!("failed to load existing message: {err}"),
            }),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_message_from_raw(
    account_id: AccountId,
    canonical_id: MessageId,
    thread_id: ThreadId,
    next_version: u64,
    envelope: &GmailRawEnvelopeResponse,
    parsed: Option<&ParsedMimeMessage>,
    raw_bytes_len: usize,
    headers: ExtractedHeaders,
    signals: MessageSignals,
) -> Message {
    let label_set: HashSet<&str> = envelope.label_ids.iter().map(String::as_str).collect();
    let container_ids = envelope
        .label_ids
        .iter()
        .filter(|id| id.as_str() != "UNREAD")
        .map(|id| deterministic_container_id(GMAIL_CONTAINER_NAMESPACE, account_id, id))
        .collect();

    let mut keywords = Vec::new();
    if !label_set.contains("UNREAD") {
        keywords.push(Keyword::Seen);
    }
    if label_set.contains("STARRED") {
        keywords.push(Keyword::Flagged);
    }
    if label_set.contains("DRAFT") {
        keywords.push(Keyword::Draft);
    }

    let (from, sender, to, cc, bcc, reply_to, has_attachments) = match parsed {
        Some(p) => (
            convert_addrs(&p.from),
            p.sender.first().map(|a| EmailAddress {
                name: a.name.clone(),
                address: a.address.clone(),
            }),
            convert_addrs(&p.to),
            convert_addrs(&p.cc),
            convert_addrs(&p.bcc),
            convert_addrs(&p.reply_to),
            !p.attachments.is_empty(),
        ),
        None => (
            Vec::new(),
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false,
        ),
    };

    let size_bytes = envelope
        .size_estimate
        .unwrap_or(u64::try_from(raw_bytes_len).unwrap_or(u64::MAX));

    Message {
        id: canonical_id,
        account_id,
        thread_id,
        version: next_version,
        container_ids,
        keywords,
        rfc_message_id: headers.rfc_message_id,
        in_reply_to: headers.in_reply_to,
        references: headers.references,
        subject: headers.subject,
        normalized_subject: headers.normalized_subject,
        from,
        sender,
        to,
        cc,
        bcc,
        reply_to,
        sent_at: headers.sent_at,
        received_at: headers.received_at,
        size_bytes,
        snippet: envelope.snippet.clone(),
        has_attachments,
        signals,
    }
}

fn convert_addrs(items: &[mime_context::inbound::EmailAddress]) -> Vec<EmailAddress> {
    items
        .iter()
        .map(|a| EmailAddress {
            name: a.name.clone(),
            address: a.address.clone(),
        })
        .collect()
}

async fn persist_body_and_attachments(
    storage: &StorageBundle,
    account_id: AccountId,
    canonical_id: MessageId,
    gmail_id: &str,
    parsed: &ParsedMimeMessage,
    is_new: bool,
) -> DriverResult<()> {
    let sliced = slice_email_context(
        parsed.html_body.as_deref(),
        parsed.text_body.as_deref(),
        &CidRewriter::default(),
    );
    let body = MessageBody {
        message_id: canonical_id,
        latest_markdown: sliced.latest_markdown,
        latest_text: sliced.latest_text,
        segments: sliced
            .segments
            .into_iter()
            .map(|s| ContentSegment {
                kind: map_segment_kind(s.kind),
                markdown: s.markdown,
            })
            .collect(),
        sanitized_html: sliced.sanitized_html,
        raw_text: parsed.text_body.clone(),
        clean_fallback_used: sliced.clean_fallback_used,
        projection_version: 1,
    };
    storage
        .mail
        .upsert_message_body(&body)
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to persist Gmail message body '{gmail_id}': {err}"),
        })?;

    if !is_new {
        return Ok(());
    }

    for att in parsed.attachments.iter().chain(&parsed.inline_assets) {
        let blob = storage
            .blobs
            .put_bytes(Bytes::from(att.bytes.clone()))
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!("failed to store Gmail attachment blob: {err}"),
            })?;
        let is_inline = att.disposition == AttachmentDisposition::Inline;
        let meta = AttachmentMeta {
            id: AttachmentId::new_v7(),
            message_id: Some(canonical_id),
            draft_id: None,
            account_id,
            blob_sha256: Some(blob.sha256),
            filename: att.filename.clone(),
            mime_type: att.mime_type.clone(),
            size_bytes: u64::try_from(att.size_bytes).unwrap_or(u64::MAX),
            disposition: if is_inline {
                "inline".to_owned()
            } else {
                "attachment".to_owned()
            },
            content_id: att.content_id.clone(),
            location: if is_inline {
                AttachmentLocation::ActiveBody
            } else {
                AttachmentLocation::StandaloneAttachment
            },
            is_likely_decorative: false,
            availability: AttachmentAvailability::Stored,
        };
        storage
            .mail
            .upsert_attachment_meta(&meta)
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!("failed to persist Gmail attachment meta: {err}"),
            })?;
    }

    Ok(())
}

async fn emit_message_outbox_event(
    storage: &StorageBundle,
    account_id: AccountId,
    event_type: &str,
    message_id: MessageId,
    thread_id: Option<ThreadId>,
    gmail_id: &str,
) {
    let mut payload = serde_json::json!({
        "message_id": message_id,
        "gmail_id": gmail_id,
    });
    if let Some(tid) = thread_id {
        payload["thread_id"] = serde_json::json!(tid);
    }
    if let Err(err) = storage
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: event_type.to_owned(),
            schema_version: "1".to_owned(),
            account_id: Some(account_id),
            resource_kind: "message".to_owned(),
            resource_id: message_id.to_string(),
            payload_json: payload,
            occurred_at: Utc::now(),
        })
        .await
    {
        warn!(
            account_id = %account_id,
            message_id = %message_id,
            event_type,
            %err,
            "failed to append Gmail message outbox event"
        );
    }
}

const THREAD_REBUILD_PAGE_LIMIT: u32 = 500;
const THREAD_REBUILD_MAX_PAGES: usize = 200;

async fn rebuild_and_upsert_thread(
    storage: &StorageBundle,
    account_id: AccountId,
    thread_id: ThreadId,
) -> DriverResult<()> {
    let mut all_messages = Vec::new();
    let mut cursor = None;
    for _ in 0..THREAD_REBUILD_MAX_PAGES {
        let page = storage
            .mail
            .list_messages(&MessageListFilter {
                account_ids: vec![account_id],
                thread_id: Some(thread_id),
                include_virtual: true,
                limit: THREAD_REBUILD_PAGE_LIMIT,
                cursor: cursor.clone(),
                ..MessageListFilter::default()
            })
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!("failed to list thread messages: {err}"),
            })?;
        all_messages.extend(page.items);
        match page.next_cursor {
            Some(next) if cursor.as_ref() != Some(&next) => cursor = Some(next),
            _ => break,
        }
    }

    if let Some(thread) =
        ThreadResolver::build_thread_summary(thread_id, account_id, &all_messages, &[])
    {
        storage
            .mail
            .upsert_thread(&thread)
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!("failed to upsert thread summary: {err}"),
            })?;
    } else {
        storage
            .mail
            .delete_thread(thread_id)
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!("failed to delete empty thread summary: {err}"),
            })?;
    }
    Ok(())
}

fn parse_internal_date(raw_ms: Option<&str>) -> Option<DateTime<Utc>> {
    let millis = raw_ms?.trim().parse::<i64>().ok()?;
    Utc.timestamp_millis_opt(millis).single()
}

const fn map_segment_kind(kind: SegmentKind) -> ContentSegmentKind {
    match kind {
        SegmentKind::Reply => ContentSegmentKind::Reply,
        SegmentKind::InlineQuoteContext => ContentSegmentKind::InlineQuoteContext,
        SegmentKind::TrailingQuote => ContentSegmentKind::TrailingQuote,
        SegmentKind::Signature => ContentSegmentKind::Signature,
        SegmentKind::Disclaimer => ContentSegmentKind::Disclaimer,
    }
}
