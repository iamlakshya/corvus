//! Gmail REST API v1 -> Corvus [`StorageBundle`] persistence pipeline:
//!
//! - Persists Gmail system & user labels as [`Container`]s with [`LocatorKind::Container`]
//!   locators mapping Corvus `ContainerId` <-> Gmail `labelId`.
//! - Fetches full RFC 5322 payloads (`messages.get?format=raw`), parses via `mime-context`,
//!   slices clean conversational Markdown via `dom_slicer`, stores attachments in `BlobCasStore`,
//!   links threads via `ThreadResolver` (honoring Gmail's native `threadId`), and emits
//!   outbox events (`message.received`, `message.updated`, `message.purged`) for SSE/WS/Webhooks.

use std::collections::HashSet;

use bytes::Bytes;
use chrono::{DateTime, TimeZone, Utc};
use core_model::{
    AccountId, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta, Container,
    ContentSegment, ContentSegmentKind, EmailAddress, EventSeqId, Keyword, Message, MessageBody,
    MessageId, ThreadId,
};
use engine::{
    DriverCtx, DriverError, DriverResult, ThreadResolutionInput, ThreadResolver,
    normalize_rfc_message_id, normalize_thread_subject,
};
use mime_context::dom_scrub::CidRewriter;
use mime_context::dom_slicer::{SegmentKind, slice_email_context};
use mime_context::inbound::{AttachmentDisposition, parse_raw_mime};
use reqwest::Method;
use runtime_net::TokenRefreshBackend;
use serde::Deserialize;
use storage_core::{LocatorKind, LocatorRecord, MessageListFilter, NewOutboxEvent, StorageBundle};
use tracing::debug;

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

/// Outcome of fetching and persisting a single Gmail message.
pub(crate) enum IngestOutcome {
    Upserted,
    Vanished404,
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

/// Fetches `messages.get?format=raw` and ingests the message, body, attachments, thread summary,
/// locator, and outbox event into `storage`. Returns `Vanished404` if Gmail returns `404`.
pub(crate) async fn ingest_gmail_message<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    storage: &StorageBundle,
    remote_id: &str,
) -> DriverResult<IngestOutcome> {
    let msg_id = require_non_empty_segment("Gmail message", remote_id)?;
    let path = format!("messages/{}", encode_path_segment(msg_id));
    let url = client.user_url(&path, &[("format", "raw")])?;

    let envelope: GmailRawEnvelopeResponse = match client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::GET,
                &url,
                GmailQuotaCost::MESSAGES_GET,
                "message",
                msg_id,
            )
            .background(true),
        )
        .await
    {
        Ok(env) => env,
        Err(DriverError::NotFound { .. }) => {
            delete_gmail_message(storage, ctx.account_id, msg_id).await?;
            return Ok(IngestOutcome::Vanished404);
        }
        Err(err) => return Err(err),
    };

    let raw_bytes = match envelope.raw.as_deref() {
        Some(encoded) if !encoded.trim().is_empty() => decode_base64url_flexible(encoded)?,
        _ => Vec::new(),
    };

    let parsed = if raw_bytes.is_empty() {
        None
    } else {
        match parse_raw_mime(&raw_bytes) {
            Ok(p) => Some(p),
            Err(err) => {
                debug!(gmail_id = %envelope.id, %err, "MIME parse failed; storing minimal envelope");
                None
            }
        }
    };

    let received_at =
        parse_internal_date(envelope.internal_date.as_deref()).unwrap_or_else(Utc::now);
    let sent_at = parsed
        .as_ref()
        .and_then(|p| p.date_rfc2822.as_deref())
        .and_then(|raw| DateTime::parse_from_rfc2822(raw).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let label_set: HashSet<&str> = envelope.label_ids.iter().map(String::as_str).collect();
    let container_ids = envelope
        .label_ids
        .iter()
        .filter(|id| id.as_str() != "UNREAD")
        .map(|id| deterministic_container_id(GMAIL_CONTAINER_NAMESPACE, ctx.account_id, id))
        .collect::<Vec<_>>();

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

    let existing_locator = storage
        .mail
        .resolve_entity_by_remote_locator(ctx.account_id, LocatorKind::Message, &envelope.id, None)
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to look up message locator: {err}"),
        })?;

    let existing_msg = match existing_locator
        .as_ref()
        .and_then(|loc| loc.entity_id.parse::<MessageId>().ok())
    {
        Some(id) => storage
            .mail
            .get_message(id)
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!("failed to load existing message: {err}"),
            })?,
        None => None,
    };

    let is_new = existing_msg.is_none();
    let canonical_id = existing_msg
        .as_ref()
        .map_or_else(MessageId::new_v7, |m| m.id);
    let next_version = existing_msg
        .as_ref()
        .map_or(1, |m| m.version.saturating_add(1));

    let subject = parsed.as_ref().and_then(|p| p.subject.clone());
    let (normalized_subject, _) = normalize_thread_subject(subject.as_deref());
    let rfc_message_id = parsed
        .as_ref()
        .and_then(|p| p.message_id.as_deref())
        .and_then(normalize_rfc_message_id);
    let in_reply_to = parsed
        .as_ref()
        .map(|p| {
            p.in_reply_to
                .iter()
                .filter_map(|s| normalize_rfc_message_id(s))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let references = parsed
        .as_ref()
        .map(|p| {
            p.references
                .iter()
                .filter_map(|s| normalize_rfc_message_id(s))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let thread_id = if let Some(ref prev) = existing_msg {
        prev.thread_id
    } else {
        let resolution = ThreadResolver::resolve_and_link(
            storage.mail.as_ref(),
            &ThreadResolutionInput {
                account_id: ctx.account_id,
                server_threading: true,
                server_thread_id: envelope.thread_id.clone(),
                rfc_message_id: rfc_message_id.clone(),
                in_reply_to: in_reply_to.clone(),
                references: references.clone(),
                subject: subject.clone(),
                timestamp: sent_at.unwrap_or(received_at),
            },
        )
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to resolve Gmail thread: {err}"),
        })?;
        resolution.thread_id
    };

    let convert_addrs = |items: &[mime_context::inbound::EmailAddress]| -> Vec<EmailAddress> {
        items
            .iter()
            .map(|a| EmailAddress {
                name: a.name.clone(),
                address: a.address.clone(),
            })
            .collect()
    };

    let (from, sender, to, cc, bcc, reply_to, has_attachments) = match &parsed {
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
        .unwrap_or(u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX));

    let message = Message {
        id: canonical_id,
        account_id: ctx.account_id,
        thread_id,
        version: next_version,
        container_ids,
        keywords,
        rfc_message_id,
        in_reply_to,
        references,
        subject,
        normalized_subject,
        from,
        sender,
        to,
        cc,
        bcc,
        reply_to,
        sent_at,
        received_at,
        size_bytes,
        snippet: envelope.snippet.clone(),
        has_attachments,
        signals: existing_msg
            .as_ref()
            .map(|m| m.signals.clone())
            .unwrap_or_default(),
    };

    storage
        .mail
        .upsert_message(&message)
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to persist Gmail message '{}': {err}", envelope.id),
        })?;

    if let Some(ref p) = parsed {
        let sliced = slice_email_context(
            p.html_body.as_deref(),
            p.text_body.as_deref(),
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
            raw_text: p.text_body.clone(),
            clean_fallback_used: sliced.clean_fallback_used,
            projection_version: 1,
        };
        storage
            .mail
            .upsert_message_body(&body)
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!(
                    "failed to persist Gmail message body '{}': {err}",
                    envelope.id
                ),
            })?;

        if is_new {
            for att in p.attachments.iter().chain(&p.inline_assets) {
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
                    account_id: ctx.account_id,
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
        }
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

    rebuild_and_upsert_thread(storage, ctx.account_id, thread_id).await?;

    let event_type = if is_new {
        "message.received"
    } else {
        "message.updated"
    };
    let _ = storage
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: event_type.to_owned(),
            schema_version: "1".to_owned(),
            account_id: Some(ctx.account_id),
            resource_kind: "message".to_owned(),
            resource_id: canonical_id.to_string(),
            payload_json: serde_json::json!({
                "message_id": canonical_id,
                "thread_id": thread_id,
                "gmail_id": envelope.id,
            }),
            occurred_at: Utc::now(),
        })
        .await;

    Ok(IngestOutcome::Upserted)
}

/// Deletes a locally persisted Gmail message (when deleted remotely or vanished with `404`).
pub(crate) async fn delete_gmail_message(
    storage: &StorageBundle,
    account_id: AccountId,
    remote_id: &str,
) -> DriverResult<()> {
    let Some(loc) = storage
        .mail
        .resolve_entity_by_remote_locator(account_id, LocatorKind::Message, remote_id, None)
        .await
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to look up deleted Gmail locator: {err}"),
        })?
    else {
        return Ok(());
    };

    let Ok(msg_id) = loc.entity_id.parse::<MessageId>() else {
        return Ok(());
    };

    let existing =
        storage
            .mail
            .get_message(msg_id)
            .await
            .map_err(|err| DriverError::Transient {
                detail: format!("failed to fetch message before delete: {err}"),
            })?;

    let _ = storage.mail.delete_message(msg_id).await;
    let _ = storage
        .mail
        .delete_locator(account_id, LocatorKind::Message, &loc.entity_id)
        .await;

    if let Some(msg) = existing {
        rebuild_and_upsert_thread(storage, account_id, msg.thread_id).await?;
    }

    let _ = storage
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "message.purged".to_owned(),
            schema_version: "1".to_owned(),
            account_id: Some(account_id),
            resource_kind: "message".to_owned(),
            resource_id: msg_id.to_string(),
            payload_json: serde_json::json!({
                "message_id": msg_id,
                "gmail_id": remote_id,
            }),
            occurred_at: Utc::now(),
        })
        .await;

    Ok(())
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
