//! Message content, attachments, and search results.

use chrono::{DateTime, Utc};
use core_model::{AttachmentMeta, TrustVerdict, UnsubscribeTargets};
use engine::{MessageContent, SearchHit, SearchResponse, ThreadMessage};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{EmailAddressDto, MessageDto};
use crate::cursor::encode_cursor;

/// Metadata of a file attached to a message or draft.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AttachmentDto {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub mime_type: String,
    pub size_bytes: u64,
    /// The message body shows this file itself, usually as an image.
    pub inline: bool,
    /// Matches `cid:` image URLs in the message HTML.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_id: Option<String>,
}

impl From<AttachmentMeta> for AttachmentDto {
    fn from(a: AttachmentMeta) -> Self {
        Self {
            id: a.id.to_string(),
            filename: a.filename,
            mime_type: a.mime_type,
            size_bytes: a.size_bytes,
            inline: a.disposition == "inline",
            content_id: a.content_id,
        }
    }
}

/// Full body of a message, for display.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MessageContentDto {
    pub message_id: String,
    /// Sanitized HTML with its formatting. Absent for plain-text mail. Remote images are kept, so
    /// display it where you control whether they load.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html: Option<String>,
    pub text: String,
    pub attachments: Vec<AttachmentDto>,
    /// How to leave the mailing list that sent this message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsubscribe: Option<UnsubscribeDto>,
    pub sender_check: SenderCheckDto,
    /// A one-time login code found in the message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_code: Option<String>,
}

/// Ways to unsubscribe, as the sender stated them. Corvus never follows them by itself.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UnsubscribeDto {
    /// Send a `POST` with the body `List-Unsubscribe=One-Click` here to unsubscribe at once. Only
    /// present when the sender signed the link.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub one_click_url: Option<String>,
    /// A page to open in the browser.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// A `mailto:` link naming where to send an unsubscribe request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mailto: Option<String>,
}

impl From<UnsubscribeTargets> for UnsubscribeDto {
    fn from(t: UnsubscribeTargets) -> Self {
        Self {
            one_click_url: t.rfc8058_one_click_https_url,
            url: t.https_url,
            mailto: t.mailto_url,
        }
    }
}

/// Whether the message really came from the domain it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SenderCheckDto {
    Passed,
    Suspicious,
    Failed,
    /// The receiving server reported no result, or the message was synced by Corvus 0.1.4 or
    /// earlier.
    Unknown,
}

impl From<TrustVerdict> for SenderCheckDto {
    fn from(verdict: TrustVerdict) -> Self {
        match verdict {
            TrustVerdict::Trusted => Self::Passed,
            TrustVerdict::Suspicious => Self::Suspicious,
            TrustVerdict::Failed => Self::Failed,
            TrustVerdict::Unknown => Self::Unknown,
        }
    }
}

impl From<MessageContent> for MessageContentDto {
    fn from(c: MessageContent) -> Self {
        Self {
            message_id: c.message_id.to_string(),
            html: c.html,
            text: c.text,
            attachments: c.attachments.into_iter().map(Into::into).collect(),
            unsubscribe: c
                .signals
                .list
                .and_then(|list| list.unsubscribe)
                .map(Into::into),
            sender_check: c.signals.trust.verdict.into(),
            verification_code: c.signals.verification_code.map(|code| code.code),
        }
    }
}

/// A message of a thread, ready to display.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ThreadMessageDto {
    pub message: MessageDto,
    pub content: MessageContentDto,
}

impl From<ThreadMessage> for ThreadMessageDto {
    fn from(m: ThreadMessage) -> Self {
        Self {
            message: m.message.into(),
            content: m.content.into(),
        }
    }
}

/// Raw bytes of a file.
#[derive(ToSchema)]
#[schema(value_type = String, format = Binary)]
pub struct FileData(#[allow(dead_code)] Vec<u8>);

/// One message matching a search.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SearchHitDto {
    pub message_id: String,
    pub account_id: String,
    pub thread_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub snippet: String,
    /// Query words found in the message.
    pub highlights: Vec<String>,
    pub from: Vec<EmailAddressDto>,
    pub container_ids: Vec<String>,
    pub keywords: Vec<String>,
    pub has_attachments: bool,
    pub received_at: DateTime<Utc>,
}

impl From<SearchHit> for SearchHitDto {
    fn from(h: SearchHit) -> Self {
        Self {
            message_id: h.message_id.to_string(),
            account_id: h.account_id.to_string(),
            thread_id: h.thread_id.to_string(),
            subject: h.subject,
            snippet: h.snippet,
            highlights: h.highlights,
            from: h.from.into_iter().map(Into::into).collect(),
            container_ids: h.container_ids.iter().map(ToString::to_string).collect(),
            keywords: h.keywords.iter().map(|k| k.as_str().to_owned()).collect(),
            has_attachments: h.has_attachments,
            received_at: h.received_at,
        }
    }
}

/// Search results, best match first.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SearchResultsDto {
    pub items: Vec<SearchHitDto>,
    /// More messages match than are listed here.
    pub has_more: bool,
    /// Gets the next page. Absent on the last page, and after 1,000 results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

impl From<SearchResponse> for SearchResultsDto {
    fn from(r: SearchResponse) -> Self {
        Self {
            items: r.hits.into_iter().map(Into::into).collect(),
            has_more: r.has_more,
            next_cursor: encode_cursor(r.next_cursor),
        }
    }
}
