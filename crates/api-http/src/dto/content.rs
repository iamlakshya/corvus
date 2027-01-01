//! Message content, attachments, and search results.

use chrono::{DateTime, Utc};
use core_model::AttachmentMeta;
use engine::{MessageContent, SearchHit, SearchResponse};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::EmailAddressDto;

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
}

impl From<MessageContent> for MessageContentDto {
    fn from(c: MessageContent) -> Self {
        Self {
            message_id: c.message_id.to_string(),
            html: c.html,
            text: c.text,
            attachments: c.attachments.into_iter().map(Into::into).collect(),
        }
    }
}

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
            received_at: h.received_at,
        }
    }
}

/// Search results, best match first.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SearchResultsDto {
    pub items: Vec<SearchHitDto>,
    /// More messages match than `limit` allowed. Narrow the query or raise the limit.
    pub has_more: bool,
}

impl From<SearchResponse> for SearchResultsDto {
    fn from(r: SearchResponse) -> Self {
        Self {
            items: r.hits.into_iter().map(Into::into).collect(),
            has_more: r.has_more,
        }
    }
}
