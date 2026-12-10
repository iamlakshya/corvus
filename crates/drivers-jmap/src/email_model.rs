//! RFC 8621 JMAP Email, MIME body structure, address, and sync checkpoint models.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use core_model::{EmailAddress, Keyword};
use engine::{DriverError, DriverResult, SyncBatch};
use serde::{Deserialize, Serialize};

/// Default RFC 8621 properties fetched during batched `Email/get` synchronization.
pub const DEFAULT_EMAIL_SYNC_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
    "bodyStructure",
    "textBody",
    "htmlBody",
    "attachments",
    "bodyValues",
];

/// Serialized sync cursor persisted in [`SyncBatch::next_checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapSyncCheckpoint {
    pub account_id: String,
    pub mailbox_state: String,
    pub email_state: String,
}

impl JmapSyncCheckpoint {
    /// Serializes this checkpoint to a compact JSON string.
    pub fn encode(&self) -> DriverResult<String> {
        serde_json::to_string(self).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize JMAP sync checkpoint: {err}"),
        })
    }

    /// Parses a checkpoint string previously emitted by [`Self::encode`].
    #[must_use]
    pub fn decode(raw: &str) -> Option<Self> {
        serde_json::from_str(raw).ok()
    }
}

/// RFC 8621 EmailAddress object (`{ name, email }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapEmailAddress {
    #[serde(default)]
    pub name: Option<String>,
    pub email: String,
}

impl From<JmapEmailAddress> for EmailAddress {
    fn from(value: JmapEmailAddress) -> Self {
        Self {
            name: value.name,
            address: value.email,
        }
    }
}

/// RFC 8621 Section 4.1.4 recursive `EmailBodyPart` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapBodyPart {
    #[serde(default)]
    pub part_id: Option<String>,
    #[serde(default)]
    pub blob_id: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "type", default)]
    pub content_type: String,
    #[serde(default)]
    pub charset: Option<String>,
    #[serde(default)]
    pub disposition: Option<String>,
    #[serde(default)]
    pub cid: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub language: Option<Vec<String>>,
    #[serde(default)]
    pub sub_parts: Option<Vec<JmapBodyPart>>,
}

impl JmapBodyPart {
    /// Recursively searches this body part tree for a part matching `part_id` (or `blob_id`).
    #[must_use]
    pub fn find_by_part_or_blob<'a>(&'a self, target: &str) -> Option<&'a JmapBodyPart> {
        if self.part_id.as_deref() == Some(target) || self.blob_id.as_deref() == Some(target) {
            return Some(self);
        }
        if let Some(children) = &self.sub_parts {
            for child in children {
                if let Some(found) = child.find_by_part_or_blob(target) {
                    return Some(found);
                }
            }
        }
        None
    }
}

/// RFC 8621 Section 4.1.4 `EmailBodyValue` text payload.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapBodyValue {
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub is_encoding_problem: bool,
    #[serde(default)]
    pub is_truncated: bool,
}

/// RFC 8621 Section 4.1 Email object with MIME structure and attachments.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmail {
    pub id: String,
    #[serde(default)]
    pub blob_id: String,
    #[serde(default)]
    pub thread_id: String,
    #[serde(default)]
    pub mailbox_ids: BTreeMap<String, bool>,
    #[serde(default)]
    pub keywords: BTreeMap<String, bool>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub received_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub message_id: Option<Vec<String>>,
    #[serde(default)]
    pub in_reply_to: Option<Vec<String>>,
    #[serde(default)]
    pub references: Option<Vec<String>>,
    #[serde(default)]
    pub sender: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub from: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub to: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub cc: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub bcc: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub reply_to: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub sent_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub has_attachment: bool,
    #[serde(default)]
    pub preview: Option<String>,
    #[serde(default)]
    pub body_structure: Option<JmapBodyPart>,
    #[serde(default)]
    pub text_body: Vec<JmapBodyPart>,
    #[serde(default)]
    pub html_body: Vec<JmapBodyPart>,
    #[serde(default)]
    pub attachments: Vec<JmapBodyPart>,
    #[serde(default)]
    pub body_values: BTreeMap<String, JmapBodyValue>,
}

impl JmapEmail {
    /// Returns active normalized [`Keyword`]s where the JMAP keyword map value is `true`.
    #[must_use]
    pub fn normalized_keywords(&self) -> Vec<Keyword> {
        self.keywords
            .iter()
            .filter(|&(_, &enabled)| enabled)
            .map(|(k, _)| Keyword::parse_normalized(k))
            .collect()
    }

    /// Returns active remote mailbox IDs where `mailboxIds[id] == true`.
    #[must_use]
    pub fn active_mailbox_ids(&self) -> Vec<&str> {
        self.mailbox_ids
            .iter()
            .filter(|&(_, &present)| present)
            .map(|(id, _)| id.as_str())
            .collect()
    }

    /// Finds the `(blob_id, filename, content_type)` for a given `part_id` (or direct `blob_id`)
    /// across `attachments`, `textBody`, `htmlBody`, and `bodyStructure`.
    #[must_use]
    pub fn resolve_part_blob(&self, part_id: &str) -> Option<(String, String, String)> {
        let candidate = self
            .attachments
            .iter()
            .chain(self.text_body.iter())
            .chain(self.html_body.iter())
            .find_map(|part| part.find_by_part_or_blob(part_id))
            .or_else(|| {
                self.body_structure
                    .as_ref()
                    .and_then(|root| root.find_by_part_or_blob(part_id))
            })?;

        let blob_id = candidate.blob_id.as_ref()?.clone();
        let fallback_name = if part_id.is_empty() || part_id == "." || part_id == ".." {
            "attachment".to_owned()
        } else {
            format!("part-{part_id}")
        };
        let name = candidate
            .name
            .as_deref()
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .map_or(fallback_name, ToOwned::to_owned);
        let content_type = if candidate.content_type.is_empty() {
            "application/octet-stream".to_owned()
        } else {
            candidate.content_type.clone()
        };
        Some((blob_id, name, content_type))
    }
}

/// Rich output of [`crate::sync::sync_changes`] including both the canonical [`SyncBatch`] summary
/// and the decoded JMAP entities/deltas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JmapDeltaSyncResult {
    pub batch: SyncBatch,
    pub checkpoint: JmapSyncCheckpoint,
    pub full_resync_triggered: bool,
    pub mailbox_changed: bool,
    pub created_email_ids: Vec<String>,
    pub updated_email_ids: Vec<String>,
    pub destroyed_email_ids: Vec<String>,
    pub emails: Vec<JmapEmail>,
}
