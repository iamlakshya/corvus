use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::{AccountId, AddressBookId, ContactId, LearnedContactId};

/// Address book collection belonging to a [`crate::ConnectedAccount`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressBook {
    pub id: AddressBookId,
    pub account_id: AccountId,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub read_only: bool,
    pub is_primary: bool,
    pub sync_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Kind of multi-valued field on a [`SavedContact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactValueKind {
    Email,
    Phone,
    Address,
    Url,
    Social,
    Im,
    Custom,
}

/// Typed value line stored on a [`SavedContact`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactValueLine {
    pub kind: ContactValueKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub value: String,
    pub is_primary: bool,
}

/// Authoritative vCard/JSContact entry persisted in an [`AddressBook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedContact {
    pub id: ContactId,
    pub address_book_id: AddressBookId,
    pub account_id: AccountId,
    pub uid: String,
    pub full_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub values: Vec<ContactValueLine>,
    pub groups: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub photo_blob_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    pub has_conflict: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Captured ETag divergence between local edits and upstream contact state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactConflict {
    pub contact_id: ContactId,
    pub account_id: AccountId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_etag: Option<String>,
    pub local_snapshot: SavedContact,
    pub remote_snapshot: SavedContact,
    pub detected_at: DateTime<Utc>,
}

/// Prospective recipient/sender affinity record derived from mail traffic
/// without mutating any authoritative [`AddressBook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedContact {
    pub id: LearnedContactId,
    pub account_id: AccountId,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub send_count: u64,
    pub recv_count: u64,
    pub last_seen_at: DateTime<Utc>,
}

impl LearnedContact {
    /// Computes weighted contact affinity (`send_count * 3 + recv_count`) using
    /// saturating arithmetic.
    #[must_use]
    pub const fn score(&self) -> u64 {
        self.send_count
            .saturating_mul(3)
            .saturating_add(self.recv_count)
    }
}

/// Deduplication strategy applied during vCard import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactImportMode {
    Preview,
    Skip,
    Merge,
    Duplicate,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn learned_contact_score_weights_sends_triple() {
        let contact = LearnedContact {
            id: LearnedContactId::new_v7(),
            account_id: AccountId::new_v7(),
            email: "alice@example.com".to_owned(),
            display_name: Some("Alice".to_owned()),
            send_count: 7,
            recv_count: 11,
            last_seen_at: Utc::now(),
        };
        assert_eq!(contact.score(), 32);

        let maxed = LearnedContact {
            send_count: u64::MAX,
            recv_count: 5,
            ..contact
        };
        assert_eq!(maxed.score(), u64::MAX);
    }
}
