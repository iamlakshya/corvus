use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ids::{
    AccountId, AttachmentId, BindingId, ContainerId, DraftId, LabelId, MessageId, MtaId,
    PrincipalId, ProfileId, ThreadId, TransferId,
};
use crate::permissions::{PermissionSet, PolicyLayer};
use crate::signals::MessageSignals;

/// Structured email address with an optional display name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EmailAddress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub address: String,
}

impl EmailAddress {
    #[must_use]
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            name: None,
            address: address.into(),
        }
    }

    #[must_use]
    pub fn with_name(name: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            address: address.into(),
        }
    }
}

/// Functional domain served by an [`EndpointBinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceDomain {
    Mail,
    Calendar,
    Contacts,
    Files,
    Rules,
}

/// Lifecycle state of a [`ConnectedAccount`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Syncing,
    ReauthorizationRequired,
    Disabled,
    Error,
}

/// Wire protocol family bound by an [`EndpointBinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    Imap,
    Smtp,
    Jmap,
    GmailRest,
    MicrosoftGraph,
    Pop3,
    CalDav,
    CardDav,
    WebDav,
    ManageSieve,
    LocalArchive,
}

/// User-enrolled identity representing a mailbox and its optional companion
/// calendars, address books, file spaces, and server rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedAccount {
    pub id: AccountId,
    pub display_name: String,
    pub primary_email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_hint: Option<String>,
    pub status: AccountStatus,
    pub policy: PolicyLayer,
    pub grant_ceiling: PermissionSet,
    pub profile_ids: Vec<ProfileId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Configured network transport and credential reference connecting a
/// [`ConnectedAccount`] to one upstream protocol server for a [`ResourceDomain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointBinding {
    pub id: BindingId,
    pub account_id: AccountId,
    pub domain: ResourceDomain,
    pub protocol: ProtocolKind,
    pub endpoint_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub use_tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quirk_profile: Option<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Named, color-tagged grouping of [`ConnectedAccount`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: ProfileId,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    pub account_ids: Vec<AccountId>,
    pub is_default: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Standalone outbound mail transfer relay independent of any synced account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtaRelay {
    pub id: MtaId,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub starttls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    pub default_from: EmailAddress,
    pub allowed_from_domains: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Structural classification of a mail [`Container`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerKind {
    Folder,
    Label,
    Virtual,
}

/// RFC 6154 / RFC 8621 standard container roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandardContainerRole {
    Inbox,
    Archive,
    Drafts,
    Sent,
    Trash,
    Junk,
    Important,
    Flagged,
    All,
    CategoryPrimary,
    CategorySocial,
    CategoryPromotions,
    CategoryUpdates,
    CategoryForums,
}

/// Mailbox folder, provider label, or virtual view within a [`ConnectedAccount`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    pub id: ContainerId,
    pub account_id: AccountId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<ContainerId>,
    pub name: String,
    pub full_path: String,
    pub kind: ContainerKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<StandardContainerRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_override: Option<StandardContainerRole>,
    pub is_exclusive: bool,
    pub is_selectable: bool,
    pub sync_enabled: bool,
    pub visible: bool,
    pub oldest_first: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    pub total_messages: u64,
    pub unread_messages: u64,
}

impl Container {
    /// Returns the effective container role, preferring operator overrides.
    #[must_use]
    pub const fn effective_role(&self) -> Option<StandardContainerRole> {
        match self.role_override {
            Some(role) => Some(role),
            None => self.role,
        }
    }

    /// Returns `true` if this container is a virtual aggregate view (e.g. All Mail).
    #[must_use]
    pub const fn is_virtual(&self) -> bool {
        matches!(self.kind, ContainerKind::Virtual)
    }
}

/// User-defined label metadata attached to an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    pub id: LabelId,
    pub account_id: AccountId,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<ContainerId>,
}

/// Normalized positive message keyword (inverting negative flags like Gmail `UNREAD`
/// at the driver boundary).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Keyword {
    Seen,
    Flagged,
    Answered,
    Draft,
    Forwarded,
    Junk,
    Custom(String),
}

impl Keyword {
    /// Returns the canonical JMAP/RFC 8621 keyword string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Seen => "$seen",
            Self::Flagged => "$flagged",
            Self::Answered => "$answered",
            Self::Draft => "$draft",
            Self::Forwarded => "$forwarded",
            Self::Junk => "$junk",
            Self::Custom(tag) => tag.as_str(),
        }
    }

    /// Parses a string into a canonical [`Keyword`], matching standard system keywords
    /// case-insensitively.
    #[must_use]
    pub fn parse_normalized(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "$seen" | "\\seen" | "seen" => Self::Seen,
            "$flagged" | "\\flagged" | "flagged" | "starred" => Self::Flagged,
            "$answered" | "\\answered" | "answered" => Self::Answered,
            "$draft" | "\\draft" | "draft" => Self::Draft,
            "$forwarded" | "forwarded" => Self::Forwarded,
            "$junk" | "junk" | "spam" => Self::Junk,
            _ => Self::Custom(trimmed.to_owned()),
        }
    }
}

impl fmt::Display for Keyword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Keyword {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Keyword {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::parse_normalized(&raw))
    }
}

/// Verification state of a [`SenderIdentity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityVerificationState {
    Unverified,
    Pending,
    Verified,
    Failed,
}

/// Outbound sender alias configuration with optional wildcard and auto-Cc/Bcc lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderIdentity {
    pub id: String,
    pub account_id: AccountId,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    pub auto_cc: Vec<String>,
    pub auto_bcc: Vec<String>,
    pub is_wildcard: bool,
    pub is_default: bool,
    pub verification_state: IdentityVerificationState,
    pub delivery_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_id: Option<String>,
}

/// Reusable mail signature bound to an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub id: String,
    pub account_id: AccountId,
    pub name: String,
    pub text_body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_body: Option<String>,
    pub is_default_new: bool,
    pub is_default_reply: bool,
    pub updated_at: DateTime<Utc>,
}

/// Reusable parameterized email template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailTemplate {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    pub name: String,
    pub subject_template: String,
    pub body_markdown: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_html: Option<String>,
    pub placeholders: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Chronological conversation of related [`Message`]s and [`Draft`]s within an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thread {
    pub id: ThreadId,
    pub account_id: AccountId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub normalized_subject: String,
    pub message_ids: Vec<MessageId>,
    pub draft_ids: Vec<DraftId>,
    pub participants: Vec<EmailAddress>,
    pub container_ids: Vec<ContainerId>,
    pub keywords: Vec<Keyword>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub message_count: u32,
    pub unread_count: u32,
    pub has_attachments: bool,
    pub first_message_at: DateTime<Utc>,
    pub last_message_at: DateTime<Utc>,
}

/// Canonical protocol-free email message record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub id: MessageId,
    pub account_id: AccountId,
    pub thread_id: ThreadId,
    pub version: u64,
    pub container_ids: Vec<ContainerId>,
    pub keywords: Vec<Keyword>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rfc_message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub normalized_subject: String,
    pub from: Vec<EmailAddress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender: Option<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub reply_to: Vec<EmailAddress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<DateTime<Utc>>,
    pub received_at: DateTime<Utc>,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub has_attachments: bool,
    pub signals: MessageSignals,
}

impl Message {
    /// Returns `true` if `address` alone wrote this message.
    #[must_use]
    pub fn is_from(&self, address: &str) -> bool {
        let address = address.trim();
        !self.from.is_empty()
            && self
                .from
                .iter()
                .all(|sender| sender.address.trim().eq_ignore_ascii_case(address))
    }
}

/// Mutable message-in-progress with stable [`DraftId`] and CAS principal ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Draft {
    pub id: DraftId,
    pub account_id: AccountId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<ThreadId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to_message_id: Option<MessageId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_principal: Option<PrincipalId>,
    pub version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub subject: String,
    pub body_markdown: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_html: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Draft {
    /// Returns `true` if `principal_id` is currently recorded as the draft's owner.
    #[must_use]
    pub fn is_owned_by(&self, principal_id: PrincipalId) -> bool {
        self.owner_principal == Some(principal_id)
    }
}

/// Semantic placement of an attachment within a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentLocation {
    ActiveBody,
    SignatureOrQuote,
    StandaloneAttachment,
}

/// Hydration state of an attachment's binary payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentAvailability {
    Stored,
    LazyRemote,
    Unavailable,
}

/// Metadata describing an email or draft attachment backed by CAS or lazy fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub id: AttachmentId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<MessageId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_id: Option<DraftId>,
    pub account_id: AccountId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub mime_type: String,
    pub size_bytes: u64,
    pub disposition: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_id: Option<String>,
    pub location: AttachmentLocation,
    pub is_likely_decorative: bool,
    pub availability: AttachmentAvailability,
}

/// Current stage in a 3-stage cross-account message transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStage {
    Fetch,
    Upload,
    Remove,
}

/// Lifecycle state of a [`TransferJob`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

/// Durable job state for copying or moving a message across accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferJob {
    pub id: TransferId,
    pub source_account_id: AccountId,
    pub source_message_id: MessageId,
    pub target_account_id: AccountId,
    pub target_container_id: ContainerId,
    pub delete_source: bool,
    pub stage: TransferStage,
    pub state: TransferState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_message_id: Option<MessageId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Disposition status of an RFC 8098 MDN read-receipt request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStatus {
    Pending,
    Sent,
    Ignored,
}

/// Tracks an RFC 8098 Message Disposition Notification (read receipt) request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnedReceipt {
    pub message_id: MessageId,
    pub account_id: AccountId,
    pub disposition_notification_to: String,
    pub status: ReceiptStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acted_at: Option<DateTime<Utc>>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn keyword_normalization_and_serde() {
        assert_eq!(Keyword::parse_normalized("\\Seen"), Keyword::Seen);
        assert_eq!(Keyword::parse_normalized("$FLAGGED"), Keyword::Flagged);
        assert_eq!(Keyword::parse_normalized("starred"), Keyword::Flagged);
        assert_eq!(Keyword::parse_normalized("$answered"), Keyword::Answered);
        assert_eq!(Keyword::parse_normalized("$draft"), Keyword::Draft);
        assert_eq!(Keyword::parse_normalized("$forwarded"), Keyword::Forwarded);
        assert_eq!(Keyword::parse_normalized("spam"), Keyword::Junk);
        assert_eq!(
            Keyword::parse_normalized("$label1"),
            Keyword::Custom("$label1".to_owned())
        );

        let json = serde_json::to_string(&Keyword::Seen).unwrap();
        assert_eq!(json, "\"$seen\"");
        let parsed: Keyword = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, Keyword::Seen);
    }

    #[test]
    fn container_role_override_and_virtual_flag() {
        let mut container = Container {
            id: ContainerId::new_v7(),
            account_id: AccountId::new_v7(),
            parent_id: None,
            name: "All Mail".to_owned(),
            full_path: "[Gmail]/All Mail".to_owned(),
            kind: ContainerKind::Virtual,
            role: Some(StandardContainerRole::All),
            role_override: None,
            is_exclusive: false,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: None,
            total_messages: 10,
            unread_messages: 2,
        };

        assert!(container.is_virtual());
        assert_eq!(container.effective_role(), Some(StandardContainerRole::All));

        container.role_override = Some(StandardContainerRole::Archive);
        assert_eq!(
            container.effective_role(),
            Some(StandardContainerRole::Archive)
        );
    }

    #[test]
    fn draft_cas_ownership_and_transfer_stage_serde() {
        let now = Utc::now();
        let owner = PrincipalId::new_v7();
        let other = PrincipalId::new_v7();
        let draft = Draft {
            id: DraftId::new_v7(),
            account_id: AccountId::new_v7(),
            thread_id: None,
            in_reply_to_message_id: None,
            owner_principal: Some(owner),
            version: 1,
            from: Some(EmailAddress::with_name("Alice", "alice@example.com")),
            to: vec![EmailAddress::new("bob@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "Draft".to_owned(),
            body_markdown: "Hello".to_owned(),
            body_html: None,
            created_at: now,
            updated_at: now,
        };
        assert!(draft.is_owned_by(owner));
        assert!(!draft.is_owned_by(other));

        let job = TransferJob {
            id: TransferId::new_v7(),
            source_account_id: AccountId::new_v7(),
            source_message_id: MessageId::new_v7(),
            target_account_id: AccountId::new_v7(),
            target_container_id: ContainerId::new_v7(),
            delete_source: true,
            stage: TransferStage::Upload,
            state: TransferState::Running,
            blob_sha256: Some("abc123".to_owned()),
            target_message_id: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        let encoded = serde_json::to_string(&job).unwrap();
        let decoded: TransferJob = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, job);
    }
}
