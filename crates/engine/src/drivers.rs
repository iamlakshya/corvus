//! Five coarse domain-slice driver traits (`MailDriver`, `CalendarDriver`,
//! `ContactsDriver`, `FilesDriver`, `ServerRulesDriver`), `MtaRelayDriver`,
//! declarative capability descriptors, and the thread-safe `DriverRegistry`.
//!
//! Every outbound transmission method requires an unforgeable
//! [`VerifiedOutbound<T>`] witness constructible only inside `crate::guardrails`.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AutoReplyConfig, Calendar, CalendarEvent, CalendarId, CloudShareLink,
    Container, CorvusError, EmailAddress, FileNode, FileNodeId, FileSpace, FileSpaceId, Keyword,
    MailRule, MtaId, SavedContact, SearchQueryAst, StandardContainerRole,
};
use runtime_net::EndpointRuntime;
use serde::{Deserialize, Serialize};
use storage_core::ServerRuleMirror;
use thiserror::Error;
use tokio::io::AsyncRead;
use tokio_util::sync::CancellationToken;

use crate::guardrails::VerifiedOutbound;

/// Heap-allocated, `Send`-safe asynchronous byte stream returned by attachment and file drivers.
pub type BoxAsyncRead = Pin<Box<dyn AsyncRead + Send>>;

/// Canonical error returned by upstream protocol drivers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DriverError {
    #[error("operation not supported by upstream driver: {detail}")]
    NotSupported { detail: String },

    #[error("upstream authentication or reauthorization required: {detail}")]
    AuthRequired { detail: String },

    #[error("transient upstream error: {detail}")]
    Transient { detail: String },

    #[error("upstream rate limit exceeded: {detail}")]
    RateLimited {
        detail: String,
        retry_after_secs: Option<u64>,
    },

    #[error("upstream {resource} '{id}' not found")]
    NotFound { resource: &'static str, id: String },

    #[error("upstream conflict: {detail}")]
    Conflict { detail: String },

    #[error("upstream precondition failed: {detail}")]
    PreconditionFailed { detail: String },

    #[error("invalid driver input: {detail}")]
    InvalidInput { detail: String },

    /// Permanent upstream refusal (e.g., SMTP 5xx policy/recipient rejection, missing
    /// mandatory extension such as MOVE/UIDPLUS). Callers MUST NOT auto-retry.
    #[error("upstream permanently rejected operation: {detail}")]
    Rejected { detail: String },

    /// Upstream sync checkpoint/historyId/deltaLink/UIDVALIDITY has expired or rolled
    /// over; callers should clear the stored cursor and run a full resync.
    #[error("upstream sync cursor expired; full resync required: {detail}")]
    CursorExpired { detail: String },

    /// Transport dropped after transmitting outbound message data (e.g. post-dot SMTP timeout)
    /// so delivery status is ambiguous. Callers MUST transition to `AutomationState::MaybeSent`
    /// and never silently retry.
    #[error("ambiguous outbound send outcome (maybe sent): {reason}")]
    AmbiguousSend { reason: String },

    #[error("transport error: {detail}")]
    Transport { detail: String },
}

/// Convenience result alias for driver trait methods.
pub type DriverResult<T> = Result<T, DriverError>;

impl DriverError {
    /// Returns `true` when retrying the operation later with backoff may succeed.
    ///
    /// Permanent refusals (`Rejected`, `InvalidInput`, `NotSupported`, `NotFound`),
    /// ambiguous post-dot sends (`AmbiguousSend`), and expired cursors (`CursorExpired`,
    /// which require resetting the checkpoint rather than retrying the same cursor)
    /// return `false`.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Transient { .. } | Self::RateLimited { .. } | Self::Transport { .. }
        )
    }
}

impl From<runtime_net::NetError> for DriverError {
    fn from(err: runtime_net::NetError) -> Self {
        use runtime_net::NetError;
        match err {
            NetError::CircuitOpen {
                endpoint,
                retry_after_secs,
            } => Self::RateLimited {
                detail: format!("circuit breaker open for '{endpoint}'"),
                retry_after_secs: Some(retry_after_secs),
            },
            NetError::AuthLockedOut {
                endpoint,
                retry_after_secs,
            } => Self::AuthRequired {
                detail: format!(
                    "authentication locked out for '{endpoint}'; retry after {retry_after_secs}s"
                ),
            },
            NetError::OAuthError(detail) | NetError::InvalidXoauth2Input(detail) => {
                Self::AuthRequired { detail }
            }
            NetError::InvalidUrl(detail) => Self::InvalidInput { detail },
            NetError::SsrfBlocked { reason } => Self::InvalidInput {
                detail: format!("SSRF policy blocked request: {reason}"),
            },
            NetError::QuotaExhausted(detail) => Self::RateLimited {
                detail,
                retry_after_secs: None,
            },
            NetError::Timeout(detail) => Self::Transient { detail },
            other => Self::Transport {
                detail: other.to_string(),
            },
        }
    }
}

impl From<DriverError> for CorvusError {
    fn from(err: DriverError) -> Self {
        match err {
            DriverError::NotFound { resource, id } => Self::NotFound { resource, id },
            DriverError::RateLimited {
                detail,
                retry_after_secs,
            } => Self::RateLimited {
                detail,
                retry_after_secs,
            },
            DriverError::Conflict { detail } => Self::Conflict {
                code: "driver.conflict".to_owned(),
                detail,
            },
            DriverError::PreconditionFailed { detail } => Self::Conflict {
                code: "driver.precondition_failed".to_owned(),
                detail,
            },
            DriverError::InvalidInput { detail }
            | DriverError::NotSupported { detail }
            | DriverError::Rejected { detail } => Self::Validation {
                code: "driver.unsupported_or_invalid".to_owned(),
                detail,
            },
            DriverError::CursorExpired { detail } => Self::Conflict {
                code: "driver.cursor_expired".to_owned(),
                detail,
            },
            DriverError::AuthRequired { detail } => Self::Internal {
                detail: format!("reauthorization required: {detail}"),
            },
            DriverError::Transient { detail }
            | DriverError::Transport { detail }
            | DriverError::AmbiguousSend { reason: detail } => Self::Internal { detail },
        }
    }
}

/// Shared execution context passed into every driver invocation.
#[derive(Clone)]
pub struct DriverCtx {
    pub account_id: AccountId,
    pub runtime: Arc<EndpointRuntime>,
    pub cancel: CancellationToken,
}

impl DriverCtx {
    #[must_use]
    pub fn new(account_id: AccountId, runtime: Arc<EndpointRuntime>) -> Self {
        Self {
            account_id,
            runtime,
            cancel: CancellationToken::new(),
        }
    }

    #[must_use]
    pub fn with_cancel(
        account_id: AccountId,
        runtime: Arc<EndpointRuntime>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            account_id,
            runtime,
            cancel,
        }
    }

    /// Returns `Err(DriverError::Transient)` if this invocation's cancellation token fired.
    pub fn check_cancelled(&self) -> DriverResult<()> {
        if self.cancel.is_cancelled() {
            return Err(DriverError::Transient {
                detail: "operation cancelled".to_owned(),
            });
        }
        Ok(())
    }
}

/// Declarative provider/server quirk metadata preventing `match provider` logic in `engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerQuirkProfile {
    pub profile_name: String,
    pub max_concurrent_connections: u16,
    pub supports_move: bool,
    pub supports_expunge: bool,
    pub delegated_shared_mailbox: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_message_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_held_send_secs: Option<u32>,
}

impl Default for ServerQuirkProfile {
    fn default() -> Self {
        Self {
            profile_name: "generic".to_owned(),
            max_concurrent_connections: 4,
            supports_move: true,
            supports_expunge: true,
            delegated_shared_mailbox: false,
            max_message_size_bytes: None,
            max_held_send_secs: None,
        }
    }
}

/// Declarative capability flags advertised by a [`MailDriver`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailDriverCapabilities {
    pub multi_mailbox_per_message: bool,
    pub server_threading: bool,
    pub supports_push: bool,
    pub syncs_drafts_to_server: bool,
    pub submission_auto_files_sent: bool,
    pub supports_server_held_send: bool,
    pub supports_server_search: bool,
    pub quirks: ServerQuirkProfile,
}

impl Default for MailDriverCapabilities {
    fn default() -> Self {
        Self {
            multi_mailbox_per_message: false,
            server_threading: false,
            supports_push: false,
            syncs_drafts_to_server: true,
            submission_auto_files_sent: false,
            supports_server_held_send: false,
            supports_server_search: false,
            quirks: ServerQuirkProfile::default(),
        }
    }
}

/// Declarative capability flags advertised by a [`CalendarDriver`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarCapabilities {
    pub supports_sync_token: bool,
    pub supports_native_rsvp: bool,
    pub supports_online_meetings: bool,
    pub supports_occurrence_overrides: bool,
}

/// Declarative capability flags advertised by a [`ContactsDriver`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactsCapabilities {
    pub supports_sync_token: bool,
    pub supports_groups: bool,
    pub supports_photos: bool,
    pub supports_etag_cas: bool,
}

/// Declarative capability flags advertised by a [`FilesDriver`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesCapabilities {
    pub supports_locks: bool,
    pub supports_share_links: bool,
    pub supports_server_side_copy: bool,
    pub supports_resumable_upload: bool,
}

/// Declarative capability flags advertised by a [`ServerRulesDriver`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRulesCapabilities {
    pub supports_rule_offload: bool,
    pub supports_raw_sieve: bool,
    pub supports_auto_reply: bool,
}

/// Determines how a sent copy should be filed after outbound transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SentCopyPolicy {
    /// Upstream submission automatically files a copy into Sent (e.g. Gmail, Graph, JMAP).
    AutoFiledByServer,
    /// Engine should explicitly append the transmitted MIME into the Sent container.
    #[default]
    AppendToSent,
    /// Do not retain a Sent copy.
    None,
}

/// Serializes bytes as Base64, because JSON number arrays take almost four bytes per byte.
mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer, de};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Encoded {
        Base64(String),
        /// Mail queued by versions up to 0.1.2.
        Numbers(Vec<u8>),
    }

    pub fn serialize<S: Serializer>(bytes: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Bytes, D::Error> {
        match Encoded::deserialize(deserializer)? {
            Encoded::Base64(text) => STANDARD
                .decode(text)
                .map(Bytes::from)
                .map_err(de::Error::custom),
            Encoded::Numbers(bytes) => Ok(bytes.into()),
        }
    }
}

/// Outbound raw RFC 5322 MIME payload carried inside [`VerifiedOutbound<RawMimePayload>`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawMimePayload {
    #[serde(with = "base64_bytes")]
    pub raw_mime: Bytes,
    pub from: EmailAddress,
    pub envelope_recipients: Vec<String>,
    pub message_id: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submission_id: Option<String>,
    /// Requested server-side hold duration in seconds (e.g. JMAP `HOLDFOR`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_for_secs: Option<u32>,
    pub sent_copy_policy: SentCopyPolicy,
}

/// Result returned by [`MailDriver::send_raw`] or [`MtaRelayDriver::send_raw`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SendResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_submission_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_until: Option<DateTime<Utc>>,
    pub sent_copy_filed: bool,
}

/// Delta sync summary returned by driver sync methods.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SyncBatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_checkpoint: Option<String>,
    pub has_more: bool,
    pub upserted_count: usize,
    pub deleted_count: usize,
}

/// Request payload for creating a new mail container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerCreateInput {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_remote_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<StandardContainerRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

/// Request payload for updating an existing mail container.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ContainerUpdateInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_override: Option<Option<StandardContainerRole>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visible: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oldest_first: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<Option<String>>,
}

/// Incremental container and keyword mutation sent to [`MailDriver::mutate_message`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MessageMutation {
    pub add_remote_containers: Vec<String>,
    pub remove_remote_containers: Vec<String>,
    pub add_keywords: Vec<Keyword>,
    pub remove_keywords: Vec<Keyword>,
}

/// Coordinates returned when syncing a draft to an upstream server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftUploadResult {
    pub remote_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag_or_modseq: Option<String>,
}

/// Outbound calendar scheduling payload guarded by [`VerifiedOutbound<SchedulingPayload>`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulingPayload {
    pub calendar_id: CalendarId,
    pub method: String,
    pub recipients: Vec<String>,
    pub ics_content: String,
}

/// Outbound file share-link request guarded by [`VerifiedOutbound<ShareLinkRequest>`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareLinkRequest {
    pub space_id: FileSpaceId,
    pub node_id: FileNodeId,
    pub filename: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl std::fmt::Debug for ShareLinkRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareLinkRequest")
            .field("space_id", &self.space_id)
            .field("node_id", &self.node_id)
            .field("filename", &self.filename)
            .field("expires_at", &self.expires_at)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Coarse domain-slice driver trait for upstream mail protocols (IMAP, JMAP, Gmail, Graph, POP3).
#[async_trait]
pub trait MailDriver: Send + Sync {
    fn capabilities(&self) -> MailDriverCapabilities;

    async fn sync_containers(&self, ctx: &DriverCtx) -> DriverResult<Vec<Container>>;
    async fn create_container(
        &self,
        ctx: &DriverCtx,
        input: &ContainerCreateInput,
    ) -> DriverResult<Container>;
    async fn update_container(
        &self,
        ctx: &DriverCtx,
        remote_id: &str,
        input: &ContainerUpdateInput,
    ) -> DriverResult<Container>;
    async fn delete_container(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()>;

    async fn sync_delta(
        &self,
        ctx: &DriverCtx,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch>;

    async fn fetch_raw_message(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<Bytes>;
    async fn fetch_attachment_stream(
        &self,
        ctx: &DriverCtx,
        remote_message_id: &str,
        part_id: &str,
    ) -> DriverResult<BoxAsyncRead>;

    async fn mutate_message(
        &self,
        ctx: &DriverCtx,
        remote_id: &str,
        mutation: &MessageMutation,
    ) -> DriverResult<()>;
    async fn append_raw_message(
        &self,
        ctx: &DriverCtx,
        remote_container_id: &str,
        raw_mime: Bytes,
        keywords: &[Keyword],
    ) -> DriverResult<String>;
    async fn purge_message(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()>;

    async fn upsert_draft(
        &self,
        ctx: &DriverCtx,
        existing_remote_id: Option<&str>,
        raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult>;
    async fn delete_draft(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()>;

    /// Dispatches an outbound RFC 5322 message. Requires a compile-time [`VerifiedOutbound`] witness.
    async fn send_raw(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult>;

    async fn cancel_held_send(
        &self,
        ctx: &DriverCtx,
        remote_submission_id: &str,
    ) -> DriverResult<bool>;

    async fn server_search(
        &self,
        ctx: &DriverCtx,
        query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>>;
}

/// Standalone outbound SMTP / transactional relay driver independent of any synced account.
#[async_trait]
pub trait MtaRelayDriver: Send + Sync {
    async fn send_raw(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult>;

    async fn test_connection(&self, ctx: &DriverCtx) -> DriverResult<()>;
}

/// Coarse domain-slice driver trait for calendars and iTIP/iMIP scheduling.
#[async_trait]
pub trait CalendarDriver: Send + Sync {
    fn capabilities(&self) -> CalendarCapabilities;

    async fn sync_calendars(&self, ctx: &DriverCtx) -> DriverResult<Vec<Calendar>>;
    async fn sync_events(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch>;
    async fn upsert_event(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        event: &CalendarEvent,
    ) -> DriverResult<String>;
    async fn delete_event(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        event_remote_id: &str,
    ) -> DriverResult<()>;

    /// Dispatches an outbound scheduling message/RSVP. Requires a [`VerifiedOutbound`] witness.
    async fn send_scheduling(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<SchedulingPayload>,
    ) -> DriverResult<()>;
}

/// Coarse domain-slice driver trait for address books and contacts.
#[async_trait]
pub trait ContactsDriver: Send + Sync {
    fn capabilities(&self) -> ContactsCapabilities;

    async fn sync_address_books(&self, ctx: &DriverCtx) -> DriverResult<Vec<AddressBook>>;
    async fn sync_contacts(
        &self,
        ctx: &DriverCtx,
        book_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch>;
    async fn upsert_contact(
        &self,
        ctx: &DriverCtx,
        book_remote_id: &str,
        contact: &SavedContact,
    ) -> DriverResult<(String, Option<String>)>;
    async fn delete_contact(
        &self,
        ctx: &DriverCtx,
        book_remote_id: &str,
        contact_remote_id: &str,
    ) -> DriverResult<()>;
}

/// Coarse domain-slice driver trait for WebDAV, JMAP FileNode, and cloud share drives.
#[async_trait]
pub trait FilesDriver: Send + Sync {
    fn capabilities(&self) -> FilesCapabilities;

    async fn list_spaces(&self, ctx: &DriverCtx) -> DriverResult<Vec<FileSpace>>;
    async fn list_children(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        parent_path: &str,
    ) -> DriverResult<Vec<FileNode>>;
    async fn download_stream(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
    ) -> DriverResult<BoxAsyncRead>;
    async fn upload_stream(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
        reader: BoxAsyncRead,
        size_bytes: Option<u64>,
    ) -> DriverResult<FileNode>;
    async fn delete_node(
        &self,
        ctx: &DriverCtx,
        space_remote_id: &str,
        path: &str,
    ) -> DriverResult<()>;

    /// Creates an externally accessible share link. Requires a [`VerifiedOutbound`] witness.
    async fn create_share_link(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<ShareLinkRequest>,
    ) -> DriverResult<CloudShareLink>;
    async fn revoke_share_link(&self, ctx: &DriverCtx, link_id: &str) -> DriverResult<()>;
}

/// Coarse domain-slice driver trait for server-side mail rules, Sieve, and vacation auto-replies.
#[async_trait]
pub trait ServerRulesDriver: Send + Sync {
    fn capabilities(&self) -> ServerRulesCapabilities;

    async fn list_server_rules(&self, ctx: &DriverCtx) -> DriverResult<Vec<ServerRuleMirror>>;
    async fn sync_server_rules(
        &self,
        ctx: &DriverCtx,
        rules: &[MailRule],
    ) -> DriverResult<Vec<ServerRuleMirror>>;
    async fn get_auto_reply(&self, ctx: &DriverCtx) -> DriverResult<Option<AutoReplyConfig>>;
    async fn set_auto_reply(&self, ctx: &DriverCtx, config: &AutoReplyConfig) -> DriverResult<()>;
}

/// Composed domain-slice driver handles bound to a single [`core_model::ConnectedAccount`].
#[derive(Clone, Default)]
pub struct AccountDrivers {
    pub mail: Option<Arc<dyn MailDriver>>,
    pub calendar: Option<Arc<dyn CalendarDriver>>,
    pub contacts: Option<Arc<dyn ContactsDriver>>,
    pub files: Option<Arc<dyn FilesDriver>>,
    pub server_rules: Option<Arc<dyn ServerRulesDriver>>,
}

/// Thread-safe registry mapping `AccountId -> AccountDrivers` and `MtaId -> MtaRelayDriver`.
#[derive(Default)]
pub struct DriverRegistry {
    accounts: RwLock<HashMap<AccountId, AccountDrivers>>,
    mta_relays: RwLock<HashMap<MtaId, Arc<dyn MtaRelayDriver>>>,
}

impl DriverRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_account(&self, account_id: AccountId, drivers: AccountDrivers) {
        let mut guard = self
            .accounts
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(account_id, drivers);
    }

    pub fn unregister_account(&self, account_id: AccountId) -> Option<AccountDrivers> {
        let mut guard = self
            .accounts
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        guard.remove(&account_id)
    }

    #[must_use]
    pub fn account_drivers(&self, account_id: AccountId) -> Option<AccountDrivers> {
        self.accounts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&account_id)
            .cloned()
    }

    #[must_use]
    pub fn mail_driver(&self, account_id: AccountId) -> Option<Arc<dyn MailDriver>> {
        self.account_drivers(account_id).and_then(|d| d.mail)
    }

    #[must_use]
    pub fn calendar_driver(&self, account_id: AccountId) -> Option<Arc<dyn CalendarDriver>> {
        self.account_drivers(account_id).and_then(|d| d.calendar)
    }

    #[must_use]
    pub fn contacts_driver(&self, account_id: AccountId) -> Option<Arc<dyn ContactsDriver>> {
        self.account_drivers(account_id).and_then(|d| d.contacts)
    }

    #[must_use]
    pub fn files_driver(&self, account_id: AccountId) -> Option<Arc<dyn FilesDriver>> {
        self.account_drivers(account_id).and_then(|d| d.files)
    }

    #[must_use]
    pub fn server_rules_driver(&self, account_id: AccountId) -> Option<Arc<dyn ServerRulesDriver>> {
        self.account_drivers(account_id)
            .and_then(|d| d.server_rules)
    }

    pub fn register_mta_relay(&self, mta_id: MtaId, relay: Arc<dyn MtaRelayDriver>) {
        let mut guard = self
            .mta_relays
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(mta_id, relay);
    }

    pub fn unregister_mta_relay(&self, mta_id: MtaId) -> Option<Arc<dyn MtaRelayDriver>> {
        let mut guard = self
            .mta_relays
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        guard.remove(&mta_id)
    }

    #[must_use]
    pub fn mta_relay(&self, mta_id: MtaId) -> Option<Arc<dyn MtaRelayDriver>> {
        self.mta_relays
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&mta_id)
            .cloned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn queued_mail_is_compact_and_older_queues_still_load() {
        let payload = RawMimePayload {
            raw_mime: Bytes::from(vec![200; 3000]),
            from: EmailAddress::new("alice@example.com"),
            envelope_recipients: Vec::new(),
            message_id: "<1@example.com>".to_owned(),
            subject: String::new(),
            in_reply_to: None,
            references: Vec::new(),
            thread_hint: None,
            submission_id: None,
            hold_for_secs: None,
            sent_copy_policy: SentCopyPolicy::AppendToSent,
        };
        let mut json = serde_json::to_value(&payload).unwrap();
        assert_eq!(json["raw_mime"].as_str().unwrap().len(), 4000);
        assert_eq!(
            serde_json::from_value::<RawMimePayload>(json.clone()).unwrap(),
            payload
        );

        json["raw_mime"] = serde_json::json!(payload.raw_mime.to_vec());
        assert_eq!(
            serde_json::from_value::<RawMimePayload>(json).unwrap(),
            payload
        );
    }
}
