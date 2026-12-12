use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId, AgentDeliveryState,
    AgentInboxItem, AgentMailbox, AgentMailboxId, AgentMailboxStatus, AgentMessage, AgentMessageId,
    AgentMessageKind, AgentMessagePriority, AgentRuntimeKind, AgentTaskId, AgentThreadId,
    PrincipalId,
};
use serde::{Deserialize, Serialize};

use crate::{DEFAULT_PAGE_LIMIT, StorageError, StorageResult};

/// Ownership and authoritative size metadata for an agent-plane blob stored in CAS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentBlobRecord {
    pub blob_sha256: String,
    pub owner_principal_id: PrincipalId,
    pub size_bytes: u64,
    pub media_type: String,
    pub created_at: DateTime<Utc>,
}

/// Filter parameters for discovering [`AgentMailbox`] registrations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentMailboxFilter {
    pub swarm_id: Option<String>,
    pub runtime: Option<AgentRuntimeKind>,
    pub status: Option<AgentMailboxStatus>,
    pub owner_principal_id: Option<PrincipalId>,
    pub parent_mailbox_id: Option<AgentMailboxId>,
    pub role: Option<String>,
    pub capability: Option<String>,
    pub tag: Option<String>,
    pub git_repo: Option<String>,
    pub git_branch: Option<String>,
    pub include_archived: bool,
    pub limit: u32,
}

impl Default for AgentMailboxFilter {
    fn default() -> Self {
        Self {
            swarm_id: None,
            runtime: None,
            status: None,
            owner_principal_id: None,
            parent_mailbox_id: None,
            role: None,
            capability: None,
            tag: None,
            git_repo: None,
            git_branch: None,
            include_archived: false,
            limit: DEFAULT_PAGE_LIMIT,
        }
    }
}

/// Filter parameters for reading an agent mailbox's inbox deliveries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInboxFilter {
    pub recipient_mailbox_id: AgentMailboxId,
    pub states: Vec<AgentDeliveryState>,
    pub unread_only: bool,
    pub requires_ack_only: bool,
    pub channel_id: Option<AgentChannelId>,
    pub thread_id: Option<AgentThreadId>,
    pub task_id: Option<AgentTaskId>,
    pub min_priority: Option<AgentMessagePriority>,
    pub kind: Option<AgentMessageKind>,
    pub include_expired: bool,
    pub now: Option<DateTime<Utc>>,
    pub limit: u32,
}

impl AgentInboxFilter {
    /// Creates a default inbox filter scoped to `recipient_mailbox_id`.
    #[must_use]
    pub fn for_mailbox(recipient_mailbox_id: AgentMailboxId) -> Self {
        Self {
            recipient_mailbox_id,
            states: Vec::new(),
            unread_only: false,
            requires_ack_only: false,
            channel_id: None,
            thread_id: None,
            task_id: None,
            min_priority: None,
            kind: None,
            include_expired: false,
            now: None,
            limit: DEFAULT_PAGE_LIMIT,
        }
    }
}

/// Storage trait for Corvus Agent Mail mailboxes, channels, messages, and per-recipient deliveries.
#[async_trait]
pub trait AgentMailboxStore: Send + Sync {
    // Mailboxes
    async fn upsert_mailbox(&self, mailbox: &AgentMailbox) -> StorageResult<()>;
    async fn get_mailbox(&self, id: AgentMailboxId) -> StorageResult<Option<AgentMailbox>>;
    async fn get_mailbox_by_handle(&self, handle: &str) -> StorageResult<Option<AgentMailbox>>;
    async fn get_mailbox_by_session(
        &self,
        runtime: AgentRuntimeKind,
        session_id: &str,
    ) -> StorageResult<Option<AgentMailbox>>;
    async fn list_mailboxes(&self, filter: &AgentMailboxFilter)
    -> StorageResult<Vec<AgentMailbox>>;
    async fn transition_mailbox_status(
        &self,
        id: AgentMailboxId,
        status: AgentMailboxStatus,
        now: DateTime<Utc>,
    ) -> StorageResult<bool>;
    async fn expire_stale_heartbeats(&self, now: DateTime<Utc>) -> StorageResult<u64>;

    // Channels
    async fn upsert_channel(&self, channel: &AgentChannel) -> StorageResult<()>;
    async fn get_channel(&self, id: AgentChannelId) -> StorageResult<Option<AgentChannel>>;
    async fn get_channel_by_slug(&self, slug: &str) -> StorageResult<Option<AgentChannel>>;
    async fn list_channels(&self, swarm_id: Option<&str>) -> StorageResult<Vec<AgentChannel>>;
    async fn add_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool>;
    async fn remove_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool>;

    // Messages & Deliveries
    async fn insert_message_with_deliveries(
        &self,
        message: &AgentMessage,
        deliveries: &[AgentDelivery],
    ) -> StorageResult<()>;
    async fn find_message_by_idempotency(
        &self,
        sender_mailbox_id: AgentMailboxId,
        key: &str,
    ) -> StorageResult<Option<AgentMessage>>;
    async fn get_message(&self, id: AgentMessageId) -> StorageResult<Option<AgentMessage>>;
    async fn list_thread_messages(
        &self,
        thread_id: AgentThreadId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>>;
    async fn list_task_messages(
        &self,
        task_id: AgentTaskId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>>;
    /// Returns up to `limit` most recent messages for `task_id`, ordered chronologically (`ASC`).
    async fn list_latest_task_messages(
        &self,
        task_id: AgentTaskId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>>;
    async fn get_delivery(&self, id: AgentDeliveryId) -> StorageResult<Option<AgentDelivery>>;
    async fn list_deliveries_for_message(
        &self,
        message_id: AgentMessageId,
    ) -> StorageResult<Vec<AgentDelivery>>;
    /// Returns all deliveries for the given `message_ids`, ordered by `created_at ASC, id ASC`.
    async fn list_deliveries_for_messages(
        &self,
        message_ids: &[AgentMessageId],
    ) -> StorageResult<Vec<AgentDelivery>>;
    async fn list_inbox(&self, filter: &AgentInboxFilter) -> StorageResult<Vec<AgentInboxItem>>;
    /// Atomically updates `delivery` iff its current persisted state is in `expected_states`.
    /// Returns `Ok(true)` if the row transitioned, `Ok(false)` if missing or state diverged.
    async fn transition_delivery_state(
        &self,
        delivery: &AgentDelivery,
        expected_states: &[AgentDeliveryState],
    ) -> StorageResult<bool>;
    async fn expire_stale_deliveries(&self, now: DateTime<Utc>) -> StorageResult<u64>;
    /// Returns `(unread_count, pending_ack_count, overdue_ack_count, interrupt_count, recent_unread)`.
    async fn summarize_inbox(
        &self,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
        recent_limit: u32,
    ) -> StorageResult<(u64, u64, u64, u64, Vec<AgentInboxItem>)>;

    // Isolated Agent-Plane Blob Ownership Registry
    async fn register_agent_blob(&self, record: &AgentBlobRecord) -> StorageResult<()>;
    async fn get_agent_blob(
        &self,
        blob_sha256: &str,
        owner_principal_id: Option<PrincipalId>,
    ) -> StorageResult<Option<AgentBlobRecord>>;
}

/// Placeholder [`AgentMailboxStore`] implementation that returns [`StorageError::Unavailable`]
/// for every operation on backends or test harnesses that do not yet persist agent mail.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableAgentMailboxStore;

impl UnavailableAgentMailboxStore {
    fn unavailable() -> StorageError {
        StorageError::Unavailable {
            detail: "agent mail storage is unavailable on this backend".to_owned(),
        }
    }
}

#[async_trait]
impl AgentMailboxStore for UnavailableAgentMailboxStore {
    async fn upsert_mailbox(&self, _mailbox: &AgentMailbox) -> StorageResult<()> {
        Err(Self::unavailable())
    }

    async fn get_mailbox(&self, _id: AgentMailboxId) -> StorageResult<Option<AgentMailbox>> {
        Err(Self::unavailable())
    }

    async fn get_mailbox_by_handle(&self, _handle: &str) -> StorageResult<Option<AgentMailbox>> {
        Err(Self::unavailable())
    }

    async fn get_mailbox_by_session(
        &self,
        _runtime: AgentRuntimeKind,
        _session_id: &str,
    ) -> StorageResult<Option<AgentMailbox>> {
        Err(Self::unavailable())
    }

    async fn list_mailboxes(
        &self,
        _filter: &AgentMailboxFilter,
    ) -> StorageResult<Vec<AgentMailbox>> {
        Err(Self::unavailable())
    }

    async fn transition_mailbox_status(
        &self,
        _id: AgentMailboxId,
        _status: AgentMailboxStatus,
        _now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Err(Self::unavailable())
    }

    async fn expire_stale_heartbeats(&self, _now: DateTime<Utc>) -> StorageResult<u64> {
        Err(Self::unavailable())
    }

    async fn upsert_channel(&self, _channel: &AgentChannel) -> StorageResult<()> {
        Err(Self::unavailable())
    }

    async fn get_channel(&self, _id: AgentChannelId) -> StorageResult<Option<AgentChannel>> {
        Err(Self::unavailable())
    }

    async fn get_channel_by_slug(&self, _slug: &str) -> StorageResult<Option<AgentChannel>> {
        Err(Self::unavailable())
    }

    async fn list_channels(&self, _swarm_id: Option<&str>) -> StorageResult<Vec<AgentChannel>> {
        Err(Self::unavailable())
    }

    async fn add_channel_member(
        &self,
        _channel_id: AgentChannelId,
        _mailbox_id: AgentMailboxId,
        _now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Err(Self::unavailable())
    }

    async fn remove_channel_member(
        &self,
        _channel_id: AgentChannelId,
        _mailbox_id: AgentMailboxId,
        _now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Err(Self::unavailable())
    }

    async fn insert_message_with_deliveries(
        &self,
        _message: &AgentMessage,
        _deliveries: &[AgentDelivery],
    ) -> StorageResult<()> {
        Err(Self::unavailable())
    }

    async fn find_message_by_idempotency(
        &self,
        _sender_mailbox_id: AgentMailboxId,
        _key: &str,
    ) -> StorageResult<Option<AgentMessage>> {
        Err(Self::unavailable())
    }

    async fn get_message(&self, _id: AgentMessageId) -> StorageResult<Option<AgentMessage>> {
        Err(Self::unavailable())
    }

    async fn list_thread_messages(
        &self,
        _thread_id: AgentThreadId,
        _limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        Err(Self::unavailable())
    }

    async fn list_task_messages(
        &self,
        _task_id: AgentTaskId,
        _limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        Err(Self::unavailable())
    }

    async fn list_latest_task_messages(
        &self,
        _task_id: AgentTaskId,
        _limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        Err(Self::unavailable())
    }

    async fn get_delivery(&self, _id: AgentDeliveryId) -> StorageResult<Option<AgentDelivery>> {
        Err(Self::unavailable())
    }

    async fn list_deliveries_for_message(
        &self,
        _message_id: AgentMessageId,
    ) -> StorageResult<Vec<AgentDelivery>> {
        Err(Self::unavailable())
    }

    async fn list_deliveries_for_messages(
        &self,
        _message_ids: &[AgentMessageId],
    ) -> StorageResult<Vec<AgentDelivery>> {
        Err(Self::unavailable())
    }

    async fn list_inbox(&self, _filter: &AgentInboxFilter) -> StorageResult<Vec<AgentInboxItem>> {
        Err(Self::unavailable())
    }

    async fn transition_delivery_state(
        &self,
        _delivery: &AgentDelivery,
        _expected_states: &[AgentDeliveryState],
    ) -> StorageResult<bool> {
        Err(Self::unavailable())
    }

    async fn expire_stale_deliveries(&self, _now: DateTime<Utc>) -> StorageResult<u64> {
        Err(Self::unavailable())
    }

    async fn summarize_inbox(
        &self,
        _mailbox_id: AgentMailboxId,
        _now: DateTime<Utc>,
        _recent_limit: u32,
    ) -> StorageResult<(u64, u64, u64, u64, Vec<AgentInboxItem>)> {
        Err(Self::unavailable())
    }

    async fn register_agent_blob(&self, _record: &AgentBlobRecord) -> StorageResult<()> {
        Err(Self::unavailable())
    }

    async fn get_agent_blob(
        &self,
        _blob_sha256: &str,
        _owner_principal_id: Option<PrincipalId>,
    ) -> StorageResult<Option<AgentBlobRecord>> {
        Err(Self::unavailable())
    }
}
