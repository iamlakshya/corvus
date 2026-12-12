//! PostgreSQL implementation of [`storage_core::AgentMailboxStore`] split across
//! mailbox/channel management (`mailboxes`) and messaging/deliveries/blobs (`messages`).

mod mailboxes;
mod messages;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId, AgentDeliveryState,
    AgentInboxItem, AgentMailbox, AgentMailboxId, AgentMailboxStatus, AgentMessage, AgentMessageId,
    AgentRuntimeKind, AgentTaskId, AgentThreadId, PrincipalId,
};
use serde::de::DeserializeOwned;
use sqlx::PgPool;
use sqlx::postgres::PgRow;
use storage_core::{
    AgentBlobRecord, AgentInboxFilter, AgentMailboxFilter, AgentMailboxStore, StorageResult,
};
use uuid::Uuid;

use crate::{PostgresStorage, RowReader, map_sqlx_error};

pub(super) fn row_to_payload<T: DeserializeOwned>(
    row: &PgRow,
    entity: &'static str,
) -> StorageResult<T> {
    RowReader::new(row, entity).json("payload_json")
}

pub(super) async fn fetch_payload_by_uuid<T: DeserializeOwned>(
    pool: &PgPool,
    sql: &'static str,
    id: Uuid,
    entity: &'static str,
) -> StorageResult<Option<T>> {
    let row = sqlx::query(sql)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| map_sqlx_error(e, entity, id.to_string()))?;
    row.as_ref().map(|r| row_to_payload(r, entity)).transpose()
}

pub(super) async fn fetch_payload_by_str<T: DeserializeOwned>(
    pool: &PgPool,
    sql: &'static str,
    key: &str,
    entity: &'static str,
) -> StorageResult<Option<T>> {
    let row = sqlx::query(sql)
        .bind(key)
        .fetch_optional(pool)
        .await
        .map_err(|e| map_sqlx_error(e, entity, key))?;
    row.as_ref().map(|r| row_to_payload(r, entity)).transpose()
}

#[async_trait]
impl AgentMailboxStore for PostgresStorage {
    async fn upsert_mailbox(&self, mailbox: &AgentMailbox) -> StorageResult<()> {
        mailboxes::upsert_mailbox(&self.pool, mailbox).await
    }

    async fn get_mailbox(&self, id: AgentMailboxId) -> StorageResult<Option<AgentMailbox>> {
        mailboxes::get_mailbox(&self.pool, id).await
    }

    async fn get_mailbox_by_handle(&self, handle: &str) -> StorageResult<Option<AgentMailbox>> {
        mailboxes::get_mailbox_by_handle(&self.pool, handle).await
    }

    async fn get_mailbox_by_session(
        &self,
        runtime: AgentRuntimeKind,
        session_id: &str,
    ) -> StorageResult<Option<AgentMailbox>> {
        mailboxes::get_mailbox_by_session(&self.pool, runtime, session_id).await
    }

    async fn list_mailboxes(
        &self,
        filter: &AgentMailboxFilter,
    ) -> StorageResult<Vec<AgentMailbox>> {
        mailboxes::list_mailboxes(&self.pool, filter).await
    }

    async fn transition_mailbox_status(
        &self,
        id: AgentMailboxId,
        status: AgentMailboxStatus,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        mailboxes::transition_mailbox_status(&self.pool, id, status, now).await
    }

    async fn expire_stale_heartbeats(&self, now: DateTime<Utc>) -> StorageResult<u64> {
        mailboxes::expire_stale_heartbeats(&self.pool, now).await
    }

    async fn upsert_channel(&self, channel: &AgentChannel) -> StorageResult<()> {
        mailboxes::upsert_channel(&self.pool, channel).await
    }

    async fn get_channel(&self, id: AgentChannelId) -> StorageResult<Option<AgentChannel>> {
        mailboxes::get_channel(&self.pool, id).await
    }

    async fn get_channel_by_slug(&self, slug: &str) -> StorageResult<Option<AgentChannel>> {
        mailboxes::get_channel_by_slug(&self.pool, slug).await
    }

    async fn list_channels(&self, swarm_id: Option<&str>) -> StorageResult<Vec<AgentChannel>> {
        mailboxes::list_channels(&self.pool, swarm_id).await
    }

    async fn add_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        mailboxes::add_channel_member(&self.pool, channel_id, mailbox_id, now).await
    }

    async fn remove_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        mailboxes::remove_channel_member(&self.pool, channel_id, mailbox_id, now).await
    }

    async fn insert_message_with_deliveries(
        &self,
        message: &AgentMessage,
        deliveries: &[AgentDelivery],
    ) -> StorageResult<()> {
        messages::insert_message_with_deliveries(&self.pool, message, deliveries).await
    }

    async fn find_message_by_idempotency(
        &self,
        sender_mailbox_id: AgentMailboxId,
        key: &str,
    ) -> StorageResult<Option<AgentMessage>> {
        messages::find_message_by_idempotency(&self.pool, sender_mailbox_id, key).await
    }

    async fn get_message(&self, id: AgentMessageId) -> StorageResult<Option<AgentMessage>> {
        messages::get_message(&self.pool, id).await
    }

    async fn list_thread_messages(
        &self,
        thread_id: AgentThreadId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        messages::list_thread_messages(&self.pool, thread_id, limit).await
    }

    async fn list_task_messages(
        &self,
        task_id: AgentTaskId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        messages::list_task_messages(&self.pool, task_id, limit).await
    }

    async fn list_latest_task_messages(
        &self,
        task_id: AgentTaskId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        messages::list_latest_task_messages(&self.pool, task_id, limit).await
    }

    async fn get_delivery(&self, id: AgentDeliveryId) -> StorageResult<Option<AgentDelivery>> {
        messages::get_delivery(&self.pool, id).await
    }

    async fn list_deliveries_for_message(
        &self,
        message_id: AgentMessageId,
    ) -> StorageResult<Vec<AgentDelivery>> {
        messages::list_deliveries_for_message(&self.pool, message_id).await
    }

    async fn list_deliveries_for_messages(
        &self,
        message_ids: &[AgentMessageId],
    ) -> StorageResult<Vec<AgentDelivery>> {
        messages::list_deliveries_for_messages(&self.pool, message_ids).await
    }

    async fn list_inbox(&self, filter: &AgentInboxFilter) -> StorageResult<Vec<AgentInboxItem>> {
        messages::list_inbox(&self.pool, filter).await
    }

    async fn transition_delivery_state(
        &self,
        delivery: &AgentDelivery,
        expected_states: &[AgentDeliveryState],
    ) -> StorageResult<bool> {
        messages::transition_delivery_state(&self.pool, delivery, expected_states).await
    }

    async fn expire_stale_deliveries(&self, now: DateTime<Utc>) -> StorageResult<u64> {
        messages::expire_stale_deliveries(&self.pool, now).await
    }

    async fn summarize_inbox(
        &self,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
        recent_limit: u32,
    ) -> StorageResult<(u64, u64, u64, u64, Vec<AgentInboxItem>)> {
        messages::summarize_inbox(&self.pool, mailbox_id, now, recent_limit).await
    }

    async fn register_agent_blob(&self, record: &AgentBlobRecord) -> StorageResult<()> {
        messages::register_agent_blob(&self.pool, record).await
    }

    async fn get_agent_blob(
        &self,
        blob_sha256: &str,
        owner_principal_id: Option<PrincipalId>,
    ) -> StorageResult<Option<AgentBlobRecord>> {
        messages::get_agent_blob(&self.pool, blob_sha256, owner_principal_id).await
    }
}
