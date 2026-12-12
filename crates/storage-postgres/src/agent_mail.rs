//! PostgreSQL implementation of [`storage_core::AgentMailboxStore`] covering
//! isolated Corvus Agent Mail mailboxes, channels, messages, and per-recipient deliveries.

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId, AgentDeliveryState,
    AgentInboxItem, AgentLivenessState, AgentMailbox, AgentMailboxId, AgentMailboxStatus,
    AgentMessage, AgentMessageId, AgentMessagePriority, AgentRuntimeKind, AgentTaskId,
    AgentThreadId,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{Executor, PgPool, Postgres, QueryBuilder, Transaction};
use storage_core::{
    AgentInboxFilter, AgentMailboxFilter, AgentMailboxStore, StorageError, StorageResult,
};
use uuid::Uuid;

use crate::{PostgresStorage, RowReader, i64_to_u64, map_sqlx_error, to_json_value, u64_to_i64};

fn row_to_payload<T: DeserializeOwned>(row: &PgRow, entity: &'static str) -> StorageResult<T> {
    RowReader::new(row, entity).json("payload_json")
}

fn row_to_inbox_item(row: &PgRow) -> StorageResult<AgentInboxItem> {
    let r = RowReader::new(row, "agent_inbox_item");
    Ok(AgentInboxItem {
        delivery: r.json("delivery_json")?,
        message: r.json("message_json")?,
    })
}

async fn fetch_payload_by_uuid<T: DeserializeOwned>(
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

async fn fetch_payload_by_str<T: DeserializeOwned>(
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

async fn hydrate_channel(
    pool: &PgPool,
    channel: Option<AgentChannel>,
) -> StorageResult<Option<AgentChannel>> {
    let Some(mut ch) = channel else {
        return Ok(None);
    };
    ch.member_mailbox_ids = fetch_channel_members(pool, ch.id).await?;
    Ok(Some(ch))
}

async fn list_messages_by_uuid(
    pool: &PgPool,
    sql: &'static str,
    scope_id: Uuid,
    limit: u32,
) -> StorageResult<Vec<AgentMessage>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(sql)
        .bind(scope_id)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_message", scope_id.to_string()))?;
    rows.iter()
        .map(|r| row_to_payload(r, "agent_message"))
        .collect()
}

async fn fetch_channel_members<'e, E>(
    exec: E,
    channel_id: AgentChannelId,
) -> StorageResult<Vec<AgentMailboxId>>
where
    E: Executor<'e, Database = Postgres>,
{
    let rows: Vec<Uuid> = sqlx::query_scalar(
        "SELECT mailbox_id FROM agent_channel_members \
         WHERE channel_id = $1 ORDER BY joined_at ASC, mailbox_id ASC",
    )
    .bind(channel_id.as_uuid())
    .fetch_all(exec)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_channel_member", channel_id.to_string()))?;
    Ok(rows.into_iter().map(AgentMailboxId::from_uuid).collect())
}

async fn sync_channel_payload(
    tx: &mut Transaction<'_, Postgres>,
    channel_id: AgentChannelId,
    channel: &mut AgentChannel,
    now: DateTime<Utc>,
) -> StorageResult<()> {
    channel.member_mailbox_ids = fetch_channel_members(&mut **tx, channel_id).await?;
    channel.updated_at = now;
    let payload_json = to_json_value(channel, "agent_channel.payload")?;
    sqlx::query("UPDATE agent_channels SET payload_json = $2, updated_at = $3 WHERE id = $1")
        .bind(channel_id.as_uuid())
        .bind(&payload_json)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;
    Ok(())
}

async fn mutate_channel_member(
    pool: &PgPool,
    channel_id: AgentChannelId,
    mailbox_id: AgentMailboxId,
    now: DateTime<Utc>,
    add: bool,
) -> StorageResult<bool> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;

    let row = sqlx::query("SELECT payload_json FROM agent_channels WHERE id = $1 FOR UPDATE")
        .bind(channel_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;

    let Some(row) = row else {
        return Ok(false);
    };

    let rows_affected = if add {
        sqlx::query(
            "INSERT INTO agent_channel_members (channel_id, mailbox_id, joined_at) \
             VALUES ($1, $2, $3) ON CONFLICT (channel_id, mailbox_id) DO NOTHING",
        )
        .bind(channel_id.as_uuid())
        .bind(mailbox_id.as_uuid())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel_member", mailbox_id.to_string()))?
        .rows_affected()
    } else {
        sqlx::query("DELETE FROM agent_channel_members WHERE channel_id = $1 AND mailbox_id = $2")
            .bind(channel_id.as_uuid())
            .bind(mailbox_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel_member", mailbox_id.to_string()))?
            .rows_affected()
    };

    if rows_affected == 0 {
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;
        return Ok(false);
    }

    let mut channel: AgentChannel = row_to_payload(&row, "agent_channel")?;
    sync_channel_payload(&mut tx, channel_id, &mut channel, now).await?;
    tx.commit()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;
    Ok(true)
}

fn dedup_mailbox_ids(ids: &[AgentMailboxId]) -> Vec<AgentMailboxId> {
    let mut seen = HashSet::with_capacity(ids.len());
    ids.iter().copied().filter(|id| seen.insert(*id)).collect()
}

fn priorities_at_or_above(min: AgentMessagePriority) -> Vec<String> {
    const ALL: [&str; 4] = ["low", "normal", "high", "interrupt"];
    let start = match min {
        AgentMessagePriority::Low => 0,
        AgentMessagePriority::Normal => 1,
        AgentMessagePriority::High => 2,
        AgentMessagePriority::Interrupt => 3,
    };
    ALL[start..].iter().map(|s| (*s).to_owned()).collect()
}

fn single_string_json_array(value: &str) -> Value {
    Value::Array(vec![Value::String(value.to_owned())])
}

#[async_trait]
impl AgentMailboxStore for PostgresStorage {
    async fn upsert_mailbox(&self, mailbox: &AgentMailbox) -> StorageResult<()> {
        let payload_json = to_json_value(mailbox, "agent_mailbox.payload")?;
        let heartbeat_ttl_secs = u64_to_i64(
            mailbox.heartbeat_ttl_secs,
            "agent_mailbox.heartbeat_ttl_secs",
        )?;

        sqlx::query(
            "INSERT INTO agent_mailboxes ( \
                id, handle, runtime, session_id, owner_principal_id, swarm_id, role, \
                status, last_heartbeat_at, heartbeat_ttl_secs, payload_json, \
                created_at, updated_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
             ON CONFLICT (id) DO UPDATE SET \
                handle = EXCLUDED.handle, runtime = EXCLUDED.runtime, \
                session_id = EXCLUDED.session_id, owner_principal_id = EXCLUDED.owner_principal_id, \
                swarm_id = EXCLUDED.swarm_id, role = EXCLUDED.role, status = EXCLUDED.status, \
                last_heartbeat_at = EXCLUDED.last_heartbeat_at, \
                heartbeat_ttl_secs = EXCLUDED.heartbeat_ttl_secs, \
                payload_json = EXCLUDED.payload_json, updated_at = EXCLUDED.updated_at",
        )
        .bind(mailbox.id.as_uuid())
        .bind(&mailbox.handle)
        .bind(mailbox.runtime.as_str())
        .bind(&mailbox.session_id)
        .bind(mailbox.owner_principal_id.as_uuid())
        .bind(&mailbox.swarm_id)
        .bind(&mailbox.role)
        .bind(mailbox.status.as_str())
        .bind(mailbox.last_heartbeat_at)
        .bind(heartbeat_ttl_secs)
        .bind(&payload_json)
        .bind(mailbox.created_at)
        .bind(mailbox.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", mailbox.id.to_string()))?;
        Ok(())
    }

    async fn get_mailbox(&self, id: AgentMailboxId) -> StorageResult<Option<AgentMailbox>> {
        let sql = "SELECT payload_json FROM agent_mailboxes WHERE id = $1";
        fetch_payload_by_uuid(&self.pool, sql, id.as_uuid(), "agent_mailbox").await
    }

    async fn get_mailbox_by_handle(&self, handle: &str) -> StorageResult<Option<AgentMailbox>> {
        let sql = "SELECT payload_json FROM agent_mailboxes WHERE handle = $1";
        fetch_payload_by_str(&self.pool, sql, handle, "agent_mailbox").await
    }

    async fn get_mailbox_by_session(
        &self,
        runtime: AgentRuntimeKind,
        session_id: &str,
    ) -> StorageResult<Option<AgentMailbox>> {
        let row = sqlx::query(
            "SELECT payload_json FROM agent_mailboxes WHERE runtime = $1 AND session_id = $2",
        )
        .bind(runtime.as_str())
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", session_id))?;
        row.as_ref()
            .map(|r| row_to_payload(r, "agent_mailbox"))
            .transpose()
    }

    async fn list_mailboxes(
        &self,
        filter: &AgentMailboxFilter,
    ) -> StorageResult<Vec<AgentMailbox>> {
        if filter.limit == 0 {
            return Ok(Vec::new());
        }

        let mut qb: QueryBuilder<Postgres> =
            QueryBuilder::new("SELECT payload_json FROM agent_mailboxes WHERE TRUE");

        if let Some(ref swarm_id) = filter.swarm_id {
            qb.push(" AND swarm_id = ").push_bind(swarm_id);
        }
        if let Some(runtime) = filter.runtime {
            qb.push(" AND runtime = ").push_bind(runtime.as_str());
        }
        if let Some(status) = filter.status {
            qb.push(" AND status = ").push_bind(status.as_str());
        } else if !filter.include_archived {
            qb.push(" AND status != ")
                .push_bind(AgentMailboxStatus::Archived.as_str());
        }
        if let Some(owner_principal_id) = filter.owner_principal_id {
            qb.push(" AND owner_principal_id = ")
                .push_bind(owner_principal_id.as_uuid());
        }
        if let Some(parent_mailbox_id) = filter.parent_mailbox_id {
            qb.push(" AND payload_json->>'parent_mailbox_id' = ")
                .push_bind(parent_mailbox_id.to_string());
        }
        if let Some(ref role) = filter.role {
            qb.push(" AND role = ").push_bind(role);
        }
        if let Some(ref capability) = filter.capability {
            qb.push(" AND COALESCE(payload_json->'capabilities', '[]'::jsonb) @> ")
                .push_bind(single_string_json_array(capability));
        }
        if let Some(ref tag) = filter.tag {
            qb.push(" AND COALESCE(payload_json->'tags', '[]'::jsonb) @> ")
                .push_bind(single_string_json_array(tag));
        }
        if let Some(ref git_repo) = filter.git_repo {
            qb.push(" AND payload_json->>'git_repo' = ")
                .push_bind(git_repo);
        }
        if let Some(ref git_branch) = filter.git_branch {
            qb.push(" AND payload_json->>'git_branch' = ")
                .push_bind(git_branch);
        }

        qb.push(" ORDER BY updated_at DESC, id ASC LIMIT ")
            .push_bind(i64::from(filter.limit));

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_mailbox", "list"))?;
        rows.iter()
            .map(|r| row_to_payload(r, "agent_mailbox"))
            .collect()
    }

    async fn transition_mailbox_status(
        &self,
        id: AgentMailboxId,
        status: AgentMailboxStatus,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_mailbox", id.to_string()))?;

        let row = sqlx::query("SELECT payload_json FROM agent_mailboxes WHERE id = $1 FOR UPDATE")
            .bind(id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_mailbox", id.to_string()))?;

        let Some(row) = row else {
            return Ok(false);
        };

        let mut mailbox: AgentMailbox = row_to_payload(&row, "agent_mailbox")?;
        mailbox.status = status;
        mailbox.updated_at = now;
        mailbox.archived_at = match status {
            AgentMailboxStatus::Archived => Some(mailbox.archived_at.unwrap_or(now)),
            AgentMailboxStatus::Active | AgentMailboxStatus::Dormant => None,
        };

        let payload_json = to_json_value(&mailbox, "agent_mailbox.payload")?;
        sqlx::query(
            "UPDATE agent_mailboxes SET status = $2, payload_json = $3, updated_at = $4 WHERE id = $1",
        )
        .bind(id.as_uuid())
        .bind(status.as_str())
        .bind(&payload_json)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", id.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_mailbox", id.to_string()))?;
        Ok(true)
    }

    async fn expire_stale_heartbeats(&self, now: DateTime<Utc>) -> StorageResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_mailbox", "expire_stale_heartbeats"))?;

        let rows = sqlx::query(
            "SELECT id, payload_json FROM agent_mailboxes \
             WHERE status = $1 AND last_heartbeat_at < $2 FOR UPDATE",
        )
        .bind(AgentMailboxStatus::Active.as_str())
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", "expire_stale_heartbeats"))?;

        let mut expired_count = 0u64;
        for row in &rows {
            let mut mailbox: AgentMailbox = row_to_payload(row, "agent_mailbox")?;
            if mailbox.liveness_at(now) == AgentLivenessState::Online {
                continue;
            }
            mailbox.status = AgentMailboxStatus::Dormant;
            mailbox.updated_at = now;
            let payload_json = to_json_value(&mailbox, "agent_mailbox.payload")?;

            sqlx::query(
                "UPDATE agent_mailboxes SET status = $2, payload_json = $3, updated_at = $4 WHERE id = $1",
            )
            .bind(mailbox.id.as_uuid())
            .bind(AgentMailboxStatus::Dormant.as_str())
            .bind(&payload_json)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_mailbox", mailbox.id.to_string()))?;

            expired_count = expired_count.saturating_add(1);
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_mailbox", "expire_stale_heartbeats"))?;
        Ok(expired_count)
    }

    async fn upsert_channel(&self, channel: &AgentChannel) -> StorageResult<()> {
        let member_ids = dedup_mailbox_ids(&channel.member_mailbox_ids);
        let mut normalized = channel.clone();
        normalized.member_mailbox_ids.clone_from(&member_ids);
        let payload_json = to_json_value(&normalized, "agent_channel.payload")?;
        let member_uuids: Vec<Uuid> = member_ids.iter().map(AgentMailboxId::as_uuid).collect();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel", channel.id.to_string()))?;

        sqlx::query(
            "INSERT INTO agent_channels ( \
                id, slug, swarm_id, archived, payload_json, created_at, updated_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (id) DO UPDATE SET \
                slug = EXCLUDED.slug, swarm_id = EXCLUDED.swarm_id, \
                archived = EXCLUDED.archived, payload_json = EXCLUDED.payload_json, \
                updated_at = EXCLUDED.updated_at",
        )
        .bind(channel.id.as_uuid())
        .bind(&channel.slug)
        .bind(&channel.swarm_id)
        .bind(channel.archived)
        .bind(&payload_json)
        .bind(channel.created_at)
        .bind(channel.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel.id.to_string()))?;

        if member_uuids.is_empty() {
            sqlx::query("DELETE FROM agent_channel_members WHERE channel_id = $1")
                .bind(channel.id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error(e, "agent_channel_member", channel.id.to_string()))?;
        } else {
            sqlx::query(
                "DELETE FROM agent_channel_members WHERE channel_id = $1 AND NOT (mailbox_id = ANY($2))",
            )
            .bind(channel.id.as_uuid())
            .bind(&member_uuids)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel_member", channel.id.to_string()))?;

            for member_uuid in &member_uuids {
                sqlx::query(
                    "INSERT INTO agent_channel_members (channel_id, mailbox_id, joined_at) \
                     VALUES ($1, $2, $3) ON CONFLICT (channel_id, mailbox_id) DO NOTHING",
                )
                .bind(channel.id.as_uuid())
                .bind(*member_uuid)
                .bind(channel.updated_at)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error(e, "agent_channel_member", channel.id.to_string()))?;
            }
        }

        let synced_members = fetch_channel_members(&mut *tx, channel.id).await?;
        if synced_members != normalized.member_mailbox_ids {
            normalized.member_mailbox_ids = synced_members;
            let synced_json = to_json_value(&normalized, "agent_channel.payload")?;
            sqlx::query("UPDATE agent_channels SET payload_json = $2 WHERE id = $1")
                .bind(channel.id.as_uuid())
                .bind(&synced_json)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error(e, "agent_channel", channel.id.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel", channel.id.to_string()))?;
        Ok(())
    }

    async fn get_channel(&self, id: AgentChannelId) -> StorageResult<Option<AgentChannel>> {
        let sql = "SELECT payload_json FROM agent_channels WHERE id = $1";
        let ch = fetch_payload_by_uuid(&self.pool, sql, id.as_uuid(), "agent_channel").await?;
        hydrate_channel(&self.pool, ch).await
    }

    async fn get_channel_by_slug(&self, slug: &str) -> StorageResult<Option<AgentChannel>> {
        let sql = "SELECT payload_json FROM agent_channels WHERE slug = $1";
        let ch = fetch_payload_by_str(&self.pool, sql, slug, "agent_channel").await?;
        hydrate_channel(&self.pool, ch).await
    }

    async fn list_channels(&self, swarm_id: Option<&str>) -> StorageResult<Vec<AgentChannel>> {
        let mut qb: QueryBuilder<Postgres> =
            QueryBuilder::new("SELECT payload_json FROM agent_channels");
        if let Some(swarm_id) = swarm_id {
            qb.push(" WHERE swarm_id = ").push_bind(swarm_id);
        }
        qb.push(" ORDER BY created_at ASC, id ASC");

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel", "list"))?;

        let mut channels: Vec<AgentChannel> = rows
            .iter()
            .map(|r| row_to_payload(r, "agent_channel"))
            .collect::<StorageResult<_>>()?;
        if channels.is_empty() {
            return Ok(channels);
        }

        let channel_uuids: Vec<Uuid> = channels.iter().map(|c| c.id.as_uuid()).collect();
        let member_rows = sqlx::query(
            "SELECT channel_id, mailbox_id FROM agent_channel_members \
             WHERE channel_id = ANY($1) ORDER BY joined_at ASC, mailbox_id ASC",
        )
        .bind(&channel_uuids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel_member", "list"))?;

        let mut by_channel: HashMap<Uuid, Vec<AgentMailboxId>> = HashMap::new();
        for row in &member_rows {
            let r = RowReader::new(row, "agent_channel_member");
            let cid: Uuid = r.get("channel_id")?;
            let mid = r.id("mailbox_id", AgentMailboxId::from_uuid)?;
            by_channel.entry(cid).or_default().push(mid);
        }
        for ch in &mut channels {
            ch.member_mailbox_ids = by_channel.remove(&ch.id.as_uuid()).unwrap_or_default();
        }
        Ok(channels)
    }

    async fn add_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        mutate_channel_member(&self.pool, channel_id, mailbox_id, now, true).await
    }

    async fn remove_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        mutate_channel_member(&self.pool, channel_id, mailbox_id, now, false).await
    }

    async fn insert_message_with_deliveries(
        &self,
        message: &AgentMessage,
        deliveries: &[AgentDelivery],
    ) -> StorageResult<()> {
        let message_payload = to_json_value(message, "agent_message.payload")?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_message", message.id.to_string()))?;

        sqlx::query(
            "INSERT INTO agent_messages ( \
                id, thread_id, sender_mailbox_id, channel_id, task_id, \
                idempotency_key, expires_at, payload_json, created_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(message.id.as_uuid())
        .bind(message.thread_id.as_uuid())
        .bind(message.sender_mailbox_id.as_uuid())
        .bind(message.channel_id.map(|id| id.as_uuid()))
        .bind(message.task_id.map(|id| id.as_uuid()))
        .bind(&message.idempotency_key)
        .bind(message.expires_at)
        .bind(&message_payload)
        .bind(message.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_message", message.id.to_string()))?;

        for delivery in deliveries {
            let delivery_payload = to_json_value(delivery, "agent_delivery.payload")?;
            sqlx::query(
                "INSERT INTO agent_deliveries ( \
                    id, message_id, thread_id, recipient_mailbox_id, state, \
                    requires_ack, priority, ack_deadline_at, expires_at, \
                    payload_json, created_at, updated_at \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(delivery.id.as_uuid())
            .bind(delivery.message_id.as_uuid())
            .bind(delivery.thread_id.as_uuid())
            .bind(delivery.recipient_mailbox_id.as_uuid())
            .bind(delivery.state.as_str())
            .bind(message.requires_ack)
            .bind(message.priority.as_str())
            .bind(message.ack_deadline_at)
            .bind(delivery.expires_at.or(message.expires_at))
            .bind(&delivery_payload)
            .bind(delivery.created_at)
            .bind(delivery.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_delivery", delivery.id.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_message", message.id.to_string()))?;
        Ok(())
    }

    async fn find_message_by_idempotency(
        &self,
        sender_mailbox_id: AgentMailboxId,
        key: &str,
    ) -> StorageResult<Option<AgentMessage>> {
        let row = sqlx::query(
            "SELECT payload_json FROM agent_messages WHERE sender_mailbox_id = $1 AND idempotency_key = $2",
        )
        .bind(sender_mailbox_id.as_uuid())
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_message", key))?;
        row.as_ref()
            .map(|r| row_to_payload(r, "agent_message"))
            .transpose()
    }

    async fn get_message(&self, id: AgentMessageId) -> StorageResult<Option<AgentMessage>> {
        let sql = "SELECT payload_json FROM agent_messages WHERE id = $1";
        fetch_payload_by_uuid(&self.pool, sql, id.as_uuid(), "agent_message").await
    }

    async fn list_thread_messages(
        &self,
        thread_id: AgentThreadId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        let sql = "SELECT payload_json FROM agent_messages WHERE thread_id = $1 ORDER BY created_at ASC, id ASC LIMIT $2";
        list_messages_by_uuid(&self.pool, sql, thread_id.as_uuid(), limit).await
    }

    async fn list_task_messages(
        &self,
        task_id: AgentTaskId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        let sql = "SELECT payload_json FROM agent_messages WHERE task_id = $1 ORDER BY created_at ASC, id ASC LIMIT $2";
        list_messages_by_uuid(&self.pool, sql, task_id.as_uuid(), limit).await
    }

    async fn get_delivery(&self, id: AgentDeliveryId) -> StorageResult<Option<AgentDelivery>> {
        let sql = "SELECT payload_json FROM agent_deliveries WHERE id = $1";
        fetch_payload_by_uuid(&self.pool, sql, id.as_uuid(), "agent_delivery").await
    }

    async fn list_deliveries_for_message(
        &self,
        message_id: AgentMessageId,
    ) -> StorageResult<Vec<AgentDelivery>> {
        let rows = sqlx::query(
            "SELECT payload_json FROM agent_deliveries WHERE message_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind(message_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_delivery", message_id.to_string()))?;
        rows.iter()
            .map(|r| row_to_payload(r, "agent_delivery"))
            .collect()
    }

    async fn list_inbox(&self, filter: &AgentInboxFilter) -> StorageResult<Vec<AgentInboxItem>> {
        if filter.limit == 0 {
            return Ok(Vec::new());
        }

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT d.payload_json AS delivery_json, m.payload_json AS message_json \
             FROM agent_deliveries d \
             INNER JOIN agent_messages m ON m.id = d.message_id \
             WHERE d.recipient_mailbox_id = ",
        );
        qb.push_bind(filter.recipient_mailbox_id.as_uuid());

        if !filter.states.is_empty() {
            let states: Vec<String> = filter
                .states
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect();
            qb.push(" AND d.state = ANY(").push_bind(states).push(")");
        }
        if filter.unread_only {
            qb.push(" AND d.state IN ('queued', 'delivered')");
        }
        if filter.requires_ack_only {
            qb.push(" AND d.requires_ack = TRUE AND d.state IN ('queued', 'delivered', 'read')");
        }
        if !filter.include_expired && !filter.states.contains(&AgentDeliveryState::Expired) {
            qb.push(" AND d.state != ")
                .push_bind(AgentDeliveryState::Expired.as_str());
        }
        if let Some(channel_id) = filter.channel_id {
            qb.push(" AND m.channel_id = ")
                .push_bind(channel_id.as_uuid());
        }
        if let Some(thread_id) = filter.thread_id {
            qb.push(" AND d.thread_id = ")
                .push_bind(thread_id.as_uuid());
        }
        if let Some(task_id) = filter.task_id {
            qb.push(" AND m.task_id = ").push_bind(task_id.as_uuid());
        }
        if let Some(min_priority) = filter.min_priority {
            qb.push(" AND d.priority = ANY(")
                .push_bind(priorities_at_or_above(min_priority))
                .push(")");
        }
        if let Some(kind) = filter.kind {
            qb.push(" AND m.payload_json->>'kind' = ")
                .push_bind(kind.as_str());
        }

        qb.push(" ORDER BY d.created_at DESC, d.id DESC LIMIT ")
            .push_bind(i64::from(filter.limit));

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_delivery", "list_inbox"))?;
        rows.iter().map(row_to_inbox_item).collect()
    }

    async fn update_delivery_state(&self, delivery: &AgentDelivery) -> StorageResult<()> {
        let payload_json = to_json_value(delivery, "agent_delivery.payload")?;

        let res = sqlx::query(
            "UPDATE agent_deliveries \
             SET state = $2, \
                 expires_at = COALESCE( \
                     $3, \
                     (SELECT m.expires_at FROM agent_messages m WHERE m.id = agent_deliveries.message_id) \
                 ), \
                 payload_json = $4, \
                 updated_at = $5 \
             WHERE id = $1",
        )
        .bind(delivery.id.as_uuid())
        .bind(delivery.state.as_str())
        .bind(delivery.expires_at)
        .bind(&payload_json)
        .bind(delivery.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_delivery", delivery.id.to_string()))?;

        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound {
                entity: "agent_delivery",
                id: delivery.id.to_string(),
            });
        }
        Ok(())
    }

    async fn expire_stale_deliveries(&self, now: DateTime<Utc>) -> StorageResult<u64> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_delivery", "expire_stale_deliveries"))?;

        let rows = sqlx::query(
            "SELECT id, payload_json FROM agent_deliveries \
             WHERE expires_at IS NOT NULL AND expires_at <= $1 \
               AND state IN ('queued', 'delivered', 'read') FOR UPDATE",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_delivery", "expire_stale_deliveries"))?;

        let mut expired_count = 0u64;
        for row in &rows {
            let mut delivery: AgentDelivery = row_to_payload(row, "agent_delivery")?;
            delivery.state = AgentDeliveryState::Expired;
            delivery.updated_at = now;
            let payload_json = to_json_value(&delivery, "agent_delivery.payload")?;

            sqlx::query(
                "UPDATE agent_deliveries SET state = $2, payload_json = $3, updated_at = $4 WHERE id = $1",
            )
            .bind(delivery.id.as_uuid())
            .bind(AgentDeliveryState::Expired.as_str())
            .bind(&payload_json)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_delivery", delivery.id.to_string()))?;

            expired_count = expired_count.saturating_add(1);
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_delivery", "expire_stale_deliveries"))?;
        Ok(expired_count)
    }

    async fn summarize_inbox(
        &self,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
        recent_limit: u32,
    ) -> StorageResult<(u64, u64, u64, u64, Vec<AgentInboxItem>)> {
        let counts_row = sqlx::query(
            "SELECT \
                COUNT(*) FILTER (WHERE state IN ('queued', 'delivered')) AS unread_count, \
                COUNT(*) FILTER ( \
                    WHERE requires_ack = TRUE AND state IN ('queued', 'delivered', 'read') \
                ) AS pending_ack_count, \
                COUNT(*) FILTER ( \
                    WHERE requires_ack = TRUE AND state IN ('queued', 'delivered', 'read') \
                      AND ack_deadline_at IS NOT NULL AND ack_deadline_at <= $2 \
                ) AS overdue_ack_count, \
                COUNT(*) FILTER ( \
                    WHERE priority = 'interrupt' AND state IN ('queued', 'delivered') \
                ) AS interrupt_count \
             FROM agent_deliveries WHERE recipient_mailbox_id = $1",
        )
        .bind(mailbox_id.as_uuid())
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_delivery", mailbox_id.to_string()))?;

        let r = RowReader::new(&counts_row, "agent_delivery");
        let unread_count = i64_to_u64(r.get("unread_count")?, "agent_delivery.unread_count")?;
        let pending_ack_count = i64_to_u64(
            r.get("pending_ack_count")?,
            "agent_delivery.pending_ack_count",
        )?;
        let overdue_ack_count = i64_to_u64(
            r.get("overdue_ack_count")?,
            "agent_delivery.overdue_ack_count",
        )?;
        let interrupt_count =
            i64_to_u64(r.get("interrupt_count")?, "agent_delivery.interrupt_count")?;

        let recent_unread = if recent_limit == 0 {
            Vec::new()
        } else {
            let rows = sqlx::query(
                "SELECT d.payload_json AS delivery_json, m.payload_json AS message_json \
                 FROM agent_deliveries d \
                 INNER JOIN agent_messages m ON m.id = d.message_id \
                 WHERE d.recipient_mailbox_id = $1 AND d.state IN ('queued', 'delivered') \
                 ORDER BY d.created_at DESC, d.id DESC LIMIT $2",
            )
            .bind(mailbox_id.as_uuid())
            .bind(i64::from(recent_limit))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_delivery", mailbox_id.to_string()))?;
            rows.iter()
                .map(row_to_inbox_item)
                .collect::<StorageResult<Vec<_>>>()?
        };

        Ok((
            unread_count,
            pending_ack_count,
            overdue_ack_count,
            interrupt_count,
            recent_unread,
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn priorities_at_or_above_matches_severity_ordering() {
        assert_eq!(
            priorities_at_or_above(AgentMessagePriority::Low),
            vec!["low", "normal", "high", "interrupt"]
        );
        assert_eq!(
            priorities_at_or_above(AgentMessagePriority::Normal),
            vec!["normal", "high", "interrupt"]
        );
        assert_eq!(
            priorities_at_or_above(AgentMessagePriority::High),
            vec!["high", "interrupt"]
        );
        assert_eq!(
            priorities_at_or_above(AgentMessagePriority::Interrupt),
            vec!["interrupt"]
        );
    }

    #[test]
    fn dedup_mailbox_ids_preserves_first_seen_order() {
        let a = AgentMailboxId::new_v7();
        let b = AgentMailboxId::new_v7();
        let c = AgentMailboxId::new_v7();
        assert_eq!(dedup_mailbox_ids(&[a, b, a, c, b]), vec![a, b, c]);
    }
}
