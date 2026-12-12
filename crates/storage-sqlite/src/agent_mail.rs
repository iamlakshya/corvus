use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId, AgentDeliveryState,
    AgentInboxItem, AgentLivenessState, AgentMailbox, AgentMailboxId, AgentMailboxStatus,
    AgentMessage, AgentMessageId, AgentMessagePriority, AgentRuntimeKind, AgentTaskId,
    AgentThreadId,
};
use sqlx::sqlite::SqliteRow;
use sqlx::{QueryBuilder, Sqlite, Transaction};
use storage_core::{
    AgentInboxFilter, AgentMailboxFilter, AgentMailboxStore, StorageError, StorageResult,
};

use crate::SqliteStorage;
use crate::codec::{
    fmt_opt_ts, fmt_ts, from_json, i64_to_u64, map_sqlx, parse_id, to_json, u64_to_i64,
};
use crate::db::{begin_immediate, fetch_json_opt, row_get};

#[async_trait]
impl AgentMailboxStore for SqliteStorage {
    async fn upsert_mailbox(&self, mailbox: &AgentMailbox) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO agent_mailboxes (
                id, handle, runtime, session_id, owner_principal_id,
                swarm_id, role, status, last_heartbeat_at, heartbeat_ttl_secs,
                payload_json, created_at, updated_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                handle = excluded.handle,
                runtime = excluded.runtime,
                session_id = excluded.session_id,
                owner_principal_id = excluded.owner_principal_id,
                swarm_id = excluded.swarm_id,
                role = excluded.role,
                status = excluded.status,
                last_heartbeat_at = excluded.last_heartbeat_at,
                heartbeat_ttl_secs = excluded.heartbeat_ttl_secs,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
        )
        .bind(mailbox.id.to_string())
        .bind(&mailbox.handle)
        .bind(mailbox.runtime.as_str())
        .bind(&mailbox.session_id)
        .bind(mailbox.owner_principal_id.to_string())
        .bind(mailbox.swarm_id.as_deref())
        .bind(mailbox.role.as_deref())
        .bind(mailbox.status.as_str())
        .bind(fmt_ts(mailbox.last_heartbeat_at))
        .bind(u64_to_i64(mailbox.heartbeat_ttl_secs))
        .bind(to_json(mailbox)?)
        .bind(fmt_ts(mailbox.created_at))
        .bind(fmt_ts(mailbox.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_mailbox(&self, id: AgentMailboxId) -> StorageResult<Option<AgentMailbox>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM agent_mailboxes WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn get_mailbox_by_handle(&self, handle: &str) -> StorageResult<Option<AgentMailbox>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM agent_mailboxes WHERE handle = ?1",
            handle,
        )
        .await
    }

    async fn get_mailbox_by_session(
        &self,
        runtime: AgentRuntimeKind,
        session_id: &str,
    ) -> StorageResult<Option<AgentMailbox>> {
        let row: Option<String> = sqlx::query_scalar(
            "SELECT payload_json FROM agent_mailboxes WHERE runtime = ?1 AND session_id = ?2",
        )
        .bind(runtime.as_str())
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_mailboxes(
        &self,
        filter: &AgentMailboxFilter,
    ) -> StorageResult<Vec<AgentMailbox>> {
        if filter.limit == 0 {
            return Ok(Vec::new());
        }

        let mut qb: QueryBuilder<Sqlite> =
            QueryBuilder::new("SELECT payload_json FROM agent_mailboxes WHERE 1 = 1");

        if let Some(swarm_id) = &filter.swarm_id {
            qb.push(" AND swarm_id = ").push_bind(swarm_id.as_str());
        }
        if let Some(runtime) = filter.runtime {
            qb.push(" AND runtime = ").push_bind(runtime.as_str());
        }
        if let Some(status) = filter.status {
            qb.push(" AND status = ").push_bind(status.as_str());
        } else if !filter.include_archived {
            qb.push(" AND status != 'archived'");
        }
        if let Some(owner_id) = filter.owner_principal_id {
            qb.push(" AND owner_principal_id = ")
                .push_bind(owner_id.to_string());
        }
        if let Some(parent_id) = filter.parent_mailbox_id {
            qb.push(" AND json_extract(payload_json, '$.parent_mailbox_id') = ")
                .push_bind(parent_id.to_string());
        }
        if let Some(role) = &filter.role {
            qb.push(" AND role = ").push_bind(role.as_str());
        }
        if let Some(capability) = &filter.capability {
            qb.push(
                " AND EXISTS (SELECT 1 FROM json_each(payload_json, '$.capabilities') WHERE value = ",
            )
            .push_bind(capability.as_str())
            .push(")");
        }
        if let Some(tag) = &filter.tag {
            qb.push(" AND EXISTS (SELECT 1 FROM json_each(payload_json, '$.tags') WHERE value = ")
                .push_bind(tag.as_str())
                .push(")");
        }
        if let Some(git_repo) = &filter.git_repo {
            qb.push(" AND json_extract(payload_json, '$.git_repo') = ")
                .push_bind(git_repo.as_str());
        }
        if let Some(git_branch) = &filter.git_branch {
            qb.push(" AND json_extract(payload_json, '$.git_branch') = ")
                .push_bind(git_branch.as_str());
        }

        qb.push(" ORDER BY updated_at DESC, id ASC LIMIT ")
            .push_bind(i64::from(filter.limit));

        let rows: Vec<String> = qb
            .build_query_scalar()
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx)?;
        rows.iter().map(|raw| from_json(raw)).collect()
    }

    async fn transition_mailbox_status(
        &self,
        id: AgentMailboxId,
        status: AgentMailboxStatus,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut tx = begin_immediate(&self.pool).await?;
        let id_str = id.to_string();
        let existing: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM agent_mailboxes WHERE id = ?1")
                .bind(&id_str)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;

        let Some(raw) = existing else {
            return Ok(false);
        };

        let mut mailbox: AgentMailbox = from_json(&raw)?;
        mailbox.status = status;
        mailbox.updated_at = now;
        mailbox.archived_at = match status {
            AgentMailboxStatus::Archived => Some(mailbox.archived_at.unwrap_or(now)),
            AgentMailboxStatus::Active | AgentMailboxStatus::Dormant => None,
        };

        sqlx::query(
            "UPDATE agent_mailboxes
             SET status = ?2, payload_json = ?3, updated_at = ?4
             WHERE id = ?1",
        )
        .bind(&id_str)
        .bind(status.as_str())
        .bind(to_json(&mailbox)?)
        .bind(fmt_ts(now))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn expire_stale_heartbeats(&self, now: DateTime<Utc>) -> StorageResult<u64> {
        let mut tx = begin_immediate(&self.pool).await?;
        let rows =
            sqlx::query("SELECT id, payload_json FROM agent_mailboxes WHERE status = 'active'")
                .fetch_all(&mut *tx)
                .await
                .map_err(map_sqlx)?;

        let now_s = fmt_ts(now);
        let mut expired = 0u64;
        for row in rows {
            let id_str: String = row_get(&row, "id")?;
            let raw: String = row_get(&row, "payload_json")?;
            let mut mailbox: AgentMailbox = from_json(&raw)?;
            if mailbox.liveness_at(now) != AgentLivenessState::Online {
                mailbox.status = AgentMailboxStatus::Dormant;
                mailbox.updated_at = now;
                sqlx::query(
                    "UPDATE agent_mailboxes
                     SET status = 'dormant', payload_json = ?2, updated_at = ?3
                     WHERE id = ?1",
                )
                .bind(&id_str)
                .bind(to_json(&mailbox)?)
                .bind(&now_s)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
                expired = expired.saturating_add(1);
            }
        }

        tx.commit().await.map_err(map_sqlx)?;
        Ok(expired)
    }

    async fn upsert_channel(&self, channel: &AgentChannel) -> StorageResult<()> {
        let mut tx = begin_immediate(&self.pool).await?;
        let channel_id_str = channel.id.to_string();
        let deduped_members = deduplicate_mailbox_ids(&channel.member_mailbox_ids);
        let mut normalized = channel.clone();
        normalized.member_mailbox_ids.clone_from(&deduped_members);

        let updated_at_s = fmt_ts(normalized.updated_at);
        sqlx::query(
            "INSERT INTO agent_channels (id, slug, swarm_id, archived, payload_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                slug = excluded.slug,
                swarm_id = excluded.swarm_id,
                archived = excluded.archived,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
        )
        .bind(&channel_id_str)
        .bind(&normalized.slug)
        .bind(normalized.swarm_id.as_deref())
        .bind(i32::from(normalized.archived))
        .bind(to_json(&normalized)?)
        .bind(fmt_ts(normalized.created_at))
        .bind(&updated_at_s)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        if deduped_members.is_empty() {
            sqlx::query("DELETE FROM agent_channel_members WHERE channel_id = ?1")
                .bind(&channel_id_str)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        } else {
            let mut del_qb: QueryBuilder<Sqlite> =
                QueryBuilder::new("DELETE FROM agent_channel_members WHERE channel_id = ");
            del_qb.push_bind(channel_id_str.as_str());
            del_qb.push(" AND mailbox_id NOT IN (");
            let mut sep = del_qb.separated(", ");
            for member_id in &deduped_members {
                sep.push_bind(member_id.to_string());
            }
            del_qb.push(")");
            del_qb.build().execute(&mut *tx).await.map_err(map_sqlx)?;

            for member_id in &deduped_members {
                sqlx::query(
                    "INSERT INTO agent_channel_members (channel_id, mailbox_id, joined_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(channel_id, mailbox_id) DO NOTHING",
                )
                .bind(&channel_id_str)
                .bind(member_id.to_string())
                .bind(&updated_at_s)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
            }
        }

        let synced_members = fetch_channel_members_tx(&mut tx, &channel_id_str).await?;
        if synced_members != normalized.member_mailbox_ids {
            normalized.member_mailbox_ids = synced_members;
            sqlx::query("UPDATE agent_channels SET payload_json = ?2 WHERE id = ?1")
                .bind(&channel_id_str)
                .bind(to_json(&normalized)?)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        }

        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_channel(&self, id: AgentChannelId) -> StorageResult<Option<AgentChannel>> {
        let Some(mut channel) = fetch_json_opt::<AgentChannel>(
            &self.pool,
            "SELECT payload_json FROM agent_channels WHERE id = ?1",
            &id.to_string(),
        )
        .await?
        else {
            return Ok(None);
        };
        channel.member_mailbox_ids = self.fetch_channel_members(&id.to_string()).await?;
        Ok(Some(channel))
    }

    async fn get_channel_by_slug(&self, slug: &str) -> StorageResult<Option<AgentChannel>> {
        let Some(mut channel) = fetch_json_opt::<AgentChannel>(
            &self.pool,
            "SELECT payload_json FROM agent_channels WHERE slug = ?1",
            slug,
        )
        .await?
        else {
            return Ok(None);
        };
        channel.member_mailbox_ids = self.fetch_channel_members(&channel.id.to_string()).await?;
        Ok(Some(channel))
    }

    async fn list_channels(&self, swarm_id: Option<&str>) -> StorageResult<Vec<AgentChannel>> {
        let rows: Vec<String> = if let Some(sid) = swarm_id {
            sqlx::query_scalar(
                "SELECT payload_json FROM agent_channels
                 WHERE swarm_id = ?1
                 ORDER BY created_at ASC, id ASC",
            )
            .bind(sid)
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx)?
        } else {
            sqlx::query_scalar(
                "SELECT payload_json FROM agent_channels ORDER BY created_at ASC, id ASC",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx)?
        };

        let mut channels: Vec<AgentChannel> = rows
            .iter()
            .map(|raw| from_json(raw))
            .collect::<StorageResult<Vec<_>>>()?;

        if channels.is_empty() {
            return Ok(channels);
        }

        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT channel_id, mailbox_id FROM agent_channel_members WHERE channel_id IN (",
        );
        let mut sep = qb.separated(", ");
        for ch in &channels {
            sep.push_bind(ch.id.to_string());
        }
        qb.push(") ORDER BY joined_at ASC, mailbox_id ASC");

        let member_rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let mut by_channel: HashMap<String, Vec<AgentMailboxId>> = HashMap::new();
        for row in member_rows {
            let cid: String = row_get(&row, "channel_id")?;
            let mid_raw: String = row_get(&row, "mailbox_id")?;
            by_channel.entry(cid).or_default().push(parse_id(&mid_raw)?);
        }

        for ch in &mut channels {
            ch.member_mailbox_ids = by_channel.remove(&ch.id.to_string()).unwrap_or_default();
        }
        Ok(channels)
    }

    async fn add_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut tx = begin_immediate(&self.pool).await?;
        let cid = channel_id.to_string();
        let existing: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM agent_channels WHERE id = ?1")
                .bind(&cid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;

        let Some(raw) = existing else {
            return Ok(false);
        };

        let now_s = fmt_ts(now);
        let inserted = sqlx::query(
            "INSERT INTO agent_channel_members (channel_id, mailbox_id, joined_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(channel_id, mailbox_id) DO NOTHING",
        )
        .bind(&cid)
        .bind(mailbox_id.to_string())
        .bind(&now_s)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        if inserted.rows_affected() == 0 {
            tx.commit().await.map_err(map_sqlx)?;
            return Ok(false);
        }

        let mut channel: AgentChannel = from_json(&raw)?;
        channel.member_mailbox_ids = fetch_channel_members_tx(&mut tx, &cid).await?;
        channel.updated_at = now;
        sqlx::query("UPDATE agent_channels SET payload_json = ?2, updated_at = ?3 WHERE id = ?1")
            .bind(&cid)
            .bind(to_json(&channel)?)
            .bind(&now_s)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;

        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn remove_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut tx = begin_immediate(&self.pool).await?;
        let cid = channel_id.to_string();
        let removed = sqlx::query(
            "DELETE FROM agent_channel_members WHERE channel_id = ?1 AND mailbox_id = ?2",
        )
        .bind(&cid)
        .bind(mailbox_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        if removed.rows_affected() == 0 {
            tx.commit().await.map_err(map_sqlx)?;
            return Ok(false);
        }

        let existing: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM agent_channels WHERE id = ?1")
                .bind(&cid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;

        if let Some(raw) = existing {
            let mut channel: AgentChannel = from_json(&raw)?;
            channel.member_mailbox_ids = fetch_channel_members_tx(&mut tx, &cid).await?;
            channel.updated_at = now;
            sqlx::query(
                "UPDATE agent_channels SET payload_json = ?2, updated_at = ?3 WHERE id = ?1",
            )
            .bind(&cid)
            .bind(to_json(&channel)?)
            .bind(fmt_ts(now))
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }

        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn insert_message_with_deliveries(
        &self,
        message: &AgentMessage,
        deliveries: &[AgentDelivery],
    ) -> StorageResult<()> {
        let mut tx = begin_immediate(&self.pool).await?;

        sqlx::query(
            "INSERT INTO agent_messages (
                id, thread_id, sender_mailbox_id, channel_id, task_id,
                idempotency_key, expires_at, payload_json, created_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(message.id.to_string())
        .bind(message.thread_id.to_string())
        .bind(message.sender_mailbox_id.to_string())
        .bind(message.channel_id.map(|id| id.to_string()))
        .bind(message.task_id.map(|id| id.to_string()))
        .bind(message.idempotency_key.as_deref())
        .bind(fmt_opt_ts(message.expires_at))
        .bind(to_json(message)?)
        .bind(fmt_ts(message.created_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        let requires_ack = i32::from(message.requires_ack);
        let priority = message.priority.as_str();
        let ack_deadline_at = fmt_opt_ts(message.ack_deadline_at);

        for delivery in deliveries {
            let effective_expires = fmt_opt_ts(delivery.expires_at.or(message.expires_at));
            sqlx::query(
                "INSERT INTO agent_deliveries (
                    id, message_id, thread_id, recipient_mailbox_id, state,
                    requires_ack, priority, ack_deadline_at, expires_at,
                    payload_json, created_at, updated_at
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .bind(delivery.id.to_string())
            .bind(delivery.message_id.to_string())
            .bind(delivery.thread_id.to_string())
            .bind(delivery.recipient_mailbox_id.to_string())
            .bind(delivery.state.as_str())
            .bind(requires_ack)
            .bind(priority)
            .bind(ack_deadline_at.as_deref())
            .bind(effective_expires.as_deref())
            .bind(to_json(delivery)?)
            .bind(fmt_ts(delivery.created_at))
            .bind(fmt_ts(delivery.updated_at))
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }

        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn find_message_by_idempotency(
        &self,
        sender_mailbox_id: AgentMailboxId,
        key: &str,
    ) -> StorageResult<Option<AgentMessage>> {
        let row: Option<String> = sqlx::query_scalar(
            "SELECT payload_json
             FROM agent_messages
             WHERE sender_mailbox_id = ?1 AND idempotency_key = ?2",
        )
        .bind(sender_mailbox_id.to_string())
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn get_message(&self, id: AgentMessageId) -> StorageResult<Option<AgentMessage>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM agent_messages WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn list_thread_messages(
        &self,
        thread_id: AgentThreadId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json
             FROM agent_messages
             WHERE thread_id = ?1
             ORDER BY created_at ASC, id ASC
             LIMIT ?2",
        )
        .bind(thread_id.to_string())
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|raw| from_json(raw)).collect()
    }

    async fn list_task_messages(
        &self,
        task_id: AgentTaskId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json
             FROM agent_messages
             WHERE task_id = ?1
             ORDER BY created_at ASC, id ASC
             LIMIT ?2",
        )
        .bind(task_id.to_string())
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|raw| from_json(raw)).collect()
    }

    async fn get_delivery(&self, id: AgentDeliveryId) -> StorageResult<Option<AgentDelivery>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM agent_deliveries WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn list_deliveries_for_message(
        &self,
        message_id: AgentMessageId,
    ) -> StorageResult<Vec<AgentDelivery>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json
             FROM agent_deliveries
             WHERE message_id = ?1
             ORDER BY created_at ASC, id ASC",
        )
        .bind(message_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|raw| from_json(raw)).collect()
    }

    async fn list_inbox(&self, filter: &AgentInboxFilter) -> StorageResult<Vec<AgentInboxItem>> {
        if filter.limit == 0 {
            return Ok(Vec::new());
        }

        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT d.payload_json AS delivery_json, m.payload_json AS message_json
             FROM agent_deliveries d
             INNER JOIN agent_messages m ON m.id = d.message_id
             WHERE d.recipient_mailbox_id = ",
        );
        qb.push_bind(filter.recipient_mailbox_id.to_string());

        if !filter.states.is_empty() {
            qb.push(" AND d.state IN (");
            let mut sep = qb.separated(", ");
            for st in &filter.states {
                sep.push_bind(st.as_str());
            }
            qb.push(")");
        }
        if filter.unread_only {
            qb.push(" AND d.state IN ('queued', 'delivered')");
        }
        if filter.requires_ack_only {
            qb.push(" AND d.requires_ack = 1 AND d.state IN ('queued', 'delivered', 'read')");
        }
        if let Some(channel_id) = filter.channel_id {
            qb.push(" AND m.channel_id = ")
                .push_bind(channel_id.to_string());
        }
        if let Some(thread_id) = filter.thread_id {
            qb.push(" AND d.thread_id = ")
                .push_bind(thread_id.to_string());
        }
        if let Some(task_id) = filter.task_id {
            qb.push(" AND m.task_id = ").push_bind(task_id.to_string());
        }
        if let Some(min_priority) = filter.min_priority {
            push_min_priority_clause(&mut qb, min_priority);
        }
        if let Some(kind) = filter.kind {
            qb.push(" AND json_extract(m.payload_json, '$.kind') = ")
                .push_bind(kind.as_str());
        }
        if !filter.include_expired && !filter.states.contains(&AgentDeliveryState::Expired) {
            qb.push(" AND d.state != 'expired'");
        }

        qb.push(" ORDER BY d.created_at DESC, d.id DESC LIMIT ")
            .push_bind(i64::from(filter.limit));

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        rows.iter().map(decode_inbox_item_row).collect()
    }

    async fn update_delivery_state(&self, delivery: &AgentDelivery) -> StorageResult<()> {
        let res = sqlx::query(
            "UPDATE agent_deliveries
             SET state = ?2,
                 expires_at = CASE
                     WHEN ?3 IS NOT NULL THEN ?3
                     ELSE (SELECT m.expires_at FROM agent_messages m WHERE m.id = agent_deliveries.message_id)
                 END,
                 payload_json = ?4,
                 updated_at = ?5
             WHERE id = ?1",
        )
        .bind(delivery.id.to_string())
        .bind(delivery.state.as_str())
        .bind(fmt_opt_ts(delivery.expires_at))
        .bind(to_json(delivery)?)
        .bind(fmt_ts(delivery.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;

        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound {
                entity: "agent_delivery",
                id: delivery.id.to_string(),
            });
        }
        Ok(())
    }

    async fn expire_stale_deliveries(&self, now: DateTime<Utc>) -> StorageResult<u64> {
        let mut tx = begin_immediate(&self.pool).await?;
        let now_s = fmt_ts(now);

        let rows = sqlx::query(
            "SELECT id, payload_json
             FROM agent_deliveries
             WHERE expires_at IS NOT NULL
               AND expires_at <= ?1
               AND state IN ('queued', 'delivered', 'read')",
        )
        .bind(&now_s)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        let mut expired = 0u64;
        for row in rows {
            let id_str: String = row_get(&row, "id")?;
            let raw: String = row_get(&row, "payload_json")?;
            let mut delivery: AgentDelivery = from_json(&raw)?;
            delivery.state = AgentDeliveryState::Expired;
            delivery.updated_at = now;

            sqlx::query(
                "UPDATE agent_deliveries
                 SET state = 'expired', payload_json = ?2, updated_at = ?3
                 WHERE id = ?1",
            )
            .bind(&id_str)
            .bind(to_json(&delivery)?)
            .bind(&now_s)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            expired = expired.saturating_add(1);
        }

        tx.commit().await.map_err(map_sqlx)?;
        Ok(expired)
    }

    async fn summarize_inbox(
        &self,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
        recent_limit: u32,
    ) -> StorageResult<(u64, u64, u64, u64, Vec<AgentInboxItem>)> {
        let mailbox_id_str = mailbox_id.to_string();
        let now_s = fmt_ts(now);

        let counts = sqlx::query(
            "SELECT
                COALESCE(SUM(CASE WHEN state IN ('queued', 'delivered') THEN 1 ELSE 0 END), 0) AS unread_count,
                COALESCE(SUM(CASE WHEN requires_ack = 1 AND state IN ('queued', 'delivered', 'read') THEN 1 ELSE 0 END), 0) AS pending_ack_count,
                COALESCE(SUM(CASE WHEN requires_ack = 1 AND state IN ('queued', 'delivered', 'read') AND ack_deadline_at IS NOT NULL AND ack_deadline_at <= ?2 THEN 1 ELSE 0 END), 0) AS overdue_ack_count,
                COALESCE(SUM(CASE WHEN priority = 'interrupt' AND state IN ('queued', 'delivered') THEN 1 ELSE 0 END), 0) AS interrupt_count
             FROM agent_deliveries
             WHERE recipient_mailbox_id = ?1",
        )
        .bind(&mailbox_id_str)
        .bind(&now_s)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx)?;

        let unread_count = i64_to_u64(row_get::<i64>(&counts, "unread_count")?);
        let pending_ack_count = i64_to_u64(row_get::<i64>(&counts, "pending_ack_count")?);
        let overdue_ack_count = i64_to_u64(row_get::<i64>(&counts, "overdue_ack_count")?);
        let interrupt_count = i64_to_u64(row_get::<i64>(&counts, "interrupt_count")?);

        let recent_unread = if recent_limit == 0 {
            Vec::new()
        } else {
            let rows = sqlx::query(
                "SELECT d.payload_json AS delivery_json, m.payload_json AS message_json
                 FROM agent_deliveries d
                 INNER JOIN agent_messages m ON m.id = d.message_id
                 WHERE d.recipient_mailbox_id = ?1
                   AND d.state IN ('queued', 'delivered')
                 ORDER BY d.created_at DESC, d.id DESC
                 LIMIT ?2",
            )
            .bind(&mailbox_id_str)
            .bind(i64::from(recent_limit))
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx)?;
            rows.iter()
                .map(decode_inbox_item_row)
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

impl SqliteStorage {
    async fn fetch_channel_members(&self, channel_id: &str) -> StorageResult<Vec<AgentMailboxId>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT mailbox_id
             FROM agent_channel_members
             WHERE channel_id = ?1
             ORDER BY joined_at ASC, mailbox_id ASC",
        )
        .bind(channel_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|raw| parse_id(raw)).collect()
    }
}

async fn fetch_channel_members_tx(
    tx: &mut Transaction<'_, Sqlite>,
    channel_id: &str,
) -> StorageResult<Vec<AgentMailboxId>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT mailbox_id
         FROM agent_channel_members
         WHERE channel_id = ?1
         ORDER BY joined_at ASC, mailbox_id ASC",
    )
    .bind(channel_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|raw| parse_id(raw)).collect()
}

fn deduplicate_mailbox_ids(ids: &[AgentMailboxId]) -> Vec<AgentMailboxId> {
    let mut seen = HashSet::with_capacity(ids.len());
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if seen.insert(*id) {
            out.push(*id);
        }
    }
    out
}

fn push_min_priority_clause(qb: &mut QueryBuilder<Sqlite>, min_priority: AgentMessagePriority) {
    match min_priority {
        AgentMessagePriority::Low => {}
        AgentMessagePriority::Normal => {
            qb.push(" AND d.priority IN ('normal', 'high', 'interrupt')");
        }
        AgentMessagePriority::High => {
            qb.push(" AND d.priority IN ('high', 'interrupt')");
        }
        AgentMessagePriority::Interrupt => {
            qb.push(" AND d.priority = 'interrupt'");
        }
    }
}

fn decode_inbox_item_row(row: &SqliteRow) -> StorageResult<AgentInboxItem> {
    let delivery_json: String = row_get(row, "delivery_json")?;
    let message_json: String = row_get(row, "message_json")?;
    Ok(AgentInboxItem {
        delivery: from_json(&delivery_json)?,
        message: from_json(&message_json)?,
    })
}
