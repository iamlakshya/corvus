//! SQLite Agent Mail message, delivery, inbox summary, and agent-plane blob persistence helpers.

use chrono::{DateTime, Utc};
use core_model::{
    AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentInboxItem, AgentMailboxId,
    AgentMessage, AgentMessageId, AgentMessagePriority, AgentTaskId, AgentThreadId, PrincipalId,
};
use sqlx::sqlite::SqliteRow;
use sqlx::{QueryBuilder, Sqlite, SqlitePool};
use storage_core::{AgentBlobRecord, AgentInboxFilter, StorageError, StorageResult};

use crate::codec::{
    fmt_opt_ts, fmt_ts, from_json, i64_to_u64, map_sqlx, parse_id, parse_ts, to_json, u64_to_i64,
};
use crate::db::{begin_immediate, fetch_json_opt, row_get};

pub(super) async fn insert_message_with_deliveries(
    pool: &SqlitePool,
    message: &AgentMessage,
    deliveries: &[AgentDelivery],
) -> StorageResult<()> {
    let mut tx = begin_immediate(pool).await?;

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

pub(super) async fn find_message_by_idempotency(
    pool: &SqlitePool,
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
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;
    row.as_deref().map(from_json).transpose()
}

pub(super) async fn get_message(
    pool: &SqlitePool,
    id: AgentMessageId,
) -> StorageResult<Option<AgentMessage>> {
    fetch_json_opt(
        pool,
        "SELECT payload_json FROM agent_messages WHERE id = ?1",
        &id.to_string(),
    )
    .await
}

pub(super) async fn list_thread_messages(
    pool: &SqlitePool,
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
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|raw| from_json(raw)).collect()
}

pub(super) async fn list_task_messages(
    pool: &SqlitePool,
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
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|raw| from_json(raw)).collect()
}

pub(super) async fn list_latest_task_messages(
    pool: &SqlitePool,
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
         ORDER BY created_at DESC, id DESC
         LIMIT ?2",
    )
    .bind(task_id.to_string())
    .bind(i64::from(limit))
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    let mut messages: Vec<AgentMessage> = rows
        .iter()
        .map(|raw| from_json(raw))
        .collect::<StorageResult<_>>()?;
    messages.reverse();
    Ok(messages)
}

pub(super) async fn get_delivery(
    pool: &SqlitePool,
    id: AgentDeliveryId,
) -> StorageResult<Option<AgentDelivery>> {
    fetch_json_opt(
        pool,
        "SELECT payload_json FROM agent_deliveries WHERE id = ?1",
        &id.to_string(),
    )
    .await
}

pub(super) async fn list_deliveries_for_message(
    pool: &SqlitePool,
    message_id: AgentMessageId,
) -> StorageResult<Vec<AgentDelivery>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json
         FROM agent_deliveries
         WHERE message_id = ?1
         ORDER BY created_at ASC, id ASC",
    )
    .bind(message_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|raw| from_json(raw)).collect()
}

pub(super) async fn list_inbox(
    pool: &SqlitePool,
    filter: &AgentInboxFilter,
) -> StorageResult<Vec<AgentInboxItem>> {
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
        let eval_now = fmt_ts(filter.now.unwrap_or_else(Utc::now));
        qb.push(
            " AND d.state != 'expired' \
              AND (d.state IN ('acked', 'nacked') OR d.expires_at IS NULL OR d.expires_at > ",
        )
        .push_bind(eval_now)
        .push(")");
    }

    qb.push(" ORDER BY d.created_at DESC, d.id DESC LIMIT ")
        .push_bind(i64::from(filter.limit));

    let rows = qb.build().fetch_all(pool).await.map_err(map_sqlx)?;
    rows.iter().map(decode_inbox_item_row).collect()
}

pub(super) async fn update_delivery_state(
    pool: &SqlitePool,
    delivery: &AgentDelivery,
) -> StorageResult<()> {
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
    .execute(pool)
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

pub(super) async fn transition_delivery_state(
    pool: &SqlitePool,
    delivery: &AgentDelivery,
    expected_states: &[AgentDeliveryState],
) -> StorageResult<bool> {
    if expected_states.is_empty() {
        return Ok(false);
    }
    let exp_opt = fmt_opt_ts(delivery.expires_at);
    let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new("UPDATE agent_deliveries SET state = ");
    qb.push_bind(delivery.state.as_str())
        .push(", expires_at = CASE WHEN ")
        .push_bind(exp_opt.clone())
        .push(" IS NOT NULL THEN ")
        .push_bind(exp_opt)
        .push(
            " ELSE (SELECT m.expires_at FROM agent_messages m WHERE m.id = agent_deliveries.message_id) END",
        )
        .push(", payload_json = ")
        .push_bind(to_json(delivery)?)
        .push(", updated_at = ")
        .push_bind(fmt_ts(delivery.updated_at))
        .push(" WHERE id = ")
        .push_bind(delivery.id.to_string())
        .push(" AND state IN (");
    let mut sep = qb.separated(", ");
    for st in expected_states {
        sep.push_bind(st.as_str());
    }
    qb.push(")");

    let res = qb.build().execute(pool).await.map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(super) async fn expire_stale_deliveries(
    pool: &SqlitePool,
    now: DateTime<Utc>,
) -> StorageResult<u64> {
    let mut tx = begin_immediate(pool).await?;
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

        let res = sqlx::query(
            "UPDATE agent_deliveries
             SET state = 'expired', payload_json = ?2, updated_at = ?3
             WHERE id = ?1 AND state IN ('queued', 'delivered', 'read')",
        )
        .bind(&id_str)
        .bind(to_json(&delivery)?)
        .bind(&now_s)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if res.rows_affected() > 0 {
            expired = expired.saturating_add(1);
        }
    }

    tx.commit().await.map_err(map_sqlx)?;
    Ok(expired)
}

pub(super) async fn summarize_inbox(
    pool: &SqlitePool,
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
         WHERE recipient_mailbox_id = ?1
           AND (expires_at IS NULL OR expires_at > ?2)",
    )
    .bind(&mailbox_id_str)
    .bind(&now_s)
    .fetch_one(pool)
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
               AND (d.expires_at IS NULL OR d.expires_at > ?2)
             ORDER BY d.created_at DESC, d.id DESC
             LIMIT ?3",
        )
        .bind(&mailbox_id_str)
        .bind(&now_s)
        .bind(i64::from(recent_limit))
        .fetch_all(pool)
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

pub(super) async fn register_agent_blob(
    pool: &SqlitePool,
    record: &AgentBlobRecord,
) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO agent_blobs (blob_sha256, owner_principal_id, size_bytes, media_type, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (blob_sha256, owner_principal_id) DO NOTHING",
    )
    .bind(&record.blob_sha256)
    .bind(record.owner_principal_id.to_string())
    .bind(u64_to_i64(record.size_bytes))
    .bind(&record.media_type)
    .bind(fmt_ts(record.created_at))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(super) async fn get_agent_blob(
    pool: &SqlitePool,
    blob_sha256: &str,
    owner_principal_id: Option<PrincipalId>,
) -> StorageResult<Option<AgentBlobRecord>> {
    let row = if let Some(owner) = owner_principal_id {
        sqlx::query(
            "SELECT blob_sha256, owner_principal_id, size_bytes, media_type, created_at
             FROM agent_blobs
             WHERE blob_sha256 = ?1 AND owner_principal_id = ?2",
        )
        .bind(blob_sha256)
        .bind(owner.to_string())
        .fetch_optional(pool)
        .await
        .map_err(map_sqlx)?
    } else {
        sqlx::query(
            "SELECT blob_sha256, owner_principal_id, size_bytes, media_type, created_at
             FROM agent_blobs
             WHERE blob_sha256 = ?1
             ORDER BY created_at ASC, owner_principal_id ASC
             LIMIT 1",
        )
        .bind(blob_sha256)
        .fetch_optional(pool)
        .await
        .map_err(map_sqlx)?
    };
    row.as_ref().map(decode_agent_blob_row).transpose()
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

fn decode_agent_blob_row(row: &SqliteRow) -> StorageResult<AgentBlobRecord> {
    let owner_raw: String = row_get(row, "owner_principal_id")?;
    let created_raw: String = row_get(row, "created_at")?;
    Ok(AgentBlobRecord {
        blob_sha256: row_get(row, "blob_sha256")?,
        owner_principal_id: parse_id(&owner_raw)?,
        size_bytes: i64_to_u64(row_get::<i64>(row, "size_bytes")?),
        media_type: row_get(row, "media_type")?,
        created_at: parse_ts(&created_raw)?,
    })
}
