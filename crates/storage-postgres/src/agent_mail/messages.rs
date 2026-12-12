//! PostgreSQL Agent Mail message, delivery, inbox summary, and agent-plane blob persistence helpers.

use chrono::{DateTime, Utc};
use core_model::{
    AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentInboxItem, AgentMailboxId,
    AgentMessage, AgentMessageId, AgentMessagePriority, AgentTaskId, AgentThreadId, PrincipalId,
};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder};
use storage_core::{AgentBlobRecord, AgentInboxFilter, StorageError, StorageResult};
use uuid::Uuid;

use crate::{RowReader, i64_to_u64, map_sqlx_error, to_json_value, u64_to_i64};

use super::{fetch_payload_by_uuid, row_to_payload};

pub(super) async fn insert_message_with_deliveries(
    pool: &PgPool,
    message: &AgentMessage,
    deliveries: &[AgentDelivery],
) -> StorageResult<()> {
    let message_payload = to_json_value(message, "agent_message.payload")?;
    let mut tx = pool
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

pub(super) async fn find_message_by_idempotency(
    pool: &PgPool,
    sender_mailbox_id: AgentMailboxId,
    key: &str,
) -> StorageResult<Option<AgentMessage>> {
    let row = sqlx::query(
        "SELECT payload_json FROM agent_messages WHERE sender_mailbox_id = $1 AND idempotency_key = $2",
    )
    .bind(sender_mailbox_id.as_uuid())
    .bind(key)
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_message", key))?;
    row.as_ref()
        .map(|r| row_to_payload(r, "agent_message"))
        .transpose()
}

pub(super) async fn get_message(
    pool: &PgPool,
    id: AgentMessageId,
) -> StorageResult<Option<AgentMessage>> {
    let sql = "SELECT payload_json FROM agent_messages WHERE id = $1";
    fetch_payload_by_uuid(pool, sql, id.as_uuid(), "agent_message").await
}

pub(super) async fn list_thread_messages(
    pool: &PgPool,
    thread_id: AgentThreadId,
    limit: u32,
) -> StorageResult<Vec<AgentMessage>> {
    let sql = "SELECT payload_json FROM agent_messages WHERE thread_id = $1 ORDER BY created_at ASC, id ASC LIMIT $2";
    list_messages_by_uuid(pool, sql, thread_id.as_uuid(), limit).await
}

pub(super) async fn list_task_messages(
    pool: &PgPool,
    task_id: AgentTaskId,
    limit: u32,
) -> StorageResult<Vec<AgentMessage>> {
    let sql = "SELECT payload_json FROM agent_messages WHERE task_id = $1 ORDER BY created_at ASC, id ASC LIMIT $2";
    list_messages_by_uuid(pool, sql, task_id.as_uuid(), limit).await
}

pub(super) async fn list_latest_task_messages(
    pool: &PgPool,
    task_id: AgentTaskId,
    limit: u32,
) -> StorageResult<Vec<AgentMessage>> {
    let sql = "SELECT payload_json FROM agent_messages WHERE task_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2";
    let mut messages = list_messages_by_uuid(pool, sql, task_id.as_uuid(), limit).await?;
    messages.reverse();
    Ok(messages)
}

pub(super) async fn get_delivery(
    pool: &PgPool,
    id: AgentDeliveryId,
) -> StorageResult<Option<AgentDelivery>> {
    let sql = "SELECT payload_json FROM agent_deliveries WHERE id = $1";
    fetch_payload_by_uuid(pool, sql, id.as_uuid(), "agent_delivery").await
}

pub(super) async fn list_deliveries_for_message(
    pool: &PgPool,
    message_id: AgentMessageId,
) -> StorageResult<Vec<AgentDelivery>> {
    let rows = sqlx::query(
        "SELECT payload_json FROM agent_deliveries WHERE message_id = $1 ORDER BY created_at ASC, id ASC",
    )
    .bind(message_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_delivery", message_id.to_string()))?;
    rows.iter()
        .map(|r| row_to_payload(r, "agent_delivery"))
        .collect()
}

pub(super) async fn list_inbox(
    pool: &PgPool,
    filter: &AgentInboxFilter,
) -> StorageResult<Vec<AgentInboxItem>> {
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
        let eval_now = filter.now.unwrap_or_else(Utc::now);
        qb.push(" AND d.state != ")
            .push_bind(AgentDeliveryState::Expired.as_str())
            .push(" AND (d.state IN ('acked', 'nacked') OR d.expires_at IS NULL OR d.expires_at > ")
            .push_bind(eval_now)
            .push(")");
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
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_delivery", "list_inbox"))?;
    rows.iter().map(row_to_inbox_item).collect()
}

pub(super) async fn update_delivery_state(
    pool: &PgPool,
    delivery: &AgentDelivery,
) -> StorageResult<()> {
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
    .execute(pool)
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

pub(super) async fn transition_delivery_state(
    pool: &PgPool,
    delivery: &AgentDelivery,
    expected_states: &[AgentDeliveryState],
) -> StorageResult<bool> {
    if expected_states.is_empty() {
        return Ok(false);
    }
    let payload_json = to_json_value(delivery, "agent_delivery.payload")?;
    let expected: Vec<String> = expected_states
        .iter()
        .map(|s| s.as_str().to_owned())
        .collect();

    let res = sqlx::query(
        "UPDATE agent_deliveries \
         SET state = $2, \
             expires_at = COALESCE( \
                 $3, \
                 (SELECT m.expires_at FROM agent_messages m WHERE m.id = agent_deliveries.message_id) \
             ), \
             payload_json = $4, \
             updated_at = $5 \
         WHERE id = $1 AND state = ANY($6)",
    )
    .bind(delivery.id.as_uuid())
    .bind(delivery.state.as_str())
    .bind(delivery.expires_at)
    .bind(&payload_json)
    .bind(delivery.updated_at)
    .bind(&expected)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_delivery", delivery.id.to_string()))?;

    Ok(res.rows_affected() > 0)
}

pub(super) async fn expire_stale_deliveries(
    pool: &PgPool,
    now: DateTime<Utc>,
) -> StorageResult<u64> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_delivery", "expire_stale_deliveries"))?;

    let rows = sqlx::query(
        "SELECT id, payload_json FROM agent_deliveries \
         WHERE expires_at IS NOT NULL AND expires_at <= $1 \
           AND state IN ('queued', 'delivered', 'read') \
         FOR UPDATE SKIP LOCKED",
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

        let res = sqlx::query(
            "UPDATE agent_deliveries \
             SET state = $2, payload_json = $3, updated_at = $4 \
             WHERE id = $1 AND state IN ('queued', 'delivered', 'read')",
        )
        .bind(delivery.id.as_uuid())
        .bind(AgentDeliveryState::Expired.as_str())
        .bind(&payload_json)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_delivery", delivery.id.to_string()))?;

        if res.rows_affected() > 0 {
            expired_count = expired_count.saturating_add(1);
        }
    }

    tx.commit()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_delivery", "expire_stale_deliveries"))?;
    Ok(expired_count)
}

pub(super) async fn summarize_inbox(
    pool: &PgPool,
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
         FROM agent_deliveries \
         WHERE recipient_mailbox_id = $1 \
           AND (expires_at IS NULL OR expires_at > $2)",
    )
    .bind(mailbox_id.as_uuid())
    .bind(now)
    .fetch_one(pool)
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
    let interrupt_count = i64_to_u64(r.get("interrupt_count")?, "agent_delivery.interrupt_count")?;

    let recent_unread = if recent_limit == 0 {
        Vec::new()
    } else {
        let rows = sqlx::query(
            "SELECT d.payload_json AS delivery_json, m.payload_json AS message_json \
             FROM agent_deliveries d \
             INNER JOIN agent_messages m ON m.id = d.message_id \
             WHERE d.recipient_mailbox_id = $1 \
               AND d.state IN ('queued', 'delivered') \
               AND (d.expires_at IS NULL OR d.expires_at > $2) \
             ORDER BY d.created_at DESC, d.id DESC LIMIT $3",
        )
        .bind(mailbox_id.as_uuid())
        .bind(now)
        .bind(i64::from(recent_limit))
        .fetch_all(pool)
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

pub(super) async fn register_agent_blob(
    pool: &PgPool,
    record: &AgentBlobRecord,
) -> StorageResult<()> {
    let size_bytes = u64_to_i64(record.size_bytes, "agent_blob.size_bytes")?;
    sqlx::query(
        "INSERT INTO agent_blobs (blob_sha256, owner_principal_id, size_bytes, media_type, created_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (blob_sha256, owner_principal_id) DO NOTHING",
    )
    .bind(&record.blob_sha256)
    .bind(record.owner_principal_id.to_string())
    .bind(size_bytes)
    .bind(&record.media_type)
    .bind(record.created_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_blob", &record.blob_sha256))?;
    Ok(())
}

pub(super) async fn get_agent_blob(
    pool: &PgPool,
    blob_sha256: &str,
    owner_principal_id: Option<PrincipalId>,
) -> StorageResult<Option<AgentBlobRecord>> {
    let row = if let Some(owner) = owner_principal_id {
        sqlx::query(
            "SELECT blob_sha256, owner_principal_id, size_bytes, media_type, created_at \
             FROM agent_blobs \
             WHERE blob_sha256 = $1 AND owner_principal_id = $2",
        )
        .bind(blob_sha256)
        .bind(owner.to_string())
        .fetch_optional(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_blob", blob_sha256))?
    } else {
        sqlx::query(
            "SELECT blob_sha256, owner_principal_id, size_bytes, media_type, created_at \
             FROM agent_blobs \
             WHERE blob_sha256 = $1 \
             ORDER BY created_at ASC, owner_principal_id ASC \
             LIMIT 1",
        )
        .bind(blob_sha256)
        .fetch_optional(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_blob", blob_sha256))?
    };
    row.as_ref().map(row_to_agent_blob).transpose()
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

fn row_to_inbox_item(row: &PgRow) -> StorageResult<AgentInboxItem> {
    let r = RowReader::new(row, "agent_inbox_item");
    Ok(AgentInboxItem {
        delivery: r.json("delivery_json")?,
        message: r.json("message_json")?,
    })
}

fn row_to_agent_blob(row: &PgRow) -> StorageResult<AgentBlobRecord> {
    let r = RowReader::new(row, "agent_blob");
    let owner_raw: String = r.get("owner_principal_id")?;
    let owner_principal_id =
        owner_raw
            .parse::<PrincipalId>()
            .map_err(|err| StorageError::Serialization {
                detail: format!("invalid agent_blob.owner_principal_id '{owner_raw}': {err}"),
            })?;
    Ok(AgentBlobRecord {
        blob_sha256: r.get("blob_sha256")?,
        owner_principal_id,
        size_bytes: r.u64_col("size_bytes")?,
        media_type: r.get("media_type")?,
        created_at: r.get("created_at")?,
    })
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
}
