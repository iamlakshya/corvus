use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use core_model::WebhookId;
use sqlx::Row;
use storage_core::{
    EventOutboxStore, NewOutboxEvent, OutboxEvent, StorageResult, WebhookDelivery,
    WebhookDeliveryOutcome, WebhookSubscription,
};
use uuid::Uuid;

use crate::SqliteStorage;
use crate::codec::{
    enum_tag, fmt_opt_ts, fmt_ts, from_json, i64_to_u32, i64_to_u64, map_sqlx, parse_enum_tag,
    parse_id, parse_opt_ts, parse_ts, to_json, u64_to_i64,
};

#[async_trait]
impl EventOutboxStore for SqliteStorage {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent> {
        let payload_json = to_json(&event.payload_json)?;
        let seq: i64 = sqlx::query_scalar(
            "INSERT INTO outbox_events
             (id, event_type, schema_version, account_id, resource_kind, resource_id, payload_json, occurred_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             RETURNING seq",
        )
        .bind(event.id.to_string())
        .bind(&event.event_type)
        .bind(&event.schema_version)
        .bind(event.account_id.map(|a| a.to_string()))
        .bind(&event.resource_kind)
        .bind(&event.resource_id)
        .bind(payload_json)
        .bind(fmt_ts(event.occurred_at))
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx)?;

        let seq_u64 = i64_to_u64(seq);
        let _ = self.outbox_seq_tx.send(seq_u64);
        Ok(event.clone().into_event(seq_u64))
    }

    async fn list_events_after(
        &self,
        after_seq: u64,
        limit: u32,
    ) -> StorageResult<Vec<OutboxEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT seq, id, event_type, schema_version, account_id, resource_kind, resource_id, payload_json, occurred_at
             FROM outbox_events
             WHERE seq > ?1
             ORDER BY seq ASC
             LIMIT ?2",
        )
        .bind(u64_to_i64(after_seq))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(decode_outbox_row).collect()
    }

    async fn min_retained_seq(&self) -> StorageResult<Option<u64>> {
        let min_seq: Option<i64> = sqlx::query_scalar("SELECT MIN(seq) FROM outbox_events")
            .fetch_one(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(min_seq.map(i64_to_u64))
    }

    async fn upsert_webhook(&self, webhook: &WebhookSubscription) -> StorageResult<()> {
        let payload_json = to_json(webhook)?;
        sqlx::query(
            "INSERT INTO webhook_subscriptions (id, enabled, payload_json, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                enabled = excluded.enabled,
                payload_json = excluded.payload_json",
        )
        .bind(webhook.id.to_string())
        .bind(i32::from(webhook.enabled))
        .bind(payload_json)
        .bind(fmt_ts(webhook.created_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_webhook(&self, id: WebhookId) -> StorageResult<Option<WebhookSubscription>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM webhook_subscriptions WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_webhooks(&self) -> StorageResult<Vec<WebhookSubscription>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json FROM webhook_subscriptions ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn delete_webhook(&self, id: WebhookId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM webhook_subscriptions WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn enqueue_webhook_delivery(&self, delivery: &WebhookDelivery) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO webhook_deliveries
             (id, webhook_id, event_seq, attempt, state, claim_token, claim_expires_at, http_status, error_message, next_attempt_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO UPDATE SET
                attempt = excluded.attempt,
                state = excluded.state,
                claim_token = excluded.claim_token,
                claim_expires_at = excluded.claim_expires_at,
                http_status = excluded.http_status,
                error_message = excluded.error_message,
                next_attempt_at = excluded.next_attempt_at,
                updated_at = excluded.updated_at",
        )
        .bind(&delivery.id)
        .bind(delivery.webhook_id.to_string())
        .bind(u64_to_i64(delivery.event_seq))
        .bind(i64::from(delivery.attempt))
        .bind(enum_tag(&delivery.state)?)
        .bind(&delivery.claim_token)
        .bind(fmt_opt_ts(delivery.claim_expires_at))
        .bind(delivery.http_status.map(i32::from))
        .bind(&delivery.error_message)
        .bind(fmt_opt_ts(delivery.next_attempt_at))
        .bind(fmt_ts(delivery.created_at))
        .bind(fmt_ts(delivery.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn claim_due_webhook_deliveries(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_ttl_secs: u64,
        limit: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let now_s = fmt_ts(now);
        let exp_s = fmt_ts(now + Duration::seconds(u64_to_i64(lease_ttl_secs)));

        let due_ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM webhook_deliveries
             WHERE (state = 'pending' AND (next_attempt_at IS NULL OR next_attempt_at <= ?1))
                OR (state = 'in_flight' AND claim_expires_at IS NOT NULL AND claim_expires_at <= ?1)
             ORDER BY COALESCE(next_attempt_at, created_at) ASC, id ASC
             LIMIT ?2",
        )
        .bind(&now_s)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        let mut claimed = Vec::with_capacity(due_ids.len());
        for deliv_id in due_ids {
            let token = format!("{worker_id}:{}", Uuid::now_v7());
            let row = sqlx::query(
                "UPDATE webhook_deliveries
                 SET state = 'in_flight',
                     attempt = attempt + 1,
                     claim_token = ?2,
                     claim_expires_at = ?3,
                     updated_at = ?4
                 WHERE id = ?1
                   AND ((state = 'pending' AND (next_attempt_at IS NULL OR next_attempt_at <= ?4))
                        OR (state = 'in_flight' AND claim_expires_at IS NOT NULL AND claim_expires_at <= ?4))
                 RETURNING id, webhook_id, event_seq, attempt, state, claim_token, claim_expires_at,
                           http_status, error_message, next_attempt_at, created_at, updated_at",
            )
            .bind(&deliv_id)
            .bind(&token)
            .bind(&exp_s)
            .bind(&now_s)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if let Some(r) = row {
                claimed.push(decode_delivery_row(&r)?);
            }
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(claimed)
    }

    async fn record_webhook_delivery_result(
        &self,
        delivery_id: &str,
        claim_token: &str,
        outcome: &WebhookDeliveryOutcome<'_>,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE webhook_deliveries
             SET state = ?3,
                 http_status = ?4,
                 error_message = ?5,
                 next_attempt_at = ?6,
                 updated_at = ?7,
                 claim_token = NULL,
                 claim_expires_at = NULL
             WHERE id = ?1 AND state = 'in_flight' AND claim_token = ?2",
        )
        .bind(delivery_id)
        .bind(claim_token)
        .bind(enum_tag(&outcome.state)?)
        .bind(outcome.http_status.map(i32::from))
        .bind(outcome.error_message)
        .bind(fmt_opt_ts(outcome.next_attempt_at))
        .bind(fmt_ts(outcome.updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_webhook_deliveries(
        &self,
        webhook_id: WebhookId,
        limit: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id, webhook_id, event_seq, attempt, state, claim_token, claim_expires_at,
                    http_status, error_message, next_attempt_at, created_at, updated_at
             FROM webhook_deliveries
             WHERE webhook_id = ?1
             ORDER BY created_at DESC, id DESC
             LIMIT ?2",
        )
        .bind(webhook_id.to_string())
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(decode_delivery_row).collect()
    }
}

fn decode_outbox_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<OutboxEvent> {
    let seq: i64 = row.try_get("seq").map_err(map_sqlx)?;
    let id_str: String = row.try_get("id").map_err(map_sqlx)?;
    let aid_str: Option<String> = row.try_get("account_id").map_err(map_sqlx)?;
    let payload_s: String = row.try_get("payload_json").map_err(map_sqlx)?;
    let occurred_s: String = row.try_get("occurred_at").map_err(map_sqlx)?;
    Ok(OutboxEvent {
        seq: i64_to_u64(seq),
        id: parse_id(&id_str)?,
        event_type: row.try_get("event_type").map_err(map_sqlx)?,
        schema_version: row.try_get("schema_version").map_err(map_sqlx)?,
        account_id: aid_str.as_deref().map(parse_id).transpose()?,
        resource_kind: row.try_get("resource_kind").map_err(map_sqlx)?,
        resource_id: row.try_get("resource_id").map_err(map_sqlx)?,
        payload_json: from_json(&payload_s)?,
        occurred_at: parse_ts(&occurred_s)?,
    })
}

fn decode_delivery_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<WebhookDelivery> {
    let wh_id: String = row.try_get("webhook_id").map_err(map_sqlx)?;
    let seq: i64 = row.try_get("event_seq").map_err(map_sqlx)?;
    let attempt: i64 = row.try_get("attempt").map_err(map_sqlx)?;
    let state_s: String = row.try_get("state").map_err(map_sqlx)?;
    let claim_exp: Option<String> = row.try_get("claim_expires_at").map_err(map_sqlx)?;
    let http_status: Option<i32> = row.try_get("http_status").map_err(map_sqlx)?;
    let next_att: Option<String> = row.try_get("next_attempt_at").map_err(map_sqlx)?;
    let created: String = row.try_get("created_at").map_err(map_sqlx)?;
    let updated: String = row.try_get("updated_at").map_err(map_sqlx)?;
    Ok(WebhookDelivery {
        id: row.try_get("id").map_err(map_sqlx)?,
        webhook_id: parse_id(&wh_id)?,
        event_seq: i64_to_u64(seq),
        attempt: i64_to_u32(attempt),
        state: parse_enum_tag(&state_s)?,
        claim_token: row.try_get("claim_token").map_err(map_sqlx)?,
        claim_expires_at: parse_opt_ts(claim_exp)?,
        http_status: http_status.and_then(|s| u16::try_from(s).ok()),
        error_message: row.try_get("error_message").map_err(map_sqlx)?,
        next_attempt_at: parse_opt_ts(next_att)?,
        created_at: parse_ts(&created)?,
        updated_at: parse_ts(&updated)?,
    })
}
