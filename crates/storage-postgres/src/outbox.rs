#![forbid(unsafe_code)]

//! PostgreSQL implementation of [`storage_core::EventOutboxStore`] with `BIGSERIAL`
//! monotonic sequence allocation, `FOR UPDATE SKIP LOCKED` webhook delivery claiming,
//! and a [`PgListener`] helper (`corvus_events`) for sub-2 ms SSE/WebSocket wakeup.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use core_model::{AccountId, EventSeqId, WebhookId};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::{PgListener, PgRow};
use storage_core::{
    EventOutboxStore, NewOutboxEvent, OutboxEvent, StorageError, StorageResult, WebhookDelivery,
    WebhookDeliveryOutcome, WebhookSubscription,
};
use uuid::Uuid;

use crate::{
    PostgresStorage, enum_from_str, enum_to_str, i32_to_u16, i32_to_u32, i64_to_u64,
    map_sqlx_error, u32_to_i32, u64_to_i64,
};

/// PostgreSQL `LISTEN / NOTIFY` channel emitted by `trg_events_notify` on every outbox insert.
pub const OUTBOX_NOTIFY_CHANNEL: &str = "corvus_events";

/// SQL CTE used by [`PostgresStorage::claim_due_webhook_deliveries`] for lock-free multi-worker claiming.
pub const CLAIM_DUE_WEBHOOK_DELIVERIES_SQL: &str = r"
WITH due AS (
    SELECT id
    FROM webhook_deliveries
    WHERE (
        (state = 'pending' AND COALESCE(next_attempt_at, created_at) <= $1)
        OR (state = 'in_flight' AND claim_expires_at IS NOT NULL AND claim_expires_at <= $1)
    )
    ORDER BY COALESCE(next_attempt_at, created_at) ASC, id ASC
    FOR UPDATE SKIP LOCKED
    LIMIT $2
)
UPDATE webhook_deliveries wd
SET state = 'in_flight',
    attempt = wd.attempt + 1,
    claim_token = $3 || ':' || wd.id,
    claim_expires_at = $4,
    updated_at = $1
FROM due
WHERE wd.id = due.id
RETURNING wd.id, wd.webhook_id, wd.event_seq, wd.attempt, wd.state,
          wd.claim_token, wd.claim_expires_at, wd.http_status,
          wd.error_message, wd.next_attempt_at, wd.created_at, wd.updated_at
";

/// Wakeup payload delivered over PostgreSQL `NOTIFY corvus_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxNotification {
    pub seq: u64,
    pub id: String,
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
}

/// Parses a raw JSON payload emitted by `corvus_notify_outbox_event()`.
pub fn parse_notification_payload(payload: &str) -> StorageResult<OutboxNotification> {
    serde_json::from_str(payload).map_err(|err| StorageError::Serialization {
        detail: format!("invalid corvus_events notification payload: {err}"),
    })
}

/// Live PostgreSQL `LISTEN corvus_events` subscription for low-latency SSE/WS fan-out.
pub struct OutboxNotificationStream {
    listener: PgListener,
}

impl OutboxNotificationStream {
    /// Awaits the next committed outbox event notification from PostgreSQL.
    pub async fn next_notification(&mut self) -> StorageResult<OutboxNotification> {
        let raw = self
            .listener
            .recv()
            .await
            .map_err(|e| map_sqlx_error(e, "outbox_listener", OUTBOX_NOTIFY_CHANNEL))?;
        parse_notification_payload(raw.payload())
    }

    /// Consumes the wrapper and returns the underlying [`PgListener`].
    #[must_use]
    pub fn into_inner(self) -> PgListener {
        self.listener
    }
}

impl PostgresStorage {
    /// Opens a dedicated PostgreSQL `LISTEN corvus_events` connection for sub-2 ms
    /// cross-process SSE/WebSocket wakeup whenever any worker appends an outbox event.
    pub async fn subscribe_outbox_notifications(&self) -> StorageResult<OutboxNotificationStream> {
        let mut listener = PgListener::connect_with(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "outbox_listener", OUTBOX_NOTIFY_CHANNEL))?;
        listener
            .listen(OUTBOX_NOTIFY_CHANNEL)
            .await
            .map_err(|e| map_sqlx_error(e, "outbox_listener", OUTBOX_NOTIFY_CHANNEL))?;
        Ok(OutboxNotificationStream { listener })
    }
}

fn row_to_outbox_event(row: &PgRow) -> StorageResult<OutboxEvent> {
    let seq_i64: i64 = row
        .try_get("seq")
        .map_err(|e| map_sqlx_error(e, "outbox_event", "seq"))?;
    let id: Uuid = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "outbox_event", seq_i64.to_string()))?;
    let account_id: Option<Uuid> = row
        .try_get("account_id")
        .map_err(|e| map_sqlx_error(e, "outbox_event", id.to_string()))?;

    Ok(OutboxEvent {
        seq: i64_to_u64(seq_i64, "events.seq")?,
        id: EventSeqId::from_uuid(id),
        event_type: row
            .try_get("event_type")
            .map_err(|e| map_sqlx_error(e, "outbox_event", id.to_string()))?,
        schema_version: row
            .try_get("schema_version")
            .map_err(|e| map_sqlx_error(e, "outbox_event", id.to_string()))?,
        account_id: account_id.map(AccountId::from_uuid),
        resource_kind: row
            .try_get("resource_kind")
            .map_err(|e| map_sqlx_error(e, "outbox_event", id.to_string()))?,
        resource_id: row
            .try_get("resource_id")
            .map_err(|e| map_sqlx_error(e, "outbox_event", id.to_string()))?,
        payload_json: row
            .try_get("payload_json")
            .map_err(|e| map_sqlx_error(e, "outbox_event", id.to_string()))?,
        occurred_at: row
            .try_get("occurred_at")
            .map_err(|e| map_sqlx_error(e, "outbox_event", id.to_string()))?,
    })
}

fn row_to_webhook(row: &PgRow) -> StorageResult<WebhookSubscription> {
    let id: Uuid = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "webhook", "id"))?;
    let account_uuids: Vec<Uuid> = row
        .try_get("account_ids")
        .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?;
    let mode_raw: String = row
        .try_get("payload_mode")
        .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?;
    let failures_i32: i32 = row
        .try_get("consecutive_failures")
        .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?;

    Ok(WebhookSubscription {
        id: WebhookId::from_uuid(id),
        url: row
            .try_get("url")
            .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?,
        secret_ref: row
            .try_get("secret_ref")
            .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?,
        previous_secret_ref: row
            .try_get("previous_secret_ref")
            .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?,
        event_types: row
            .try_get("event_types")
            .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?,
        account_ids: account_uuids
            .into_iter()
            .map(AccountId::from_uuid)
            .collect(),
        payload_mode: enum_from_str(&mode_raw, "webhook.payload_mode")?,
        filter_expr: row
            .try_get("filter_expr")
            .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?,
        enabled: row
            .try_get("enabled")
            .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?,
        consecutive_failures: i32_to_u32(failures_i32, "webhook.consecutive_failures")?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?,
    })
}

fn row_to_delivery(row: &PgRow) -> StorageResult<WebhookDelivery> {
    let id: String = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "webhook_delivery", "id"))?;
    let webhook_id: Uuid = row
        .try_get("webhook_id")
        .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?;
    let event_seq_i64: i64 = row
        .try_get("event_seq")
        .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?;
    let attempt_i32: i32 = row
        .try_get("attempt")
        .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?;
    let state_raw: String = row
        .try_get("state")
        .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?;
    let http_status_opt: Option<i32> = row
        .try_get("http_status")
        .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?;

    Ok(WebhookDelivery {
        id: id.clone(),
        webhook_id: WebhookId::from_uuid(webhook_id),
        event_seq: i64_to_u64(event_seq_i64, "webhook_delivery.event_seq")?,
        attempt: i32_to_u32(attempt_i32, "webhook_delivery.attempt")?,
        state: enum_from_str(&state_raw, "webhook_delivery.state")?,
        claim_token: row
            .try_get("claim_token")
            .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?,
        claim_expires_at: row
            .try_get("claim_expires_at")
            .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?,
        http_status: http_status_opt
            .map(|s| i32_to_u16(s, "webhook_delivery.http_status"))
            .transpose()?,
        error_message: row
            .try_get("error_message")
            .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?,
        next_attempt_at: row
            .try_get("next_attempt_at")
            .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error(e, "webhook_delivery", &id))?,
    })
}

#[async_trait]
impl EventOutboxStore for PostgresStorage {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent> {
        let seq_i64: i64 = sqlx::query_scalar(
            r"
            INSERT INTO events (
                id, event_type, schema_version, account_id,
                resource_kind, resource_id, payload_json, occurred_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING seq
            ",
        )
        .bind(event.id.as_uuid())
        .bind(&event.event_type)
        .bind(&event.schema_version)
        .bind(event.account_id.map(|a| a.as_uuid()))
        .bind(&event.resource_kind)
        .bind(&event.resource_id)
        .bind(&event.payload_json)
        .bind(event.occurred_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "outbox_event", event.id.to_string()))?;

        let seq = i64_to_u64(seq_i64, "events.seq")?;
        Ok(event.clone().into_event(seq))
    }

    async fn list_events_after(
        &self,
        after_seq: u64,
        limit: u32,
    ) -> StorageResult<Vec<OutboxEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let after_i64 = u64_to_i64(after_seq, "events.after_seq")?;
        let rows = sqlx::query(
            r"
            SELECT seq, id, event_type, schema_version, account_id,
                   resource_kind, resource_id, payload_json, occurred_at
            FROM events
            WHERE seq > $1
            ORDER BY seq ASC
            LIMIT $2
            ",
        )
        .bind(after_i64)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "outbox_event", "list_after"))?;

        rows.iter().map(row_to_outbox_event).collect()
    }

    async fn min_retained_seq(&self) -> StorageResult<Option<u64>> {
        let min_seq: Option<i64> = sqlx::query_scalar("SELECT MIN(seq) FROM events")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "outbox_event", "min_retained_seq"))?;
        min_seq.map(|v| i64_to_u64(v, "events.seq")).transpose()
    }

    async fn upsert_webhook(&self, webhook: &WebhookSubscription) -> StorageResult<()> {
        let acc_uuids: Vec<Uuid> = webhook.account_ids.iter().map(AccountId::as_uuid).collect();
        let mode = enum_to_str(&webhook.payload_mode, "webhook.payload_mode")?;
        let failures = u32_to_i32(webhook.consecutive_failures, "webhook.consecutive_failures")?;

        sqlx::query(
            r"
            INSERT INTO webhook_subscriptions (
                id, url, secret_ref, previous_secret_ref, event_types, account_ids,
                payload_mode, filter_expr, enabled, consecutive_failures, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            ON CONFLICT (id) DO UPDATE
            SET url = EXCLUDED.url,
                secret_ref = EXCLUDED.secret_ref,
                previous_secret_ref = EXCLUDED.previous_secret_ref,
                event_types = EXCLUDED.event_types,
                account_ids = EXCLUDED.account_ids,
                payload_mode = EXCLUDED.payload_mode,
                filter_expr = EXCLUDED.filter_expr,
                enabled = EXCLUDED.enabled,
                consecutive_failures = EXCLUDED.consecutive_failures,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(webhook.id.as_uuid())
        .bind(&webhook.url)
        .bind(&webhook.secret_ref)
        .bind(&webhook.previous_secret_ref)
        .bind(&webhook.event_types)
        .bind(&acc_uuids)
        .bind(&mode)
        .bind(&webhook.filter_expr)
        .bind(webhook.enabled)
        .bind(failures)
        .bind(webhook.created_at)
        .bind(webhook.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "webhook", webhook.id.to_string()))?;
        Ok(())
    }

    async fn get_webhook(&self, id: WebhookId) -> StorageResult<Option<WebhookSubscription>> {
        let row = sqlx::query(
            r"
            SELECT id, url, secret_ref, previous_secret_ref, event_types, account_ids,
                   payload_mode, filter_expr, enabled, consecutive_failures, created_at, updated_at
            FROM webhook_subscriptions
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?;
        row.as_ref().map(row_to_webhook).transpose()
    }

    async fn list_webhooks(&self) -> StorageResult<Vec<WebhookSubscription>> {
        let rows = sqlx::query(
            r"
            SELECT id, url, secret_ref, previous_secret_ref, event_types, account_ids,
                   payload_mode, filter_expr, enabled, consecutive_failures, created_at, updated_at
            FROM webhook_subscriptions
            ORDER BY created_at ASC, id ASC
            ",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "webhook", "list"))?;
        rows.iter().map(row_to_webhook).collect()
    }

    async fn delete_webhook(&self, id: WebhookId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM webhook_subscriptions WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "webhook", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn enqueue_webhook_delivery(&self, delivery: &WebhookDelivery) -> StorageResult<()> {
        let event_seq = u64_to_i64(delivery.event_seq, "webhook_delivery.event_seq")?;
        let attempt = u32_to_i32(delivery.attempt, "webhook_delivery.attempt")?;
        let state = enum_to_str(&delivery.state, "webhook_delivery.state")?;
        let http_status = delivery.http_status.map(i32::from);

        sqlx::query(
            r"
            INSERT INTO webhook_deliveries (
                id, webhook_id, event_seq, attempt, state, claim_token, claim_expires_at,
                http_status, error_message, next_attempt_at, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            ON CONFLICT (id) DO UPDATE
            SET webhook_id = EXCLUDED.webhook_id,
                event_seq = EXCLUDED.event_seq,
                attempt = EXCLUDED.attempt,
                state = EXCLUDED.state,
                claim_token = EXCLUDED.claim_token,
                claim_expires_at = EXCLUDED.claim_expires_at,
                http_status = EXCLUDED.http_status,
                error_message = EXCLUDED.error_message,
                next_attempt_at = EXCLUDED.next_attempt_at,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(&delivery.id)
        .bind(delivery.webhook_id.as_uuid())
        .bind(event_seq)
        .bind(attempt)
        .bind(&state)
        .bind(&delivery.claim_token)
        .bind(delivery.claim_expires_at)
        .bind(http_status)
        .bind(&delivery.error_message)
        .bind(delivery.next_attempt_at)
        .bind(delivery.created_at)
        .bind(delivery.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "webhook_delivery", &delivery.id))?;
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
        let secs = u64_to_i64(lease_ttl_secs, "lease_ttl_secs")?;
        let claim_expires_at =
            now.checked_add_signed(Duration::seconds(secs))
                .ok_or_else(|| StorageError::InvalidInput {
                    detail: format!("lease_ttl_secs overflows timestamp: {lease_ttl_secs}"),
                })?;
        let claim_prefix = format!("{worker_id}:{}", Uuid::now_v7());

        let rows = sqlx::query(CLAIM_DUE_WEBHOOK_DELIVERIES_SQL)
            .bind(now)
            .bind(i64::from(limit))
            .bind(&claim_prefix)
            .bind(claim_expires_at)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "webhook_delivery", "claim_due"))?;

        rows.iter().map(row_to_delivery).collect()
    }

    async fn record_webhook_delivery_result(
        &self,
        delivery_id: &str,
        claim_token: &str,
        outcome: &WebhookDeliveryOutcome<'_>,
    ) -> StorageResult<bool> {
        let state = enum_to_str(&outcome.state, "webhook_delivery.state")?;
        let http_status = outcome.http_status.map(i32::from);

        let res = sqlx::query(
            r"
            UPDATE webhook_deliveries
            SET state = $3,
                http_status = $4,
                error_message = $5,
                next_attempt_at = $6,
                updated_at = $7,
                claim_token = NULL,
                claim_expires_at = NULL
            WHERE id = $1
              AND state = 'in_flight'
              AND claim_token = $2
            ",
        )
        .bind(delivery_id)
        .bind(claim_token)
        .bind(&state)
        .bind(http_status)
        .bind(outcome.error_message)
        .bind(outcome.next_attempt_at)
        .bind(outcome.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "webhook_delivery", delivery_id))?;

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
            r"
            SELECT id, webhook_id, event_seq, attempt, state, claim_token, claim_expires_at,
                   http_status, error_message, next_attempt_at, created_at, updated_at
            FROM webhook_deliveries
            WHERE webhook_id = $1
            ORDER BY created_at DESC, id DESC
            LIMIT $2
            ",
        )
        .bind(webhook_id.as_uuid())
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "webhook_delivery", webhook_id.to_string()))?;

        rows.iter().map(row_to_delivery).collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn webhook_delivery_claim_query_uses_skip_locked_and_fencing() {
        assert!(CLAIM_DUE_WEBHOOK_DELIVERIES_SQL.contains("FOR UPDATE SKIP LOCKED"));
        assert!(CLAIM_DUE_WEBHOOK_DELIVERIES_SQL.contains("claim_expires_at <= $1"));
        assert!(CLAIM_DUE_WEBHOOK_DELIVERIES_SQL.contains("claim_token = $3 || ':' || wd.id"));
    }

    #[test]
    fn parses_postgres_notify_outbox_payload() {
        let acc = AccountId::new_v7();
        let evt = EventSeqId::new_v7();
        let raw = serde_json::json!({
            "seq": 42,
            "id": evt.to_string(),
            "event_type": "message.received",
            "account_id": acc.to_string(),
        })
        .to_string();

        let parsed = parse_notification_payload(&raw).unwrap();
        assert_eq!(parsed.seq, 42);
        assert_eq!(parsed.id, evt.to_string());
        assert_eq!(parsed.event_type, "message.received");
        assert_eq!(parsed.account_id, Some(acc));

        assert!(matches!(
            parse_notification_payload("not-json"),
            Err(StorageError::Serialization { .. })
        ));
    }
}
