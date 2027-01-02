use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{AccountId, EventSeqId, WebhookId};
use serde::{Deserialize, Serialize};

use crate::StorageResult;

/// Input envelope used to append a new monotonic event to the outbox log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewOutboxEvent {
    pub id: EventSeqId,
    pub event_type: String,
    pub schema_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    pub resource_kind: String,
    pub resource_id: String,
    pub payload_json: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
}

impl NewOutboxEvent {
    /// Materializes this envelope into a persisted [`OutboxEvent`] once assigned `seq`.
    #[must_use]
    pub fn into_event(self, seq: u64) -> OutboxEvent {
        OutboxEvent {
            seq,
            id: self.id,
            event_type: self.event_type,
            schema_version: self.schema_version,
            account_id: self.account_id,
            resource_kind: self.resource_kind,
            resource_id: self.resource_id,
            payload_json: self.payload_json,
            occurred_at: self.occurred_at,
        }
    }
}

/// Persisted monotonic outbox event consumed by pull polling, SSE, WebSocket, and webhooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEvent {
    pub seq: u64,
    pub id: EventSeqId,
    pub event_type: String,
    pub schema_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    pub resource_kind: String,
    pub resource_id: String,
    pub payload_json: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
}

impl OutboxEvent {
    /// Returns `true` for events of agent mail, which Corvus had until version 0.2. Databases from
    /// then still contain them, but nobody may see them any more.
    #[must_use]
    pub fn is_retired(&self) -> bool {
        self.event_type.starts_with("agent_mail.")
    }
}

/// Payload verbosity configured on a [`WebhookSubscription`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookPayloadMode {
    #[default]
    Thin,
    Context,
}

/// Registered Standard Webhooks v1 destination subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSubscription {
    pub id: WebhookId,
    pub url: String,
    pub secret_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_secret_ref: Option<String>,
    pub event_types: Vec<String>,
    pub account_ids: Vec<AccountId>,
    pub payload_mode: WebhookPayloadMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter_expr: Option<String>,
    pub enabled: bool,
    pub consecutive_failures: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Delivery attempt status for a [`WebhookDelivery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookDeliveryState {
    Pending,
    InFlight,
    Succeeded,
    Failed,
    DeadLetter,
}

/// Durable delivery attempt record for a single `(webhook_id, event_seq)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDelivery {
    pub id: String,
    pub webhook_id: WebhookId,
    pub event_seq: u64,
    pub attempt: u32,
    pub state: WebhookDeliveryState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Outcome recorded by a worker after executing a claimed [`WebhookDelivery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebhookDeliveryOutcome<'a> {
    pub state: WebhookDeliveryState,
    pub http_status: Option<u16>,
    pub error_message: Option<&'a str>,
    pub next_attempt_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Storage trait for the monotonic event outbox, SSE/pull cursors,
/// webhook subscriptions, and webhook delivery queues.
#[async_trait]
pub trait EventOutboxStore: Send + Sync {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent>;
    async fn list_events_after(
        &self,
        after_seq: u64,
        limit: u32,
    ) -> StorageResult<Vec<OutboxEvent>>;
    async fn min_retained_seq(&self) -> StorageResult<Option<u64>>;
    /// The sequence number of the newest event, or 0 when there are none.
    ///
    /// The default reads every event, which suits test stores. Persistent adapters should
    /// override it with a single query.
    async fn latest_seq(&self) -> StorageResult<u64> {
        let mut latest = 0;
        loop {
            match self.list_events_after(latest, 1_000).await?.last() {
                Some(event) => latest = event.seq,
                None => return Ok(latest),
            }
        }
    }

    async fn upsert_webhook(&self, webhook: &WebhookSubscription) -> StorageResult<()>;
    async fn get_webhook(&self, id: WebhookId) -> StorageResult<Option<WebhookSubscription>>;
    async fn list_webhooks(&self) -> StorageResult<Vec<WebhookSubscription>>;
    async fn delete_webhook(&self, id: WebhookId) -> StorageResult<bool>;

    async fn enqueue_webhook_delivery(&self, delivery: &WebhookDelivery) -> StorageResult<()>;
    /// Atomically claims up to `limit` due `Pending` deliveries (or expired `InFlight` leases
    /// as of `now`), transitioning them to [`WebhookDeliveryState::InFlight`] with a fenced
    /// `claim_token` and `claim_expires_at = now + lease_ttl_secs`.
    async fn claim_due_webhook_deliveries(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_ttl_secs: u64,
        limit: u32,
    ) -> StorageResult<Vec<WebhookDelivery>>;
    /// Records the delivery outcome iff `claim_token` matches the active in-flight claim.
    async fn record_webhook_delivery_result(
        &self,
        delivery_id: &str,
        claim_token: &str,
        outcome: &WebhookDeliveryOutcome<'_>,
    ) -> StorageResult<bool>;
    async fn list_webhook_deliveries(
        &self,
        webhook_id: WebhookId,
        limit: u32,
    ) -> StorageResult<Vec<WebhookDelivery>>;
}
