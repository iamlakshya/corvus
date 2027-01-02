//! Standard Webhooks v1 signing, dual-secret rotation verification, filter matching,
//! SSRF-safe delivery, exponential backoff retries, and dead-letter queue (DLQ) dispatcher.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use core_model::{MessageId, WebhookId};
use engine::CorvusEngine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use sha2::Sha256;
use storage_core::{
    OutboxEvent, SealedSecret, SecretAad, SecretPurpose, SecretVaultStore, WebhookDelivery,
    WebhookDeliveryOutcome, WebhookDeliveryState, WebhookPayloadMode, WebhookSubscription,
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Standard Webhooks v1 secret prefix.
pub const WEBHOOK_SECRET_PREFIX: &str = "whsec_";

/// Standard Webhooks v1 HTTP header names.
pub const HEADER_WEBHOOK_ID: &str = "webhook-id";
pub const HEADER_WEBHOOK_TIMESTAMP: &str = "webhook-timestamp";
pub const HEADER_WEBHOOK_SIGNATURE: &str = "webhook-signature";

/// Default Standard Webhooks v1 replay-protection timestamp tolerance (5 minutes).
pub const DEFAULT_WEBHOOK_TOLERANCE_SECS: i64 = 300;

/// Errors returned by webhook secret generation, signing, or dispatch.
#[derive(Debug, Error)]
pub enum WebhookError {
    #[error("invalid webhook signing secret: {0}")]
    InvalidSecret(String),
    #[error("webhook storage error: {0}")]
    Storage(#[from] storage_core::StorageError),
}

/// Configuration parameters for [`WebhookDispatcher`].
#[derive(Debug, Clone)]
pub struct WebhookDispatcherConfig {
    /// Lease TTL in seconds when claiming due deliveries.
    pub lease_ttl_secs: u64,
    /// Maximum delivery attempts before transitioning to `DeadLetter`.
    pub max_attempts: u32,
    /// Base backoff duration in seconds for exponential retry (`base * 2^(attempt - 1)`).
    pub base_backoff_secs: u64,
    /// Maximum backoff cap in seconds.
    pub max_backoff_secs: u64,
    /// Per-delivery HTTP timeout.
    pub request_timeout: Duration,
}

impl Default for WebhookDispatcherConfig {
    fn default() -> Self {
        Self {
            lease_ttl_secs: 60,
            max_attempts: 5,
            base_backoff_secs: 5,
            max_backoff_secs: 3600,
            request_timeout: Duration::from_secs(10),
        }
    }
}

/// Summary counters returned by [`WebhookDispatcher::process_due_deliveries`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebhookDispatchReport {
    pub claimed: usize,
    pub succeeded: usize,
    pub retried: usize,
    pub dead_lettered: usize,
}

/// Generates a fresh 256-bit Standard Webhooks v1 signing secret (`whsec_<base64>`).
#[must_use]
pub fn generate_webhook_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    format!("{WEBHOOK_SECRET_PREFIX}{}", STANDARD.encode(bytes))
}

/// Seals a plaintext webhook signing secret into `vault` bound to `webhook_id`.
pub async fn seal_webhook_secret(
    vault: &dyn SecretVaultStore,
    webhook_id: WebhookId,
    plaintext_secret: &str,
) -> Result<String, WebhookError> {
    let aad = webhook_secret_aad(webhook_id);
    let sealed = vault.seal(&aad, plaintext_secret.as_bytes()).await?;
    Ok(format!("{}:{}", sealed.key_id, sealed.ciphertext))
}

/// Unseals a previously sealed webhook secret reference from `vault`.
pub async fn unseal_webhook_secret(
    vault: &dyn SecretVaultStore,
    webhook_id: WebhookId,
    secret_ref: &str,
) -> Result<String, WebhookError> {
    let (key_id, ciphertext) = secret_ref
        .split_once(':')
        .ok_or_else(|| WebhookError::InvalidSecret("malformed sealed secret ref".to_owned()))?;
    let aad = webhook_secret_aad(webhook_id);
    let bytes = vault
        .unseal(
            &aad,
            &SealedSecret {
                key_id: key_id.to_owned(),
                ciphertext: ciphertext.to_owned(),
            },
        )
        .await?;
    String::from_utf8(bytes)
        .map_err(|err| WebhookError::InvalidSecret(format!("non-utf8 secret: {err}")))
}

fn webhook_secret_aad(webhook_id: WebhookId) -> SecretAad {
    SecretAad {
        account_id: None,
        purpose: SecretPurpose::WebhookSecret,
        key_name: webhook_id.to_string(),
    }
}

fn decode_webhook_secret_key(secret: &str) -> Result<Vec<u8>, WebhookError> {
    if let Some(encoded) = secret.strip_prefix(WEBHOOK_SECRET_PREFIX) {
        STANDARD
            .decode(encoded)
            .map_err(|err| WebhookError::InvalidSecret(format!("invalid base64 secret: {err}")))
    } else if !secret.is_empty() {
        Ok(secret.as_bytes().to_vec())
    } else {
        Err(WebhookError::InvalidSecret(
            "empty signing secret".to_owned(),
        ))
    }
}

/// Computes a single Standard Webhooks v1 signature (`v1,<base64(hmac-sha256)>`).
pub fn sign_standard_webhook(
    secret: &str,
    webhook_id: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, WebhookError> {
    let key_bytes = decode_webhook_secret_key(secret)?;
    let mut mac = HmacSha256::new_from_slice(&key_bytes)
        .map_err(|err| WebhookError::InvalidSecret(format!("hmac init failed: {err}")))?;
    let prefix = format!("{webhook_id}.{timestamp}.");
    mac.update(prefix.as_bytes());
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    Ok(format!("v1,{}", STANDARD.encode(tag)))
}

/// Builds the Standard Webhooks v1 `webhook-signature` header value, signing with BOTH
/// `primary_secret` and `previous_secret` (space-delimited) during zero-downtime key rotation.
pub fn build_signature_header(
    primary_secret: &str,
    previous_secret: Option<&str>,
    webhook_id: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, WebhookError> {
    let primary_sig = sign_standard_webhook(primary_secret, webhook_id, timestamp, body)?;
    if let Some(prev) = previous_secret {
        let prev_sig = sign_standard_webhook(prev, webhook_id, timestamp, body)?;
        Ok(format!("{primary_sig} {prev_sig}"))
    } else {
        Ok(primary_sig)
    }
}

/// Verifies a Standard Webhooks v1 `webhook-signature` header against `secret` using
/// constant-time comparison AND enforces the default 5-minute (`300s`) replay window against
/// the current UTC clock. Supports space-delimited dual-secret headers (`v1,<sig1> v1,<sig2>`).
#[must_use]
pub fn verify_standard_webhook(
    secret: &str,
    webhook_id: &str,
    timestamp: i64,
    body: &[u8],
    signature_header: &str,
) -> bool {
    verify_standard_webhook_with_tolerance(
        secret,
        webhook_id,
        timestamp,
        body,
        signature_header,
        Utc::now().timestamp(),
        DEFAULT_WEBHOOK_TOLERANCE_SECS,
    )
}

/// Verifies a Standard Webhooks v1 `webhook-signature` header at an explicit reference clock
/// `now_timestamp` and replay tolerance window `tolerance_secs` (`|now - timestamp| <= tolerance`).
#[must_use]
pub fn verify_standard_webhook_with_tolerance(
    secret: &str,
    webhook_id: &str,
    timestamp: i64,
    body: &[u8],
    signature_header: &str,
    now_timestamp: i64,
    tolerance_secs: i64,
) -> bool {
    let Ok(max_skew) = u64::try_from(tolerance_secs) else {
        return false;
    };
    if now_timestamp.abs_diff(timestamp) > max_skew {
        return false;
    }
    let Ok(expected) = sign_standard_webhook(secret, webhook_id, timestamp, body) else {
        return false;
    };
    let expected_bytes = expected.as_bytes();
    signature_header.split_ascii_whitespace().any(|candidate| {
        let cand_bytes = candidate.as_bytes();
        cand_bytes.len() == expected_bytes.len() && bool::from(cand_bytes.ct_eq(expected_bytes))
    })
}

/// Evaluates whether an [`OutboxEvent`] matches a [`WebhookSubscription`]'s filters.
#[must_use]
pub fn subscription_matches_event(sub: &WebhookSubscription, event: &OutboxEvent) -> bool {
    if !sub.enabled || event.is_retired() {
        return false;
    }

    let has_type = sub.event_types.is_empty()
        || sub
            .event_types
            .iter()
            .any(|pat| event_type_matches(pat, &event.event_type));
    if !has_type {
        return false;
    }

    if !sub.account_ids.is_empty() {
        match event.account_id {
            Some(acc) if sub.account_ids.contains(&acc) => {}
            _ => return false,
        }
    }

    if let Some(expr) = sub.filter_expr.as_deref()
        && !expr.trim().is_empty()
        && !eval_filter_expr(expr, event)
    {
        return false;
    }

    true
}

fn event_type_matches(pattern: &str, event_type: &str) -> bool {
    let pat = pattern.trim();
    if pat == "*" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix(".*") {
        return event_type.starts_with(prefix)
            && event_type.as_bytes().get(prefix.len()) == Some(&b'.');
    }
    pat == event_type
}

/// Evaluates lightweight conjunctive filter predicates such as
/// `event_type == 'message.sent' && payload.operation contains 'mark'`.
fn eval_filter_expr(expr: &str, event: &OutboxEvent) -> bool {
    for clause in expr.split("&&") {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }
        if let Some((lhs, rhs)) = clause.split_once("==") {
            let actual = resolve_event_field(lhs.trim(), event);
            if actual.as_deref() != Some(strip_quotes(rhs.trim())) {
                return false;
            }
        } else if let Some((lhs, rhs)) = clause.split_once("!=") {
            let actual = resolve_event_field(lhs.trim(), event);
            if actual.as_deref() == Some(strip_quotes(rhs.trim())) {
                return false;
            }
        } else if let Some((lhs, rhs)) = clause.split_once(" contains ") {
            let needle = strip_quotes(rhs.trim());
            let actual = resolve_event_field(lhs.trim(), event);
            if !actual.is_some_and(|v| v.contains(needle)) {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

fn strip_quotes(raw: &str) -> &str {
    raw.strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(raw)
}

fn resolve_event_field(path: &str, event: &OutboxEvent) -> Option<String> {
    match path {
        "event_type" => Some(event.event_type.clone()),
        "resource_kind" => Some(event.resource_kind.clone()),
        "resource_id" => Some(event.resource_id.clone()),
        "account_id" => event.account_id.map(|a| a.to_string()),
        other => {
            let sub = other.strip_prefix("payload.")?;
            let mut cursor = &event.payload_json;
            for seg in sub.split('.') {
                cursor = cursor.get(seg)?;
            }
            match cursor {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                serde_json::Value::Bool(b) => Some(b.to_string()),
                _ => None,
            }
        }
    }
}

/// Durable Standard Webhooks v1 dispatcher driven by `corvusd` background workers.
#[derive(Clone)]
pub struct WebhookDispatcher {
    engine: CorvusEngine,
    config: WebhookDispatcherConfig,
    /// Optional explicit HTTP client override used exclusively in tests targeting loopback servers.
    http_client_override: Option<reqwest::Client>,
}

impl WebhookDispatcher {
    /// Creates a production dispatcher using [`CorvusEngine::runtime`]'s SSRF-safe HTTP client.
    #[must_use]
    pub fn new(engine: CorvusEngine, config: WebhookDispatcherConfig) -> Self {
        Self {
            engine,
            config,
            http_client_override: None,
        }
    }

    /// Creates a dispatcher using a caller-provided `reqwest::Client` (e.g. for local test receivers).
    #[must_use]
    pub fn with_http_client(
        engine: CorvusEngine,
        config: WebhookDispatcherConfig,
        client: reqwest::Client,
    ) -> Self {
        Self {
            engine,
            config,
            http_client_override: Some(client),
        }
    }

    /// Scans all enabled subscriptions and enqueues durable [`WebhookDelivery`] rows for `event`.
    pub async fn enqueue_matching_deliveries(
        &self,
        event: &OutboxEvent,
    ) -> Result<usize, WebhookError> {
        let outbox = &self.engine.storage().outbox;
        let subs = outbox.list_webhooks().await?;
        let now = Utc::now();
        let mut enqueued = 0usize;

        for sub in subs {
            if !subscription_matches_event(&sub, event) {
                continue;
            }
            let delivery = WebhookDelivery {
                id: format!("whd_{}", Uuid::now_v7()),
                webhook_id: sub.id,
                event_seq: event.seq,
                attempt: 0,
                state: WebhookDeliveryState::Pending,
                claim_token: None,
                claim_expires_at: None,
                http_status: None,
                error_message: None,
                next_attempt_at: Some(now),
                created_at: now,
                updated_at: now,
            };
            outbox.enqueue_webhook_delivery(&delivery).await?;
            enqueued += 1;
        }
        Ok(enqueued)
    }

    /// Claims and delivers up to `limit` due webhook deliveries with exponential backoff & DLQ.
    pub async fn process_due_deliveries(
        &self,
        worker_id: &str,
        limit: u32,
    ) -> Result<WebhookDispatchReport, WebhookError> {
        let outbox = &self.engine.storage().outbox;
        let now = Utc::now();
        let claimed = outbox
            .claim_due_webhook_deliveries(worker_id, now, self.config.lease_ttl_secs, limit)
            .await?;

        let mut report = WebhookDispatchReport {
            claimed: claimed.len(),
            ..WebhookDispatchReport::default()
        };

        for delivery in claimed {
            let Some(claim_token) = delivery.claim_token.clone() else {
                continue;
            };
            let result = self.deliver_single(&delivery, now).await;
            let finished_at = Utc::now();

            match result {
                Ok(status) => {
                    let outcome = WebhookDeliveryOutcome {
                        state: WebhookDeliveryState::Succeeded,
                        http_status: Some(status),
                        error_message: None,
                        next_attempt_at: None,
                        updated_at: finished_at,
                    };
                    let _ = outbox
                        .record_webhook_delivery_result(&delivery.id, &claim_token, &outcome)
                        .await?;
                    self.update_failure_counter(delivery.webhook_id, true, finished_at)
                        .await;
                    report.succeeded += 1;
                }
                Err(DeliveryFailure {
                    status,
                    message: err_msg,
                    permanent,
                }) => {
                    let exhausted = permanent || delivery.attempt >= self.config.max_attempts;
                    let (next_state, next_at) = if exhausted {
                        report.dead_lettered += 1;
                        (WebhookDeliveryState::DeadLetter, None)
                    } else {
                        report.retried += 1;
                        let shift = delivery.attempt.saturating_sub(1).min(16);
                        let backoff_secs = self
                            .config
                            .base_backoff_secs
                            .saturating_mul(1u64 << shift)
                            .min(self.config.max_backoff_secs);
                        let retry_time = finished_at
                            + chrono::Duration::seconds(
                                i64::try_from(backoff_secs).unwrap_or(3600),
                            );
                        (WebhookDeliveryState::Pending, Some(retry_time))
                    };

                    let outcome = WebhookDeliveryOutcome {
                        state: next_state,
                        http_status: status,
                        error_message: Some(err_msg.as_str()),
                        next_attempt_at: next_at,
                        updated_at: finished_at,
                    };
                    let _ = outbox
                        .record_webhook_delivery_result(&delivery.id, &claim_token, &outcome)
                        .await?;
                    if !permanent {
                        self.update_failure_counter(delivery.webhook_id, false, finished_at)
                            .await;
                    }
                }
            }
        }

        Ok(report)
    }

    async fn deliver_single(
        &self,
        delivery: &WebhookDelivery,
        now: DateTime<Utc>,
    ) -> Result<u16, DeliveryFailure> {
        let storage = self.engine.storage();
        let sub = storage
            .outbox
            .get_webhook(delivery.webhook_id)
            .await
            .map_err(|e| DeliveryFailure::transient(None, format!("load webhook failed: {e}")))?
            .ok_or_else(|| DeliveryFailure::permanent("webhook subscription deleted"))?;

        if !sub.enabled {
            return Err(DeliveryFailure::permanent("webhook subscription disabled"));
        }

        let events = storage
            .outbox
            .list_events_after(delivery.event_seq.saturating_sub(1), 8)
            .await
            .map_err(|e| {
                DeliveryFailure::transient(None, format!("load outbox event failed: {e}"))
            })?;
        let event = events
            .into_iter()
            .find(|e| e.seq == delivery.event_seq)
            .ok_or_else(|| {
                DeliveryFailure::permanent(format!(
                    "outbox event seq {} missing",
                    delivery.event_seq
                ))
            })?;

        if event.is_retired() {
            return Err(DeliveryFailure::permanent("event type no longer exists"));
        }

        let body_json = self.build_payload(&sub, &event).await;
        let body_bytes = serde_json::to_vec(&body_json).map_err(|e| {
            DeliveryFailure::transient(None, format!("payload serialization failed: {e}"))
        })?;

        let primary_secret = unseal_webhook_secret(storage.vault.as_ref(), sub.id, &sub.secret_ref)
            .await
            .map_err(|e| {
                DeliveryFailure::transient(None, format!("unseal primary secret failed: {e}"))
            })?;
        let previous_secret = match sub.previous_secret_ref.as_deref() {
            Some(prev_ref) => Some(
                unseal_webhook_secret(storage.vault.as_ref(), sub.id, prev_ref)
                    .await
                    .map_err(|e| {
                        DeliveryFailure::transient(
                            None,
                            format!("unseal previous secret failed: {e}"),
                        )
                    })?,
            ),
            None => None,
        };

        let timestamp = now.timestamp();
        let webhook_msg_id = format!("msg_{}", delivery.id);
        let signature_header = build_signature_header(
            &primary_secret,
            previous_secret.as_deref(),
            &webhook_msg_id,
            timestamp,
            &body_bytes,
        )
        .map_err(|e| DeliveryFailure::transient(None, format!("signing failed: {e}")))?;

        let parsed_url = Url::parse(&sub.url).map_err(|e| {
            DeliveryFailure::permanent(format!("invalid webhook url '{}': {e}", sub.url))
        })?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Ok(v) = HeaderValue::from_str(&webhook_msg_id) {
            headers.insert(HEADER_WEBHOOK_ID, v);
        }
        if let Ok(v) = HeaderValue::from_str(&timestamp.to_string()) {
            headers.insert(HEADER_WEBHOOK_TIMESTAMP, v);
        }
        if let Ok(v) = HeaderValue::from_str(&signature_header) {
            headers.insert(HEADER_WEBHOOK_SIGNATURE, v);
        }

        let req_builder = match &self.http_client_override {
            Some(client) => client.post(parsed_url),
            None => self
                .engine
                .runtime()
                .http_client()
                .post(&parsed_url)
                .map_err(|e| {
                    DeliveryFailure::transient(
                        None,
                        format!("SSRF policy rejected webhook destination: {e}"),
                    )
                })?,
        };

        let response = req_builder
            .timeout(self.config.request_timeout)
            .headers(headers)
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| {
                DeliveryFailure::transient(
                    None,
                    format!("HTTP transport error: {}", e.without_url()),
                )
            })?;

        let status = response.status().as_u16();
        if response.status().is_success() {
            Ok(status)
        } else {
            Err(DeliveryFailure::transient(
                Some(status),
                format!("endpoint returned HTTP {status}"),
            ))
        }
    }

    async fn build_payload(
        &self,
        sub: &WebhookSubscription,
        event: &OutboxEvent,
    ) -> serde_json::Value {
        let mut envelope = serde_json::json!({
            "id": event.id.to_string(),
            "seq": event.seq,
            "type": event.event_type,
            "schema_version": event.schema_version,
            "account_id": event.account_id.map(|a| a.to_string()),
            "resource_kind": event.resource_kind,
            "resource_id": event.resource_id,
            "occurred_at": event.occurred_at,
            "data": event.payload_json,
        });

        if sub.payload_mode == WebhookPayloadMode::Context
            && event.resource_kind == "message"
            && let Ok(msg_id) = event.resource_id.parse::<MessageId>()
            && let Ok(Some(msg)) = self.engine.storage().mail.get_message(msg_id).await
        {
            let body_preview = self
                .engine
                .storage()
                .mail
                .get_message_body(msg_id)
                .await
                .ok()
                .flatten()
                .map(|b| b.latest_markdown);
            envelope["context"] = serde_json::json!({
                "subject": msg.subject,
                "from": msg.from,
                "to": msg.to,
                "snippet": msg.snippet,
                "latest_markdown": body_preview,
            });
        }

        envelope
    }

    async fn update_failure_counter(
        &self,
        webhook_id: WebhookId,
        succeeded: bool,
        now: DateTime<Utc>,
    ) {
        let outbox = &self.engine.storage().outbox;
        if let Ok(Some(mut sub)) = outbox.get_webhook(webhook_id).await {
            sub.consecutive_failures = if succeeded {
                0
            } else {
                sub.consecutive_failures.saturating_add(1)
            };
            sub.updated_at = now;
            let _ = outbox.upsert_webhook(&sub).await;
        }
    }
}

struct DeliveryFailure {
    status: Option<u16>,
    message: String,
    permanent: bool,
}

impl DeliveryFailure {
    fn transient(status: Option<u16>, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            permanent: false,
        }
    }

    fn permanent(message: impl Into<String>) -> Self {
        Self {
            status: None,
            message: message.into(),
            permanent: true,
        }
    }
}
