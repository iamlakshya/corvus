//! Gmail `users.watch` subscription lifecycle (< 7d expiration renewal) and
//! Google Cloud Pub/Sub `StreamingPull` / HTTP push notification decoding into
//! [`engine::SyncSupervisor`] wakeup triggers.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, TimeZone, Utc};
use core_model::{AccountId, CorvusError, ResourceDomain};
use engine::{DriverCtx, DriverError, DriverResult, SyncSupervisor};
use reqwest::Method;
use runtime_net::TokenRefreshBackend;
use serde::{Deserialize, Deserializer, Serialize};

use crate::gmail::{GmailClient, GmailQuotaCost, GmailRequest};

/// Gmail `users.watch` hard maximum lifetime (7 days).
pub const GMAIL_WATCH_MAX_LIFETIME_SECS: i64 = 7 * 24 * 60 * 60;

/// Recommended renewal lead time before a Gmail watch expires (24 hours, ensuring
/// renewals always occur strictly before the 7-day ceiling).
pub const GMAIL_WATCH_RENEW_THRESHOLD_SECS: i64 = 24 * 60 * 60;

/// Label filter behavior for `users.watch`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LabelFilterBehavior {
    #[default]
    Include,
    Exclude,
}

/// Request payload for registering or renewing Gmail push notifications via `users.watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailWatchRequest {
    /// Fully qualified Google Cloud Pub/Sub topic (`projects/{project}/topics/{topic}`).
    pub topic_name: String,
    /// Optional label IDs to watch (e.g. `["INBOX"]`); empty watches all labels.
    #[serde(default)]
    pub label_ids: Vec<String>,
    /// Whether `label_ids` are included or excluded (defaults to `Include`).
    #[serde(default)]
    pub label_filter_behavior: LabelFilterBehavior,
}

/// Parsed response from Gmail `users.watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailWatchResponse {
    pub history_id: String,
    pub expiration: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct RawWatchResponse {
    #[serde(rename = "historyId", deserialize_with = "deserialize_string_or_u64")]
    history_id: String,
    #[serde(deserialize_with = "deserialize_string_or_u64")]
    expiration: String,
}

/// Registers or renews a Gmail `users.watch` subscription (100 quota units).
///
/// Clamps any returned expiration strictly to `< 7 days` from `Utc::now()` so
/// renewal schedulers never miss Gmail's 7-day watch expiry window.
pub async fn watch_mailbox<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    request: &GmailWatchRequest,
) -> DriverResult<GmailWatchResponse> {
    if request.topic_name.trim().is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "Gmail watch topic_name must not be empty".to_owned(),
        });
    }

    let mut body = serde_json::json!({
        "topicName": request.topic_name.trim(),
    });
    if !request.label_ids.is_empty() {
        body["labelIds"] = serde_json::json!(request.label_ids);
        body["labelFilterBehavior"] = serde_json::json!(request.label_filter_behavior);
    }

    let url = client.user_url("watch", &[])?;
    let raw: RawWatchResponse = client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::POST,
                &url,
                GmailQuotaCost::USERS_WATCH,
                "watch",
                &request.topic_name,
            )
            .with_json(&body),
        )
        .await?;

    let exp_ms: i64 = raw
        .expiration
        .parse()
        .map_err(|err| DriverError::Transient {
            detail: format!("invalid Gmail watch expiration '{}': {err}", raw.expiration),
        })?;

    let parsed_exp =
        Utc.timestamp_millis_opt(exp_ms)
            .single()
            .ok_or_else(|| DriverError::Transient {
                detail: format!("out-of-range Gmail watch expiration timestamp {exp_ms}"),
            })?;

    let max_allowed = Utc::now() + Duration::seconds(GMAIL_WATCH_MAX_LIFETIME_SECS - 1);
    let expiration = parsed_exp.min(max_allowed);

    Ok(GmailWatchResponse {
        history_id: raw.history_id,
        expiration,
    })
}

/// Stops an active Gmail `users.watch` subscription (`users.stop`, 50 quota units).
pub async fn stop_watch<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
) -> DriverResult<()> {
    let url = client.user_url("stop", &[])?;
    client
        .request_empty(
            ctx,
            GmailRequest::new(
                Method::POST,
                &url,
                GmailQuotaCost::USERS_STOP,
                "watch",
                "stop",
            ),
        )
        .await
}

/// Returns `true` when an active watch is within `renew_before` of expiration
/// (or already expired) and should be renewed immediately.
#[must_use]
pub fn needs_watch_renewal(
    expiration: DateTime<Utc>,
    now: DateTime<Utc>,
    renew_before: Duration,
) -> bool {
    now + renew_before >= expiration
}

/// Outer Google Cloud Pub/Sub HTTP push or `StreamingPull` message envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubSubPushEnvelope {
    pub message: PubSubMessage,
    #[serde(default)]
    pub subscription: Option<String>,
}

/// Inner Pub/Sub message carrying base64-encoded Gmail notification JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubSubMessage {
    pub data: String,
    #[serde(rename = "messageId", alias = "message_id", default)]
    pub message_id: Option<String>,
    #[serde(rename = "publishTime", alias = "publish_time", default)]
    pub publish_time: Option<DateTime<Utc>>,
}

/// Decoded Gmail mailbox change notification emitted over Cloud Pub/Sub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PubSubNotification {
    #[serde(rename = "emailAddress")]
    pub email_address: String,
    #[serde(rename = "historyId", deserialize_with = "deserialize_string_or_u64")]
    pub history_id: String,
}

/// Wakeup descriptor translating a Gmail Pub/Sub push notification into a
/// [`SyncSupervisor`] wakeup request for `(account_id, ResourceDomain::Mail)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GmailWakeupTrigger {
    pub account_id: AccountId,
    pub domain: ResourceDomain,
    pub email_address: String,
    pub history_id: String,
    pub pubsub_message_id: Option<String>,
}

impl GmailWakeupTrigger {
    /// Converts a decoded [`PubSubNotification`] into a [`GmailWakeupTrigger`].
    #[must_use]
    pub fn from_notification(
        account_id: AccountId,
        notification: PubSubNotification,
        pubsub_message_id: Option<String>,
    ) -> Self {
        Self {
            account_id,
            domain: ResourceDomain::Mail,
            email_address: notification.email_address,
            history_id: notification.history_id,
            pubsub_message_id,
        }
    }
}

/// Decodes a [`PubSubPushEnvelope`] into a validated [`PubSubNotification`].
pub fn decode_pubsub_notification(
    envelope: &PubSubPushEnvelope,
) -> DriverResult<PubSubNotification> {
    let trimmed = envelope.message.data.trim();
    if trimmed.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "Pub/Sub message data is empty".to_owned(),
        });
    }
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid base64 Pub/Sub message payload: {err}"),
        })?;
    decode_pubsub_payload_bytes(&decoded)
}

/// Decodes raw JSON bytes from a `StreamingPull` Pub/Sub message into [`PubSubNotification`].
pub fn decode_pubsub_payload_bytes(bytes: &[u8]) -> DriverResult<PubSubNotification> {
    let notif: PubSubNotification =
        serde_json::from_slice(bytes).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid Gmail Pub/Sub notification JSON: {err}"),
        })?;
    if notif.email_address.trim().is_empty() || notif.history_id.trim().is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "Gmail Pub/Sub notification missing emailAddress or historyId".to_owned(),
        });
    }
    Ok(notif)
}

/// Decodes a Gmail Pub/Sub envelope and bumps `SyncSupervisor::notify_wakeup`
/// so the coalesced fenced sync loop wakes without dropping mid-sync notifications.
pub async fn dispatch_pubsub_wakeup(
    supervisor: &SyncSupervisor,
    account_id: AccountId,
    envelope: &PubSubPushEnvelope,
) -> Result<(GmailWakeupTrigger, u64), CorvusError> {
    let notif = decode_pubsub_notification(envelope)?;
    let trigger = GmailWakeupTrigger::from_notification(
        account_id,
        notif,
        envelope.message.message_id.clone(),
    );
    let seq = supervisor
        .notify_wakeup(trigger.account_id, trigger.domain)
        .await?;
    Ok((trigger, seq))
}

fn deserialize_string_or_u64<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrNum {
        Str(String),
        Num(u64),
    }
    match StringOrNum::deserialize(deserializer)? {
        StringOrNum::Str(s) => Ok(s),
        StringOrNum::Num(n) => Ok(n.to_string()),
    }
}
