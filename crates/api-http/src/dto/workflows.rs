//! Workflows (Snooze, Reminders, Blocked Senders), Approvals, Audit, Events, and Webhooks DTOs.

use chrono::{DateTime, Utc};
use core_model::{
    ApprovalRequest, ApprovalStatus, AuditEntry, ReplyReminder, ReplyReminderState, SnoozeRecord,
    SnoozeState,
};
use engine::ApprovedSendOutcome;
use serde::{Deserialize, Serialize};
use storage_core::{OutboxEvent, WebhookPayloadMode, WebhookSubscription};
use utoipa::ToSchema;

use crate::dto::actor_kind_to_str;
use crate::problem::{ApiError, policy_layer_name};

/// Request payload for `POST /v1/accounts/{acc}/threads/{id}/snooze`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SnoozeThreadRequest {
    pub snooze_until: DateTime<Utc>,
    /// Brings the thread back early when someone answers (default `true`).
    #[serde(default = "default_true")]
    pub unsnooze_on_reply: bool,
}

fn default_true() -> bool {
    true
}

/// Snooze record wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SnoozeDto {
    pub id: String,
    pub account_id: String,
    pub thread_id: String,
    pub snooze_until: DateTime<Utc>,
    pub unsnooze_on_reply: bool,
    /// `active`, `unsnoozed_due`, `unsnoozed_reply`, or `unsnoozed_manual`.
    pub state: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<SnoozeRecord> for SnoozeDto {
    fn from(s: SnoozeRecord) -> Self {
        Self {
            id: s.id,
            account_id: s.account_id.to_string(),
            thread_id: s.thread_id.to_string(),
            snooze_until: s.snooze_until,
            unsnooze_on_reply: s.unsnooze_on_reply,
            state: match s.state {
                SnoozeState::Active => "active",
                SnoozeState::UnsnoozedDue => "unsnoozed_due",
                SnoozeState::UnsnoozedReply => "unsnoozed_reply",
                SnoozeState::UnsnoozedManual => "unsnoozed_manual",
            }
            .to_owned(),
            created_at: s.created_at,
            updated_at: s.updated_at,
        }
    }
}

/// Request payload for `POST /v1/accounts/{acc}/messages/{id}/reminder`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ArmReminderRequest {
    pub remind_at: DateTime<Utc>,
}

/// Reply reminder wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReplyReminderDto {
    pub id: String,
    pub account_id: String,
    pub message_id: String,
    pub thread_id: String,
    pub remind_at: DateTime<Utc>,
    /// `armed`, `replied`, `triggered`, or `cancelled`.
    pub state: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<ReplyReminder> for ReplyReminderDto {
    fn from(r: ReplyReminder) -> Self {
        Self {
            id: r.id,
            account_id: r.account_id.to_string(),
            message_id: r.message_id.to_string(),
            thread_id: r.thread_id.to_string(),
            remind_at: r.remind_at,
            state: match r.state {
                ReplyReminderState::Armed => "armed",
                ReplyReminderState::Replied => "replied",
                ReplyReminderState::Triggered => "triggered",
                ReplyReminderState::Cancelled => "cancelled",
            }
            .to_owned(),
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

/// Request payload for `POST /v1/accounts/{acc}/blocked-senders`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BlockSenderRequest {
    pub address: String,
}

/// Response returned when blocking a sender (includes 7-day undoable `audit_id`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BlockSenderResponse {
    /// Undoes the block with `POST /v1/audit/{id}/undo`, for 7 days.
    pub audit_id: String,
    pub address: String,
}

/// Outbound approval request wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApprovalDto {
    pub id: String,
    pub account_id: String,
    pub requested_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_id: Option<String>,
    pub recipients: Vec<String>,
    pub subject: String,
    pub payload_sha256: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_note: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_at: Option<DateTime<Utc>>,
}

impl From<ApprovalRequest> for ApprovalDto {
    fn from(a: ApprovalRequest) -> Self {
        Self {
            id: a.id.to_string(),
            account_id: a.account_id.to_string(),
            requested_by: a.requested_by.to_string(),
            draft_id: a.draft_id.map(|d| d.to_string()),
            recipients: a.recipients,
            subject: a.subject,
            payload_sha256: a.payload_sha256,
            status: match a.status {
                ApprovalStatus::Pending => "pending",
                ApprovalStatus::Approved => "approved",
                ApprovalStatus::Rejected => "rejected",
                ApprovalStatus::Expired => "expired",
                ApprovalStatus::Dispatched => "dispatched",
            }
            .to_owned(),
            reviewed_by: a.reviewed_by.map(|p| p.to_string()),
            review_note: a.review_note,
            created_at: a.created_at,
            expires_at: a.expires_at,
            reviewed_at: a.reviewed_at,
        }
    }
}

/// Paginated list of outbound approval requests.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApprovalPageDto {
    pub items: Vec<ApprovalDto>,
    /// Pass as `cursor` to get the next page. Absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_estimate: Option<u64>,
}

/// Review payload for approving or rejecting an outbound send request.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ApprovalReviewRequest {
    #[serde(default)]
    pub review_note: Option<String>,
}

/// Outcome returned by `POST /v1/approvals/{id}/approve`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApprovedSendResponse {
    pub approval: ApprovalDto,
    pub audit_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_submission_id: Option<String>,
    pub sent_copy_filed: bool,
}

impl From<ApprovedSendOutcome> for ApprovedSendResponse {
    fn from(o: ApprovedSendOutcome) -> Self {
        Self {
            approval: o.approval.into(),
            audit_id: o.audit_id.to_string(),
            remote_message_id: o.send_result.remote_message_id,
            remote_submission_id: o.send_result.remote_submission_id,
            sent_copy_filed: o.send_result.sent_copy_filed,
        }
    }
}

/// Append-only audit log entry wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditEntryDto {
    pub id: String,
    pub principal_id: String,
    pub actor_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub operation: String,
    pub resource_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violated_layer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_capability: Option<String>,
    pub undoable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undone_at: Option<DateTime<Utc>>,
    pub occurred_at: DateTime<Utc>,
}

impl From<AuditEntry> for AuditEntryDto {
    fn from(e: AuditEntry) -> Self {
        Self {
            id: e.id.to_string(),
            principal_id: e.principal_id.to_string(),
            actor_kind: actor_kind_to_str(e.actor_kind).to_owned(),
            account_id: e.account_id.map(|a| a.to_string()),
            operation: e.operation,
            resource_kind: e.resource_kind,
            resource_id: e.resource_id,
            allowed: e.allowed,
            violated_layer: e.violated_layer.map(|l| policy_layer_name(l).to_owned()),
            required_capability: e.required_capability,
            undoable: e.undoable,
            undone_at: e.undone_at,
            occurred_at: e.occurred_at,
        }
    }
}

/// Paginated list of audit entries.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditPageDto {
    pub items: Vec<AuditEntryDto>,
    /// Pass as `cursor` to get the next page. Absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_estimate: Option<u64>,
}

/// Real-time outbox event envelope delivered over SSE (`GET /v1/events/stream`) and WebSocket (`GET /v1/ws`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OutboxEventDto {
    pub seq: u64,
    pub id: String,
    pub event_type: String,
    pub schema_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    pub resource_kind: String,
    pub resource_id: String,
    pub payload: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
}

impl From<OutboxEvent> for OutboxEventDto {
    fn from(e: OutboxEvent) -> Self {
        Self {
            seq: e.seq,
            id: e.id.to_string(),
            event_type: e.event_type,
            schema_version: e.schema_version,
            account_id: e.account_id.map(|a| a.to_string()),
            resource_kind: e.resource_kind,
            resource_id: e.resource_id,
            payload: e.payload_json,
            occurred_at: e.occurred_at,
        }
    }
}

/// Webhook subscription wire representation (never exposes sealed ciphertext or plaintext secret).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WebhookDto {
    pub id: String,
    pub url: String,
    pub has_previous_secret: bool,
    pub event_types: Vec<String>,
    pub account_ids: Vec<String>,
    pub payload_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter_expr: Option<String>,
    pub enabled: bool,
    pub consecutive_failures: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<WebhookSubscription> for WebhookDto {
    fn from(w: WebhookSubscription) -> Self {
        Self {
            id: w.id.to_string(),
            url: w.url,
            has_previous_secret: w.previous_secret_ref.is_some(),
            event_types: w.event_types,
            account_ids: w.account_ids.into_iter().map(|a| a.to_string()).collect(),
            payload_mode: match w.payload_mode {
                WebhookPayloadMode::Thin => "thin",
                WebhookPayloadMode::Context => "context",
            }
            .to_owned(),
            filter_expr: w.filter_expr,
            enabled: w.enabled,
            consecutive_failures: w.consecutive_failures,
            created_at: w.created_at,
            updated_at: w.updated_at,
        }
    }
}

/// Request payload for `POST /v1/webhooks`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateWebhookRequest {
    pub url: String,
    #[serde(default)]
    pub event_types: Vec<String>,
    #[serde(default)]
    pub account_ids: Vec<String>,
    /// `thin` (default) or `context` (hydrated payload; requires `webhooks:write:context`).
    #[serde(default = "default_thin")]
    pub payload_mode: String,
    #[serde(default)]
    pub filter_expr: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_thin() -> String {
    "thin".to_owned()
}

/// Request payload for `PATCH /v1/webhooks/{id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PatchWebhookRequest {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub event_types: Option<Vec<String>>,
    #[serde(default)]
    pub account_ids: Option<Vec<String>>,
    #[serde(default)]
    pub payload_mode: Option<String>,
    #[serde(default)]
    pub filter_expr: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Response returned on webhook creation or secret rotation containing the plaintext Standard Webhooks v1 secret.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct WebhookWithSecretResponse {
    pub webhook: WebhookDto,
    /// Standard Webhooks v1 signing secret (`whsec_<base64>`), shown ONLY on create/rotate.
    pub signing_secret: String,
}

impl std::fmt::Debug for WebhookWithSecretResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookWithSecretResponse")
            .field("webhook", &self.webhook)
            .field("signing_secret", &"[REDACTED]")
            .finish()
    }
}

pub fn parse_approval_status(raw: &str) -> Result<ApprovalStatus, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pending" => Ok(ApprovalStatus::Pending),
        "approved" => Ok(ApprovalStatus::Approved),
        "rejected" => Ok(ApprovalStatus::Rejected),
        "expired" => Ok(ApprovalStatus::Expired),
        "dispatched" => Ok(ApprovalStatus::Dispatched),
        other => Err(ApiError::bad_request(
            "approval.invalid_status",
            format!("unknown approval status '{other}'"),
        )),
    }
}

pub fn parse_webhook_payload_mode(raw: &str) -> Result<WebhookPayloadMode, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "thin" => Ok(WebhookPayloadMode::Thin),
        "context" => Ok(WebhookPayloadMode::Context),
        other => Err(ApiError::bad_request(
            "webhook.invalid_payload_mode",
            format!("unknown payload_mode '{other}'; expected thin or context"),
        )),
    }
}
