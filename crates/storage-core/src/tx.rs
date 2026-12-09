use chrono::{DateTime, Utc};
use core_model::{AuditId, PrincipalId};
use serde::{Deserialize, Serialize};

/// Health probe output returned by a storage adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageHealth {
    pub backend_name: String,
    pub healthy: bool,
    pub schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Feature flags advertised by a concrete storage backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub native_vector_index: bool,
    pub cross_process_notify: bool,
    pub multi_writer_leases: bool,
}

/// Lifecycle state of a persisted [`IdempotencyRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdempotencyState {
    InProgress,
    Completed,
    Failed,
}

/// Deduplication record keyed by `(principal_id, operation, idempotency_key)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub principal_id: PrincipalId,
    pub operation: String,
    pub idempotency_key: String,
    pub request_payload_sha256: String,
    pub state: IdempotencyState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_json: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Reversible mutation payload attached to an [`core_model::AuditEntry`] for 7-day undo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditUndoOp {
    pub audit_id: AuditId,
    pub op_kind: String,
    pub inverse_payload_json: serde_json::Value,
    pub expires_at: DateTime<Utc>,
}
