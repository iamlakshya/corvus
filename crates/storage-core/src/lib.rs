#![forbid(unsafe_code)]

//! Database-agnostic storage traits for Corvus.
//!
//! This crate has **zero** database-driver (`sqlx`, `rusqlite`) or network
//! (`reqwest`, `tokio::net`) dependencies. Every storage adapter (`storage-sqlite`,
//! `storage-postgres`, `blob-cas`) implements these storage traits and is
//! verified against the shared `storage-conformance` suite.

use std::sync::Arc;

use core_model::CorvusError;
use thiserror::Error;

pub mod accounts;
pub mod agent_mail;
pub mod calendar;
pub mod cas_vault;
pub mod contacts;
pub mod files;
pub mod mail;
pub mod outbox;
pub mod search;
pub mod tx;
pub mod workflows;

pub use accounts::AccountAndPrincipalStore;
pub use agent_mail::{
    AgentBlobRecord, AgentInboxFilter, AgentMailboxFilter, AgentMailboxStore,
    UnavailableAgentMailboxStore,
};
pub use calendar::CalendarStore;
pub use cas_vault::{
    BlobCasStore, BlobMeta, SealedSecret, SecretAad, SecretPurpose, SecretVaultStore,
};
pub use contacts::ContactsStore;
pub use files::FilesStore;
pub use mail::{
    ContainerCounts, DEFAULT_PAGE_LIMIT, LocatorKind, LocatorRecord, MailStore, MessageListFilter,
    ThreadListFilter,
};
pub use outbox::{
    EventOutboxStore, NewOutboxEvent, OutboxEvent, WebhookDelivery, WebhookDeliveryOutcome,
    WebhookDeliveryState, WebhookPayloadMode, WebhookSubscription,
};
pub use search::{
    AffinityBoost, FusedSearchHit, LexicalHit, QueryEmbedding, RrfConfig, SearchAndVectorStore,
    VectorHit, compute_rrf_fusion,
};
pub use tx::{
    AuditUndoOp, BackendCapabilities, IdempotencyRecord, IdempotencyReservation, IdempotencyState,
    StorageHealth,
};
pub use workflows::{
    AutomationKind, AutomationState, ScheduledAutomation, ServerRuleMirror, SyncCheckpoint,
    SyncLease, WorkflowAndLeaseStore,
};

/// Canonical error returned by all `storage-core` ports.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StorageError {
    #[error("{entity} '{id}' not found")]
    NotFound { entity: &'static str, id: String },

    #[error("storage conflict: {detail}")]
    Conflict { detail: String },

    #[error("precondition failed: {detail}")]
    PreconditionFailed { detail: String },

    #[error("serialization error: {detail}")]
    Serialization { detail: String },

    #[error("storage backend unavailable: {detail}")]
    Unavailable { detail: String },

    #[error("invalid storage input: {detail}")]
    InvalidInput { detail: String },

    #[error("internal storage error: {detail}")]
    Internal { detail: String },
}

/// Convenience result alias for all `storage-core` trait methods.
pub type StorageResult<T> = Result<T, StorageError>;

impl From<StorageError> for CorvusError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::NotFound { entity, id } => Self::NotFound {
                resource: entity,
                id,
            },
            StorageError::Conflict { detail } => Self::Conflict {
                code: "storage.conflict".to_owned(),
                detail,
            },
            StorageError::PreconditionFailed { detail } => Self::Conflict {
                code: "storage.precondition_failed".to_owned(),
                detail,
            },
            StorageError::InvalidInput { detail } => Self::Validation {
                code: "storage.invalid_input".to_owned(),
                detail,
            },
            StorageError::Serialization { detail }
            | StorageError::Unavailable { detail }
            | StorageError::Internal { detail } => Self::Internal { detail },
        }
    }
}

/// Composition bundle wiring all 11 storage traits into `crates/engine`.
#[derive(Clone)]
pub struct StorageBundle {
    pub capabilities: BackendCapabilities,
    pub accounts: Arc<dyn AccountAndPrincipalStore>,
    pub mail: Arc<dyn MailStore>,
    pub search: Arc<dyn SearchAndVectorStore>,
    pub calendar: Arc<dyn CalendarStore>,
    pub contacts: Arc<dyn ContactsStore>,
    pub files: Arc<dyn FilesStore>,
    pub workflows: Arc<dyn WorkflowAndLeaseStore>,
    pub outbox: Arc<dyn EventOutboxStore>,
    pub vault: Arc<dyn SecretVaultStore>,
    pub blobs: Arc<dyn BlobCasStore>,
    pub agent_mail: Arc<dyn AgentMailboxStore>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn storage_bundle_and_all_11_ports_are_object_safe_send_sync() {
        assert_send_sync::<StorageBundle>();
        assert_send_sync::<Arc<dyn AccountAndPrincipalStore>>();
        assert_send_sync::<Arc<dyn MailStore>>();
        assert_send_sync::<Arc<dyn SearchAndVectorStore>>();
        assert_send_sync::<Arc<dyn CalendarStore>>();
        assert_send_sync::<Arc<dyn ContactsStore>>();
        assert_send_sync::<Arc<dyn FilesStore>>();
        assert_send_sync::<Arc<dyn WorkflowAndLeaseStore>>();
        assert_send_sync::<Arc<dyn EventOutboxStore>>();
        assert_send_sync::<Arc<dyn SecretVaultStore>>();
        assert_send_sync::<Arc<dyn BlobCasStore>>();
        assert_send_sync::<Arc<dyn AgentMailboxStore>>();
        let _stub: Arc<dyn AgentMailboxStore> = Arc::new(UnavailableAgentMailboxStore);
    }

    #[test]
    fn storage_error_maps_to_canonical_corvus_error_status_codes() {
        let nf = CorvusError::from(StorageError::NotFound {
            entity: "draft",
            id: "dft_123".to_owned(),
        })
        .to_problem_detail();
        assert_eq!(nf.status, 404);

        let conflict = CorvusError::from(StorageError::PreconditionFailed {
            detail: "cas mismatch".to_owned(),
        })
        .to_problem_detail();
        assert_eq!(conflict.status, 409);
        assert_eq!(conflict.code, "storage.precondition_failed");

        let bad = CorvusError::from(StorageError::InvalidInput {
            detail: "bad cursor".to_owned(),
        })
        .to_problem_detail();
        assert_eq!(bad.status, 422);

        let unavail = CorvusError::from(StorageError::Unavailable {
            detail: "pool exhausted".to_owned(),
        })
        .to_problem_detail();
        assert_eq!(unavail.status, 500);
    }
}
