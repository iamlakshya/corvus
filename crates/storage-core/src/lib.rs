#![forbid(unsafe_code)]

//! Database-agnostic SOLID storage ports for Corvus.
//!
//! This crate has **zero** database-driver (`sqlx`, `rusqlite`) or network
//! (`reqwest`, `tokio::net`) dependencies. Every storage adapter (`storage-sqlite`,
//! `storage-postgres`, `blob-cas`) implements these segregated traits and is
//! verified against the shared `storage-conformance` Liskov contract suite.

use std::sync::Arc;

use thiserror::Error;

pub mod accounts;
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
pub use calendar::CalendarStore;
pub use cas_vault::{
    BlobCasStore, BlobMeta, SealedSecret, SecretAad, SecretPurpose, SecretVaultStore,
};
pub use contacts::ContactsStore;
pub use files::FilesStore;
pub use mail::{LocatorKind, LocatorRecord, MailStore, MessageListFilter, ThreadListFilter};
pub use outbox::{
    EventOutboxStore, NewOutboxEvent, OutboxEvent, WebhookDelivery, WebhookDeliveryState,
    WebhookPayloadMode, WebhookSubscription,
};
pub use search::{
    AffinityBoost, FusedSearchHit, LexicalHit, RrfConfig, SearchAndVectorStore, VectorHit,
    compute_rrf_fusion,
};
pub use tx::{
    AuditUndoOp, BackendCapabilities, IdempotencyRecord, IdempotencyState, StorageHealth,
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

/// Composition bundle wiring all 10 segregated storage ports into `crates/engine`.
#[derive(Clone)]
pub struct StorageBundle {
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn storage_bundle_and_all_10_ports_are_object_safe_send_sync() {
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
    }
}
