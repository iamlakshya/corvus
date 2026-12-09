use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId, BindingId,
    ConnectedAccount, EndpointBinding, MtaId, MtaRelay, Page, PageCursor, Principal, PrincipalId,
    Profile, ProfileId,
};

use crate::StorageResult;
use crate::tx::{AuditUndoOp, IdempotencyRecord, IdempotencyReservation, StorageHealth};

/// Segregated persistence port for profiles, connected accounts, endpoint bindings,
/// MTA relays, principals, idempotency records, audit logs, and send approvals.
#[async_trait]
pub trait AccountAndPrincipalStore: Send + Sync {
    async fn health_check(&self) -> StorageResult<StorageHealth>;

    // Profiles
    async fn upsert_profile(&self, profile: &Profile) -> StorageResult<()>;
    async fn get_profile(&self, id: ProfileId) -> StorageResult<Option<Profile>>;
    async fn list_profiles(&self) -> StorageResult<Vec<Profile>>;
    async fn delete_profile(&self, id: ProfileId) -> StorageResult<bool>;

    // Connected accounts & endpoint bindings
    async fn upsert_account(&self, account: &ConnectedAccount) -> StorageResult<()>;
    async fn get_account(&self, id: AccountId) -> StorageResult<Option<ConnectedAccount>>;
    async fn list_accounts(
        &self,
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<ConnectedAccount>>;
    async fn delete_account(&self, id: AccountId) -> StorageResult<bool>;

    async fn upsert_binding(&self, binding: &EndpointBinding) -> StorageResult<()>;
    async fn list_bindings_for_account(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<EndpointBinding>>;
    async fn delete_binding(&self, id: BindingId) -> StorageResult<bool>;

    // Standalone MTA relays
    async fn upsert_mta_relay(&self, relay: &MtaRelay) -> StorageResult<()>;
    async fn get_mta_relay(&self, id: MtaId) -> StorageResult<Option<MtaRelay>>;
    async fn list_mta_relays(&self) -> StorageResult<Vec<MtaRelay>>;
    async fn delete_mta_relay(&self, id: MtaId) -> StorageResult<bool>;

    // Principals & tokens
    async fn upsert_principal(&self, principal: &Principal) -> StorageResult<()>;
    async fn get_principal(&self, id: PrincipalId) -> StorageResult<Option<Principal>>;
    async fn get_principal_by_token_hash(
        &self,
        token_hash: &str,
    ) -> StorageResult<Option<Principal>>;
    async fn list_principals(&self) -> StorageResult<Vec<Principal>>;
    async fn revoke_principal(
        &self,
        id: PrincipalId,
        revoked_at: DateTime<Utc>,
    ) -> StorageResult<bool>;

    // Idempotency deduplication
    /// Atomically reserves an idempotency key, replacing any entry expired as of `now`.
    async fn reserve_idempotency(
        &self,
        record: &IdempotencyRecord,
        now: DateTime<Utc>,
    ) -> StorageResult<IdempotencyReservation>;
    async fn complete_idempotency(
        &self,
        principal_id: PrincipalId,
        operation: &str,
        idempotency_key: &str,
        response_json: &serde_json::Value,
    ) -> StorageResult<()>;
    /// Marks an in-progress idempotency reservation as [`crate::IdempotencyState::Failed`].
    async fn fail_idempotency(
        &self,
        principal_id: PrincipalId,
        operation: &str,
        idempotency_key: &str,
    ) -> StorageResult<bool>;

    // Append-only audit log & 7-day reversible undo ops
    async fn append_audit(
        &self,
        entry: &AuditEntry,
        undo_op: Option<&AuditUndoOp>,
    ) -> StorageResult<()>;
    async fn get_audit_with_undo(
        &self,
        id: AuditId,
    ) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>>;
    async fn list_audit(
        &self,
        principal_id: Option<PrincipalId>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<AuditEntry>>;
    async fn mark_audit_undone(&self, id: AuditId, undone_at: DateTime<Utc>)
    -> StorageResult<bool>;

    // Send approvals & outbound rate accounting
    async fn create_approval(&self, request: &ApprovalRequest) -> StorageResult<()>;
    async fn get_approval(&self, id: ApprovalId) -> StorageResult<Option<ApprovalRequest>>;
    async fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<ApprovalRequest>>;
    async fn update_approval_status(
        &self,
        id: ApprovalId,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        reviewed_by: Option<PrincipalId>,
        review_note: Option<&str>,
        reviewed_at: DateTime<Utc>,
    ) -> StorageResult<bool>;
    async fn count_recent_sends(
        &self,
        principal_id: PrincipalId,
        since: DateTime<Utc>,
    ) -> StorageResult<u32>;
}
