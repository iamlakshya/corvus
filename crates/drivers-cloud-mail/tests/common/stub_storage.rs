#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! Minimal pure-Rust in-memory `StorageBundle` for cloud driver integration tests
//! (zero SQL or database-driver imports). Supports accounts, audit, idempotency,
//! automations (`MaybeSent`), outbox events, and `SyncSupervisor` wakeups.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId, BindingId,
    ConnectedAccount, EndpointBinding, MtaId, MtaRelay, Page, PageCursor, Principal, PrincipalId,
    Profile, ProfileId, ResourceDomain, WebhookId,
};
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, AutomationState, BackendCapabilities, BlobCasStore,
    BlobMeta, EventOutboxStore, IdempotencyRecord, IdempotencyReservation, NewOutboxEvent,
    OutboxEvent, ScheduledAutomation, ServerRuleMirror, StorageBundle, StorageHealth,
    StorageResult, SyncCheckpoint, SyncLease, WebhookDelivery, WebhookDeliveryOutcome,
    WebhookSubscription, WorkflowAndLeaseStore,
};

use super::stub_aux::{InMemoryMailStore, StubAux};

#[derive(Default)]
struct State {
    accounts: HashMap<AccountId, ConnectedAccount>,
    bindings: HashMap<BindingId, EndpointBinding>,
    audits: HashMap<AuditId, (AuditEntry, Option<AuditUndoOp>)>,
    automations: HashMap<String, ScheduledAutomation>,
    wakeups: HashMap<(AccountId, ResourceDomain), u64>,
    checkpoints: HashMap<(AccountId, ResourceDomain, String), SyncCheckpoint>,
    outbox_seq: u64,
    outbox_events: Vec<OutboxEvent>,
    blobs: HashMap<String, Bytes>,
}

pub struct MinimalInMemoryStorage {
    state: Mutex<State>,
    mail: Arc<InMemoryMailStore>,
    aux: Arc<StubAux>,
}

impl MinimalInMemoryStorage {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::new_with_page_size(None)
    }

    #[must_use]
    pub fn new_with_page_size(force_page_size: Option<usize>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            mail: Arc::new(InMemoryMailStore::new(force_page_size)),
            aux: Arc::new(StubAux),
        })
    }

    #[must_use]
    pub fn mail_store(&self) -> &InMemoryMailStore {
        &self.mail
    }

    #[must_use]
    pub fn into_bundle(self: &Arc<Self>) -> StorageBundle {
        StorageBundle {
            capabilities: BackendCapabilities::default(),
            accounts: Arc::clone(self) as Arc<dyn AccountAndPrincipalStore>,
            mail: Arc::clone(&self.mail) as Arc<dyn storage_core::MailStore>,
            search: Arc::clone(&self.aux) as Arc<dyn storage_core::SearchAndVectorStore>,
            calendar: Arc::clone(&self.aux) as Arc<dyn storage_core::CalendarStore>,
            contacts: Arc::clone(&self.aux) as Arc<dyn storage_core::ContactsStore>,
            files: Arc::clone(&self.aux) as Arc<dyn storage_core::FilesStore>,
            workflows: Arc::clone(self) as Arc<dyn WorkflowAndLeaseStore>,
            outbox: Arc::clone(self) as Arc<dyn EventOutboxStore>,
            vault: Arc::clone(&self.aux) as Arc<dyn storage_core::SecretVaultStore>,
            blobs: Arc::clone(self) as Arc<dyn BlobCasStore>,
            agent_mail: Arc::new(storage_core::UnavailableAgentMailboxStore),
        }
    }

    #[must_use]
    pub fn maybe_sent_count(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .automations
            .values()
            .filter(|j| j.state == AutomationState::MaybeSent)
            .count()
    }

    #[must_use]
    pub fn wakeup_seq(&self, account_id: AccountId, domain: ResourceDomain) -> u64 {
        *self
            .state
            .lock()
            .unwrap()
            .wakeups
            .get(&(account_id, domain))
            .unwrap_or(&0)
    }
}

#[async_trait]
impl AccountAndPrincipalStore for MinimalInMemoryStorage {
    async fn health_check(&self) -> StorageResult<StorageHealth> {
        Ok(StorageHealth {
            healthy: true,
            backend_name: "in-memory-cloud-test".to_owned(),
            schema_version: 1,
            capabilities: BackendCapabilities::default(),
            detail: None,
        })
    }
    async fn upsert_profile(&self, _p: &Profile) -> StorageResult<()> {
        Ok(())
    }
    async fn get_profile(&self, _id: ProfileId) -> StorageResult<Option<Profile>> {
        Ok(None)
    }
    async fn list_profiles(&self) -> StorageResult<Vec<Profile>> {
        Ok(Vec::new())
    }
    async fn delete_profile(&self, _id: ProfileId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_account(&self, account: &ConnectedAccount) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .accounts
            .insert(account.id, account.clone());
        Ok(())
    }
    async fn get_account(&self, id: AccountId) -> StorageResult<Option<ConnectedAccount>> {
        Ok(self.state.lock().unwrap().accounts.get(&id).cloned())
    }
    async fn list_accounts(
        &self,
        _profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<ConnectedAccount>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .accounts
            .values()
            .cloned()
            .collect())
    }
    async fn delete_account(&self, id: AccountId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().accounts.remove(&id).is_some())
    }
    async fn upsert_binding(&self, binding: &EndpointBinding) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .bindings
            .insert(binding.id, binding.clone());
        Ok(())
    }
    async fn list_bindings_for_account(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<EndpointBinding>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .bindings
            .values()
            .filter(|b| b.account_id == account_id)
            .cloned()
            .collect())
    }
    async fn delete_binding(&self, id: BindingId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().bindings.remove(&id).is_some())
    }
    async fn upsert_mta_relay(&self, _r: &MtaRelay) -> StorageResult<()> {
        Ok(())
    }
    async fn get_mta_relay(&self, _id: MtaId) -> StorageResult<Option<MtaRelay>> {
        Ok(None)
    }
    async fn list_mta_relays(&self) -> StorageResult<Vec<MtaRelay>> {
        Ok(Vec::new())
    }
    async fn delete_mta_relay(&self, _id: MtaId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_principal(&self, _p: &Principal) -> StorageResult<()> {
        Ok(())
    }
    async fn get_principal(&self, _id: PrincipalId) -> StorageResult<Option<Principal>> {
        Ok(None)
    }
    async fn get_principal_by_token_hash(&self, _h: &str) -> StorageResult<Option<Principal>> {
        Ok(None)
    }
    async fn list_principals(&self) -> StorageResult<Vec<Principal>> {
        Ok(Vec::new())
    }
    async fn revoke_principal(&self, _id: PrincipalId, _at: DateTime<Utc>) -> StorageResult<bool> {
        Ok(false)
    }
    async fn reserve_idempotency(
        &self,
        _r: &IdempotencyRecord,
        _now: DateTime<Utc>,
    ) -> StorageResult<IdempotencyReservation> {
        Ok(IdempotencyReservation::Acquired)
    }
    async fn complete_idempotency(
        &self,
        _pid: PrincipalId,
        _op: &str,
        _key: &str,
        _resp: &serde_json::Value,
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn fail_idempotency(
        &self,
        _pid: PrincipalId,
        _op: &str,
        _key: &str,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn append_audit(
        &self,
        entry: &AuditEntry,
        undo_op: Option<&AuditUndoOp>,
    ) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .audits
            .insert(entry.id, (entry.clone(), undo_op.cloned()));
        Ok(())
    }
    async fn get_audit_with_undo(
        &self,
        id: AuditId,
    ) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>> {
        Ok(self.state.lock().unwrap().audits.get(&id).cloned())
    }
    async fn list_audit(
        &self,
        _pid: Option<PrincipalId>,
        _aid: Option<AccountId>,
        _limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<AuditEntry>> {
        Ok(Page::empty())
    }
    async fn mark_audit_undone(&self, _id: AuditId, _at: DateTime<Utc>) -> StorageResult<bool> {
        Ok(false)
    }
    async fn create_approval(&self, _r: &ApprovalRequest) -> StorageResult<()> {
        Ok(())
    }
    async fn get_approval(&self, _id: ApprovalId) -> StorageResult<Option<ApprovalRequest>> {
        Ok(None)
    }
    async fn list_approvals(
        &self,
        _s: Option<ApprovalStatus>,
        _a: Option<AccountId>,
        _l: u32,
        _c: Option<&PageCursor>,
    ) -> StorageResult<Page<ApprovalRequest>> {
        Ok(Page::empty())
    }
    async fn update_approval_status(
        &self,
        _id: ApprovalId,
        _e: ApprovalStatus,
        _n: ApprovalStatus,
        _rb: Option<PrincipalId>,
        _rn: Option<&str>,
        _ra: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn count_recent_sends(
        &self,
        _principal_id: PrincipalId,
        _since: DateTime<Utc>,
    ) -> StorageResult<u32> {
        Ok(0)
    }
}

#[async_trait]
impl WorkflowAndLeaseStore for MinimalInMemoryStorage {
    async fn upsert_rule(&self, _r: &core_model::MailRule) -> StorageResult<()> {
        Ok(())
    }
    async fn get_rule(
        &self,
        _id: core_model::RuleId,
    ) -> StorageResult<Option<core_model::MailRule>> {
        Ok(None)
    }
    async fn list_rules(&self, _a: AccountId) -> StorageResult<Vec<core_model::MailRule>> {
        Ok(Vec::new())
    }
    async fn reorder_rules(&self, _a: AccountId, _ids: &[core_model::RuleId]) -> StorageResult<()> {
        Ok(())
    }
    async fn delete_rule(&self, _id: core_model::RuleId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_server_rule_mirror(&self, _m: &ServerRuleMirror) -> StorageResult<()> {
        Ok(())
    }
    async fn list_server_rule_mirrors(
        &self,
        _a: AccountId,
    ) -> StorageResult<Vec<ServerRuleMirror>> {
        Ok(Vec::new())
    }
    async fn delete_server_rule_mirror(&self, _r: core_model::RuleId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn get_auto_reply(
        &self,
        _a: AccountId,
    ) -> StorageResult<Option<core_model::AutoReplyConfig>> {
        Ok(None)
    }
    async fn compare_and_swap_auto_reply(
        &self,
        _c: &core_model::AutoReplyConfig,
        _e: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn upsert_snooze(&self, _s: &core_model::SnoozeRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_snooze(&self, _id: &str) -> StorageResult<Option<core_model::SnoozeRecord>> {
        Ok(None)
    }
    async fn list_due_snoozes(
        &self,
        _as_of: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<Vec<core_model::SnoozeRecord>> {
        Ok(Vec::new())
    }
    async fn update_snooze_state(
        &self,
        _id: &str,
        _s: core_model::SnoozeState,
        _u: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_reply_reminder(&self, _r: &core_model::ReplyReminder) -> StorageResult<()> {
        Ok(())
    }
    async fn get_reply_reminder(
        &self,
        _id: &str,
    ) -> StorageResult<Option<core_model::ReplyReminder>> {
        Ok(None)
    }
    async fn list_due_reply_reminders(
        &self,
        _as_of: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<Vec<core_model::ReplyReminder>> {
        Ok(Vec::new())
    }
    async fn update_reply_reminder_state(
        &self,
        _id: &str,
        _s: core_model::ReplyReminderState,
        _u: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn get_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<Option<SyncCheckpoint>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .checkpoints
            .get(&(account_id, domain, scope_key.to_owned()))
            .cloned())
    }
    async fn upsert_sync_checkpoint(&self, checkpoint: &SyncCheckpoint) -> StorageResult<()> {
        self.state.lock().unwrap().checkpoints.insert(
            (
                checkpoint.account_id,
                checkpoint.domain,
                checkpoint.scope_key.clone(),
            ),
            checkpoint.clone(),
        );
        Ok(())
    }
    async fn delete_sync_checkpoint(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        scope_key: &str,
    ) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .checkpoints
            .remove(&(account_id, domain, scope_key.to_owned()))
            .is_some())
    }
    async fn acquire_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        let pending = self.wakeup_seq(account_id, domain);
        Ok(Some(SyncLease {
            account_id,
            domain,
            holder_id: holder_id.to_owned(),
            lease_epoch: 1,
            expires_at: now + chrono::Duration::seconds(ttl_secs as i64),
            pending_wakeup_seq: pending,
            processed_wakeup_seq: 0,
        }))
    }
    async fn renew_sync_lease(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        holder_id: &str,
        lease_epoch: u64,
        now: DateTime<Utc>,
        ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        let pending = self.wakeup_seq(account_id, domain);
        Ok(Some(SyncLease {
            account_id,
            domain,
            holder_id: holder_id.to_owned(),
            lease_epoch,
            expires_at: now + chrono::Duration::seconds(ttl_secs as i64),
            pending_wakeup_seq: pending,
            processed_wakeup_seq: pending,
        }))
    }
    async fn release_sync_lease(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _h: &str,
        _e: u64,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn bump_wakeup_seq(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
    ) -> StorageResult<u64> {
        let mut guard = self.state.lock().unwrap();
        let entry = guard.wakeups.entry((account_id, domain)).or_insert(0);
        *entry += 1;
        Ok(*entry)
    }
    async fn ack_wakeup_seq(
        &self,
        _a: AccountId,
        _d: ResourceDomain,
        _e: u64,
        _p: u64,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn enqueue_automation(&self, job: &ScheduledAutomation) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .automations
            .insert(job.id.clone(), job.clone());
        Ok(())
    }
    async fn get_automation(&self, id: &str) -> StorageResult<Option<ScheduledAutomation>> {
        Ok(self.state.lock().unwrap().automations.get(id).cloned())
    }
    async fn claim_due_automations(
        &self,
        _w: &str,
        _now: DateTime<Utc>,
        _ttl: u64,
        _limit: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        Ok(Vec::new())
    }
    async fn complete_automation(&self, _id: &str, _c: &str) -> StorageResult<bool> {
        Ok(true)
    }
    async fn fail_automation(
        &self,
        _id: &str,
        _c: &str,
        _e: &str,
        _r: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn mark_automation_maybe_sent(
        &self,
        id: &str,
        _claim_token: &str,
        reason: &str,
    ) -> StorageResult<bool> {
        let mut guard = self.state.lock().unwrap();
        if let Some(job) = guard.automations.get_mut(id) {
            job.state = AutomationState::MaybeSent;
            job.last_error = Some(reason.to_owned());
            return Ok(true);
        }
        Ok(false)
    }
    async fn cancel_automation(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl EventOutboxStore for MinimalInMemoryStorage {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent> {
        let mut guard = self.state.lock().unwrap();
        guard.outbox_seq += 1;
        let out = event.clone().into_event(guard.outbox_seq);
        guard.outbox_events.push(out.clone());
        Ok(out)
    }
    async fn list_events_after(
        &self,
        _after_seq: u64,
        _limit: u32,
    ) -> StorageResult<Vec<OutboxEvent>> {
        Ok(Vec::new())
    }
    async fn min_retained_seq(&self) -> StorageResult<Option<u64>> {
        Ok(Some(1))
    }
    async fn upsert_webhook(&self, _w: &WebhookSubscription) -> StorageResult<()> {
        Ok(())
    }
    async fn get_webhook(&self, _id: WebhookId) -> StorageResult<Option<WebhookSubscription>> {
        Ok(None)
    }
    async fn list_webhooks(&self) -> StorageResult<Vec<WebhookSubscription>> {
        Ok(Vec::new())
    }
    async fn delete_webhook(&self, _id: WebhookId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn enqueue_webhook_delivery(&self, _d: &WebhookDelivery) -> StorageResult<()> {
        Ok(())
    }
    async fn claim_due_webhook_deliveries(
        &self,
        _worker_id: &str,
        _now: DateTime<Utc>,
        _lease_ttl_secs: u64,
        _limit: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        Ok(Vec::new())
    }
    async fn record_webhook_delivery_result(
        &self,
        _id: &str,
        _claim_token: &str,
        _outcome: &WebhookDeliveryOutcome<'_>,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn list_webhook_deliveries(
        &self,
        _id: WebhookId,
        _limit: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        Ok(Vec::new())
    }
}

#[async_trait]
impl BlobCasStore for MinimalInMemoryStorage {
    async fn put_bytes(&self, bytes: Bytes) -> StorageResult<BlobMeta> {
        let len = bytes.len() as u64;
        let key = format!("blob-{len}");
        self.state.lock().unwrap().blobs.insert(key.clone(), bytes);
        Ok(BlobMeta {
            sha256: key,
            size_bytes: len,
            ref_count: 1,
            pinned: false,
            created_at: Utc::now(),
        })
    }
    async fn get_bytes(&self, sha256: &str) -> StorageResult<Option<Bytes>> {
        Ok(self.state.lock().unwrap().blobs.get(sha256).cloned())
    }
    async fn stat(&self, sha256: &str) -> StorageResult<Option<BlobMeta>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .blobs
            .get(sha256)
            .map(|b| BlobMeta {
                sha256: sha256.to_owned(),
                size_bytes: b.len() as u64,
                ref_count: 1,
                pinned: false,
                created_at: Utc::now(),
            }))
    }
    async fn increment_ref(&self, _sha256: &str) -> StorageResult<u64> {
        Ok(1)
    }
    async fn decrement_ref(&self, _sha256: &str) -> StorageResult<u64> {
        Ok(0)
    }
    async fn set_pinned(&self, _sha256: &str, _pinned: bool) -> StorageResult<()> {
        Ok(())
    }
    async fn sweep_unreferenced(
        &self,
        _older_than: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<u64> {
        Ok(0)
    }
}
