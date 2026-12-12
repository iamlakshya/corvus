#![allow(clippy::expect_used, clippy::unwrap_used)]

//! In-memory `AccountAndPrincipalStore`, `EventOutboxStore`, and `BlobCasStore`
//! implementation for fast engine integration tests.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AttachmentId, AttachmentMeta,
    AuditEntry, AuditId, AutoReplyConfig, BindingId, ConnectedAccount, Container, ContainerId,
    Draft, DraftId, EmailTemplate, EndpointBinding, Label, LabelId, MailRule, Message, MessageBody,
    MessageId, MtaId, MtaRelay, Page, PageCursor, Principal, PrincipalId, Profile, ProfileId,
    ReplyReminder, ResourceDomain, ReturnedReceipt, RuleId, SenderIdentity, Signature,
    SnoozeRecord, Thread, ThreadId, TransferId, TransferJob, WebhookId,
};
use sha2::{Digest, Sha256};
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, BackendCapabilities, BlobCasStore, BlobMeta,
    EventOutboxStore, IdempotencyRecord, IdempotencyReservation, IdempotencyState, LocatorKind,
    LocatorRecord, MailStore, NewOutboxEvent, OutboxEvent, ScheduledAutomation, ServerRuleMirror,
    StorageBundle, StorageHealth, StorageResult, SyncCheckpoint, SyncLease, WebhookDelivery,
    WebhookDeliveryOutcome, WebhookSubscription, WorkflowAndLeaseStore,
};

use super::in_memory_agent_mail::AgentMailState;
use super::in_memory_search::{EmbeddingDoc, LexicalDoc};
use super::in_memory_stubs::StubAuxiliaryStores;

#[derive(Default)]
pub(super) struct State {
    pub profiles: HashMap<ProfileId, Profile>,
    pub accounts: HashMap<AccountId, ConnectedAccount>,
    pub bindings: HashMap<BindingId, EndpointBinding>,
    pub mta_relays: HashMap<MtaId, MtaRelay>,
    pub principals: HashMap<PrincipalId, Principal>,
    pub idempotency: HashMap<(PrincipalId, String, String), IdempotencyRecord>,
    pub audits: Vec<(AuditEntry, Option<AuditUndoOp>)>,
    pub approvals: HashMap<ApprovalId, ApprovalRequest>,

    pub containers: HashMap<ContainerId, Container>,
    pub labels: HashMap<LabelId, Label>,
    pub identities: HashMap<String, SenderIdentity>,
    pub signatures: HashMap<String, Signature>,
    pub templates: HashMap<String, EmailTemplate>,
    pub blocked_senders: HashMap<AccountId, BTreeSet<String>>,
    pub threads: HashMap<ThreadId, Thread>,
    pub messages: HashMap<MessageId, Message>,
    pub bodies: HashMap<MessageId, MessageBody>,
    pub drafts: HashMap<DraftId, Draft>,
    pub attachments: HashMap<AttachmentId, AttachmentMeta>,
    pub transfers: HashMap<TransferId, TransferJob>,
    pub receipts: HashMap<MessageId, ReturnedReceipt>,
    pub locators: HashMap<(AccountId, LocatorKind, String), LocatorRecord>,

    pub rules: HashMap<RuleId, MailRule>,
    pub rule_mirrors: HashMap<RuleId, ServerRuleMirror>,
    pub auto_replies: HashMap<AccountId, AutoReplyConfig>,
    pub snoozes: HashMap<String, SnoozeRecord>,
    pub reminders: HashMap<String, ReplyReminder>,
    pub checkpoints: HashMap<(AccountId, ResourceDomain, String), SyncCheckpoint>,
    pub leases: HashMap<(AccountId, ResourceDomain), SyncLease>,
    pub automations: HashMap<String, ScheduledAutomation>,

    pub events: Vec<OutboxEvent>,
    pub webhooks: HashMap<WebhookId, WebhookSubscription>,
    pub deliveries: HashMap<String, WebhookDelivery>,
    pub blobs: HashMap<String, (Bytes, BlobMeta)>,

    pub lexical_index: HashMap<MessageId, LexicalDoc>,
    pub embeddings: HashMap<(MessageId, String), EmbeddingDoc>,
    pub saved_searches: HashMap<String, core_model::SavedSearch>,

    pub agent_mail: AgentMailState,
}

#[derive(Clone, Default)]
pub struct InMemoryStorage {
    pub(super) state: Arc<Mutex<State>>,
}

impl InMemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn into_bundle(self) -> StorageBundle {
        let shared = Arc::new(self);
        let stubs = Arc::new(StubAuxiliaryStores);
        StorageBundle {
            capabilities: BackendCapabilities::default(),
            accounts: Arc::clone(&shared) as Arc<dyn AccountAndPrincipalStore>,
            mail: Arc::clone(&shared) as Arc<dyn MailStore>,
            search: Arc::clone(&shared) as Arc<dyn storage_core::SearchAndVectorStore>,
            calendar: Arc::clone(&stubs) as Arc<dyn storage_core::CalendarStore>,
            contacts: Arc::clone(&stubs) as Arc<dyn storage_core::ContactsStore>,
            files: Arc::clone(&stubs) as Arc<dyn storage_core::FilesStore>,
            workflows: Arc::clone(&shared) as Arc<dyn WorkflowAndLeaseStore>,
            outbox: Arc::clone(&shared) as Arc<dyn EventOutboxStore>,
            vault: stubs as Arc<dyn storage_core::SecretVaultStore>,
            blobs: Arc::clone(&shared) as Arc<dyn BlobCasStore>,
            agent_mail: shared as Arc<dyn storage_core::AgentMailboxStore>,
        }
    }
}

#[async_trait]
impl AccountAndPrincipalStore for InMemoryStorage {
    async fn health_check(&self) -> StorageResult<StorageHealth> {
        Ok(StorageHealth {
            backend_name: "in-memory-test".to_owned(),
            healthy: true,
            schema_version: 1,
            capabilities: BackendCapabilities::default(),
            detail: None,
        })
    }

    async fn upsert_profile(&self, profile: &Profile) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .profiles
            .insert(profile.id, profile.clone());
        Ok(())
    }

    async fn get_profile(&self, id: ProfileId) -> StorageResult<Option<Profile>> {
        Ok(self.state.lock().unwrap().profiles.get(&id).cloned())
    }

    async fn list_profiles(&self) -> StorageResult<Vec<Profile>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .profiles
            .values()
            .cloned()
            .collect())
    }

    async fn delete_profile(&self, id: ProfileId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().profiles.remove(&id).is_some())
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
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<ConnectedAccount>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .accounts
            .values()
            .filter(|a| profile_id.is_none_or(|pid| a.profile_ids.contains(&pid)))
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

    async fn upsert_mta_relay(&self, relay: &MtaRelay) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .mta_relays
            .insert(relay.id, relay.clone());
        Ok(())
    }

    async fn get_mta_relay(&self, id: MtaId) -> StorageResult<Option<MtaRelay>> {
        Ok(self.state.lock().unwrap().mta_relays.get(&id).cloned())
    }

    async fn list_mta_relays(&self) -> StorageResult<Vec<MtaRelay>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .mta_relays
            .values()
            .cloned()
            .collect())
    }

    async fn delete_mta_relay(&self, id: MtaId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().mta_relays.remove(&id).is_some())
    }

    async fn upsert_principal(&self, principal: &Principal) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .principals
            .insert(principal.id, principal.clone());
        Ok(())
    }

    async fn get_principal(&self, id: PrincipalId) -> StorageResult<Option<Principal>> {
        Ok(self.state.lock().unwrap().principals.get(&id).cloned())
    }

    async fn get_principal_by_token_hash(
        &self,
        token_hash: &str,
    ) -> StorageResult<Option<Principal>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .principals
            .values()
            .find(|p| p.token_hash == token_hash)
            .cloned())
    }

    async fn list_principals(&self) -> StorageResult<Vec<Principal>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .principals
            .values()
            .cloned()
            .collect())
    }

    async fn revoke_principal(
        &self,
        id: PrincipalId,
        revoked_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(p) = st.principals.get_mut(&id) {
            p.revoked = true;
            p.updated_at = revoked_at;
            return Ok(true);
        }
        Ok(false)
    }

    async fn reserve_idempotency(
        &self,
        record: &IdempotencyRecord,
        now: DateTime<Utc>,
    ) -> StorageResult<IdempotencyReservation> {
        let mut st = self.state.lock().unwrap();
        let key = (
            record.principal_id,
            record.operation.clone(),
            record.idempotency_key.clone(),
        );
        if let Some(existing) = st.idempotency.get(&key)
            && existing.expires_at > now
        {
            return Ok(IdempotencyReservation::Existing(existing.clone()));
        }
        st.idempotency.insert(key, record.clone());
        Ok(IdempotencyReservation::Acquired)
    }

    async fn complete_idempotency(
        &self,
        principal_id: PrincipalId,
        operation: &str,
        idempotency_key: &str,
        response_json: &serde_json::Value,
    ) -> StorageResult<()> {
        let mut st = self.state.lock().unwrap();
        let key = (
            principal_id,
            operation.to_owned(),
            idempotency_key.to_owned(),
        );
        if let Some(rec) = st.idempotency.get_mut(&key) {
            rec.state = IdempotencyState::Completed;
            rec.response_json = Some(response_json.clone());
        }
        Ok(())
    }

    async fn fail_idempotency(
        &self,
        principal_id: PrincipalId,
        operation: &str,
        idempotency_key: &str,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        let key = (
            principal_id,
            operation.to_owned(),
            idempotency_key.to_owned(),
        );
        if let Some(rec) = st.idempotency.get_mut(&key) {
            rec.state = IdempotencyState::Failed;
            return Ok(true);
        }
        Ok(false)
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
            .push((entry.clone(), undo_op.cloned()));
        Ok(())
    }

    async fn get_audit_with_undo(
        &self,
        id: AuditId,
    ) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .audits
            .iter()
            .find(|(e, _)| e.id == id)
            .cloned())
    }

    async fn list_audit(
        &self,
        principal_id: Option<PrincipalId>,
        account_id: Option<AccountId>,
        limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<AuditEntry>> {
        let st = self.state.lock().unwrap();
        let all: Vec<AuditEntry> = st
            .audits
            .iter()
            .rev()
            .map(|(e, _)| e)
            .filter(|e| principal_id.is_none_or(|pid| e.principal_id == pid))
            .filter(|e| account_id.is_none_or(|aid| e.account_id == Some(aid)))
            .cloned()
            .collect();
        let take = limit as usize;
        let has_more = all.len() > take;
        let items: Vec<AuditEntry> = all.into_iter().take(take).collect();
        let next_cursor = if has_more {
            items.last().map(|last| {
                PageCursor::new(format!(
                    "{{\"k\":\"{}\",\"id\":\"{}\"}}",
                    last.occurred_at.to_rfc3339(),
                    last.id
                ))
            })
        } else {
            None
        };
        let total = next_cursor.is_none().then_some(items.len() as u64);
        Ok(Page::new(items, next_cursor, total))
    }

    async fn mark_audit_undone(
        &self,
        id: AuditId,
        undone_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        for (e, _) in &mut st.audits {
            if e.id == id && e.undone_at.is_none() {
                e.undone_at = Some(undone_at);
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn create_approval(&self, request: &ApprovalRequest) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .approvals
            .insert(request.id, request.clone());
        Ok(())
    }

    async fn get_approval(&self, id: ApprovalId) -> StorageResult<Option<ApprovalRequest>> {
        Ok(self.state.lock().unwrap().approvals.get(&id).cloned())
    }

    async fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
        account_id: Option<AccountId>,
        limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<ApprovalRequest>> {
        let st = self.state.lock().unwrap();
        let mut all: Vec<ApprovalRequest> = st
            .approvals
            .values()
            .filter(|r| status.is_none_or(|s| r.status == s))
            .filter(|r| account_id.is_none_or(|aid| r.account_id == aid))
            .cloned()
            .collect();
        all.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        let take = limit as usize;
        let has_more = all.len() > take;
        let items: Vec<ApprovalRequest> = all.into_iter().take(take).collect();
        let next_cursor = if has_more {
            items.last().map(|last| {
                PageCursor::new(format!(
                    "{{\"k\":\"{}\",\"id\":\"{}\"}}",
                    last.created_at.to_rfc3339(),
                    last.id
                ))
            })
        } else {
            None
        };
        let total = next_cursor.is_none().then_some(items.len() as u64);
        Ok(Page::new(items, next_cursor, total))
    }

    async fn update_approval_status(
        &self,
        id: ApprovalId,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        reviewed_by: Option<PrincipalId>,
        review_note: Option<&str>,
        reviewed_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(req) = st.approvals.get_mut(&id)
            && req.status == expected_status
        {
            req.status = new_status;
            req.reviewed_by = reviewed_by;
            req.review_note = review_note.map(ToOwned::to_owned);
            req.reviewed_at = Some(reviewed_at);
            return Ok(true);
        }
        Ok(false)
    }

    async fn count_recent_sends(
        &self,
        principal_id: PrincipalId,
        since: DateTime<Utc>,
    ) -> StorageResult<u32> {
        let st = self.state.lock().unwrap();
        let count = st
            .audits
            .iter()
            .filter(|(e, _)| {
                e.principal_id == principal_id
                    && e.allowed
                    && (e.operation == "mail.send" || e.operation == "mail.send.approved")
                    && e.occurred_at >= since
            })
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }
}

#[async_trait]
impl EventOutboxStore for InMemoryStorage {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent> {
        let mut st = self.state.lock().unwrap();
        let seq = (st.events.len() as u64) + 1;
        let persisted = event.clone().into_event(seq);
        st.events.push(persisted.clone());
        Ok(persisted)
    }

    async fn list_events_after(
        &self,
        after_seq: u64,
        limit: u32,
    ) -> StorageResult<Vec<OutboxEvent>> {
        let st = self.state.lock().unwrap();
        Ok(st
            .events
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(limit as usize)
            .cloned()
            .collect())
    }

    async fn min_retained_seq(&self) -> StorageResult<Option<u64>> {
        Ok(self.state.lock().unwrap().events.first().map(|e| e.seq))
    }

    async fn upsert_webhook(&self, webhook: &WebhookSubscription) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .webhooks
            .insert(webhook.id, webhook.clone());
        Ok(())
    }

    async fn get_webhook(&self, id: WebhookId) -> StorageResult<Option<WebhookSubscription>> {
        Ok(self.state.lock().unwrap().webhooks.get(&id).cloned())
    }

    async fn list_webhooks(&self) -> StorageResult<Vec<WebhookSubscription>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .webhooks
            .values()
            .cloned()
            .collect())
    }

    async fn delete_webhook(&self, id: WebhookId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().webhooks.remove(&id).is_some())
    }

    async fn enqueue_webhook_delivery(&self, delivery: &WebhookDelivery) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .deliveries
            .insert(delivery.id.clone(), delivery.clone());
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
        delivery_id: &str,
        claim_token: &str,
        outcome: &WebhookDeliveryOutcome<'_>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(d) = st.deliveries.get_mut(delivery_id)
            && d.claim_token.as_deref() == Some(claim_token)
        {
            d.state = outcome.state;
            d.http_status = outcome.http_status;
            d.error_message = outcome.error_message.map(ToOwned::to_owned);
            d.next_attempt_at = outcome.next_attempt_at;
            d.updated_at = outcome.updated_at;
            return Ok(true);
        }
        Ok(false)
    }

    async fn list_webhook_deliveries(
        &self,
        webhook_id: WebhookId,
        limit: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        let st = self.state.lock().unwrap();
        let mut map = BTreeMap::new();
        for d in st
            .deliveries
            .values()
            .filter(|d| d.webhook_id == webhook_id)
        {
            map.insert(d.id.clone(), d.clone());
        }
        Ok(map.into_values().take(limit as usize).collect())
    }
}

#[async_trait]
impl BlobCasStore for InMemoryStorage {
    async fn put_bytes(&self, data: Bytes) -> StorageResult<BlobMeta> {
        let digest = Sha256::digest(&data);
        let mut sha = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(sha, "{b:02x}");
        }
        let mut st = self.state.lock().unwrap();
        if let Some((_, existing)) = st.blobs.get_mut(&sha) {
            existing.ref_count = existing.ref_count.saturating_add(1);
            return Ok(existing.clone());
        }
        let meta = BlobMeta {
            sha256: sha.clone(),
            size_bytes: data.len() as u64,
            ref_count: 1,
            pinned: false,
            created_at: Utc::now(),
        };
        st.blobs.insert(sha, (data, meta.clone()));
        Ok(meta)
    }

    async fn get_bytes(&self, sha256: &str) -> StorageResult<Option<Bytes>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .blobs
            .get(sha256)
            .map(|(b, _)| b.clone()))
    }

    async fn stat(&self, sha256: &str) -> StorageResult<Option<BlobMeta>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .blobs
            .get(sha256)
            .map(|(_, m)| m.clone()))
    }

    async fn increment_ref(&self, sha256: &str) -> StorageResult<u64> {
        let mut st = self.state.lock().unwrap();
        if let Some((_, m)) = st.blobs.get_mut(sha256) {
            m.ref_count = m.ref_count.saturating_add(1);
            return Ok(m.ref_count);
        }
        Ok(0)
    }

    async fn decrement_ref(&self, sha256: &str) -> StorageResult<u64> {
        let mut st = self.state.lock().unwrap();
        if let Some((_, m)) = st.blobs.get_mut(sha256) {
            m.ref_count = m.ref_count.saturating_sub(1);
            return Ok(m.ref_count);
        }
        Ok(0)
    }

    async fn set_pinned(&self, sha256: &str, pinned: bool) -> StorageResult<()> {
        if let Some((_, m)) = self.state.lock().unwrap().blobs.get_mut(sha256) {
            m.pinned = pinned;
        }
        Ok(())
    }

    async fn sweep_unreferenced(
        &self,
        older_than: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<u64> {
        let mut st = self.state.lock().unwrap();
        let doomed: Vec<String> = st
            .blobs
            .iter()
            .filter(|(_, (_, m))| m.ref_count == 0 && !m.pinned && m.created_at < older_than)
            .take(limit as usize)
            .map(|(k, _)| k.clone())
            .collect();
        let count = doomed.len() as u64;
        for k in doomed {
            st.blobs.remove(&k);
        }
        Ok(count)
    }
}
