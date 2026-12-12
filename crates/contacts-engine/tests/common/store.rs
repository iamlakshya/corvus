#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AccountStatus, ActorKind, AddressBook, AddressBookId, ApprovalId, ApprovalRequest,
    ApprovalStatus, AuditEntry, AuditId, BindingId, ConnectedAccount, ContactConflict, ContactId,
    ContentFraming, E2eePolicy, EndpointBinding, GuardrailConfig, LearnedContact, LearnedContactId,
    MtaId, MtaRelay, Page, PageCursor, PermissionPreset, PermissionSet, PolicyLayer, Principal,
    PrincipalId, Profile, ProfileId, ResourceScope, SavedContact, SendMode, WebhookId,
};
use sha2::{Digest, Sha256};
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, BackendCapabilities, BlobCasStore, BlobMeta,
    ContactsStore, EventOutboxStore, IdempotencyRecord, IdempotencyReservation, NewOutboxEvent,
    OutboxEvent, StorageBundle, StorageHealth, StorageResult, WebhookDelivery,
    WebhookDeliveryOutcome, WebhookSubscription,
};

#[derive(Default)]
pub struct InMemoryContactsState {
    pub books: HashMap<AddressBookId, AddressBook>,
    pub contacts: HashMap<ContactId, SavedContact>,
    pub conflicts: HashMap<ContactId, ContactConflict>,
    pub learned: HashMap<(AccountId, String), LearnedContact>,
    pub accounts: HashMap<AccountId, ConnectedAccount>,
    pub audits: Vec<AuditEntry>,
    pub outbox: Vec<OutboxEvent>,
    pub blobs: HashMap<String, Bytes>,
}

#[derive(Clone, Default)]
pub struct InMemoryStore {
    pub state: Arc<Mutex<InMemoryContactsState>>,
}

impl InMemoryStore {
    pub fn build_bundle(self) -> StorageBundle {
        let s = Arc::new(self);
        StorageBundle {
            capabilities: BackendCapabilities::default(),
            accounts: s.clone(),
            mail: s.clone(),
            search: s.clone(),
            calendar: s.clone(),
            contacts: s.clone(),
            files: s.clone(),
            workflows: s.clone(),
            outbox: s.clone(),
            vault: s.clone(),
            blobs: s,
            agent_mail: Arc::new(storage_core::UnavailableAgentMailboxStore),
        }
    }
}

pub fn make_test_account(account_id: AccountId, preset: PermissionPreset) -> ConnectedAccount {
    let now = Utc::now();
    ConnectedAccount {
        id: account_id,
        display_name: "Test Account".to_owned(),
        primary_email: "owner@example.com".to_owned(),
        provider_hint: Some("carddav".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(preset),
        grant_ceiling: PermissionSet::all(),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    }
}

pub fn make_test_principal(preset: PermissionPreset, scope: ResourceScope) -> Principal {
    let now = Utc::now();
    Principal {
        id: PrincipalId::new_v7(),
        name: "test-principal".to_owned(),
        actor_kind: ActorKind::Human,
        policy: PolicyLayer::from_preset(preset),
        scope,
        send_mode: SendMode::Autonomous,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::default(),
        guardrails: GuardrailConfig::default(),
        token_hash: "sha256:test".to_owned(),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    }
}

#[async_trait]
impl ContactsStore for InMemoryStore {
    async fn upsert_address_book(&self, book: &AddressBook) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .books
            .insert(book.id, book.clone());
        Ok(())
    }

    async fn get_address_book(&self, id: AddressBookId) -> StorageResult<Option<AddressBook>> {
        Ok(self.state.lock().unwrap().books.get(&id).cloned())
    }

    async fn list_address_books(&self, account_id: AccountId) -> StorageResult<Vec<AddressBook>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .books
            .values()
            .filter(|b| b.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn delete_address_book(&self, id: AddressBookId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().books.remove(&id).is_some())
    }

    async fn upsert_contact(&self, contact: &SavedContact) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .contacts
            .insert(contact.id, contact.clone());
        Ok(())
    }

    async fn get_contact(&self, id: ContactId) -> StorageResult<Option<SavedContact>> {
        Ok(self.state.lock().unwrap().contacts.get(&id).cloned())
    }

    async fn list_contacts(
        &self,
        address_book_id: AddressBookId,
        limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<SavedContact>> {
        let mut items: Vec<SavedContact> = self
            .state
            .lock()
            .unwrap()
            .contacts
            .values()
            .filter(|c| c.address_book_id == address_book_id)
            .cloned()
            .collect();
        items.sort_by(|a, b| a.full_name.cmp(&b.full_name));
        items.truncate(limit as usize);
        let total = items.len() as u64;
        Ok(Page::new(items, None, Some(total)))
    }

    async fn search_contacts(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<SavedContact>> {
        let q = query.trim().to_ascii_lowercase();
        let mut matches: Vec<SavedContact> = self
            .state
            .lock()
            .unwrap()
            .contacts
            .values()
            .filter(|c| account_ids.contains(&c.account_id))
            .filter(|c| {
                q.is_empty()
                    || c.full_name.to_ascii_lowercase().contains(&q)
                    || c.values
                        .iter()
                        .any(|v| v.value.to_ascii_lowercase().contains(&q))
            })
            .cloned()
            .collect();
        matches.truncate(limit as usize);
        Ok(matches)
    }

    async fn delete_contact(&self, id: ContactId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().contacts.remove(&id).is_some())
    }

    async fn record_contact_conflict(&self, conflict: &ContactConflict) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .conflicts
            .insert(conflict.contact_id, conflict.clone());
        Ok(())
    }

    async fn get_contact_conflict(
        &self,
        contact_id: ContactId,
    ) -> StorageResult<Option<ContactConflict>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .conflicts
            .get(&contact_id)
            .cloned())
    }

    async fn resolve_contact_conflict(&self, contact_id: ContactId) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .conflicts
            .remove(&contact_id)
            .is_some())
    }

    async fn record_learned_interaction(
        &self,
        account_id: AccountId,
        email: &str,
        display_name: Option<&str>,
        is_outbound_send: bool,
        seen_at: DateTime<Utc>,
    ) -> StorageResult<LearnedContact> {
        let key = (account_id, email.trim().to_ascii_lowercase());
        let mut guard = self.state.lock().unwrap();
        let entry = guard
            .learned
            .entry(key.clone())
            .or_insert_with(|| LearnedContact {
                id: LearnedContactId::new_v7(),
                account_id,
                email: key.1.clone(),
                display_name: display_name.map(ToOwned::to_owned),
                send_count: 0,
                recv_count: 0,
                last_seen_at: seen_at,
            });
        if let Some(dn) = display_name {
            entry.display_name = Some(dn.to_owned());
        }
        if is_outbound_send {
            entry.send_count += 1;
        } else {
            entry.recv_count += 1;
        }
        if seen_at > entry.last_seen_at {
            entry.last_seen_at = seen_at;
        }
        Ok(entry.clone())
    }

    async fn get_learned_contact_by_email(
        &self,
        account_id: AccountId,
        email: &str,
    ) -> StorageResult<Option<LearnedContact>> {
        let key = (account_id, email.trim().to_ascii_lowercase());
        Ok(self.state.lock().unwrap().learned.get(&key).cloned())
    }

    async fn search_learned_contacts(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<LearnedContact>> {
        let q = query.trim().to_ascii_lowercase();
        let mut items: Vec<LearnedContact> = self
            .state
            .lock()
            .unwrap()
            .learned
            .values()
            .filter(|l| account_ids.contains(&l.account_id))
            .filter(|l| {
                q.is_empty()
                    || l.email.to_ascii_lowercase().contains(&q)
                    || l.display_name
                        .as_deref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&q))
            })
            .cloned()
            .collect();
        items.truncate(limit as usize);
        Ok(items)
    }
}

#[async_trait]
impl BlobCasStore for InMemoryStore {
    async fn put_bytes(&self, data: Bytes) -> StorageResult<BlobMeta> {
        let digest = Sha256::digest(&data);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        let size = data.len() as u64;
        self.state.lock().unwrap().blobs.insert(hex.clone(), data);
        Ok(BlobMeta {
            sha256: hex,
            size_bytes: size,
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
    async fn increment_ref(&self, _: &str) -> StorageResult<u64> {
        Ok(1)
    }
    async fn decrement_ref(&self, _: &str) -> StorageResult<u64> {
        Ok(0)
    }
    async fn set_pinned(&self, _: &str, _: bool) -> StorageResult<()> {
        Ok(())
    }
    async fn sweep_unreferenced(&self, _: DateTime<Utc>, _: u32) -> StorageResult<u64> {
        Ok(0)
    }
}

#[async_trait]
impl AccountAndPrincipalStore for InMemoryStore {
    async fn health_check(&self) -> StorageResult<StorageHealth> {
        Ok(StorageHealth {
            backend_name: "in-memory-test".to_owned(),
            healthy: true,
            schema_version: 1,
            capabilities: BackendCapabilities::default(),
            detail: None,
        })
    }
    async fn upsert_profile(&self, _: &Profile) -> StorageResult<()> {
        Ok(())
    }
    async fn get_profile(&self, _: ProfileId) -> StorageResult<Option<Profile>> {
        Ok(None)
    }
    async fn list_profiles(&self) -> StorageResult<Vec<Profile>> {
        Ok(Vec::new())
    }
    async fn delete_profile(&self, _: ProfileId) -> StorageResult<bool> {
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
    async fn list_accounts(&self, _: Option<ProfileId>) -> StorageResult<Vec<ConnectedAccount>> {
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
    async fn upsert_binding(&self, _: &EndpointBinding) -> StorageResult<()> {
        Ok(())
    }
    async fn list_bindings_for_account(&self, _: AccountId) -> StorageResult<Vec<EndpointBinding>> {
        Ok(Vec::new())
    }
    async fn delete_binding(&self, _: BindingId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_mta_relay(&self, _: &MtaRelay) -> StorageResult<()> {
        Ok(())
    }
    async fn get_mta_relay(&self, _: MtaId) -> StorageResult<Option<MtaRelay>> {
        Ok(None)
    }
    async fn list_mta_relays(&self) -> StorageResult<Vec<MtaRelay>> {
        Ok(Vec::new())
    }
    async fn delete_mta_relay(&self, _: MtaId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_principal(&self, _: &Principal) -> StorageResult<()> {
        Ok(())
    }
    async fn get_principal(&self, _: PrincipalId) -> StorageResult<Option<Principal>> {
        Ok(None)
    }
    async fn get_principal_by_token_hash(&self, _: &str) -> StorageResult<Option<Principal>> {
        Ok(None)
    }
    async fn list_principals(&self) -> StorageResult<Vec<Principal>> {
        Ok(Vec::new())
    }
    async fn revoke_principal(&self, _: PrincipalId, _: DateTime<Utc>) -> StorageResult<bool> {
        Ok(false)
    }
    async fn reserve_idempotency(
        &self,
        _: &IdempotencyRecord,
        _: DateTime<Utc>,
    ) -> StorageResult<IdempotencyReservation> {
        Ok(IdempotencyReservation::Acquired)
    }
    async fn complete_idempotency(
        &self,
        _: PrincipalId,
        _: &str,
        _: &str,
        _: &serde_json::Value,
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn fail_idempotency(&self, _: PrincipalId, _: &str, _: &str) -> StorageResult<bool> {
        Ok(true)
    }
    async fn append_audit(&self, entry: &AuditEntry, _: Option<&AuditUndoOp>) -> StorageResult<()> {
        self.state.lock().unwrap().audits.push(entry.clone());
        Ok(())
    }
    async fn get_audit_with_undo(
        &self,
        _: AuditId,
    ) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>> {
        Ok(None)
    }
    async fn list_audit(
        &self,
        _: Option<PrincipalId>,
        _: Option<AccountId>,
        _: u32,
        _: Option<&PageCursor>,
    ) -> StorageResult<Page<AuditEntry>> {
        Ok(Page::empty())
    }
    async fn mark_audit_undone(&self, _: AuditId, _: DateTime<Utc>) -> StorageResult<bool> {
        Ok(false)
    }
    async fn create_approval(&self, _: &ApprovalRequest) -> StorageResult<()> {
        Ok(())
    }
    async fn get_approval(&self, _: ApprovalId) -> StorageResult<Option<ApprovalRequest>> {
        Ok(None)
    }
    async fn list_approvals(
        &self,
        _: Option<ApprovalStatus>,
        _: Option<AccountId>,
        _: u32,
        _: Option<&PageCursor>,
    ) -> StorageResult<Page<ApprovalRequest>> {
        Ok(Page::empty())
    }
    async fn update_approval_status(
        &self,
        _: ApprovalId,
        _: ApprovalStatus,
        _: ApprovalStatus,
        _: Option<PrincipalId>,
        _: Option<&str>,
        _: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn count_recent_sends(&self, _: PrincipalId, _: DateTime<Utc>) -> StorageResult<u32> {
        Ok(0)
    }
}

#[async_trait]
impl EventOutboxStore for InMemoryStore {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent> {
        let mut guard = self.state.lock().unwrap();
        let seq = (guard.outbox.len() as u64) + 1;
        let out = event.clone().into_event(seq);
        guard.outbox.push(out.clone());
        Ok(out)
    }
    async fn list_events_after(
        &self,
        after_seq: u64,
        limit: u32,
    ) -> StorageResult<Vec<OutboxEvent>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .outbox
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(limit as usize)
            .cloned()
            .collect())
    }
    async fn min_retained_seq(&self) -> StorageResult<Option<u64>> {
        Ok(self.state.lock().unwrap().outbox.first().map(|e| e.seq))
    }
    async fn upsert_webhook(&self, _: &WebhookSubscription) -> StorageResult<()> {
        Ok(())
    }
    async fn get_webhook(&self, _: WebhookId) -> StorageResult<Option<WebhookSubscription>> {
        Ok(None)
    }
    async fn list_webhooks(&self) -> StorageResult<Vec<WebhookSubscription>> {
        Ok(Vec::new())
    }
    async fn delete_webhook(&self, _: WebhookId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn enqueue_webhook_delivery(&self, _: &WebhookDelivery) -> StorageResult<()> {
        Ok(())
    }
    async fn claim_due_webhook_deliveries(
        &self,
        _: &str,
        _: DateTime<Utc>,
        _: u64,
        _: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        Ok(Vec::new())
    }
    async fn record_webhook_delivery_result(
        &self,
        _: &str,
        _: &str,
        _: &WebhookDeliveryOutcome<'_>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn list_webhook_deliveries(
        &self,
        _: WebhookId,
        _: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        Ok(Vec::new())
    }
}
