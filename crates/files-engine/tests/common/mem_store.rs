#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AttachmentId, AttachmentMeta,
    AuditEntry, AuditId, BindingId, CloudShareLink, ConnectedAccount, Container, ContainerId,
    EndpointBinding, FileNode, FileNodeId, FileOpRecord, FileSpace, FileSpaceId, Message,
    MessageBody, MessageId, MtaId, MtaRelay, Page, PageCursor, Principal, PrincipalId, Profile,
    ProfileId, SavedSearch, SearchQueryAst, WebhookId,
};
use files_engine::sha256_hex;
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, BackendCapabilities, BlobCasStore, BlobMeta,
    CalendarStore, ContactsStore, EventOutboxStore, FilesStore, FusedSearchHit, IdempotencyRecord,
    IdempotencyReservation, LexicalHit, MailStore, NewOutboxEvent, OutboxEvent, QueryEmbedding,
    RrfConfig, SearchAndVectorStore, SecretVaultStore, StorageBundle, StorageHealth, StorageResult,
    VectorHit, WebhookDelivery, WebhookDeliveryOutcome, WebhookSubscription, WorkflowAndLeaseStore,
};

use super::mem_store_aux::{StubAuxStore, WorkflowMemState};

#[derive(Default)]
pub struct MemState {
    pub accounts: HashMap<AccountId, ConnectedAccount>,
    pub profiles: HashMap<ProfileId, Profile>,
    pub principals: HashMap<PrincipalId, Principal>,
    pub audits: Vec<(AuditEntry, Option<AuditUndoOp>)>,
    pub containers: HashMap<ContainerId, Container>,
    pub messages: HashMap<MessageId, Message>,
    pub bodies: HashMap<MessageId, MessageBody>,
    pub attachments: HashMap<AttachmentId, AttachmentMeta>,
    pub blobs: HashMap<String, (Bytes, BlobMeta)>,
    pub lexical_index: HashMap<MessageId, (AccountId, String)>,
    pub file_spaces: HashMap<FileSpaceId, FileSpace>,
    pub file_nodes: HashMap<FileNodeId, FileNode>,
    pub file_ops: HashMap<String, FileOpRecord>,
    pub share_links: HashMap<String, CloudShareLink>,
    pub outbox_events: Vec<OutboxEvent>,
    pub workflows: WorkflowMemState,
    pub next_seq: u64,
}

#[derive(Clone, Default)]
pub struct TestMemStore {
    pub state: Arc<Mutex<MemState>>,
}

impl TestMemStore {
    pub fn into_bundle(self) -> StorageBundle {
        let store = Arc::new(self);
        let aux = Arc::new(StubAuxStore);
        StorageBundle {
            capabilities: BackendCapabilities {
                native_vector_index: false,
                cross_process_notify: false,
                multi_writer_leases: true,
            },
            accounts: Arc::clone(&store) as Arc<dyn AccountAndPrincipalStore>,
            mail: Arc::clone(&store) as Arc<dyn MailStore>,
            search: Arc::clone(&store) as Arc<dyn SearchAndVectorStore>,
            calendar: Arc::clone(&aux) as Arc<dyn CalendarStore>,
            contacts: Arc::clone(&aux) as Arc<dyn ContactsStore>,
            files: Arc::clone(&store) as Arc<dyn FilesStore>,
            workflows: Arc::clone(&store) as Arc<dyn WorkflowAndLeaseStore>,
            outbox: Arc::clone(&store) as Arc<dyn EventOutboxStore>,
            vault: Arc::clone(&aux) as Arc<dyn SecretVaultStore>,
            blobs: store as Arc<dyn BlobCasStore>,
            agent_mail: Arc::new(storage_core::UnavailableAgentMailboxStore),
        }
    }
}

#[async_trait]
impl AccountAndPrincipalStore for TestMemStore {
    async fn health_check(&self) -> StorageResult<StorageHealth> {
        Ok(StorageHealth {
            backend_name: "in-memory-files-test".to_owned(),
            healthy: true,
            schema_version: 1,
            capabilities: BackendCapabilities::default(),
            detail: None,
        })
    }
    async fn upsert_profile(&self, p: &Profile) -> StorageResult<()> {
        self.state.lock().unwrap().profiles.insert(p.id, p.clone());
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
    async fn upsert_binding(&self, _b: &EndpointBinding) -> StorageResult<()> {
        Ok(())
    }
    async fn list_bindings_for_account(
        &self,
        _a: AccountId,
    ) -> StorageResult<Vec<EndpointBinding>> {
        Ok(Vec::new())
    }
    async fn delete_binding(&self, _id: BindingId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_mta_relay(&self, _mta: &MtaRelay) -> StorageResult<()> {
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
    async fn upsert_principal(&self, p: &Principal) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .principals
            .insert(p.id, p.clone());
        Ok(())
    }
    async fn get_principal(&self, id: PrincipalId) -> StorageResult<Option<Principal>> {
        Ok(self.state.lock().unwrap().principals.get(&id).cloned())
    }
    async fn get_principal_by_token_hash(&self, h: &str) -> StorageResult<Option<Principal>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .principals
            .values()
            .find(|p| p.token_hash == h)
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
    async fn revoke_principal(&self, id: PrincipalId, _at: DateTime<Utc>) -> StorageResult<bool> {
        if let Some(p) = self.state.lock().unwrap().principals.get_mut(&id) {
            p.revoked = true;
            return Ok(true);
        }
        Ok(false)
    }
    async fn reserve_idempotency(
        &self,
        _record: &IdempotencyRecord,
        _now: DateTime<Utc>,
    ) -> StorageResult<IdempotencyReservation> {
        Ok(IdempotencyReservation::Acquired)
    }
    async fn complete_idempotency(
        &self,
        _p: PrincipalId,
        _op: &str,
        _k: &str,
        _r: &serde_json::Value,
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn fail_idempotency(&self, _p: PrincipalId, _op: &str, _k: &str) -> StorageResult<bool> {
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
        let items: Vec<AuditEntry> = self
            .state
            .lock()
            .unwrap()
            .audits
            .iter()
            .map(|(e, _)| e.clone())
            .filter(|e| principal_id.is_none_or(|p| e.principal_id == p))
            .filter(|e| account_id.is_none_or(|a| e.account_id == Some(a)))
            .take(limit as usize)
            .collect();
        Ok(Page::new(items, None, None))
    }
    async fn mark_audit_undone(&self, _id: AuditId, _at: DateTime<Utc>) -> StorageResult<bool> {
        Ok(false)
    }
    async fn create_approval(&self, _a: &ApprovalRequest) -> StorageResult<()> {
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
        _expected: ApprovalStatus,
        _new: ApprovalStatus,
        _r: Option<PrincipalId>,
        _n: Option<&str>,
        _d: DateTime<Utc>,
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
impl FilesStore for TestMemStore {
    async fn upsert_file_space(&self, space: &FileSpace) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .file_spaces
            .insert(space.id, space.clone());
        Ok(())
    }
    async fn get_file_space(&self, id: FileSpaceId) -> StorageResult<Option<FileSpace>> {
        Ok(self.state.lock().unwrap().file_spaces.get(&id).cloned())
    }
    async fn list_file_spaces(&self, account_id: AccountId) -> StorageResult<Vec<FileSpace>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .file_spaces
            .values()
            .filter(|s| s.account_id == account_id)
            .cloned()
            .collect())
    }
    async fn delete_file_space(&self, id: FileSpaceId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().file_spaces.remove(&id).is_some())
    }
    async fn upsert_file_node(&self, node: &FileNode) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .file_nodes
            .insert(node.id, node.clone());
        Ok(())
    }
    async fn get_file_node(&self, id: FileNodeId) -> StorageResult<Option<FileNode>> {
        Ok(self.state.lock().unwrap().file_nodes.get(&id).cloned())
    }
    async fn list_child_nodes(
        &self,
        space_id: FileSpaceId,
        parent_id: Option<FileNodeId>,
        limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<FileNode>> {
        let items: Vec<FileNode> = self
            .state
            .lock()
            .unwrap()
            .file_nodes
            .values()
            .filter(|n| n.space_id == space_id && n.parent_id == parent_id)
            .take(limit as usize)
            .cloned()
            .collect();
        Ok(Page::new(items, None, None))
    }
    async fn search_file_nodes(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<FileNode>> {
        let q = query.to_ascii_lowercase();
        Ok(self
            .state
            .lock()
            .unwrap()
            .file_nodes
            .values()
            .filter(|n| account_ids.contains(&n.account_id))
            .filter(|n| {
                n.name.to_ascii_lowercase().contains(&q)
                    || n.full_path.to_ascii_lowercase().contains(&q)
            })
            .take(limit as usize)
            .cloned()
            .collect())
    }
    async fn delete_file_node(&self, id: FileNodeId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().file_nodes.remove(&id).is_some())
    }
    async fn upsert_file_op(&self, op: &FileOpRecord) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .file_ops
            .insert(op.id.clone(), op.clone());
        Ok(())
    }
    async fn get_file_op(&self, id: &str) -> StorageResult<Option<FileOpRecord>> {
        Ok(self.state.lock().unwrap().file_ops.get(id).cloned())
    }
    async fn list_file_ops(
        &self,
        account_id: AccountId,
        limit: u32,
    ) -> StorageResult<Vec<FileOpRecord>> {
        let mut ops: Vec<FileOpRecord> = self
            .state
            .lock()
            .unwrap()
            .file_ops
            .values()
            .filter(|o| o.account_id == account_id)
            .cloned()
            .collect();
        ops.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
        ops.truncate(limit as usize);
        Ok(ops)
    }
    async fn upsert_cloud_share_link(&self, link: &CloudShareLink) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .share_links
            .insert(link.id.clone(), link.clone());
        Ok(())
    }
    async fn get_cloud_share_link(&self, id: &str) -> StorageResult<Option<CloudShareLink>> {
        Ok(self.state.lock().unwrap().share_links.get(id).cloned())
    }
    async fn list_cloud_share_links(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<CloudShareLink>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .share_links
            .values()
            .filter(|l| l.account_id == account_id)
            .cloned()
            .collect())
    }
    async fn revoke_cloud_share_link(&self, id: &str) -> StorageResult<bool> {
        if let Some(link) = self.state.lock().unwrap().share_links.get_mut(id) {
            let was_active = !link.revoked;
            link.revoked = true;
            return Ok(was_active);
        }
        Ok(false)
    }
}

#[async_trait]
impl SearchAndVectorStore for TestMemStore {
    async fn index_message_lexical(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        subject: &str,
        body_text: &str,
        participants_text: &str,
    ) -> StorageResult<()> {
        let doc = format!("{subject} {body_text} {participants_text}").to_ascii_lowercase();
        self.state
            .lock()
            .unwrap()
            .lexical_index
            .insert(message_id, (account_id, doc));
        Ok(())
    }
    async fn remove_message_index(&self, message_id: MessageId) -> StorageResult<()> {
        self.state.lock().unwrap().lexical_index.remove(&message_id);
        Ok(())
    }
    async fn upsert_message_embedding(
        &self,
        _a: AccountId,
        _m: MessageId,
        _mod: &str,
        _e: &[f32],
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn search_lexical(
        &self,
        query: &SearchQueryAst,
        limit: u32,
    ) -> StorageResult<Vec<LexicalHit>> {
        let terms: Vec<String> = query
            .raw_query
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .collect();
        let guard = self.state.lock().unwrap();
        let mut hits = Vec::new();
        for (&msg_id, (acc_id, doc)) in &guard.lexical_index {
            if !query.account_ids.is_empty() && !query.account_ids.contains(acc_id) {
                continue;
            }
            if terms.iter().all(|t| doc.contains(t.as_str())) {
                hits.push(LexicalHit {
                    message_id: msg_id,
                    account_id: *acc_id,
                    rank: hits.len() + 1,
                    bm25_score: 10.0,
                });
                if hits.len() >= limit as usize {
                    break;
                }
            }
        }
        Ok(hits)
    }
    async fn search_vector(
        &self,
        _a: &[AccountId],
        _e: QueryEmbedding<'_>,
        _l: u32,
    ) -> StorageResult<Vec<VectorHit>> {
        Ok(Vec::new())
    }
    async fn search_hybrid(
        &self,
        _q: &SearchQueryAst,
        _e: Option<QueryEmbedding<'_>>,
        _c: &RrfConfig,
        _l: u32,
    ) -> StorageResult<Vec<FusedSearchHit>> {
        Ok(Vec::new())
    }
    async fn upsert_saved_search(&self, _s: &SavedSearch) -> StorageResult<()> {
        Ok(())
    }
    async fn get_saved_search(&self, _id: &str) -> StorageResult<Option<SavedSearch>> {
        Ok(None)
    }
    async fn list_saved_searches(&self, _p: Option<ProfileId>) -> StorageResult<Vec<SavedSearch>> {
        Ok(Vec::new())
    }
    async fn delete_saved_search(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl BlobCasStore for TestMemStore {
    async fn put_bytes(&self, data: Bytes) -> StorageResult<BlobMeta> {
        let sha = sha256_hex(&data);
        let meta = BlobMeta {
            sha256: sha.clone(),
            size_bytes: data.len() as u64,
            ref_count: 1,
            pinned: false,
            created_at: Utc::now(),
        };
        self.state
            .lock()
            .unwrap()
            .blobs
            .insert(sha, (data, meta.clone()));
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
        let mut g = self.state.lock().unwrap();
        if let Some((_, m)) = g.blobs.get_mut(sha256) {
            m.ref_count += 1;
            return Ok(m.ref_count);
        }
        Ok(0)
    }
    async fn decrement_ref(&self, sha256: &str) -> StorageResult<u64> {
        let mut g = self.state.lock().unwrap();
        if let Some((_, m)) = g.blobs.get_mut(sha256) {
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
    async fn sweep_unreferenced(&self, _older: DateTime<Utc>, _l: u32) -> StorageResult<u64> {
        Ok(0)
    }
}

#[async_trait]
impl EventOutboxStore for TestMemStore {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent> {
        let mut g = self.state.lock().unwrap();
        g.next_seq += 1;
        let out = event.clone().into_event(g.next_seq);
        g.outbox_events.push(out.clone());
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
            .outbox_events
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(limit as usize)
            .cloned()
            .collect())
    }
    async fn min_retained_seq(&self) -> StorageResult<Option<u64>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .outbox_events
            .first()
            .map(|e| e.seq))
    }
    async fn upsert_webhook(&self, _sub: &WebhookSubscription) -> StorageResult<()> {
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
        _worker: &str,
        _now: DateTime<Utc>,
        _ttl: u64,
        _l: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        Ok(Vec::new())
    }
    async fn record_webhook_delivery_result(
        &self,
        _id: &str,
        _claim: &str,
        _o: &WebhookDeliveryOutcome<'_>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn list_webhook_deliveries(
        &self,
        _wh: WebhookId,
        _l: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        Ok(Vec::new())
    }
}
