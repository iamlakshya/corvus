#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! Pure in-memory `StorageBundle` + recording `MockMailDriver` for `rules-engine` tests
//! (zero SQL/DB-driver dependencies).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AttachmentId, AttachmentMeta,
    AuditEntry, AuditId, AutoReplyConfig, BindingId, ConnectedAccount, Container, ContainerId,
    Draft, DraftId, EmailTemplate, EndpointBinding, Label, LabelId, MailRule, Message, MessageBody,
    MessageId, MtaId, MtaRelay, Page, PageCursor, Principal, PrincipalId, Profile, ProfileId,
    ReplyReminder, ReplyReminderState, ResourceDomain, ReturnedReceipt, RuleId, SenderIdentity,
    Signature, SnoozeRecord, SnoozeState, Thread, ThreadId, TransferId, TransferJob, WebhookId,
};
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, BackendCapabilities, EventOutboxStore,
    IdempotencyRecord, IdempotencyReservation, IdempotencyState, LocatorKind, LocatorRecord,
    MailStore, MessageListFilter, NewOutboxEvent, OutboxEvent, ScheduledAutomation,
    ServerRuleMirror, StorageBundle, StorageHealth, StorageResult, SyncCheckpoint, SyncLease,
    ThreadListFilter, WebhookDelivery, WebhookDeliveryOutcome, WebhookSubscription,
    WorkflowAndLeaseStore,
};

use crate::common::aux_stubs::AuxStubs;

#[derive(Default)]
struct State {
    accounts: HashMap<AccountId, ConnectedAccount>,
    audits: HashMap<AuditId, (AuditEntry, Option<AuditUndoOp>)>,
    idempotency: HashMap<(PrincipalId, String, String), IdempotencyRecord>,
    containers: HashMap<ContainerId, Container>,
    labels: HashMap<LabelId, Label>,
    messages: HashMap<MessageId, Message>,
    locators: HashMap<(AccountId, LocatorKind, String), LocatorRecord>,
    auto_replies: HashMap<AccountId, AutoReplyConfig>,
    checkpoints: HashMap<(AccountId, ResourceDomain, String), SyncCheckpoint>,
    rules: HashMap<RuleId, MailRule>,
    mirrors: HashMap<RuleId, ServerRuleMirror>,
    events: Vec<OutboxEvent>,
}

#[derive(Default)]
pub struct MemStore {
    state: Mutex<State>,
}

impl MemStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn into_bundle(self: &Arc<Self>) -> StorageBundle {
        let aux = Arc::new(AuxStubs::default());
        StorageBundle {
            capabilities: BackendCapabilities::default(),
            accounts: Arc::clone(self) as Arc<dyn AccountAndPrincipalStore>,
            mail: Arc::clone(self) as Arc<dyn MailStore>,
            search: Arc::clone(&aux) as Arc<dyn storage_core::SearchAndVectorStore>,
            calendar: Arc::clone(&aux) as Arc<dyn storage_core::CalendarStore>,
            contacts: Arc::clone(&aux) as Arc<dyn storage_core::ContactsStore>,
            files: Arc::clone(&aux) as Arc<dyn storage_core::FilesStore>,
            workflows: Arc::clone(self) as Arc<dyn WorkflowAndLeaseStore>,
            outbox: Arc::clone(self) as Arc<dyn EventOutboxStore>,
            vault: Arc::clone(&aux) as Arc<dyn storage_core::SecretVaultStore>,
            blobs: aux as Arc<dyn storage_core::BlobCasStore>,
            agent_mail: Arc::new(storage_core::UnavailableAgentMailboxStore),
        }
    }

    pub fn outbox_events(&self) -> Vec<OutboxEvent> {
        self.state.lock().unwrap().events.clone()
    }
}

#[async_trait]
impl AccountAndPrincipalStore for MemStore {
    async fn health_check(&self) -> StorageResult<StorageHealth> {
        Ok(StorageHealth {
            backend_name: "memory".to_owned(),
            healthy: true,
            schema_version: 1,
            capabilities: BackendCapabilities::default(),
            detail: None,
        })
    }
    async fn upsert_profile(&self, _profile: &Profile) -> StorageResult<()> {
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
    async fn upsert_binding(&self, _binding: &EndpointBinding) -> StorageResult<()> {
        Ok(())
    }
    async fn list_bindings_for_account(
        &self,
        _account_id: AccountId,
    ) -> StorageResult<Vec<EndpointBinding>> {
        Ok(Vec::new())
    }
    async fn delete_binding(&self, _id: BindingId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_mta_relay(&self, _relay: &MtaRelay) -> StorageResult<()> {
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
    async fn upsert_principal(&self, _principal: &Principal) -> StorageResult<()> {
        Ok(())
    }
    async fn get_principal(&self, _id: PrincipalId) -> StorageResult<Option<Principal>> {
        Ok(None)
    }
    async fn get_principal_by_token_hash(
        &self,
        _token_hash: &str,
    ) -> StorageResult<Option<Principal>> {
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
        record: &IdempotencyRecord,
        now: DateTime<Utc>,
    ) -> StorageResult<IdempotencyReservation> {
        let mut s = self.state.lock().unwrap();
        let key = (
            record.principal_id,
            record.operation.clone(),
            record.idempotency_key.clone(),
        );
        if let Some(existing) = s.idempotency.get(&key)
            && existing.expires_at > now
        {
            return Ok(IdempotencyReservation::Existing(existing.clone()));
        }
        s.idempotency.insert(key, record.clone());
        Ok(IdempotencyReservation::Acquired)
    }
    async fn complete_idempotency(
        &self,
        principal_id: PrincipalId,
        operation: &str,
        idempotency_key: &str,
        response_json: &serde_json::Value,
    ) -> StorageResult<()> {
        let mut s = self.state.lock().unwrap();
        if let Some(rec) = s.idempotency.get_mut(&(
            principal_id,
            operation.to_owned(),
            idempotency_key.to_owned(),
        )) {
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
        let mut s = self.state.lock().unwrap();
        if let Some(rec) = s.idempotency.get_mut(&(
            principal_id,
            operation.to_owned(),
            idempotency_key.to_owned(),
        )) {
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
        _principal_id: Option<PrincipalId>,
        _account_id: Option<AccountId>,
        _limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<AuditEntry>> {
        let items = self
            .state
            .lock()
            .unwrap()
            .audits
            .values()
            .map(|(e, _)| e.clone())
            .collect();
        Ok(Page::new(items, None, None))
    }
    async fn mark_audit_undone(&self, id: AuditId, at: DateTime<Utc>) -> StorageResult<bool> {
        let mut s = self.state.lock().unwrap();
        if let Some((e, _)) = s.audits.get_mut(&id)
            && e.undone_at.is_none()
        {
            e.undone_at = Some(at);
            return Ok(true);
        }
        Ok(false)
    }
    async fn create_approval(&self, _request: &ApprovalRequest) -> StorageResult<()> {
        Ok(())
    }
    async fn get_approval(&self, _id: ApprovalId) -> StorageResult<Option<ApprovalRequest>> {
        Ok(None)
    }
    async fn list_approvals(
        &self,
        _status: Option<ApprovalStatus>,
        _account_id: Option<AccountId>,
        _limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<ApprovalRequest>> {
        Ok(Page::empty())
    }
    async fn update_approval_status(
        &self,
        _id: ApprovalId,
        _expected_status: ApprovalStatus,
        _new_status: ApprovalStatus,
        _reviewed_by: Option<PrincipalId>,
        _review_note: Option<&str>,
        _reviewed_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn count_recent_sends(
        &self,
        principal_id: PrincipalId,
        since: DateTime<Utc>,
    ) -> StorageResult<u32> {
        let count = self
            .state
            .lock()
            .unwrap()
            .audits
            .values()
            .filter(|(e, _)| {
                e.principal_id == principal_id
                    && e.operation == "mail.send"
                    && e.allowed
                    && e.occurred_at >= since
            })
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }
}

#[async_trait]
impl MailStore for MemStore {
    async fn upsert_container(&self, container: &Container) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .containers
            .insert(container.id, container.clone());
        Ok(())
    }
    async fn get_container(&self, id: ContainerId) -> StorageResult<Option<Container>> {
        Ok(self.state.lock().unwrap().containers.get(&id).cloned())
    }
    async fn list_containers(&self, account_id: AccountId) -> StorageResult<Vec<Container>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .containers
            .values()
            .filter(|c| c.account_id == account_id)
            .cloned()
            .collect())
    }
    async fn delete_container(&self, id: ContainerId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().containers.remove(&id).is_some())
    }
    async fn upsert_label(&self, label: &Label) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .labels
            .insert(label.id, label.clone());
        Ok(())
    }
    async fn list_labels(&self, account_id: AccountId) -> StorageResult<Vec<Label>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .labels
            .values()
            .filter(|l| l.account_id == account_id)
            .cloned()
            .collect())
    }
    async fn delete_label(&self, id: LabelId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().labels.remove(&id).is_some())
    }
    async fn upsert_sender_identity(&self, _identity: &SenderIdentity) -> StorageResult<()> {
        Ok(())
    }
    async fn list_sender_identities(
        &self,
        _account_id: AccountId,
    ) -> StorageResult<Vec<SenderIdentity>> {
        Ok(Vec::new())
    }
    async fn delete_sender_identity(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_signature(&self, _signature: &Signature) -> StorageResult<()> {
        Ok(())
    }
    async fn list_signatures(&self, _account_id: AccountId) -> StorageResult<Vec<Signature>> {
        Ok(Vec::new())
    }
    async fn delete_signature(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_template(&self, _template: &EmailTemplate) -> StorageResult<()> {
        Ok(())
    }
    async fn list_templates(
        &self,
        _account_id: Option<AccountId>,
    ) -> StorageResult<Vec<EmailTemplate>> {
        Ok(Vec::new())
    }
    async fn delete_template(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn add_blocked_sender(&self, _account_id: AccountId, _addr: &str) -> StorageResult<()> {
        Ok(())
    }
    async fn remove_blocked_sender(
        &self,
        _account_id: AccountId,
        _addr: &str,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn list_blocked_senders(&self, _account_id: AccountId) -> StorageResult<Vec<String>> {
        Ok(Vec::new())
    }
    async fn upsert_thread(&self, _thread: &Thread) -> StorageResult<()> {
        Ok(())
    }
    async fn get_thread(&self, _id: ThreadId) -> StorageResult<Option<Thread>> {
        Ok(None)
    }
    async fn list_threads(&self, _filter: &ThreadListFilter) -> StorageResult<Page<Thread>> {
        Ok(Page::empty())
    }
    async fn delete_thread(&self, _id: ThreadId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_message(&self, message: &Message) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .messages
            .insert(message.id, message.clone());
        Ok(())
    }
    async fn get_message(&self, id: MessageId) -> StorageResult<Option<Message>> {
        Ok(self.state.lock().unwrap().messages.get(&id).cloned())
    }
    async fn list_messages(&self, _filter: &MessageListFilter) -> StorageResult<Page<Message>> {
        Ok(Page::empty())
    }
    async fn delete_message(&self, id: MessageId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().messages.remove(&id).is_some())
    }
    async fn upsert_message_body(&self, _body: &MessageBody) -> StorageResult<()> {
        Ok(())
    }
    async fn get_message_body(&self, _id: MessageId) -> StorageResult<Option<MessageBody>> {
        Ok(None)
    }
    async fn upsert_draft(&self, _draft: &Draft) -> StorageResult<()> {
        Ok(())
    }
    async fn get_draft(&self, _id: DraftId) -> StorageResult<Option<Draft>> {
        Ok(None)
    }
    async fn list_drafts(&self, _account_id: AccountId) -> StorageResult<Vec<Draft>> {
        Ok(Vec::new())
    }
    async fn delete_draft(&self, _id: DraftId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn compare_and_swap_draft_owner(
        &self,
        _draft_id: DraftId,
        _expected: Option<PrincipalId>,
        _new: Option<PrincipalId>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_attachment_meta(&self, _meta: &AttachmentMeta) -> StorageResult<()> {
        Ok(())
    }
    async fn get_attachment_meta(
        &self,
        _id: AttachmentId,
    ) -> StorageResult<Option<AttachmentMeta>> {
        Ok(None)
    }
    async fn list_attachments_for_message(
        &self,
        _message_id: MessageId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(Vec::new())
    }
    async fn list_attachments_for_draft(
        &self,
        _draft_id: DraftId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(Vec::new())
    }
    async fn delete_attachment_meta(&self, _: AttachmentId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_transfer_job(&self, _job: &TransferJob) -> StorageResult<()> {
        Ok(())
    }
    async fn get_transfer_job(&self, _id: TransferId) -> StorageResult<Option<TransferJob>> {
        Ok(None)
    }
    async fn upsert_returned_receipt(&self, _receipt: &ReturnedReceipt) -> StorageResult<()> {
        Ok(())
    }
    async fn get_returned_receipt(
        &self,
        _message_id: MessageId,
    ) -> StorageResult<Option<ReturnedReceipt>> {
        Ok(None)
    }
    async fn upsert_locator(&self, locator: &LocatorRecord) -> StorageResult<()> {
        self.state.lock().unwrap().locators.insert(
            (locator.account_id, locator.kind, locator.entity_id.clone()),
            locator.clone(),
        );
        Ok(())
    }
    async fn get_locator_by_entity(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        entity_id: &str,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .get(&(account_id, kind, entity_id.to_owned()))
            .cloned())
    }
    async fn resolve_entity_by_remote_locator(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        remote_id: &str,
        _secondary_key: Option<&str>,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .values()
            .find(|l| l.account_id == account_id && l.kind == kind && l.remote_id == remote_id)
            .cloned())
    }
    async fn delete_locator(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        entity_id: &str,
    ) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .remove(&(account_id, kind, entity_id.to_owned()))
            .is_some())
    }
}

#[async_trait]
impl WorkflowAndLeaseStore for MemStore {
    async fn upsert_rule(&self, rule: &MailRule) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .rules
            .insert(rule.id, rule.clone());
        Ok(())
    }
    async fn get_rule(&self, id: RuleId) -> StorageResult<Option<MailRule>> {
        Ok(self.state.lock().unwrap().rules.get(&id).cloned())
    }
    async fn list_rules(&self, account_id: AccountId) -> StorageResult<Vec<MailRule>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .rules
            .values()
            .filter(|r| r.account_id == account_id)
            .cloned()
            .collect())
    }
    async fn reorder_rules(&self, _acc: AccountId, _ids: &[RuleId]) -> StorageResult<()> {
        Ok(())
    }
    async fn delete_rule(&self, id: RuleId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().rules.remove(&id).is_some())
    }
    async fn upsert_server_rule_mirror(&self, mirror: &ServerRuleMirror) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .mirrors
            .insert(mirror.rule_id, mirror.clone());
        Ok(())
    }
    async fn list_server_rule_mirrors(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<ServerRuleMirror>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .mirrors
            .values()
            .filter(|m| m.account_id == account_id)
            .cloned()
            .collect())
    }
    async fn delete_server_rule_mirror(&self, rule_id: RuleId) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .mirrors
            .remove(&rule_id)
            .is_some())
    }
    async fn get_auto_reply(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Option<AutoReplyConfig>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .auto_replies
            .get(&account_id)
            .cloned())
    }
    async fn compare_and_swap_auto_reply(
        &self,
        config: &AutoReplyConfig,
        expected_saved_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        let mut s = self.state.lock().unwrap();
        let current = s.auto_replies.get(&config.account_id).map(|c| c.saved_at);
        if current != expected_saved_at {
            return Ok(false);
        }
        s.auto_replies.insert(config.account_id, config.clone());
        Ok(true)
    }
    async fn upsert_snooze(&self, _snooze: &SnoozeRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_snooze(&self, _id: &str) -> StorageResult<Option<SnoozeRecord>> {
        Ok(None)
    }
    async fn list_due_snoozes(
        &self,
        _as_of: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<Vec<SnoozeRecord>> {
        Ok(Vec::new())
    }
    async fn update_snooze_state(
        &self,
        _id: &str,
        _state: SnoozeState,
        _updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_reply_reminder(&self, _reminder: &ReplyReminder) -> StorageResult<()> {
        Ok(())
    }
    async fn get_reply_reminder(&self, _id: &str) -> StorageResult<Option<ReplyReminder>> {
        Ok(None)
    }
    async fn list_due_reply_reminders(
        &self,
        _as_of: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<Vec<ReplyReminder>> {
        Ok(Vec::new())
    }
    async fn update_reply_reminder_state(
        &self,
        _id: &str,
        _state: ReplyReminderState,
        _updated_at: DateTime<Utc>,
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
        _account_id: AccountId,
        _domain: ResourceDomain,
        _holder_id: &str,
        _now: DateTime<Utc>,
        _ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        Ok(None)
    }
    async fn renew_sync_lease(
        &self,
        _account_id: AccountId,
        _domain: ResourceDomain,
        _holder_id: &str,
        _lease_epoch: u64,
        _now: DateTime<Utc>,
        _ttl_secs: u64,
    ) -> StorageResult<Option<SyncLease>> {
        Ok(None)
    }
    async fn release_sync_lease(
        &self,
        _account_id: AccountId,
        _domain: ResourceDomain,
        _holder_id: &str,
        _lease_epoch: u64,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn bump_wakeup_seq(
        &self,
        _account_id: AccountId,
        _domain: ResourceDomain,
    ) -> StorageResult<u64> {
        Ok(0)
    }
    async fn ack_wakeup_seq(
        &self,
        _account_id: AccountId,
        _domain: ResourceDomain,
        _lease_epoch: u64,
        _processed_seq: u64,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn enqueue_automation(&self, _job: &ScheduledAutomation) -> StorageResult<()> {
        Ok(())
    }
    async fn get_automation(&self, _id: &str) -> StorageResult<Option<ScheduledAutomation>> {
        Ok(None)
    }
    async fn claim_due_automations(
        &self,
        _worker_id: &str,
        _now: DateTime<Utc>,
        _lease_ttl_secs: u64,
        _limit: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        Ok(Vec::new())
    }
    async fn complete_automation(&self, _id: &str, _claim_token: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn fail_automation(
        &self,
        _id: &str,
        _claim_token: &str,
        _error: &str,
        _retry_at: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn mark_automation_maybe_sent(
        &self,
        _id: &str,
        _claim_token: &str,
        _reason: &str,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn cancel_automation(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl EventOutboxStore for MemStore {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent> {
        let mut s = self.state.lock().unwrap();
        let seq = (s.events.len() + 1) as u64;
        let out = OutboxEvent {
            seq,
            id: event.id,
            event_type: event.event_type.clone(),
            schema_version: event.schema_version.clone(),
            account_id: event.account_id,
            resource_kind: event.resource_kind.clone(),
            resource_id: event.resource_id.clone(),
            payload_json: event.payload_json.clone(),
            occurred_at: event.occurred_at,
        };
        s.events.push(out.clone());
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
    async fn upsert_webhook(&self, _webhook: &WebhookSubscription) -> StorageResult<()> {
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
    async fn enqueue_webhook_delivery(&self, _delivery: &WebhookDelivery) -> StorageResult<()> {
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
        _delivery_id: &str,
        _claim_token: &str,
        _outcome: &WebhookDeliveryOutcome<'_>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn list_webhook_deliveries(
        &self,
        _webhook_id: WebhookId,
        _limit: u32,
    ) -> StorageResult<Vec<WebhookDelivery>> {
        Ok(Vec::new())
    }
}
