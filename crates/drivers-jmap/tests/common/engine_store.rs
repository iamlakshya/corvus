#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! Minimal zero-SQL in-memory `StorageBundle` allowing `drivers-jmap` integration
//! tests to execute the real `CorvusEngine` -> `GuardrailGate` -> `VerifiedOutbound`
//! -> `JmapMailDriver::send_raw` pipeline without any SQL/DB dependency.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, ApprovalId, ApprovalRequest, ApprovalStatus,
    AttachmentId, AttachmentMeta, AuditEntry, AuditId, AutoReplyConfig, BindingId, Calendar,
    CalendarEvent, CalendarId, CloudShareLink, ConnectedAccount, ContactConflict, ContactId,
    Container, ContainerId, Draft, DraftId, EmailTemplate, EventId, EventOccurrenceOverride,
    EventReminder, FileNode, FileNodeId, FileOpRecord, FileSpace, FileSpaceId, Invitation,
    InvitationId, Label, LabelId, LearnedContact, LearnedContactId, MailRule, Message, MessageBody,
    MessageId, MtaId, MtaRelay, Page, PageCursor, Principal, PrincipalId, Profile, ProfileId,
    ReminderState, ReplyReminder, ReplyReminderState, ResourceDomain, ReturnedReceipt, RuleId,
    SavedContact, SavedSearch, SearchQueryAst, SenderIdentity, Signature, SnoozeRecord,
    SnoozeState, Thread, ThreadId, TransferId, TransferJob, WebhookId,
};
use storage_core::{
    AccountAndPrincipalStore, AuditUndoOp, AutomationState, BackendCapabilities, BlobCasStore,
    BlobMeta, CalendarStore, ContactsStore, EventOutboxStore, FilesStore, FusedSearchHit,
    IdempotencyRecord, IdempotencyReservation, LexicalHit, LocatorKind, LocatorRecord, MailStore,
    MessageListFilter, NewOutboxEvent, OutboxEvent, QueryEmbedding, RrfConfig, ScheduledAutomation,
    SealedSecret, SearchAndVectorStore, SecretAad, SecretVaultStore, ServerRuleMirror,
    StorageBundle, StorageHealth, StorageResult, SyncCheckpoint, SyncLease, ThreadListFilter,
    VectorHit, WebhookDelivery, WebhookDeliveryOutcome, WebhookSubscription, WorkflowAndLeaseStore,
};

#[derive(Default)]
pub struct TestMemStore {
    accounts: Mutex<HashMap<AccountId, ConnectedAccount>>,
    automations: Mutex<HashMap<String, ScheduledAutomation>>,
    audits: Mutex<Vec<AuditEntry>>,
    events: Mutex<Vec<OutboxEvent>>,
}

impl TestMemStore {
    pub fn into_bundle(self) -> StorageBundle {
        let arc = Arc::new(self);
        StorageBundle {
            capabilities: BackendCapabilities::default(),
            accounts: Arc::clone(&arc) as Arc<dyn AccountAndPrincipalStore>,
            mail: Arc::clone(&arc) as Arc<dyn MailStore>,
            search: Arc::clone(&arc) as Arc<dyn SearchAndVectorStore>,
            calendar: Arc::clone(&arc) as Arc<dyn CalendarStore>,
            contacts: Arc::clone(&arc) as Arc<dyn ContactsStore>,
            files: Arc::clone(&arc) as Arc<dyn FilesStore>,
            workflows: Arc::clone(&arc) as Arc<dyn WorkflowAndLeaseStore>,
            outbox: Arc::clone(&arc) as Arc<dyn EventOutboxStore>,
            vault: Arc::clone(&arc) as Arc<dyn SecretVaultStore>,
            blobs: arc as Arc<dyn BlobCasStore>,
        }
    }
}

#[async_trait]
impl AccountAndPrincipalStore for TestMemStore {
    async fn health_check(&self) -> StorageResult<StorageHealth> {
        Ok(StorageHealth {
            backend_name: "in_memory".to_owned(),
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
        self.accounts
            .lock()
            .unwrap()
            .insert(account.id, account.clone());
        Ok(())
    }
    async fn get_account(&self, id: AccountId) -> StorageResult<Option<ConnectedAccount>> {
        Ok(self.accounts.lock().unwrap().get(&id).cloned())
    }
    async fn list_accounts(&self, _: Option<ProfileId>) -> StorageResult<Vec<ConnectedAccount>> {
        Ok(self.accounts.lock().unwrap().values().cloned().collect())
    }
    async fn delete_account(&self, id: AccountId) -> StorageResult<bool> {
        Ok(self.accounts.lock().unwrap().remove(&id).is_some())
    }
    async fn upsert_binding(&self, _: &core_model::EndpointBinding) -> StorageResult<()> {
        Ok(())
    }
    async fn list_bindings_for_account(
        &self,
        _: AccountId,
    ) -> StorageResult<Vec<core_model::EndpointBinding>> {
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
        self.audits.lock().unwrap().push(entry.clone());
        Ok(())
    }
    async fn get_audit_with_undo(
        &self,
        id: AuditId,
    ) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>> {
        Ok(self
            .audits
            .lock()
            .unwrap()
            .iter()
            .find(|a| a.id == id)
            .cloned()
            .map(|a| (a, None)))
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
impl MailStore for TestMemStore {
    async fn upsert_container(&self, _: &Container) -> StorageResult<()> {
        Ok(())
    }
    async fn get_container(&self, _: ContainerId) -> StorageResult<Option<Container>> {
        Ok(None)
    }
    async fn list_containers(&self, _: AccountId) -> StorageResult<Vec<Container>> {
        Ok(Vec::new())
    }
    async fn delete_container(&self, _: ContainerId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_label(&self, _: &Label) -> StorageResult<()> {
        Ok(())
    }
    async fn list_labels(&self, _: AccountId) -> StorageResult<Vec<Label>> {
        Ok(Vec::new())
    }
    async fn delete_label(&self, _: LabelId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_sender_identity(&self, _: &SenderIdentity) -> StorageResult<()> {
        Ok(())
    }
    async fn list_sender_identities(&self, _: AccountId) -> StorageResult<Vec<SenderIdentity>> {
        Ok(Vec::new())
    }
    async fn delete_sender_identity(&self, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_signature(&self, _: &Signature) -> StorageResult<()> {
        Ok(())
    }
    async fn list_signatures(&self, _: AccountId) -> StorageResult<Vec<Signature>> {
        Ok(Vec::new())
    }
    async fn delete_signature(&self, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_template(&self, _: &EmailTemplate) -> StorageResult<()> {
        Ok(())
    }
    async fn list_templates(&self, _: Option<AccountId>) -> StorageResult<Vec<EmailTemplate>> {
        Ok(Vec::new())
    }
    async fn delete_template(&self, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn add_blocked_sender(&self, _: AccountId, _: &str) -> StorageResult<()> {
        Ok(())
    }
    async fn remove_blocked_sender(&self, _: AccountId, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn list_blocked_senders(&self, _: AccountId) -> StorageResult<Vec<String>> {
        Ok(Vec::new())
    }
    async fn upsert_thread(&self, _: &Thread) -> StorageResult<()> {
        Ok(())
    }
    async fn get_thread(&self, _: ThreadId) -> StorageResult<Option<Thread>> {
        Ok(None)
    }
    async fn list_threads(&self, _: &ThreadListFilter) -> StorageResult<Page<Thread>> {
        Ok(Page::empty())
    }
    async fn upsert_message(&self, _: &Message) -> StorageResult<()> {
        Ok(())
    }
    async fn get_message(&self, _: MessageId) -> StorageResult<Option<Message>> {
        Ok(None)
    }
    async fn list_messages(&self, _: &MessageListFilter) -> StorageResult<Page<Message>> {
        Ok(Page::empty())
    }
    async fn delete_message(&self, _: MessageId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_message_body(&self, _: &MessageBody) -> StorageResult<()> {
        Ok(())
    }
    async fn get_message_body(&self, _: MessageId) -> StorageResult<Option<MessageBody>> {
        Ok(None)
    }
    async fn upsert_draft(&self, _: &Draft) -> StorageResult<()> {
        Ok(())
    }
    async fn get_draft(&self, _: DraftId) -> StorageResult<Option<Draft>> {
        Ok(None)
    }
    async fn list_drafts(&self, _: AccountId) -> StorageResult<Vec<Draft>> {
        Ok(Vec::new())
    }
    async fn delete_draft(&self, _: DraftId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn compare_and_swap_draft_owner(
        &self,
        _: DraftId,
        _: Option<PrincipalId>,
        _: Option<PrincipalId>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_attachment_meta(&self, _: &AttachmentMeta) -> StorageResult<()> {
        Ok(())
    }
    async fn get_attachment_meta(&self, _: AttachmentId) -> StorageResult<Option<AttachmentMeta>> {
        Ok(None)
    }
    async fn list_attachments_for_message(
        &self,
        _: MessageId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(Vec::new())
    }
    async fn list_attachments_for_draft(&self, _: DraftId) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(Vec::new())
    }
    async fn upsert_transfer_job(&self, _: &TransferJob) -> StorageResult<()> {
        Ok(())
    }
    async fn get_transfer_job(&self, _: TransferId) -> StorageResult<Option<TransferJob>> {
        Ok(None)
    }
    async fn upsert_returned_receipt(&self, _: &ReturnedReceipt) -> StorageResult<()> {
        Ok(())
    }
    async fn get_returned_receipt(&self, _: MessageId) -> StorageResult<Option<ReturnedReceipt>> {
        Ok(None)
    }
    async fn upsert_locator(&self, _: &LocatorRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_locator_by_entity(
        &self,
        _: AccountId,
        _: LocatorKind,
        _: &str,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(None)
    }
    async fn resolve_entity_by_remote_locator(
        &self,
        _: AccountId,
        _: LocatorKind,
        _: &str,
        _: Option<&str>,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(None)
    }
    async fn delete_locator(&self, _: AccountId, _: LocatorKind, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl WorkflowAndLeaseStore for TestMemStore {
    async fn upsert_rule(&self, _: &MailRule) -> StorageResult<()> {
        Ok(())
    }
    async fn get_rule(&self, _: RuleId) -> StorageResult<Option<MailRule>> {
        Ok(None)
    }
    async fn list_rules(&self, _: AccountId) -> StorageResult<Vec<MailRule>> {
        Ok(Vec::new())
    }
    async fn reorder_rules(&self, _: AccountId, _: &[RuleId]) -> StorageResult<()> {
        Ok(())
    }
    async fn delete_rule(&self, _: RuleId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_server_rule_mirror(&self, _: &ServerRuleMirror) -> StorageResult<()> {
        Ok(())
    }
    async fn list_server_rule_mirrors(&self, _: AccountId) -> StorageResult<Vec<ServerRuleMirror>> {
        Ok(Vec::new())
    }
    async fn delete_server_rule_mirror(&self, _: RuleId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn get_auto_reply(&self, _: AccountId) -> StorageResult<Option<AutoReplyConfig>> {
        Ok(None)
    }
    async fn compare_and_swap_auto_reply(
        &self,
        _: &AutoReplyConfig,
        _: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_snooze(&self, _: &SnoozeRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_snooze(&self, _: &str) -> StorageResult<Option<SnoozeRecord>> {
        Ok(None)
    }
    async fn list_due_snoozes(&self, _: DateTime<Utc>, _: u32) -> StorageResult<Vec<SnoozeRecord>> {
        Ok(Vec::new())
    }
    async fn update_snooze_state(
        &self,
        _: &str,
        _: SnoozeState,
        _: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_reply_reminder(&self, _: &ReplyReminder) -> StorageResult<()> {
        Ok(())
    }
    async fn get_reply_reminder(&self, _: &str) -> StorageResult<Option<ReplyReminder>> {
        Ok(None)
    }
    async fn list_due_reply_reminders(
        &self,
        _: DateTime<Utc>,
        _: u32,
    ) -> StorageResult<Vec<ReplyReminder>> {
        Ok(Vec::new())
    }
    async fn update_reply_reminder_state(
        &self,
        _: &str,
        _: ReplyReminderState,
        _: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn get_sync_checkpoint(
        &self,
        _: AccountId,
        _: ResourceDomain,
        _: &str,
    ) -> StorageResult<Option<SyncCheckpoint>> {
        Ok(None)
    }
    async fn upsert_sync_checkpoint(&self, _: &SyncCheckpoint) -> StorageResult<()> {
        Ok(())
    }
    async fn delete_sync_checkpoint(
        &self,
        _: AccountId,
        _: ResourceDomain,
        _: &str,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn acquire_sync_lease(
        &self,
        _: AccountId,
        _: ResourceDomain,
        _: &str,
        _: DateTime<Utc>,
        _: u64,
    ) -> StorageResult<Option<SyncLease>> {
        Ok(None)
    }
    async fn renew_sync_lease(
        &self,
        _: AccountId,
        _: ResourceDomain,
        _: &str,
        _: u64,
        _: DateTime<Utc>,
        _: u64,
    ) -> StorageResult<Option<SyncLease>> {
        Ok(None)
    }
    async fn release_sync_lease(
        &self,
        _: AccountId,
        _: ResourceDomain,
        _: &str,
        _: u64,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn bump_wakeup_seq(&self, _: AccountId, _: ResourceDomain) -> StorageResult<u64> {
        Ok(1)
    }
    async fn ack_wakeup_seq(
        &self,
        _: AccountId,
        _: ResourceDomain,
        _: u64,
        _: u64,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn enqueue_automation(&self, job: &ScheduledAutomation) -> StorageResult<()> {
        self.automations
            .lock()
            .unwrap()
            .insert(job.id.clone(), job.clone());
        Ok(())
    }
    async fn get_automation(&self, id: &str) -> StorageResult<Option<ScheduledAutomation>> {
        Ok(self.automations.lock().unwrap().get(id).cloned())
    }
    async fn claim_due_automations(
        &self,
        _: &str,
        _: DateTime<Utc>,
        _: u64,
        _: u32,
    ) -> StorageResult<Vec<ScheduledAutomation>> {
        Ok(Vec::new())
    }
    async fn complete_automation(&self, _: &str, _: &str) -> StorageResult<bool> {
        Ok(true)
    }
    async fn fail_automation(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        Ok(true)
    }
    async fn mark_automation_maybe_sent(
        &self,
        id: &str,
        _: &str,
        reason: &str,
    ) -> StorageResult<bool> {
        if let Some(job) = self.automations.lock().unwrap().get_mut(id) {
            job.state = AutomationState::MaybeSent;
            job.last_error = Some(reason.to_owned());
            return Ok(true);
        }
        Ok(false)
    }
    async fn cancel_automation(&self, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl EventOutboxStore for TestMemStore {
    async fn append_event(&self, event: &NewOutboxEvent) -> StorageResult<OutboxEvent> {
        let mut guard = self.events.lock().unwrap();
        let seq = (guard.len() as u64) + 1;
        let out = event.clone().into_event(seq);
        guard.push(out.clone());
        Ok(out)
    }
    async fn list_events_after(&self, _: u64, _: u32) -> StorageResult<Vec<OutboxEvent>> {
        Ok(Vec::new())
    }
    async fn min_retained_seq(&self) -> StorageResult<Option<u64>> {
        Ok(None)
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

#[async_trait]
impl BlobCasStore for TestMemStore {
    async fn put_bytes(&self, data: Bytes) -> StorageResult<BlobMeta> {
        Ok(BlobMeta {
            sha256: "0".repeat(64),
            size_bytes: data.len() as u64,
            ref_count: 1,
            pinned: false,
            created_at: Utc::now(),
        })
    }
    async fn get_bytes(&self, _: &str) -> StorageResult<Option<Bytes>> {
        Ok(None)
    }
    async fn stat(&self, _: &str) -> StorageResult<Option<BlobMeta>> {
        Ok(None)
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
impl SearchAndVectorStore for TestMemStore {
    async fn index_message_lexical(
        &self,
        _: AccountId,
        _: MessageId,
        _: &str,
        _: &str,
        _: &str,
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn remove_message_index(&self, _: MessageId) -> StorageResult<()> {
        Ok(())
    }
    async fn upsert_message_embedding(
        &self,
        _: AccountId,
        _: MessageId,
        _: &str,
        _: &[f32],
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn search_lexical(&self, _: &SearchQueryAst, _: u32) -> StorageResult<Vec<LexicalHit>> {
        Ok(Vec::new())
    }
    async fn search_vector(
        &self,
        _: &[AccountId],
        _: QueryEmbedding<'_>,
        _: u32,
    ) -> StorageResult<Vec<VectorHit>> {
        Ok(Vec::new())
    }
    async fn search_hybrid(
        &self,
        _: &SearchQueryAst,
        _: Option<QueryEmbedding<'_>>,
        _: &RrfConfig,
        _: u32,
    ) -> StorageResult<Vec<FusedSearchHit>> {
        Ok(Vec::new())
    }
    async fn upsert_saved_search(&self, _: &SavedSearch) -> StorageResult<()> {
        Ok(())
    }
    async fn get_saved_search(&self, _: &str) -> StorageResult<Option<SavedSearch>> {
        Ok(None)
    }
    async fn list_saved_searches(&self, _: Option<ProfileId>) -> StorageResult<Vec<SavedSearch>> {
        Ok(Vec::new())
    }
    async fn delete_saved_search(&self, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl CalendarStore for TestMemStore {
    async fn upsert_calendar(&self, _: &Calendar) -> StorageResult<()> {
        Ok(())
    }
    async fn get_calendar(&self, _: CalendarId) -> StorageResult<Option<Calendar>> {
        Ok(None)
    }
    async fn list_calendars(&self, _: AccountId) -> StorageResult<Vec<Calendar>> {
        Ok(Vec::new())
    }
    async fn delete_calendar(&self, _: CalendarId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_event(&self, _: &CalendarEvent) -> StorageResult<()> {
        Ok(())
    }
    async fn get_event(&self, _: EventId) -> StorageResult<Option<CalendarEvent>> {
        Ok(None)
    }
    async fn list_events_in_range(
        &self,
        _: CalendarId,
        _: DateTime<Utc>,
        _: DateTime<Utc>,
    ) -> StorageResult<Vec<CalendarEvent>> {
        Ok(Vec::new())
    }
    async fn delete_event(&self, _: EventId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_occurrence_override(&self, _: &EventOccurrenceOverride) -> StorageResult<()> {
        Ok(())
    }
    async fn list_occurrence_overrides(
        &self,
        _: EventId,
    ) -> StorageResult<Vec<EventOccurrenceOverride>> {
        Ok(Vec::new())
    }
    async fn upsert_invitation(&self, _: &Invitation) -> StorageResult<()> {
        Ok(())
    }
    async fn get_invitation(&self, _: InvitationId) -> StorageResult<Option<Invitation>> {
        Ok(None)
    }
    async fn get_invitation_by_message(&self, _: MessageId) -> StorageResult<Option<Invitation>> {
        Ok(None)
    }
    async fn list_invitations(&self, _: AccountId) -> StorageResult<Vec<Invitation>> {
        Ok(Vec::new())
    }
    async fn upsert_reminder(&self, _: &EventReminder) -> StorageResult<()> {
        Ok(())
    }
    async fn list_due_reminders(
        &self,
        _: DateTime<Utc>,
        _: u32,
    ) -> StorageResult<Vec<EventReminder>> {
        Ok(Vec::new())
    }
    async fn update_reminder_state(
        &self,
        _: &str,
        _: ReminderState,
        _: Option<DateTime<Utc>>,
        _: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl ContactsStore for TestMemStore {
    async fn upsert_address_book(&self, _: &AddressBook) -> StorageResult<()> {
        Ok(())
    }
    async fn get_address_book(&self, _: AddressBookId) -> StorageResult<Option<AddressBook>> {
        Ok(None)
    }
    async fn list_address_books(&self, _: AccountId) -> StorageResult<Vec<AddressBook>> {
        Ok(Vec::new())
    }
    async fn delete_address_book(&self, _: AddressBookId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_contact(&self, _: &SavedContact) -> StorageResult<()> {
        Ok(())
    }
    async fn get_contact(&self, _: ContactId) -> StorageResult<Option<SavedContact>> {
        Ok(None)
    }
    async fn list_contacts(
        &self,
        _: AddressBookId,
        _: u32,
        _: Option<&PageCursor>,
    ) -> StorageResult<Page<SavedContact>> {
        Ok(Page::empty())
    }
    async fn search_contacts(
        &self,
        _: &[AccountId],
        _: &str,
        _: u32,
    ) -> StorageResult<Vec<SavedContact>> {
        Ok(Vec::new())
    }
    async fn delete_contact(&self, _: ContactId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn record_contact_conflict(&self, _: &ContactConflict) -> StorageResult<()> {
        Ok(())
    }
    async fn get_contact_conflict(&self, _: ContactId) -> StorageResult<Option<ContactConflict>> {
        Ok(None)
    }
    async fn resolve_contact_conflict(&self, _: ContactId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn record_learned_interaction(
        &self,
        account_id: AccountId,
        email: &str,
        display_name: Option<&str>,
        is_outbound: bool,
        seen_at: DateTime<Utc>,
    ) -> StorageResult<LearnedContact> {
        Ok(LearnedContact {
            id: LearnedContactId::new_v7(),
            account_id,
            email: email.to_owned(),
            display_name: display_name.map(ToOwned::to_owned),
            send_count: u64::from(is_outbound),
            recv_count: u64::from(!is_outbound),
            last_seen_at: seen_at,
        })
    }
    async fn get_learned_contact_by_email(
        &self,
        _: AccountId,
        _: &str,
    ) -> StorageResult<Option<LearnedContact>> {
        Ok(None)
    }
    async fn search_learned_contacts(
        &self,
        _: &[AccountId],
        _: &str,
        _: u32,
    ) -> StorageResult<Vec<LearnedContact>> {
        Ok(Vec::new())
    }
}

#[async_trait]
impl FilesStore for TestMemStore {
    async fn upsert_file_space(&self, _: &FileSpace) -> StorageResult<()> {
        Ok(())
    }
    async fn get_file_space(&self, _: FileSpaceId) -> StorageResult<Option<FileSpace>> {
        Ok(None)
    }
    async fn list_file_spaces(&self, _: AccountId) -> StorageResult<Vec<FileSpace>> {
        Ok(Vec::new())
    }
    async fn delete_file_space(&self, _: FileSpaceId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_file_node(&self, _: &FileNode) -> StorageResult<()> {
        Ok(())
    }
    async fn get_file_node(&self, _: FileNodeId) -> StorageResult<Option<FileNode>> {
        Ok(None)
    }
    async fn list_child_nodes(
        &self,
        _: FileSpaceId,
        _: Option<FileNodeId>,
        _: u32,
        _: Option<&PageCursor>,
    ) -> StorageResult<Page<FileNode>> {
        Ok(Page::empty())
    }
    async fn search_file_nodes(
        &self,
        _: &[AccountId],
        _: &str,
        _: u32,
    ) -> StorageResult<Vec<FileNode>> {
        Ok(Vec::new())
    }
    async fn delete_file_node(&self, _: FileNodeId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_file_op(&self, _: &FileOpRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_file_op(&self, _: &str) -> StorageResult<Option<FileOpRecord>> {
        Ok(None)
    }
    async fn list_file_ops(&self, _: AccountId, _: u32) -> StorageResult<Vec<FileOpRecord>> {
        Ok(Vec::new())
    }
    async fn upsert_cloud_share_link(&self, _: &CloudShareLink) -> StorageResult<()> {
        Ok(())
    }
    async fn get_cloud_share_link(&self, _: &str) -> StorageResult<Option<CloudShareLink>> {
        Ok(None)
    }
    async fn list_cloud_share_links(&self, _: AccountId) -> StorageResult<Vec<CloudShareLink>> {
        Ok(Vec::new())
    }
    async fn revoke_cloud_share_link(&self, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl SecretVaultStore for TestMemStore {
    async fn seal(&self, _: &SecretAad, plaintext: &[u8]) -> StorageResult<SealedSecret> {
        Ok(SealedSecret {
            key_id: "k1".to_owned(),
            ciphertext: String::from_utf8_lossy(plaintext).into_owned(),
        })
    }
    async fn unseal(&self, _: &SecretAad, sealed: &SealedSecret) -> StorageResult<Vec<u8>> {
        Ok(sealed.ciphertext.as_bytes().to_vec())
    }
    fn active_key_id(&self) -> &str {
        "k1"
    }
}
