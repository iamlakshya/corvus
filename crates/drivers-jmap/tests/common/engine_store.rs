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
    pub(super) events: Mutex<Vec<OutboxEvent>>,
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
            agent_mail: Arc::new(storage_core::UnavailableAgentMailboxStore),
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
    async fn delete_thread(&self, _: ThreadId) -> StorageResult<bool> {
        Ok(false)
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
    async fn delete_attachment_meta(&self, _: AttachmentId) -> StorageResult<bool> {
        Ok(false)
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
