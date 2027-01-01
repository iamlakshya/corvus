#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AttachmentId, AttachmentMeta, AutoReplyConfig, Calendar, CalendarEvent, CalendarId,
    CloudShareLink, Container, ContainerId, Draft, DraftId, EmailTemplate, EventId,
    EventOccurrenceOverride, EventReminder, FileNode, FileNodeId, FileOpRecord, FileSpace,
    FileSpaceId, Invitation, InvitationId, Label, LabelId, MailRule, Message, MessageBody,
    MessageId, Page, PageCursor, PrincipalId, ProfileId, ReminderState, ReplyReminder,
    ReplyReminderState, ResourceDomain, ReturnedReceipt, RuleId, SavedSearch, SearchQueryAst,
    SenderIdentity, Signature, SnoozeRecord, SnoozeState, Thread, ThreadId, TransferId,
    TransferJob,
};
use storage_core::{
    CalendarStore, FilesStore, FusedSearchHit, LexicalHit, LocatorKind, LocatorRecord, MailStore,
    MessageListFilter, QueryEmbedding, RrfConfig, ScheduledAutomation, SealedSecret,
    SearchAndVectorStore, SecretAad, SecretVaultStore, ServerRuleMirror, StorageError,
    StorageResult, SyncCheckpoint, SyncLease, ThreadListFilter, VectorHit, WorkflowAndLeaseStore,
};

use super::store::InMemoryStore;

#[async_trait]
impl MailStore for InMemoryStore {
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
impl SearchAndVectorStore for InMemoryStore {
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
impl CalendarStore for InMemoryStore {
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
impl FilesStore for InMemoryStore {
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
impl WorkflowAndLeaseStore for InMemoryStore {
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
        Ok(0)
    }
    async fn ack_wakeup_seq(
        &self,
        _: AccountId,
        _: ResourceDomain,
        _: u64,
        _: u64,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn enqueue_automation(&self, _: &ScheduledAutomation) -> StorageResult<()> {
        Ok(())
    }
    async fn get_automation(&self, _: &str) -> StorageResult<Option<ScheduledAutomation>> {
        Ok(None)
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
        Ok(false)
    }
    async fn fail_automation(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: Option<DateTime<Utc>>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn mark_automation_maybe_sent(&self, _: &str, _: &str, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn cancel_automation(&self, _: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl SecretVaultStore for InMemoryStore {
    async fn seal(&self, _: &SecretAad, _: &[u8]) -> StorageResult<SealedSecret> {
        Err(StorageError::Unavailable {
            detail: "unused in contacts tests".to_owned(),
        })
    }
    async fn unseal(&self, _: &SecretAad, _: &SealedSecret) -> StorageResult<Vec<u8>> {
        Err(StorageError::Unavailable {
            detail: "unused in contacts tests".to_owned(),
        })
    }
    fn active_key_id(&self) -> &str {
        "test-kid"
    }
}
