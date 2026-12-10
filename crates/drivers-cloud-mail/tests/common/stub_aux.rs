#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! No-op auxiliary storage-core stubs for `MailStore`, `SearchAndVectorStore`,
//! `CalendarStore`, `ContactsStore`, `FilesStore`, and `SecretVaultStore`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, AttachmentId, AttachmentMeta, Calendar, CalendarEvent,
    CalendarId, CloudShareLink, ContactConflict, ContactId, Container, ContainerId, Draft, DraftId,
    EmailTemplate, EventId, EventOccurrenceOverride, EventReminder, FileNode, FileNodeId,
    FileOpRecord, FileSpace, FileSpaceId, Invitation, InvitationId, Label, LabelId, LearnedContact,
    LearnedContactId, Message, MessageBody, MessageId, Page, PageCursor, PrincipalId, ProfileId,
    ReminderState, ReturnedReceipt, SavedContact, SavedSearch, SearchQueryAst, SenderIdentity,
    Signature, Thread, ThreadId, TransferId, TransferJob,
};
use storage_core::{
    CalendarStore, ContactsStore, FilesStore, FusedSearchHit, LexicalHit, LocatorKind,
    LocatorRecord, MailStore, MessageListFilter, QueryEmbedding, RrfConfig, SealedSecret,
    SearchAndVectorStore, SecretAad, SecretVaultStore, StorageResult, ThreadListFilter, VectorHit,
};

pub struct StubAux;

#[async_trait]
impl MailStore for StubAux {
    async fn upsert_container(&self, _c: &Container) -> StorageResult<()> {
        Ok(())
    }
    async fn get_container(&self, _id: ContainerId) -> StorageResult<Option<Container>> {
        Ok(None)
    }
    async fn list_containers(&self, _a: AccountId) -> StorageResult<Vec<Container>> {
        Ok(Vec::new())
    }
    async fn delete_container(&self, _id: ContainerId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_label(&self, _l: &Label) -> StorageResult<()> {
        Ok(())
    }
    async fn list_labels(&self, _a: AccountId) -> StorageResult<Vec<Label>> {
        Ok(Vec::new())
    }
    async fn delete_label(&self, _id: LabelId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_sender_identity(&self, _i: &SenderIdentity) -> StorageResult<()> {
        Ok(())
    }
    async fn list_sender_identities(&self, _a: AccountId) -> StorageResult<Vec<SenderIdentity>> {
        Ok(Vec::new())
    }
    async fn delete_sender_identity(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_signature(&self, _s: &Signature) -> StorageResult<()> {
        Ok(())
    }
    async fn list_signatures(&self, _a: AccountId) -> StorageResult<Vec<Signature>> {
        Ok(Vec::new())
    }
    async fn delete_signature(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_template(&self, _t: &EmailTemplate) -> StorageResult<()> {
        Ok(())
    }
    async fn list_templates(&self, _a: Option<AccountId>) -> StorageResult<Vec<EmailTemplate>> {
        Ok(Vec::new())
    }
    async fn delete_template(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn add_blocked_sender(&self, _a: AccountId, _addr: &str) -> StorageResult<()> {
        Ok(())
    }
    async fn remove_blocked_sender(&self, _a: AccountId, _addr: &str) -> StorageResult<bool> {
        Ok(false)
    }
    async fn list_blocked_senders(&self, _a: AccountId) -> StorageResult<Vec<String>> {
        Ok(Vec::new())
    }
    async fn upsert_thread(&self, _t: &Thread) -> StorageResult<()> {
        Ok(())
    }
    async fn get_thread(&self, _id: ThreadId) -> StorageResult<Option<Thread>> {
        Ok(None)
    }
    async fn list_threads(&self, _f: &ThreadListFilter) -> StorageResult<Page<Thread>> {
        Ok(Page::empty())
    }
    async fn upsert_message(&self, _m: &Message) -> StorageResult<()> {
        Ok(())
    }
    async fn get_message(&self, _id: MessageId) -> StorageResult<Option<Message>> {
        Ok(None)
    }
    async fn list_messages(&self, _f: &MessageListFilter) -> StorageResult<Page<Message>> {
        Ok(Page::empty())
    }
    async fn delete_message(&self, _id: MessageId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_message_body(&self, _b: &MessageBody) -> StorageResult<()> {
        Ok(())
    }
    async fn get_message_body(&self, _id: MessageId) -> StorageResult<Option<MessageBody>> {
        Ok(None)
    }
    async fn upsert_draft(&self, _d: &Draft) -> StorageResult<()> {
        Ok(())
    }
    async fn get_draft(&self, _id: DraftId) -> StorageResult<Option<Draft>> {
        Ok(None)
    }
    async fn list_drafts(&self, _a: AccountId) -> StorageResult<Vec<Draft>> {
        Ok(Vec::new())
    }
    async fn delete_draft(&self, _id: DraftId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn compare_and_swap_draft_owner(
        &self,
        _id: DraftId,
        _e: Option<PrincipalId>,
        _n: Option<PrincipalId>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_attachment_meta(&self, _m: &AttachmentMeta) -> StorageResult<()> {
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
        _id: MessageId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(Vec::new())
    }
    async fn list_attachments_for_draft(&self, _id: DraftId) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(Vec::new())
    }
    async fn upsert_transfer_job(&self, _j: &TransferJob) -> StorageResult<()> {
        Ok(())
    }
    async fn get_transfer_job(&self, _id: TransferId) -> StorageResult<Option<TransferJob>> {
        Ok(None)
    }
    async fn upsert_returned_receipt(&self, _r: &ReturnedReceipt) -> StorageResult<()> {
        Ok(())
    }
    async fn get_returned_receipt(&self, _id: MessageId) -> StorageResult<Option<ReturnedReceipt>> {
        Ok(None)
    }
    async fn upsert_locator(&self, _l: &LocatorRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_locator_by_entity(
        &self,
        _a: AccountId,
        _k: LocatorKind,
        _e: &str,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(None)
    }
    async fn resolve_entity_by_remote_locator(
        &self,
        _a: AccountId,
        _k: LocatorKind,
        _r: &str,
        _secondary_key: Option<&str>,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(None)
    }
    async fn delete_locator(
        &self,
        _a: AccountId,
        _k: LocatorKind,
        _e: &str,
    ) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl SearchAndVectorStore for StubAux {
    async fn index_message_lexical(
        &self,
        _a: AccountId,
        _m: MessageId,
        _s: &str,
        _b: &str,
        _p: &str,
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn remove_message_index(&self, _m: MessageId) -> StorageResult<()> {
        Ok(())
    }
    async fn upsert_message_embedding(
        &self,
        _a: AccountId,
        _m: MessageId,
        _model: &str,
        _emb: &[f32],
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn search_lexical(&self, _q: &SearchQueryAst, _l: u32) -> StorageResult<Vec<LexicalHit>> {
        Ok(Vec::new())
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
        _r: &RrfConfig,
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
impl CalendarStore for StubAux {
    async fn upsert_calendar(&self, _c: &Calendar) -> StorageResult<()> {
        Ok(())
    }
    async fn get_calendar(&self, _id: CalendarId) -> StorageResult<Option<Calendar>> {
        Ok(None)
    }
    async fn list_calendars(&self, _a: AccountId) -> StorageResult<Vec<Calendar>> {
        Ok(Vec::new())
    }
    async fn delete_calendar(&self, _id: CalendarId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_event(&self, _e: &CalendarEvent) -> StorageResult<()> {
        Ok(())
    }
    async fn get_event(&self, _id: EventId) -> StorageResult<Option<CalendarEvent>> {
        Ok(None)
    }
    async fn list_events_in_range(
        &self,
        _c: CalendarId,
        _s: DateTime<Utc>,
        _e: DateTime<Utc>,
    ) -> StorageResult<Vec<CalendarEvent>> {
        Ok(Vec::new())
    }
    async fn delete_event(&self, _id: EventId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_occurrence_override(&self, _o: &EventOccurrenceOverride) -> StorageResult<()> {
        Ok(())
    }
    async fn list_occurrence_overrides(
        &self,
        _e: EventId,
    ) -> StorageResult<Vec<EventOccurrenceOverride>> {
        Ok(Vec::new())
    }
    async fn upsert_invitation(&self, _i: &Invitation) -> StorageResult<()> {
        Ok(())
    }
    async fn get_invitation(&self, _id: InvitationId) -> StorageResult<Option<Invitation>> {
        Ok(None)
    }
    async fn get_invitation_by_message(&self, _m: MessageId) -> StorageResult<Option<Invitation>> {
        Ok(None)
    }
    async fn list_invitations(&self, _a: AccountId) -> StorageResult<Vec<Invitation>> {
        Ok(Vec::new())
    }
    async fn upsert_reminder(&self, _r: &EventReminder) -> StorageResult<()> {
        Ok(())
    }
    async fn list_due_reminders(
        &self,
        _as_of: DateTime<Utc>,
        _l: u32,
    ) -> StorageResult<Vec<EventReminder>> {
        Ok(Vec::new())
    }
    async fn update_reminder_state(
        &self,
        _id: &str,
        _s: ReminderState,
        _snooze: Option<DateTime<Utc>>,
        _updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl ContactsStore for StubAux {
    async fn upsert_address_book(&self, _b: &AddressBook) -> StorageResult<()> {
        Ok(())
    }
    async fn get_address_book(&self, _id: AddressBookId) -> StorageResult<Option<AddressBook>> {
        Ok(None)
    }
    async fn list_address_books(&self, _a: AccountId) -> StorageResult<Vec<AddressBook>> {
        Ok(Vec::new())
    }
    async fn delete_address_book(&self, _id: AddressBookId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_contact(&self, _c: &SavedContact) -> StorageResult<()> {
        Ok(())
    }
    async fn get_contact(&self, _id: ContactId) -> StorageResult<Option<SavedContact>> {
        Ok(None)
    }
    async fn list_contacts(
        &self,
        _b: AddressBookId,
        _l: u32,
        _c: Option<&PageCursor>,
    ) -> StorageResult<Page<SavedContact>> {
        Ok(Page::empty())
    }
    async fn search_contacts(
        &self,
        _a: &[AccountId],
        _q: &str,
        _l: u32,
    ) -> StorageResult<Vec<SavedContact>> {
        Ok(Vec::new())
    }
    async fn delete_contact(&self, _id: ContactId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn record_contact_conflict(&self, _c: &ContactConflict) -> StorageResult<()> {
        Ok(())
    }
    async fn get_contact_conflict(&self, _id: ContactId) -> StorageResult<Option<ContactConflict>> {
        Ok(None)
    }
    async fn resolve_contact_conflict(&self, _id: ContactId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn record_learned_interaction(
        &self,
        account_id: AccountId,
        email: &str,
        display_name: Option<&str>,
        is_outbound_send: bool,
        seen_at: DateTime<Utc>,
    ) -> StorageResult<LearnedContact> {
        Ok(LearnedContact {
            id: LearnedContactId::new_v7(),
            account_id,
            email: email.to_owned(),
            display_name: display_name.map(ToOwned::to_owned),
            send_count: u64::from(is_outbound_send),
            recv_count: u64::from(!is_outbound_send),
            last_seen_at: seen_at,
        })
    }
    async fn get_learned_contact_by_email(
        &self,
        _a: AccountId,
        _email: &str,
    ) -> StorageResult<Option<LearnedContact>> {
        Ok(None)
    }
    async fn search_learned_contacts(
        &self,
        _a: &[AccountId],
        _q: &str,
        _l: u32,
    ) -> StorageResult<Vec<LearnedContact>> {
        Ok(Vec::new())
    }
}

#[async_trait]
impl FilesStore for StubAux {
    async fn upsert_file_space(&self, _s: &FileSpace) -> StorageResult<()> {
        Ok(())
    }
    async fn get_file_space(&self, _id: FileSpaceId) -> StorageResult<Option<FileSpace>> {
        Ok(None)
    }
    async fn list_file_spaces(&self, _a: AccountId) -> StorageResult<Vec<FileSpace>> {
        Ok(Vec::new())
    }
    async fn delete_file_space(&self, _id: FileSpaceId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_file_node(&self, _n: &FileNode) -> StorageResult<()> {
        Ok(())
    }
    async fn get_file_node(&self, _id: FileNodeId) -> StorageResult<Option<FileNode>> {
        Ok(None)
    }
    async fn list_child_nodes(
        &self,
        _s: FileSpaceId,
        _p: Option<FileNodeId>,
        _l: u32,
        _c: Option<&PageCursor>,
    ) -> StorageResult<Page<FileNode>> {
        Ok(Page::empty())
    }
    async fn search_file_nodes(
        &self,
        _a: &[AccountId],
        _q: &str,
        _l: u32,
    ) -> StorageResult<Vec<FileNode>> {
        Ok(Vec::new())
    }
    async fn delete_file_node(&self, _id: FileNodeId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_file_op(&self, _o: &FileOpRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_file_op(&self, _id: &str) -> StorageResult<Option<FileOpRecord>> {
        Ok(None)
    }
    async fn list_file_ops(&self, _a: AccountId, _l: u32) -> StorageResult<Vec<FileOpRecord>> {
        Ok(Vec::new())
    }
    async fn upsert_cloud_share_link(&self, _l: &CloudShareLink) -> StorageResult<()> {
        Ok(())
    }
    async fn get_cloud_share_link(&self, _id: &str) -> StorageResult<Option<CloudShareLink>> {
        Ok(None)
    }
    async fn list_cloud_share_links(&self, _a: AccountId) -> StorageResult<Vec<CloudShareLink>> {
        Ok(Vec::new())
    }
    async fn revoke_cloud_share_link(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl SecretVaultStore for StubAux {
    async fn seal(&self, _aad: &SecretAad, plaintext: &[u8]) -> StorageResult<SealedSecret> {
        Ok(SealedSecret {
            key_id: "test-k1".to_owned(),
            ciphertext: String::from_utf8_lossy(plaintext).into_owned(),
        })
    }
    async fn unseal(&self, _aad: &SecretAad, sealed: &SealedSecret) -> StorageResult<Vec<u8>> {
        Ok(sealed.ciphertext.as_bytes().to_vec())
    }
    fn active_key_id(&self) -> &str {
        "test-k1"
    }
}
