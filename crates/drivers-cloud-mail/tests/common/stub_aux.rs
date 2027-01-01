#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! Auxiliary storage-core test doubles: an in-memory `MailStore` (with pagination
//! and rebuild-call instrumentation) plus no-op stubs for `SearchAndVectorStore`,
//! `CalendarStore`, `ContactsStore`, `FilesStore`, and `SecretVaultStore`.

use std::collections::HashMap;
use std::sync::Mutex;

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

#[derive(Default)]
struct MailStoreState {
    containers: HashMap<ContainerId, Container>,
    threads: HashMap<ThreadId, Thread>,
    messages: HashMap<MessageId, Message>,
    bodies: HashMap<MessageId, MessageBody>,
    attachments: HashMap<AttachmentId, AttachmentMeta>,
    locators: HashMap<(AccountId, LocatorKind, String), LocatorRecord>,
    list_messages_page_calls: usize,
    upsert_thread_calls: usize,
    delete_thread_calls: usize,
    force_page_size: Option<usize>,
}

/// Pure-Rust in-memory [`MailStore`] for cloud driver integration tests with optional
/// forced page-size pagination and call-count instrumentation.
pub struct InMemoryMailStore {
    state: Mutex<MailStoreState>,
}

impl InMemoryMailStore {
    #[must_use]
    pub fn new(force_page_size: Option<usize>) -> Self {
        Self {
            state: Mutex::new(MailStoreState {
                force_page_size,
                ..MailStoreState::default()
            }),
        }
    }

    #[must_use]
    pub fn list_messages_page_calls(&self) -> usize {
        self.state.lock().unwrap().list_messages_page_calls
    }

    #[must_use]
    pub fn upsert_thread_calls(&self) -> usize {
        self.state.lock().unwrap().upsert_thread_calls
    }

    #[must_use]
    pub fn delete_thread_calls(&self) -> usize {
        self.state.lock().unwrap().delete_thread_calls
    }

    pub fn reset_counters(&self) {
        let mut st = self.state.lock().unwrap();
        st.list_messages_page_calls = 0;
        st.upsert_thread_calls = 0;
        st.delete_thread_calls = 0;
    }
}

#[async_trait]
impl MailStore for InMemoryMailStore {
    async fn upsert_container(&self, c: &Container) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .containers
            .insert(c.id, c.clone());
        Ok(())
    }
    async fn get_container(&self, id: ContainerId) -> StorageResult<Option<Container>> {
        Ok(self.state.lock().unwrap().containers.get(&id).cloned())
    }
    async fn list_containers(&self, a: AccountId) -> StorageResult<Vec<Container>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .containers
            .values()
            .filter(|c| c.account_id == a)
            .cloned()
            .collect())
    }
    async fn delete_container(&self, id: ContainerId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().containers.remove(&id).is_some())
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
    async fn upsert_thread(&self, t: &Thread) -> StorageResult<()> {
        let mut st = self.state.lock().unwrap();
        st.upsert_thread_calls += 1;
        st.threads.insert(t.id, t.clone());
        Ok(())
    }
    async fn get_thread(&self, id: ThreadId) -> StorageResult<Option<Thread>> {
        Ok(self.state.lock().unwrap().threads.get(&id).cloned())
    }
    async fn list_threads(&self, f: &ThreadListFilter) -> StorageResult<Page<Thread>> {
        let items: Vec<Thread> = self
            .state
            .lock()
            .unwrap()
            .threads
            .values()
            .filter(|t| f.account_ids.is_empty() || f.account_ids.contains(&t.account_id))
            .cloned()
            .collect();
        let len = items.len() as u64;
        Ok(Page::new(items, None, Some(len)))
    }
    async fn delete_thread(&self, id: ThreadId) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        st.delete_thread_calls += 1;
        Ok(st.threads.remove(&id).is_some())
    }
    async fn upsert_message(&self, m: &Message) -> StorageResult<()> {
        self.state.lock().unwrap().messages.insert(m.id, m.clone());
        Ok(())
    }
    async fn get_message(&self, id: MessageId) -> StorageResult<Option<Message>> {
        Ok(self.state.lock().unwrap().messages.get(&id).cloned())
    }
    async fn list_messages(&self, f: &MessageListFilter) -> StorageResult<Page<Message>> {
        let mut st = self.state.lock().unwrap();
        st.list_messages_page_calls += 1;
        let mut all: Vec<Message> = st
            .messages
            .values()
            .filter(|m| f.account_ids.is_empty() || f.account_ids.contains(&m.account_id))
            .filter(|m| f.thread_id.is_none_or(|tid| m.thread_id == tid))
            .cloned()
            .collect();
        all.sort_by_key(|a| a.id);
        let offset: usize = f
            .cursor
            .as_ref()
            .and_then(|c| c.as_str().parse::<usize>().ok())
            .unwrap_or(0);
        let page_cap = st
            .force_page_size
            .map_or(f.limit as usize, |forced| forced.min(f.limit as usize));
        let slice: Vec<Message> = all.iter().skip(offset).take(page_cap).cloned().collect();
        let next_offset = offset + slice.len();
        let next_cursor =
            (next_offset < all.len()).then(|| PageCursor::new(next_offset.to_string()));
        Ok(Page::new(slice, next_cursor, None))
    }
    async fn delete_message(&self, id: MessageId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().messages.remove(&id).is_some())
    }
    async fn upsert_message_body(&self, b: &MessageBody) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .bodies
            .insert(b.message_id, b.clone());
        Ok(())
    }
    async fn get_message_body(&self, id: MessageId) -> StorageResult<Option<MessageBody>> {
        Ok(self.state.lock().unwrap().bodies.get(&id).cloned())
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
    async fn upsert_attachment_meta(&self, m: &AttachmentMeta) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .attachments
            .insert(m.id, m.clone());
        Ok(())
    }
    async fn get_attachment_meta(&self, id: AttachmentId) -> StorageResult<Option<AttachmentMeta>> {
        Ok(self.state.lock().unwrap().attachments.get(&id).cloned())
    }
    async fn list_attachments_for_message(
        &self,
        id: MessageId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .attachments
            .values()
            .filter(|a| a.message_id == Some(id))
            .cloned()
            .collect())
    }
    async fn list_attachments_for_draft(&self, _id: DraftId) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(Vec::new())
    }
    async fn delete_attachment_meta(&self, _: AttachmentId) -> StorageResult<bool> {
        Ok(false)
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
    async fn upsert_locator(&self, l: &LocatorRecord) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .locators
            .insert((l.account_id, l.kind, l.entity_id.clone()), l.clone());
        Ok(())
    }
    async fn get_locator_by_entity(
        &self,
        a: AccountId,
        k: LocatorKind,
        e: &str,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .get(&(a, k, e.to_owned()))
            .cloned())
    }
    async fn resolve_entity_by_remote_locator(
        &self,
        a: AccountId,
        k: LocatorKind,
        r: &str,
        secondary_key: Option<&str>,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .values()
            .find(|l| {
                l.account_id == a
                    && l.kind == k
                    && l.remote_id == r
                    && secondary_key.is_none_or(|sk| l.secondary_key.as_deref() == Some(sk))
            })
            .cloned())
    }
    async fn delete_locator(&self, a: AccountId, k: LocatorKind, e: &str) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .remove(&(a, k, e.to_owned()))
            .is_some())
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
