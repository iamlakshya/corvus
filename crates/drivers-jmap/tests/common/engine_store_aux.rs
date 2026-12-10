#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! Auxiliary trait implementations (`EventOutboxStore`, `BlobCasStore`, `SearchAndVectorStore`,
//! `CalendarStore`, `ContactsStore`, `FilesStore`, `SecretVaultStore`) for [`TestMemStore`].

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, Calendar, CalendarEvent, CalendarId, CloudShareLink,
    ContactConflict, ContactId, EventId, EventOccurrenceOverride, EventReminder, FileNode,
    FileNodeId, FileOpRecord, FileSpace, FileSpaceId, Invitation, InvitationId, LearnedContact,
    LearnedContactId, MessageId, Page, PageCursor, ProfileId, ReminderState, SavedContact,
    SavedSearch, SearchQueryAst, WebhookId,
};
use storage_core::{
    BlobCasStore, BlobMeta, CalendarStore, ContactsStore, EventOutboxStore, FilesStore,
    FusedSearchHit, LexicalHit, NewOutboxEvent, OutboxEvent, QueryEmbedding, RrfConfig,
    SealedSecret, SearchAndVectorStore, SecretAad, SecretVaultStore, StorageResult, VectorHit,
    WebhookDelivery, WebhookDeliveryOutcome, WebhookSubscription,
};

use super::engine_store::TestMemStore;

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
