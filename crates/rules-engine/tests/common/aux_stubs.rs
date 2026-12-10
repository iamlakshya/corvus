#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! Minimal no-op stubs for auxiliary `storage-core` ports unused by `rules-engine` tests.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, Calendar, CalendarEvent, CalendarId, CloudShareLink,
    ContactConflict, ContactId, EventId, EventOccurrenceOverride, EventReminder, FileNode,
    FileNodeId, FileOpRecord, FileSpace, FileSpaceId, Invitation, InvitationId, LearnedContact,
    LearnedContactId, MessageId, Page, PageCursor, ProfileId, ReminderState, SavedContact,
    SavedSearch, SearchQueryAst,
};
use sha2::{Digest, Sha256};
use storage_core::{
    BlobCasStore, BlobMeta, CalendarStore, ContactsStore, FilesStore, FusedSearchHit, LexicalHit,
    QueryEmbedding, RrfConfig, SealedSecret, SearchAndVectorStore, SecretAad, SecretVaultStore,
    StorageResult, VectorHit,
};

#[derive(Default)]
pub struct AuxStubs {
    blobs: Mutex<HashMap<String, Bytes>>,
}

#[async_trait]
impl BlobCasStore for AuxStubs {
    async fn put_bytes(&self, bytes: Bytes) -> StorageResult<BlobMeta> {
        let digest = Sha256::digest(&bytes);
        let mut sha = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(sha, "{b:02x}");
        }
        let size = bytes.len() as u64;
        self.blobs.lock().unwrap().insert(sha.clone(), bytes);
        Ok(BlobMeta {
            sha256: sha,
            size_bytes: size,
            ref_count: 1,
            pinned: false,
            created_at: Utc::now(),
        })
    }

    async fn get_bytes(&self, sha256: &str) -> StorageResult<Option<Bytes>> {
        Ok(self.blobs.lock().unwrap().get(sha256).cloned())
    }

    async fn stat(&self, sha256: &str) -> StorageResult<Option<BlobMeta>> {
        Ok(self.blobs.lock().unwrap().get(sha256).map(|b| BlobMeta {
            sha256: sha256.to_owned(),
            size_bytes: b.len() as u64,
            ref_count: 1,
            pinned: false,
            created_at: Utc::now(),
        }))
    }

    async fn increment_ref(&self, _sha256: &str) -> StorageResult<u64> {
        Ok(1)
    }

    async fn decrement_ref(&self, _sha256: &str) -> StorageResult<u64> {
        Ok(0)
    }

    async fn set_pinned(&self, _sha256: &str, _pinned: bool) -> StorageResult<()> {
        Ok(())
    }

    async fn sweep_unreferenced(
        &self,
        _older_than: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<u64> {
        Ok(0)
    }
}

#[async_trait]
impl SearchAndVectorStore for AuxStubs {
    async fn index_message_lexical(
        &self,
        _account_id: AccountId,
        _message_id: MessageId,
        _subject: &str,
        _body_text: &str,
        _participants_text: &str,
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn remove_message_index(&self, _message_id: MessageId) -> StorageResult<()> {
        Ok(())
    }
    async fn upsert_message_embedding(
        &self,
        _account_id: AccountId,
        _message_id: MessageId,
        _model_id: &str,
        _embedding: &[f32],
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn search_lexical(
        &self,
        _query: &SearchQueryAst,
        _limit: u32,
    ) -> StorageResult<Vec<LexicalHit>> {
        Ok(Vec::new())
    }
    async fn search_vector(
        &self,
        _account_ids: &[AccountId],
        _embedding: QueryEmbedding<'_>,
        _limit: u32,
    ) -> StorageResult<Vec<VectorHit>> {
        Ok(Vec::new())
    }
    async fn search_hybrid(
        &self,
        _query: &SearchQueryAst,
        _embedding: Option<QueryEmbedding<'_>>,
        _rrf_config: &RrfConfig,
        _limit: u32,
    ) -> StorageResult<Vec<FusedSearchHit>> {
        Ok(Vec::new())
    }
    async fn upsert_saved_search(&self, _saved: &SavedSearch) -> StorageResult<()> {
        Ok(())
    }
    async fn get_saved_search(&self, _id: &str) -> StorageResult<Option<SavedSearch>> {
        Ok(None)
    }
    async fn list_saved_searches(
        &self,
        _profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<SavedSearch>> {
        Ok(Vec::new())
    }
    async fn delete_saved_search(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl CalendarStore for AuxStubs {
    async fn upsert_calendar(&self, _calendar: &Calendar) -> StorageResult<()> {
        Ok(())
    }
    async fn get_calendar(&self, _id: CalendarId) -> StorageResult<Option<Calendar>> {
        Ok(None)
    }
    async fn list_calendars(&self, _account_id: AccountId) -> StorageResult<Vec<Calendar>> {
        Ok(Vec::new())
    }
    async fn delete_calendar(&self, _id: CalendarId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_event(&self, _event: &CalendarEvent) -> StorageResult<()> {
        Ok(())
    }
    async fn get_event(&self, _id: EventId) -> StorageResult<Option<CalendarEvent>> {
        Ok(None)
    }
    async fn list_events_in_range(
        &self,
        _calendar_id: CalendarId,
        _window_start: DateTime<Utc>,
        _window_end: DateTime<Utc>,
    ) -> StorageResult<Vec<CalendarEvent>> {
        Ok(Vec::new())
    }
    async fn delete_event(&self, _id: EventId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_occurrence_override(
        &self,
        _override_entry: &EventOccurrenceOverride,
    ) -> StorageResult<()> {
        Ok(())
    }
    async fn list_occurrence_overrides(
        &self,
        _series_event_id: EventId,
    ) -> StorageResult<Vec<EventOccurrenceOverride>> {
        Ok(Vec::new())
    }
    async fn upsert_invitation(&self, _invitation: &Invitation) -> StorageResult<()> {
        Ok(())
    }
    async fn get_invitation(&self, _id: InvitationId) -> StorageResult<Option<Invitation>> {
        Ok(None)
    }
    async fn get_invitation_by_message(
        &self,
        _message_id: MessageId,
    ) -> StorageResult<Option<Invitation>> {
        Ok(None)
    }
    async fn list_invitations(&self, _account_id: AccountId) -> StorageResult<Vec<Invitation>> {
        Ok(Vec::new())
    }
    async fn upsert_reminder(&self, _reminder: &EventReminder) -> StorageResult<()> {
        Ok(())
    }
    async fn list_due_reminders(
        &self,
        _as_of: DateTime<Utc>,
        _limit: u32,
    ) -> StorageResult<Vec<EventReminder>> {
        Ok(Vec::new())
    }
    async fn update_reminder_state(
        &self,
        _reminder_id: &str,
        _state: ReminderState,
        _snoozed_until: Option<DateTime<Utc>>,
        _updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl ContactsStore for AuxStubs {
    async fn upsert_address_book(&self, _book: &AddressBook) -> StorageResult<()> {
        Ok(())
    }
    async fn get_address_book(&self, _id: AddressBookId) -> StorageResult<Option<AddressBook>> {
        Ok(None)
    }
    async fn list_address_books(&self, _account_id: AccountId) -> StorageResult<Vec<AddressBook>> {
        Ok(Vec::new())
    }
    async fn delete_address_book(&self, _id: AddressBookId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_contact(&self, _contact: &SavedContact) -> StorageResult<()> {
        Ok(())
    }
    async fn get_contact(&self, _id: ContactId) -> StorageResult<Option<SavedContact>> {
        Ok(None)
    }
    async fn list_contacts(
        &self,
        _address_book_id: AddressBookId,
        _limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<SavedContact>> {
        Ok(Page::empty())
    }
    async fn search_contacts(
        &self,
        _account_ids: &[AccountId],
        _query: &str,
        _limit: u32,
    ) -> StorageResult<Vec<SavedContact>> {
        Ok(Vec::new())
    }
    async fn delete_contact(&self, _id: ContactId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn record_contact_conflict(&self, _conflict: &ContactConflict) -> StorageResult<()> {
        Ok(())
    }
    async fn get_contact_conflict(
        &self,
        _contact_id: ContactId,
    ) -> StorageResult<Option<ContactConflict>> {
        Ok(None)
    }
    async fn resolve_contact_conflict(&self, _contact_id: ContactId) -> StorageResult<bool> {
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
        _account_id: AccountId,
        _email: &str,
    ) -> StorageResult<Option<LearnedContact>> {
        Ok(None)
    }
    async fn search_learned_contacts(
        &self,
        _account_ids: &[AccountId],
        _query: &str,
        _limit: u32,
    ) -> StorageResult<Vec<LearnedContact>> {
        Ok(Vec::new())
    }
}

#[async_trait]
impl FilesStore for AuxStubs {
    async fn upsert_file_space(&self, _space: &FileSpace) -> StorageResult<()> {
        Ok(())
    }
    async fn get_file_space(&self, _id: FileSpaceId) -> StorageResult<Option<FileSpace>> {
        Ok(None)
    }
    async fn list_file_spaces(&self, _account_id: AccountId) -> StorageResult<Vec<FileSpace>> {
        Ok(Vec::new())
    }
    async fn delete_file_space(&self, _id: FileSpaceId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_file_node(&self, _node: &FileNode) -> StorageResult<()> {
        Ok(())
    }
    async fn get_file_node(&self, _id: FileNodeId) -> StorageResult<Option<FileNode>> {
        Ok(None)
    }
    async fn list_child_nodes(
        &self,
        _space_id: FileSpaceId,
        _parent_id: Option<FileNodeId>,
        _limit: u32,
        _cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<FileNode>> {
        Ok(Page::empty())
    }
    async fn search_file_nodes(
        &self,
        _account_ids: &[AccountId],
        _query: &str,
        _limit: u32,
    ) -> StorageResult<Vec<FileNode>> {
        Ok(Vec::new())
    }
    async fn delete_file_node(&self, _id: FileNodeId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_file_op(&self, _op: &FileOpRecord) -> StorageResult<()> {
        Ok(())
    }
    async fn get_file_op(&self, _id: &str) -> StorageResult<Option<FileOpRecord>> {
        Ok(None)
    }
    async fn list_file_ops(
        &self,
        _account_id: AccountId,
        _limit: u32,
    ) -> StorageResult<Vec<FileOpRecord>> {
        Ok(Vec::new())
    }
    async fn upsert_cloud_share_link(&self, _link: &CloudShareLink) -> StorageResult<()> {
        Ok(())
    }
    async fn get_cloud_share_link(&self, _id: &str) -> StorageResult<Option<CloudShareLink>> {
        Ok(None)
    }
    async fn list_cloud_share_links(
        &self,
        _account_id: AccountId,
    ) -> StorageResult<Vec<CloudShareLink>> {
        Ok(Vec::new())
    }
    async fn revoke_cloud_share_link(&self, _id: &str) -> StorageResult<bool> {
        Ok(false)
    }
}

#[async_trait]
impl SecretVaultStore for AuxStubs {
    async fn seal(&self, _aad: &SecretAad, plaintext: &[u8]) -> StorageResult<SealedSecret> {
        Ok(SealedSecret {
            key_id: "test".to_owned(),
            ciphertext: String::from_utf8_lossy(plaintext).into_owned(),
        })
    }
    async fn unseal(&self, _aad: &SecretAad, sealed: &SealedSecret) -> StorageResult<Vec<u8>> {
        Ok(sealed.ciphertext.as_bytes().to_vec())
    }
    fn active_key_id(&self) -> &str {
        "test"
    }
}
