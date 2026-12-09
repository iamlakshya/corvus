use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, ContactConflict, ContactId, LearnedContact, Page,
    PageCursor, SavedContact,
};

use crate::StorageResult;

/// Segregated persistence port for address books, authoritative saved contacts,
/// ETag sync conflicts, and mail-derived learned contact affinity records.
#[async_trait]
pub trait ContactsStore: Send + Sync {
    async fn upsert_address_book(&self, book: &AddressBook) -> StorageResult<()>;
    async fn get_address_book(&self, id: AddressBookId) -> StorageResult<Option<AddressBook>>;
    async fn list_address_books(&self, account_id: AccountId) -> StorageResult<Vec<AddressBook>>;
    async fn delete_address_book(&self, id: AddressBookId) -> StorageResult<bool>;

    async fn upsert_contact(&self, contact: &SavedContact) -> StorageResult<()>;
    async fn get_contact(&self, id: ContactId) -> StorageResult<Option<SavedContact>>;
    async fn list_contacts(
        &self,
        address_book_id: AddressBookId,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<SavedContact>>;
    async fn search_contacts(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<SavedContact>>;
    async fn delete_contact(&self, id: ContactId) -> StorageResult<bool>;

    async fn record_contact_conflict(&self, conflict: &ContactConflict) -> StorageResult<()>;
    async fn get_contact_conflict(
        &self,
        contact_id: ContactId,
    ) -> StorageResult<Option<ContactConflict>>;
    async fn resolve_contact_conflict(&self, contact_id: ContactId) -> StorageResult<bool>;

    async fn record_learned_interaction(
        &self,
        account_id: AccountId,
        email: &str,
        display_name: Option<&str>,
        is_outbound_send: bool,
        seen_at: DateTime<Utc>,
    ) -> StorageResult<LearnedContact>;
    async fn get_learned_contact_by_email(
        &self,
        account_id: AccountId,
        email: &str,
    ) -> StorageResult<Option<LearnedContact>>;
    async fn search_learned_contacts(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<LearnedContact>>;
}
