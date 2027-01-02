use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AttachmentId, AttachmentMeta, Container, ContainerId, Draft, DraftId, EmailTemplate,
    Keyword, Label, LabelId, Message, MessageBody, MessageId, Page, PageCursor, PrincipalId,
    ReturnedReceipt, SenderIdentity, Signature, Thread, ThreadId, TransferId, TransferJob,
};
use serde::{Deserialize, Serialize};

use crate::StorageResult;

/// Canonical entity class mapped to an upstream protocol locator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocatorKind {
    Container,
    Message,
    Draft,
    CalendarEvent,
    Contact,
    FileNode,
}

/// Internal-only mapping between a canonical entity ID and its mutable upstream coordinates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocatorRecord {
    pub account_id: AccountId,
    pub kind: LocatorKind,
    pub entity_id: String,
    pub remote_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag_or_modseq: Option<String>,
    pub updated_at: DateTime<Utc>,
}

/// Default page size applied by list filter [`Default`] implementations.
pub const DEFAULT_PAGE_LIMIT: u32 = 50;

/// Filter parameters for listing canonical messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageListFilter {
    pub account_ids: Vec<AccountId>,
    /// Keeps messages in any of these containers. Empty means every container.
    pub container_ids: Vec<ContainerId>,
    pub thread_id: Option<ThreadId>,
    pub required_keywords: Vec<Keyword>,
    pub excluded_keywords: Vec<Keyword>,
    pub include_virtual: bool,
    pub received_after: Option<DateTime<Utc>>,
    pub received_before: Option<DateTime<Utc>>,
    pub limit: u32,
    pub cursor: Option<PageCursor>,
}

impl Default for MessageListFilter {
    fn default() -> Self {
        Self {
            account_ids: Vec::new(),
            container_ids: Vec::new(),
            thread_id: None,
            required_keywords: Vec::new(),
            excluded_keywords: Vec::new(),
            include_virtual: false,
            received_after: None,
            received_before: None,
            limit: DEFAULT_PAGE_LIMIT,
            cursor: None,
        }
    }
}

/// Filter parameters for listing canonical threads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadListFilter {
    pub account_ids: Vec<AccountId>,
    /// Keeps threads with a message in any of these containers. Empty means every container.
    pub container_ids: Vec<ContainerId>,
    pub unread_only: bool,
    pub limit: u32,
    pub cursor: Option<PageCursor>,
}

impl Default for ThreadListFilter {
    fn default() -> Self {
        Self {
            account_ids: Vec::new(),
            container_ids: Vec::new(),
            unread_only: false,
            limit: DEFAULT_PAGE_LIMIT,
            cursor: None,
        }
    }
}

/// How many stored messages a container holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerCounts {
    pub container_id: ContainerId,
    pub total: u64,
    pub unread: u64,
}

/// Page size of the default counting methods.
const COUNT_PAGE_LIMIT: u32 = 500;

/// Storage trait for mail containers, labels, identities, threads,
/// messages, bodies, drafts, attachments, transfers, receipts, and upstream locators.
#[async_trait]
pub trait MailStore: Send + Sync {
    // Containers & Labels
    async fn upsert_container(&self, container: &Container) -> StorageResult<()>;
    async fn get_container(&self, id: ContainerId) -> StorageResult<Option<Container>>;
    async fn list_containers(&self, account_id: AccountId) -> StorageResult<Vec<Container>>;
    async fn delete_container(&self, id: ContainerId) -> StorageResult<bool>;

    async fn upsert_label(&self, label: &Label) -> StorageResult<()>;
    async fn list_labels(&self, account_id: AccountId) -> StorageResult<Vec<Label>>;
    async fn delete_label(&self, id: LabelId) -> StorageResult<bool>;

    // Sender identities, signatures, templates, blocked senders
    async fn upsert_sender_identity(&self, identity: &SenderIdentity) -> StorageResult<()>;
    async fn list_sender_identities(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<SenderIdentity>>;
    async fn delete_sender_identity(&self, id: &str) -> StorageResult<bool>;

    async fn upsert_signature(&self, signature: &Signature) -> StorageResult<()>;
    async fn list_signatures(&self, account_id: AccountId) -> StorageResult<Vec<Signature>>;
    async fn delete_signature(&self, id: &str) -> StorageResult<bool>;

    async fn upsert_template(&self, template: &EmailTemplate) -> StorageResult<()>;
    async fn list_templates(
        &self,
        account_id: Option<AccountId>,
    ) -> StorageResult<Vec<EmailTemplate>>;
    async fn delete_template(&self, id: &str) -> StorageResult<bool>;

    async fn add_blocked_sender(&self, account_id: AccountId, address: &str) -> StorageResult<()>;
    async fn remove_blocked_sender(
        &self,
        account_id: AccountId,
        address: &str,
    ) -> StorageResult<bool>;
    async fn list_blocked_senders(&self, account_id: AccountId) -> StorageResult<Vec<String>>;

    // Threads
    async fn upsert_thread(&self, thread: &Thread) -> StorageResult<()>;
    async fn get_thread(&self, id: ThreadId) -> StorageResult<Option<Thread>>;
    async fn list_threads(&self, filter: &ThreadListFilter) -> StorageResult<Page<Thread>>;
    /// Deletes a thread summary (for example when its last remaining message is purged).
    async fn delete_thread(&self, id: ThreadId) -> StorageResult<bool>;

    // Messages & Vertically Partitioned Bodies
    async fn upsert_message(&self, message: &Message) -> StorageResult<()>;
    async fn get_message(&self, id: MessageId) -> StorageResult<Option<Message>>;
    async fn list_messages(&self, filter: &MessageListFilter) -> StorageResult<Page<Message>>;
    async fn delete_message(&self, id: MessageId) -> StorageResult<bool>;

    /// Counts the stored messages of an account.
    ///
    /// The default reads every message, which suits test stores. Persistent adapters should
    /// override it with a single query, and [`Self::count_container_messages`] too.
    async fn count_messages(&self, account_id: AccountId) -> StorageResult<u64> {
        let mut total = 0;
        for_each_message(self, account_id, |_| total += 1).await?;
        Ok(total)
    }

    /// Counts the stored messages in each container of an account. Empty containers are left out.
    async fn count_container_messages(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<ContainerCounts>> {
        let mut counts: BTreeMap<ContainerId, ContainerCounts> = BTreeMap::new();
        for_each_message(self, account_id, |message| {
            let unread = u64::from(!message.keywords.contains(&Keyword::Seen));
            for &container_id in &message.container_ids {
                let entry = counts.entry(container_id).or_insert(ContainerCounts {
                    container_id,
                    total: 0,
                    unread: 0,
                });
                entry.total += 1;
                entry.unread += unread;
            }
        })
        .await?;
        Ok(counts.into_values().collect())
    }

    async fn upsert_message_body(&self, body: &MessageBody) -> StorageResult<()>;
    async fn get_message_body(&self, message_id: MessageId) -> StorageResult<Option<MessageBody>>;

    // Drafts (with CAS principal ownership handoff)
    async fn upsert_draft(&self, draft: &Draft) -> StorageResult<()>;
    async fn get_draft(&self, id: DraftId) -> StorageResult<Option<Draft>>;
    async fn list_drafts(&self, account_id: AccountId) -> StorageResult<Vec<Draft>>;
    /// Deletes a draft together with its attachments.
    async fn delete_draft(&self, id: DraftId) -> StorageResult<bool>;
    async fn compare_and_swap_draft_owner(
        &self,
        draft_id: DraftId,
        expected_owner: Option<PrincipalId>,
        new_owner: Option<PrincipalId>,
    ) -> StorageResult<bool>;

    // Attachments, Transfers & Read Receipts
    async fn upsert_attachment_meta(&self, meta: &AttachmentMeta) -> StorageResult<()>;
    async fn get_attachment_meta(&self, id: AttachmentId) -> StorageResult<Option<AttachmentMeta>>;
    async fn list_attachments_for_message(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Vec<AttachmentMeta>>;
    async fn list_attachments_for_draft(
        &self,
        draft_id: DraftId,
    ) -> StorageResult<Vec<AttachmentMeta>>;

    async fn delete_attachment_meta(&self, id: AttachmentId) -> StorageResult<bool>;

    async fn upsert_transfer_job(&self, job: &TransferJob) -> StorageResult<()>;
    async fn get_transfer_job(&self, id: TransferId) -> StorageResult<Option<TransferJob>>;

    async fn upsert_returned_receipt(&self, receipt: &ReturnedReceipt) -> StorageResult<()>;
    async fn get_returned_receipt(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Option<ReturnedReceipt>>;

    // Internal-only protocol locator indirection
    async fn upsert_locator(&self, locator: &LocatorRecord) -> StorageResult<()>;
    async fn get_locator_by_entity(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        entity_id: &str,
    ) -> StorageResult<Option<LocatorRecord>>;
    /// Resolves a canonical entity from its upstream protocol locator.
    ///
    /// Protocols whose `remote_id` is scoped to a container (e.g. IMAP `UID` within
    /// a mailbox/UIDVALIDITY) pass `secondary_key = Some(...)` to disambiguate. `None` matches a
    /// locator whatever its `secondary_key`.
    async fn resolve_entity_by_remote_locator(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        remote_id: &str,
        secondary_key: Option<&str>,
    ) -> StorageResult<Option<LocatorRecord>>;
    async fn delete_locator(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        entity_id: &str,
    ) -> StorageResult<bool>;
}

async fn for_each_message<S: MailStore + ?Sized>(
    store: &S,
    account_id: AccountId,
    mut visit: impl FnMut(&Message) + Send,
) -> StorageResult<()> {
    let mut filter = MessageListFilter {
        account_ids: vec![account_id],
        include_virtual: true,
        limit: COUNT_PAGE_LIMIT,
        ..MessageListFilter::default()
    };
    loop {
        let page = store.list_messages(&filter).await?;
        page.items.iter().for_each(&mut visit);
        if page.next_cursor.is_none() {
            return Ok(());
        }
        filter.cursor = page.next_cursor;
    }
}
