#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

use async_trait::async_trait;
use core_model::{
    AccountId, AttachmentId, AttachmentMeta, Container, ContainerId, Draft, DraftId, EmailTemplate,
    Label, LabelId, Message, MessageBody, MessageId, Page, PrincipalId, ReturnedReceipt,
    SenderIdentity, Signature, Thread, ThreadId, TransferId, TransferJob,
};
use storage_core::{
    LocatorKind, LocatorRecord, MailStore, MessageListFilter, StorageResult, ThreadListFilter,
};

use super::mem_store::TestMemStore;

#[async_trait]
impl MailStore for TestMemStore {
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
    async fn delete_thread(&self, _id: ThreadId) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_message(&self, msg: &Message) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .messages
            .insert(msg.id, msg.clone());
        Ok(())
    }
    async fn get_message(&self, id: MessageId) -> StorageResult<Option<Message>> {
        Ok(self.state.lock().unwrap().messages.get(&id).cloned())
    }
    async fn list_messages(&self, filter: &MessageListFilter) -> StorageResult<Page<Message>> {
        let mut items: Vec<Message> = self
            .state
            .lock()
            .unwrap()
            .messages
            .values()
            .filter(|m| filter.account_ids.is_empty() || filter.account_ids.contains(&m.account_id))
            .cloned()
            .collect();
        items.sort_by_key(|m| m.id);
        items.truncate(filter.limit as usize);
        Ok(Page::new(items, None, None))
    }
    async fn delete_message(&self, id: MessageId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().messages.remove(&id).is_some())
    }
    async fn upsert_message_body(&self, body: &MessageBody) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .bodies
            .insert(body.message_id, body.clone());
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
        _d: DraftId,
        _e: Option<PrincipalId>,
        _n: Option<PrincipalId>,
    ) -> StorageResult<bool> {
        Ok(false)
    }
    async fn upsert_attachment_meta(&self, meta: &AttachmentMeta) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .attachments
            .insert(meta.id, meta.clone());
        Ok(())
    }
    async fn get_attachment_meta(&self, id: AttachmentId) -> StorageResult<Option<AttachmentMeta>> {
        Ok(self.state.lock().unwrap().attachments.get(&id).cloned())
    }
    async fn list_attachments_for_message(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        let mut list: Vec<AttachmentMeta> = self
            .state
            .lock()
            .unwrap()
            .attachments
            .values()
            .filter(|a| a.message_id == Some(message_id))
            .cloned()
            .collect();
        list.sort_by_key(|a| a.id);
        Ok(list)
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
    async fn upsert_transfer_job(&self, _j: &TransferJob) -> StorageResult<()> {
        Ok(())
    }
    async fn get_transfer_job(&self, _id: TransferId) -> StorageResult<Option<TransferJob>> {
        Ok(None)
    }
    async fn upsert_returned_receipt(&self, _r: &ReturnedReceipt) -> StorageResult<()> {
        Ok(())
    }
    async fn get_returned_receipt(&self, _m: MessageId) -> StorageResult<Option<ReturnedReceipt>> {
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
        _s: Option<&str>,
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
