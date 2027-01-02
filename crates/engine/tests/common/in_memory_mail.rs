#![allow(clippy::expect_used, clippy::unwrap_used)]

//! In-memory [`MailStore`] implementation for [`super::in_memory_storage::InMemoryStorage`].

use async_trait::async_trait;
use core_model::{
    AccountId, AttachmentId, AttachmentMeta, Container, ContainerId, Draft, DraftId, EmailTemplate,
    Label, LabelId, Message, MessageBody, MessageId, Page, PrincipalId, ReturnedReceipt,
    SenderIdentity, Signature, Thread, ThreadId, TransferId, TransferJob,
};
use storage_core::{
    LocatorKind, LocatorRecord, MailStore, MessageListFilter, StorageResult, ThreadListFilter,
};

use super::in_memory_storage::InMemoryStorage;

#[async_trait]
impl MailStore for InMemoryStorage {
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

    async fn upsert_label(&self, label: &Label) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .labels
            .insert(label.id, label.clone());
        Ok(())
    }

    async fn list_labels(&self, account_id: AccountId) -> StorageResult<Vec<Label>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .labels
            .values()
            .filter(|l| l.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn delete_label(&self, id: LabelId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().labels.remove(&id).is_some())
    }

    async fn upsert_sender_identity(&self, identity: &SenderIdentity) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .identities
            .insert(identity.id.clone(), identity.clone());
        Ok(())
    }

    async fn list_sender_identities(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<SenderIdentity>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .identities
            .values()
            .filter(|i| i.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn delete_sender_identity(&self, id: &str) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().identities.remove(id).is_some())
    }

    async fn upsert_signature(&self, signature: &Signature) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .signatures
            .insert(signature.id.clone(), signature.clone());
        Ok(())
    }

    async fn list_signatures(&self, account_id: AccountId) -> StorageResult<Vec<Signature>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .signatures
            .values()
            .filter(|s| s.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn delete_signature(&self, id: &str) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().signatures.remove(id).is_some())
    }

    async fn upsert_template(&self, template: &EmailTemplate) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .templates
            .insert(template.id.clone(), template.clone());
        Ok(())
    }

    async fn list_templates(
        &self,
        account_id: Option<AccountId>,
    ) -> StorageResult<Vec<EmailTemplate>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .templates
            .values()
            .filter(|t| account_id.is_none_or(|aid| t.account_id == Some(aid)))
            .cloned()
            .collect())
    }

    async fn delete_template(&self, id: &str) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().templates.remove(id).is_some())
    }

    async fn add_blocked_sender(&self, account_id: AccountId, address: &str) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .blocked_senders
            .entry(account_id)
            .or_default()
            .insert(address.to_ascii_lowercase());
        Ok(())
    }

    async fn remove_blocked_sender(
        &self,
        account_id: AccountId,
        address: &str,
    ) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .blocked_senders
            .get_mut(&account_id)
            .is_some_and(|set| set.remove(&address.to_ascii_lowercase())))
    }

    async fn list_blocked_senders(&self, account_id: AccountId) -> StorageResult<Vec<String>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .blocked_senders
            .get(&account_id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default())
    }

    async fn upsert_thread(&self, thread: &Thread) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .threads
            .insert(thread.id, thread.clone());
        Ok(())
    }

    async fn get_thread(&self, id: ThreadId) -> StorageResult<Option<Thread>> {
        Ok(self.state.lock().unwrap().threads.get(&id).cloned())
    }

    async fn list_threads(&self, filter: &ThreadListFilter) -> StorageResult<Page<Thread>> {
        let st = self.state.lock().unwrap();
        let items: Vec<Thread> = st
            .threads
            .values()
            .filter(|t| filter.account_ids.is_empty() || filter.account_ids.contains(&t.account_id))
            .filter(|t| {
                filter.container_ids.is_empty()
                    || filter
                        .container_ids
                        .iter()
                        .any(|cid| t.container_ids.contains(cid))
            })
            .filter(|t| !filter.unread_only || t.unread_count > 0)
            .take(filter.limit as usize)
            .cloned()
            .collect();
        let len = items.len() as u64;
        Ok(Page::new(items, None, Some(len)))
    }

    async fn delete_thread(&self, id: ThreadId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().threads.remove(&id).is_some())
    }

    async fn upsert_message(&self, message: &Message) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .messages
            .insert(message.id, message.clone());
        Ok(())
    }

    async fn get_message(&self, id: MessageId) -> StorageResult<Option<Message>> {
        Ok(self.state.lock().unwrap().messages.get(&id).cloned())
    }

    async fn list_messages(&self, filter: &MessageListFilter) -> StorageResult<Page<Message>> {
        let st = self.state.lock().unwrap();
        let mut items: Vec<Message> = st
            .messages
            .values()
            .filter(|m| filter.account_ids.is_empty() || filter.account_ids.contains(&m.account_id))
            .filter(|m| {
                filter.container_ids.is_empty()
                    || filter
                        .container_ids
                        .iter()
                        .any(|cid| m.container_ids.contains(cid))
            })
            .filter(|m| filter.thread_id.is_none_or(|tid| m.thread_id == tid))
            .filter(|m| {
                filter
                    .required_keywords
                    .iter()
                    .all(|kw| m.keywords.contains(kw))
            })
            .filter(|m| {
                filter
                    .excluded_keywords
                    .iter()
                    .all(|kw| !m.keywords.contains(kw))
            })
            .filter(|m| filter.received_after.is_none_or(|ts| m.received_at >= ts))
            .filter(|m| filter.received_before.is_none_or(|ts| m.received_at <= ts))
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            b.received_at
                .cmp(&a.received_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        items.truncate(filter.limit as usize);
        let len = items.len() as u64;
        Ok(Page::new(items, None, Some(len)))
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

    async fn get_message_body(&self, message_id: MessageId) -> StorageResult<Option<MessageBody>> {
        Ok(self.state.lock().unwrap().bodies.get(&message_id).cloned())
    }

    async fn upsert_draft(&self, draft: &Draft) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .drafts
            .insert(draft.id, draft.clone());
        Ok(())
    }

    async fn get_draft(&self, id: DraftId) -> StorageResult<Option<Draft>> {
        Ok(self.state.lock().unwrap().drafts.get(&id).cloned())
    }

    async fn list_drafts(&self, account_id: AccountId) -> StorageResult<Vec<Draft>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .drafts
            .values()
            .filter(|d| d.account_id == account_id)
            .cloned()
            .collect())
    }

    async fn delete_draft(&self, id: DraftId) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        st.attachments.retain(|_, a| a.draft_id != Some(id));
        Ok(st.drafts.remove(&id).is_some())
    }

    async fn compare_and_swap_draft_owner(
        &self,
        draft_id: DraftId,
        expected_owner: Option<PrincipalId>,
        new_owner: Option<PrincipalId>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        if let Some(d) = st.drafts.get_mut(&draft_id)
            && d.owner_principal == expected_owner
        {
            d.owner_principal = new_owner;
            return Ok(true);
        }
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
        Ok(self
            .state
            .lock()
            .unwrap()
            .attachments
            .values()
            .filter(|a| a.message_id == Some(message_id))
            .cloned()
            .collect())
    }

    async fn list_attachments_for_draft(
        &self,
        draft_id: DraftId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .attachments
            .values()
            .filter(|a| a.draft_id == Some(draft_id))
            .cloned()
            .collect())
    }

    async fn delete_attachment_meta(&self, id: AttachmentId) -> StorageResult<bool> {
        Ok(self.state.lock().unwrap().attachments.remove(&id).is_some())
    }

    async fn upsert_transfer_job(&self, job: &TransferJob) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .transfers
            .insert(job.id, job.clone());
        Ok(())
    }

    async fn get_transfer_job(&self, id: TransferId) -> StorageResult<Option<TransferJob>> {
        Ok(self.state.lock().unwrap().transfers.get(&id).cloned())
    }

    async fn upsert_returned_receipt(&self, receipt: &ReturnedReceipt) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .receipts
            .insert(receipt.message_id, receipt.clone());
        Ok(())
    }

    async fn get_returned_receipt(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Option<ReturnedReceipt>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .receipts
            .get(&message_id)
            .cloned())
    }

    async fn upsert_locator(&self, locator: &LocatorRecord) -> StorageResult<()> {
        self.state.lock().unwrap().locators.insert(
            (locator.account_id, locator.kind, locator.entity_id.clone()),
            locator.clone(),
        );
        Ok(())
    }

    async fn get_locator_by_entity(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        entity_id: &str,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .get(&(account_id, kind, entity_id.to_owned()))
            .cloned())
    }

    async fn resolve_entity_by_remote_locator(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        remote_id: &str,
        secondary_key: Option<&str>,
    ) -> StorageResult<Option<LocatorRecord>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .values()
            .find(|l| {
                l.account_id == account_id
                    && l.kind == kind
                    && l.remote_id == remote_id
                    && secondary_key.is_none_or(|sk| l.secondary_key.as_deref() == Some(sk))
            })
            .cloned())
    }

    async fn delete_locator(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        entity_id: &str,
    ) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .locators
            .remove(&(account_id, kind, entity_id.to_owned()))
            .is_some())
    }
}
