#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Configurable fake [`MailDriver`] (`RecordingMailDriver`) capturing every
//! verified outbound send, triage mutation, draft upload, append, and purge.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{Duration, Utc};
use core_model::{
    AccountId, AuditId, Container, ContainerId, ContainerKind, Keyword, Message, SearchQueryAst,
};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult, DriverCtx,
    DriverError, DriverResult, MailDriver, MailDriverCapabilities, MessageMutation, RawMimePayload,
    SendResult, SyncBatch, VerifiedOutbound,
};
use storage_core::StorageBundle;

#[derive(Debug, Clone)]
pub struct RecordedSend {
    pub payload: RawMimePayload,
    pub audit_id: AuditId,
    pub stamp_auto_submitted: bool,
}

#[derive(Default)]
struct DriverState {
    sent: Vec<RecordedSend>,
    mutations: Vec<(String, MessageMutation)>,
    appended: Vec<(String, Bytes, Vec<Keyword>)>,
    purged: Vec<String>,
    draft_uploads: Vec<(Option<String>, Bytes)>,
    raw_messages: HashMap<String, Bytes>,
    server_search_results: Vec<String>,
    recorded_server_searches: Vec<SearchQueryAst>,
    next_send_error: Option<DriverError>,
    sync_calls: u32,
    next_sync: Option<Result<(StorageBundle, Message), DriverError>>,
    sync_hangs: bool,
}

#[derive(Clone)]
pub struct RecordingMailDriver {
    account_id: AccountId,
    caps: MailDriverCapabilities,
    state: Arc<Mutex<DriverState>>,
}

impl RecordingMailDriver {
    pub fn new(account_id: AccountId, caps: MailDriverCapabilities) -> Self {
        Self {
            account_id,
            caps,
            state: Arc::new(Mutex::new(DriverState::default())),
        }
    }

    pub fn seed_raw_message(&self, remote_id: impl Into<String>, raw_mime: impl Into<Bytes>) {
        self.state
            .lock()
            .unwrap()
            .raw_messages
            .insert(remote_id.into(), raw_mime.into());
    }

    pub fn fail_next_send_with(&self, err: DriverError) {
        self.state.lock().unwrap().next_send_error = Some(err);
    }

    /// Stores `message` during the next sync, like new mail waiting at the provider.
    pub fn deliver_on_next_sync(&self, storage: StorageBundle, message: Message) {
        self.state.lock().unwrap().next_sync = Some(Ok((storage, message)));
    }

    pub fn fail_next_sync_with(&self, err: DriverError) {
        self.state.lock().unwrap().next_sync = Some(Err(err));
    }

    /// Makes every sync hang until it is cancelled.
    pub fn hang_syncs(&self) {
        self.state.lock().unwrap().sync_hangs = true;
    }

    pub fn sync_calls(&self) -> u32 {
        self.state.lock().unwrap().sync_calls
    }

    pub fn sent_sends(&self) -> Vec<RecordedSend> {
        self.state.lock().unwrap().sent.clone()
    }

    pub fn mutations(&self) -> Vec<(String, MessageMutation)> {
        self.state.lock().unwrap().mutations.clone()
    }

    pub fn appended_messages(&self) -> Vec<(String, Bytes, Vec<Keyword>)> {
        self.state.lock().unwrap().appended.clone()
    }

    pub fn purged_ids(&self) -> Vec<String> {
        self.state.lock().unwrap().purged.clone()
    }

    pub fn draft_upload_count(&self) -> usize {
        self.state.lock().unwrap().draft_uploads.len()
    }

    pub fn seed_server_search_results(&self, remote_ids: Vec<String>) {
        self.state.lock().unwrap().server_search_results = remote_ids;
    }

    pub fn recorded_server_searches(&self) -> Vec<SearchQueryAst> {
        self.state.lock().unwrap().recorded_server_searches.clone()
    }
}

#[async_trait]
impl MailDriver for RecordingMailDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        self.caps.clone()
    }

    async fn sync_containers(&self, _ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        Ok(Vec::new())
    }

    async fn create_container(
        &self,
        _ctx: &DriverCtx,
        input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        Ok(Container {
            id: ContainerId::new_v7(),
            account_id: self.account_id,
            parent_id: None,
            name: input.name.clone(),
            full_path: input.name.clone(),
            kind: ContainerKind::Folder,
            role: input.role,
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: input.color.clone(),
            total_messages: 0,
            unread_messages: 0,
        })
    }

    async fn update_container(
        &self,
        _ctx: &DriverCtx,
        remote_id: &str,
        input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        Ok(Container {
            id: ContainerId::new_v7(),
            account_id: self.account_id,
            parent_id: None,
            name: input.name.clone().unwrap_or_else(|| remote_id.to_owned()),
            full_path: remote_id.to_owned(),
            kind: ContainerKind::Folder,
            role: None,
            role_override: input.role_override.flatten(),
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: input.sync_enabled.unwrap_or(true),
            visible: input.visible.unwrap_or(true),
            oldest_first: input.oldest_first.unwrap_or(false),
            color: input.color.clone().flatten(),
            total_messages: 0,
            unread_messages: 0,
        })
    }

    async fn delete_container(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }

    async fn sync_delta(
        &self,
        ctx: &DriverCtx,
        _checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let (sync_calls, next_sync, hangs) = {
            let mut st = self.state.lock().unwrap();
            st.sync_calls += 1;
            (st.sync_calls, st.next_sync.take(), st.sync_hangs)
        };
        if hangs {
            ctx.cancel.cancelled().await;
            return Err(DriverError::Transient {
                detail: "sync cancelled".to_owned(),
            });
        }
        if let Some(next_sync) = next_sync {
            let (storage, message) = next_sync?;
            storage.mail.upsert_message(&message).await.unwrap();
        }
        Ok(SyncBatch {
            next_checkpoint: Some(format!("cp-{sync_calls}")),
            has_more: false,
            upserted_count: 1,
            deleted_count: 0,
        })
    }

    async fn fetch_raw_message(&self, _ctx: &DriverCtx, remote_id: &str) -> DriverResult<Bytes> {
        self.state
            .lock()
            .unwrap()
            .raw_messages
            .get(remote_id)
            .cloned()
            .ok_or_else(|| DriverError::NotFound {
                resource: "raw_message",
                id: remote_id.to_owned(),
            })
    }

    async fn fetch_attachment_stream(
        &self,
        _ctx: &DriverCtx,
        _remote_message_id: &str,
        _part_id: &str,
    ) -> DriverResult<BoxAsyncRead> {
        Ok(Box::pin(tokio::io::empty()))
    }

    async fn mutate_message(
        &self,
        _ctx: &DriverCtx,
        remote_id: &str,
        mutation: &MessageMutation,
    ) -> DriverResult<()> {
        self.state
            .lock()
            .unwrap()
            .mutations
            .push((remote_id.to_owned(), mutation.clone()));
        Ok(())
    }

    async fn append_raw_message(
        &self,
        _ctx: &DriverCtx,
        remote_container_id: &str,
        raw_mime: Bytes,
        keywords: &[Keyword],
    ) -> DriverResult<String> {
        let mut st = self.state.lock().unwrap();
        let idx = st.appended.len() + 1;
        st.appended
            .push((remote_container_id.to_owned(), raw_mime, keywords.to_vec()));
        Ok(format!("remote-appended-{idx}"))
    }

    async fn purge_message(&self, _ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        self.state.lock().unwrap().purged.push(remote_id.to_owned());
        Ok(())
    }

    async fn upsert_draft(
        &self,
        _ctx: &DriverCtx,
        existing_remote_id: Option<&str>,
        raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        let mut st = self.state.lock().unwrap();
        let n = st.draft_uploads.len() + 1;
        st.draft_uploads
            .push((existing_remote_id.map(ToOwned::to_owned), raw_mime));
        Ok(DraftUploadResult {
            remote_id: format!("remote-dft-{n}"),
            etag_or_modseq: Some(format!("v{n}")),
        })
    }

    async fn delete_draft(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }

    async fn send_raw(
        &self,
        _ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        let mut st = self.state.lock().unwrap();
        if let Some(err) = st.next_send_error.take() {
            return Err(err);
        }
        let audit_id = outbound.audit_id();
        let stamp_auto_submitted = outbound.stamp_auto_submitted();
        let payload = outbound.into_payload();
        let held_until = payload
            .hold_for_secs
            .filter(|&s| s > 0 && self.caps.supports_server_held_send)
            .map(|s| Utc::now() + Duration::seconds(i64::from(s)));
        let idx = st.sent.len() + 1;
        st.sent.push(RecordedSend {
            payload,
            audit_id,
            stamp_auto_submitted,
        });
        Ok(SendResult {
            remote_message_id: Some(format!("remote-sent-{idx}")),
            remote_submission_id: Some(format!("remote-sub-{idx}")),
            held_until,
            sent_copy_filed: self.caps.submission_auto_files_sent,
        })
    }

    async fn cancel_held_send(
        &self,
        _ctx: &DriverCtx,
        _remote_submission_id: &str,
    ) -> DriverResult<bool> {
        Ok(self.caps.supports_server_held_send)
    }

    async fn server_search(
        &self,
        _ctx: &DriverCtx,
        query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        let mut st = self.state.lock().unwrap();
        st.recorded_server_searches.push(query.clone());
        Ok(st.server_search_results.clone())
    }
}
