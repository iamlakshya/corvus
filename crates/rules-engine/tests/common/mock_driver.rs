#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! Recording [`MailDriver`] verifying minimal upstream Phase 2 mutations.

use std::sync::Mutex;

use async_trait::async_trait;
use bytes::Bytes;
use core_model::{Container, Keyword, SearchQueryAst};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult, DriverCtx,
    DriverError, DriverResult, MailDriver, MailDriverCapabilities, MessageMutation, RawMimePayload,
    SendResult, SyncBatch, VerifiedOutbound,
};

#[derive(Default)]
pub struct RecordingMailDriver {
    pub mutations: Mutex<Vec<(String, MessageMutation)>>,
    pub purges: Mutex<Vec<String>>,
}

#[async_trait]
impl MailDriver for RecordingMailDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        MailDriverCapabilities::default()
    }
    async fn sync_containers(&self, _ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        Ok(Vec::new())
    }
    async fn create_container(
        &self,
        _ctx: &DriverCtx,
        _input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        Err(DriverError::NotSupported {
            detail: "mock".to_owned(),
        })
    }
    async fn update_container(
        &self,
        _ctx: &DriverCtx,
        _remote_id: &str,
        _input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        Err(DriverError::NotSupported {
            detail: "mock".to_owned(),
        })
    }
    async fn delete_container(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }
    async fn sync_delta(
        &self,
        _ctx: &DriverCtx,
        _checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        Ok(SyncBatch::default())
    }
    async fn fetch_raw_message(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<Bytes> {
        Ok(Bytes::new())
    }
    async fn fetch_attachment_stream(
        &self,
        _ctx: &DriverCtx,
        _remote_message_id: &str,
        _part_id: &str,
    ) -> DriverResult<BoxAsyncRead> {
        Ok(Box::pin(std::io::Cursor::new(Vec::<u8>::new())))
    }
    async fn mutate_message(
        &self,
        _ctx: &DriverCtx,
        remote_id: &str,
        mutation: &MessageMutation,
    ) -> DriverResult<()> {
        self.mutations
            .lock()
            .unwrap()
            .push((remote_id.to_owned(), mutation.clone()));
        Ok(())
    }
    async fn append_raw_message(
        &self,
        _ctx: &DriverCtx,
        _remote_container_id: &str,
        _raw_mime: Bytes,
        _keywords: &[Keyword],
    ) -> DriverResult<String> {
        Ok("appended".to_owned())
    }
    async fn purge_message(&self, _ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        self.purges.lock().unwrap().push(remote_id.to_owned());
        Ok(())
    }
    async fn upsert_draft(
        &self,
        _ctx: &DriverCtx,
        _existing: Option<&str>,
        _raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        Ok(DraftUploadResult {
            remote_id: "d1".to_owned(),
            etag_or_modseq: None,
        })
    }
    async fn delete_draft(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }
    async fn send_raw(
        &self,
        _ctx: &DriverCtx,
        _outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        Ok(SendResult::default())
    }
    async fn cancel_held_send(&self, _ctx: &DriverCtx, _id: &str) -> DriverResult<bool> {
        Ok(false)
    }
    async fn server_search(
        &self,
        _ctx: &DriverCtx,
        _query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        Ok(Vec::new())
    }
}
