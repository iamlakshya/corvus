//! Native Microsoft Graph Mail [`engine::MailDriver`] implementation.
//!
//! Features:
//! - Mandatory `Prefer: IdType="ImmutableId"` header on **every** Graph mail request
//!   so message identifiers remain stable across folder moves.
//! - Entra ID OAuth [`runtime_net::TokenBroker`] integration using audience
//!   `https://graph.microsoft.com/.default`.
//! - First-class support for both `/me/mailFolders` and delegated/shared mailboxes
//!   via `/users/{shared_mailbox}/mailFolders`.
//! - Per-folder delta sync (`mailFolders/{id}/messages/delta`) following
//!   `@odata.nextLink` with cycle/page-limit guards, persisting origin-validated
//!   `@odata.deltaLink` in `SyncCheckpoint`, handling `@removed` tombstones, and
//!   recovering cleanly from `410 Gone` / `syncStateNotFound`.
//! - `PATCH` (`isRead`, `flag`), `POST /move`, `DELETE`, draft create/update,
//!   MIME `POST /sendMail` (`<= 3 MiB`) and create-draft + upload-session + `POST /send`
//!   (`> 3 MiB`), RFC 3834 `Auto-Submitted` stamping, `SentCopyPolicy::AutoFiledByServer`,
//!   and `AmbiguousSend` safety on post-dispatch transport/timeout/`5xx` failures.
//! - Injection-safe `$search` / `$filter` translation and `429`/`503` `Retry-After` compliance.

pub mod client;
pub mod mutations;
pub mod search;
pub mod sync;

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use core_model::{Container, Keyword, SearchQueryAst};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult, DriverCtx,
    DriverError, DriverResult, MailDriver, MailDriverCapabilities, MessageMutation,
    OutboundSubmission, RawMimePayload, SendResult, ServerQuirkProfile, SyncBatch,
    VerifiedOutbound,
};
use runtime_net::{TokenBroker, TokenRefreshBackend};

use crate::common::{
    DEFAULT_MAX_PAGINATION_PAGES, HttpTransport, RetryPolicy, encode_path_segment,
};

pub use client::{GraphClient, GraphRequest, GraphRequestOutcome};
pub use search::{GraphSearchPlan, translate_graph_search_query};
pub use sync::{
    GraphDeltaCheckpoint, GraphDeltaPage, GraphFolderCursor, GraphMessageMetadata,
    map_graph_well_known_role,
};

/// Canonical Microsoft Graph v1.0 base URL.
pub const GRAPH_API_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Default Entra ID OAuth audience key for Microsoft Graph Mail.
pub const GRAPH_TOKEN_AUDIENCE: &str = "https://graph.microsoft.com/.default";

/// Mandatory Microsoft Graph `Prefer` directive guaranteeing stable message IDs across moves.
pub const GRAPH_IMMUTABLE_ID_HEADER: &str = "IdType=\"ImmutableId\"";

/// Microsoft Graph direct `sendMail` raw MIME payload threshold (3 MiB).
/// Payloads strictly larger than this limit automatically switch to draft creation +
/// attachment upload session + `POST /messages/{draft_id}/send`.
pub const GRAPH_SIMPLE_SEND_LIMIT_BYTES: usize = 3 * 1024 * 1024;

/// Target mailbox routing selector for Microsoft Graph Mail API paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum GraphMailboxTarget {
    /// Authenticated principal's primary mailbox (`/me/...`).
    #[default]
    Me,
    /// Delegated or shared mailbox routed via `/users/{mailbox}/...` (UPN, email, or object ID).
    SharedMailbox(String),
}

impl GraphMailboxTarget {
    /// Returns the canonical Graph path prefix (`/me` or `/users/{encoded_mailbox}`).
    #[must_use]
    pub fn path_prefix(&self) -> String {
        match self {
            Self::Me => "/me".to_owned(),
            Self::SharedMailbox(mailbox) => {
                format!("/users/{}", encode_path_segment(mailbox.trim()))
            }
        }
    }

    /// Returns `true` when targeting a delegated or shared mailbox.
    #[must_use]
    pub const fn is_shared_mailbox(&self) -> bool {
        matches!(self, Self::SharedMailbox(_))
    }
}

/// Configuration for [`GraphMailDriver`].
#[derive(Debug, Clone)]
pub struct GraphConfig {
    /// Base URL for Microsoft Graph API (defaults to `https://graph.microsoft.com/v1.0`).
    pub base_url: String,
    /// Primary (`/me`) or delegated/shared (`/users/{mailbox}`) mailbox target.
    pub mailbox: GraphMailboxTarget,
    /// Account cache key passed to [`TokenBroker`].
    pub account_key: String,
    /// Entra ID audience key passed to [`TokenBroker`] (defaults to [`GRAPH_TOKEN_AUDIENCE`]).
    pub audience_key: String,
    /// Retry and inline-sleep policy for idempotent Graph API calls.
    pub retry_policy: RetryPolicy,
    /// Preferred page size sent via `odata.maxpagesize` alongside `IdType="ImmutableId"`.
    pub delta_page_size: u32,
    /// Threshold in bytes above which `send_raw` switches from MIME `POST /sendMail`
    /// to draft creation + upload session + `POST /messages/{id}/send`.
    pub simple_send_limit_bytes: usize,
    /// Maximum `@odata.nextLink` pages followed within a single folder or delta pass.
    pub max_pagination_pages: usize,
    /// When `true`, `sync_delta` propagates Graph `410 Gone` / `syncStateNotFound` errors
    /// directly as [`DriverError::CursorExpired`] so callers such as [`engine::SyncSupervisor`]
    /// can clear the persisted checkpoint explicitly; when `false` (default), each folder
    /// transparently retries once from a fresh delta URL and only surfaces `CursorExpired` if
    /// the reset also fails.
    pub propagate_cursor_expired: bool,
}

impl GraphConfig {
    /// Construct a production [`GraphConfig`] targeting `/me` on `https://graph.microsoft.com/v1.0`.
    #[must_use]
    pub fn new(account_key: impl Into<String>) -> Self {
        Self {
            base_url: GRAPH_API_BASE_URL.to_owned(),
            mailbox: GraphMailboxTarget::Me,
            account_key: account_key.into(),
            audience_key: GRAPH_TOKEN_AUDIENCE.to_owned(),
            retry_policy: RetryPolicy::default(),
            delta_page_size: 50,
            simple_send_limit_bytes: GRAPH_SIMPLE_SEND_LIMIT_BYTES,
            max_pagination_pages: DEFAULT_MAX_PAGINATION_PAGES,
            propagate_cursor_expired: false,
        }
    }

    /// Override the Graph API base URL (e.g. for mock servers or national clouds).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_owned();
        self
    }

    /// Route all mailbox operations to a delegated/shared mailbox (`/users/{mailbox}/...`).
    #[must_use]
    pub fn with_shared_mailbox(mut self, mailbox: impl Into<String>) -> Self {
        self.mailbox = GraphMailboxTarget::SharedMailbox(mailbox.into());
        self
    }

    /// Override the Entra ID audience key passed to [`TokenBroker`].
    #[must_use]
    pub fn with_audience_key(mut self, audience_key: impl Into<String>) -> Self {
        self.audience_key = audience_key.into();
        self
    }

    /// Override the retry/backoff policy.
    #[must_use]
    pub const fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Override the delta page size (`odata.maxpagesize`).
    #[must_use]
    pub const fn with_delta_page_size(mut self, page_size: u32) -> Self {
        self.delta_page_size = if page_size == 0 { 1 } else { page_size };
        self
    }

    /// Override the simple `sendMail` size threshold (useful in tests).
    #[must_use]
    pub const fn with_simple_send_limit_bytes(mut self, limit_bytes: usize) -> Self {
        self.simple_send_limit_bytes = limit_bytes;
        self
    }

    /// Override the maximum number of `@odata.nextLink` pages followed per sync pass.
    #[must_use]
    pub const fn with_max_pagination_pages(mut self, max_pages: usize) -> Self {
        self.max_pagination_pages = if max_pages == 0 { 1 } else { max_pages };
        self
    }

    /// Configures whether expired Graph delta tokens (`410 Gone` / `syncStateNotFound`)
    /// propagate directly as [`DriverError::CursorExpired`] instead of retrying internally.
    #[must_use]
    pub const fn with_propagate_cursor_expired(mut self, propagate: bool) -> Self {
        self.propagate_cursor_expired = propagate;
        self
    }
}

/// Native Microsoft Graph Mail implementation of [`engine::MailDriver`].
pub struct GraphMailDriver<B: TokenRefreshBackend> {
    client: GraphClient<B>,
}

impl<B: TokenRefreshBackend> GraphMailDriver<B> {
    /// Construct a new [`GraphMailDriver`] backed by `ctx.runtime.http_client()` (SSRF-safe).
    pub fn new(config: GraphConfig, token_broker: Arc<TokenBroker<B>>) -> DriverResult<Self> {
        let client = GraphClient::new(config, token_broker, HttpTransport::RuntimeSsrf)?;
        Ok(Self { client })
    }

    /// Construct a [`GraphMailDriver`] with a custom `reqwest::Client` (for in-process
    /// mock-server integration tests or local reverse proxies).
    pub fn with_http_client(
        config: GraphConfig,
        token_broker: Arc<TokenBroker<B>>,
        http_client: reqwest::Client,
    ) -> DriverResult<Self> {
        let client = GraphClient::new(config, token_broker, HttpTransport::Custom(http_client))?;
        Ok(Self { client })
    }

    /// Borrow the active [`GraphConfig`].
    #[must_use]
    pub fn config(&self) -> &GraphConfig {
        self.client.config()
    }

    /// Synchronizes a single Graph mail folder's delta stream directly, returning
    /// structured item counts, `@removed` tombstones, and the updated folder cursor.
    pub async fn sync_folder_delta(
        &self,
        ctx: &DriverCtx,
        folder_remote_id: &str,
        cursor: Option<&GraphFolderCursor>,
    ) -> DriverResult<GraphDeltaPage> {
        sync::sync_single_folder_delta(&self.client, ctx, folder_remote_id, cursor).await
    }

    /// Fetches structured Graph message metadata (`id`, `conversationId`, `subject`,
    /// `isRead`, `flag`, `hasAttachments`, `parentFolderId`) using `ImmutableId`.
    pub async fn fetch_message_metadata(
        &self,
        ctx: &DriverCtx,
        remote_id: &str,
    ) -> DriverResult<GraphMessageMetadata> {
        sync::fetch_message_metadata(&self.client, ctx, remote_id).await
    }

    /// Dispatches a verified [`OutboundSubmission`] witness directly through Graph mail send,
    /// stamping `Auto-Submitted: auto-generated` when `outbound.stamp_auto_submitted()` is true.
    pub async fn send_submission(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<OutboundSubmission>,
    ) -> DriverResult<SendResult> {
        let stamp_auto_submitted = outbound.stamp_auto_submitted();
        let submission = outbound.into_payload();
        mutations::send_payload(&self.client, ctx, submission.raw_mime, stamp_auto_submitted).await
    }
}

#[async_trait]
impl<B: TokenRefreshBackend + 'static> MailDriver for GraphMailDriver<B> {
    fn capabilities(&self) -> MailDriverCapabilities {
        MailDriverCapabilities {
            multi_mailbox_per_message: false,
            server_threading: true,
            supports_push: true,
            syncs_drafts_to_server: true,
            submission_auto_files_sent: true,
            supports_server_held_send: false,
            supports_server_search: true,
            quirks: ServerQuirkProfile {
                profile_name: "ms-graph-mail-v1".to_owned(),
                max_concurrent_connections: 4,
                supports_move: true,
                supports_expunge: true,
                delegated_shared_mailbox: self.client.config().mailbox.is_shared_mailbox(),
                max_message_size_bytes: Some(150 * 1024 * 1024),
                max_held_send_secs: None,
            },
        }
    }

    async fn sync_containers(&self, ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        sync::sync_containers(&self.client, ctx).await
    }

    async fn create_container(
        &self,
        ctx: &DriverCtx,
        input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        sync::create_container(&self.client, ctx, input).await
    }

    async fn update_container(
        &self,
        ctx: &DriverCtx,
        remote_id: &str,
        input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        sync::update_container(&self.client, ctx, remote_id, input).await
    }

    async fn delete_container(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        sync::delete_container(&self.client, ctx, remote_id).await
    }

    async fn sync_delta(
        &self,
        ctx: &DriverCtx,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        sync::sync_delta(&self.client, ctx, checkpoint).await
    }

    async fn fetch_raw_message(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<Bytes> {
        sync::fetch_raw_message(&self.client, ctx, remote_id).await
    }

    async fn fetch_attachment_stream(
        &self,
        ctx: &DriverCtx,
        remote_message_id: &str,
        part_id: &str,
    ) -> DriverResult<BoxAsyncRead> {
        sync::fetch_attachment_stream(&self.client, ctx, remote_message_id, part_id).await
    }

    async fn mutate_message(
        &self,
        ctx: &DriverCtx,
        remote_id: &str,
        mutation: &MessageMutation,
    ) -> DriverResult<()> {
        mutations::mutate_message(&self.client, ctx, remote_id, mutation).await
    }

    async fn append_raw_message(
        &self,
        ctx: &DriverCtx,
        remote_container_id: &str,
        raw_mime: Bytes,
        keywords: &[Keyword],
    ) -> DriverResult<String> {
        mutations::append_raw_message(&self.client, ctx, remote_container_id, raw_mime, keywords)
            .await
    }

    async fn purge_message(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        mutations::purge_message(&self.client, ctx, remote_id).await
    }

    async fn upsert_draft(
        &self,
        ctx: &DriverCtx,
        existing_remote_id: Option<&str>,
        raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        mutations::upsert_draft(&self.client, ctx, existing_remote_id, raw_mime).await
    }

    async fn delete_draft(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        mutations::delete_draft(&self.client, ctx, remote_id).await
    }

    async fn send_raw(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        mutations::send_raw(&self.client, ctx, outbound).await
    }

    async fn cancel_held_send(
        &self,
        _ctx: &DriverCtx,
        _remote_submission_id: &str,
    ) -> DriverResult<bool> {
        Err(DriverError::NotSupported {
            detail: "Microsoft Graph Mail does not support server-side held send cancellation"
                .to_owned(),
        })
    }

    async fn server_search(
        &self,
        ctx: &DriverCtx,
        query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        mutations::server_search(&self.client, ctx, query).await
    }
}
