//! Gmail REST API v1 [`engine::MailDriver`] implementation.
//!
//! Features:
//! - May 2026 per-user quota-unit pacing via [`runtime_net::QuotaBucket`]
//!   (`messages.get=5`, `messages.list=5`, `history.list=2`, `messages.send=100`,
//!   `messages.modify=5`, `labels.list=1`).
//! - Label-first container model (`ContainerKind::Label`, `is_exclusive = false`)
//!   covering Gmail system labels (`INBOX`, `SENT`, `DRAFT`, `TRASH`, `SPAM`,
//!   `STARRED`, `UNREAD`, `IMPORTANT`, `CATEGORY_*`) and nested user labels.
//! - Incremental `history.list` sync with per-message draft-churn coalescing,
//!   expired `startHistoryId` `404` full-reconciliation cursor reset, and vanished
//!   message `404` tolerance.
//! - `VerifiedOutbound`-guarded `messages/send` & `drafts/send` with
//!   `SentCopyPolicy::AutoFiledByServer` (`submission_auto_files_sent: true`),
//!   RFC 3834 `Auto-Submitted` stamping, and `DriverError::AmbiguousSend` on
//!   post-dispatch transport/timeout/`5xx` failures.
//! - `users.watch` renewal (< 7d expiration) and Pub/Sub `StreamingPull`/push
//!   notification decoding into [`engine::SyncSupervisor`] wakeups.

pub mod client;
pub mod history;
pub(crate) mod ingest;
pub mod lifecycle;
pub mod mutations;
pub mod oauth;
pub mod sync;
pub mod watch;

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
use runtime_net::{QuotaBucketConfig, TokenBroker, TokenRefreshBackend};

use crate::common::{DEFAULT_MAX_PAGINATION_PAGES, HttpTransport, RetryPolicy};

pub use client::{GmailClient, GmailRequest};
pub use history::{
    CoalescedHistoryDelta, GmailHistoryRecord, GmailMessageRef, GmailSyncCursor, GmailSyncMode,
    coalesce_history_records,
};
pub use lifecycle::{
    VaultBackedGoogleTokenBackend, activate_gmail_driver, build_gmail_driver_for_account,
    restore_gmail_drivers_from_storage, seal_gmail_credentials, unseal_gmail_credentials,
    upsert_gmail_binding, verify_gmail_credentials_and_profile,
};
pub use mutations::translate_gmail_search_query;
pub use oauth::{
    DEFAULT_GMAIL_SCOPES, GMAIL_SCOPE_COMPOSE, GMAIL_SCOPE_FULL, GMAIL_SCOPE_LABELS,
    GMAIL_SCOPE_METADATA, GMAIL_SCOPE_MODIFY, GMAIL_SCOPE_READONLY, GMAIL_SCOPE_SEND,
    GMAIL_SCOPE_SETTINGS_BASIC, GOOGLE_OAUTH_AUTH_URL, GOOGLE_OAUTH_REVOKE_URL,
    GOOGLE_OAUTH_TOKEN_URL, GmailOAuthCredentials, GoogleAuthCodeExchange, GoogleOAuthStart,
    exchange_google_auth_code, gmail_scopes_to_grant_ceiling, prepare_google_oauth_start,
    prepare_google_oauth_start_with_policy, refresh_google_access_token, revoke_google_token,
};
pub use sync::GmailUserProfile;
pub use watch::{
    GMAIL_WATCH_MAX_LIFETIME_SECS, GMAIL_WATCH_RENEW_THRESHOLD_SECS, GmailWakeupTrigger,
    GmailWatchRequest, GmailWatchResponse, LabelFilterBehavior, PubSubMessage, PubSubNotification,
    PubSubPushEnvelope, decode_pubsub_notification, decode_pubsub_payload_bytes,
    dispatch_pubsub_wakeup, needs_watch_renewal,
};

/// Canonical Gmail REST API v1 base URL.
pub const GMAIL_API_BASE_URL: &str = "https://gmail.googleapis.com/gmail/v1";

/// Default OAuth audience key used in [`TokenBroker`] for Gmail REST calls.
pub const GMAIL_TOKEN_AUDIENCE: &str = "https://gmail.googleapis.com";

/// Default messages per full-reconciliation page. At 60 units per raw fetch and 90 units per
/// second this takes about 17 seconds, so a first page also fits `mailctl`'s 30-second timeout.
const DEFAULT_FULL_SYNC_PAGE_SIZE: u32 = 25;

/// Quota units Google charges per Gmail API call.
///
/// Source: <https://developers.google.com/workspace/gmail/api/guides/quotas>. The per-user limit
/// is 6,000 units per minute, so under-counting a call here makes the driver outrun the limit.
pub struct GmailQuotaCost;

impl GmailQuotaCost {
    pub const USERS_GET_PROFILE: u64 = 1;
    pub const LABELS_LIST: u64 = 1;
    pub const LABELS_GET: u64 = 1;
    pub const LABELS_CREATE: u64 = 5;
    pub const LABELS_PATCH: u64 = 5;
    pub const LABELS_DELETE: u64 = 5;
    pub const MESSAGES_LIST: u64 = 5;
    /// `messages.get` with `format=minimal` or `format=metadata`.
    pub const MESSAGES_GET: u64 = 20;
    /// `messages.get` with `format=raw` or `format=full`, which costs three times as much.
    pub const MESSAGES_GET_RAW: u64 = 60;
    pub const MESSAGES_MODIFY: u64 = 5;
    pub const MESSAGES_INSERT: u64 = 25;
    pub const MESSAGES_DELETE: u64 = 10;
    pub const MESSAGES_SEND: u64 = 100;
    pub const ATTACHMENTS_GET: u64 = 20;
    pub const DRAFTS_CREATE: u64 = 10;
    pub const DRAFTS_UPDATE: u64 = 15;
    pub const DRAFTS_DELETE: u64 = 10;
    pub const DRAFTS_SEND: u64 = 100;
    pub const HISTORY_LIST: u64 = 2;
    pub const USERS_WATCH: u64 = 100;
    pub const USERS_STOP: u64 = 50;
}

/// Configuration for [`GmailRestDriver`].
#[derive(Debug, Clone)]
pub struct GmailConfig {
    /// Base URL for Gmail REST v1 (defaults to `https://gmail.googleapis.com/gmail/v1`).
    pub base_url: String,
    /// Gmail path user identifier (defaults to `"me"`).
    pub user_id: String,
    /// Account cache key passed to [`TokenBroker`].
    pub account_key: String,
    /// OAuth audience key passed to [`TokenBroker`] (defaults to [`GMAIL_TOKEN_AUDIENCE`]).
    pub audience_key: String,
    /// Quota bucket key registered on `ctx.runtime` (defaults to `gmail:{account_key}`).
    pub quota_bucket_key: String,
    /// Token-bucket quota pacing configuration (defaults to [`QuotaBucketConfig::gmail_default`]).
    pub quota_config: QuotaBucketConfig,
    /// Retry and inline-sleep policy for idempotent API calls.
    pub retry_policy: RetryPolicy,
    /// Maximum history records or search results requested per page (`1..=500`).
    pub max_results_per_page: u32,
    /// Messages downloaded per full-reconciliation page (`1..=500`). The sync checkpoint only
    /// advances once a whole page is stored, so this bounds the work repeated after a failure.
    pub full_sync_page_size: u32,
    /// Maximum pagination pages followed within a single incremental history sync pass.
    pub max_pagination_pages: usize,
    /// When `true`, `sync_delta` propagates Gmail `404` expired-history errors directly as
    /// [`DriverError::CursorExpired`] so callers such as [`engine::SyncSupervisor`] can reset
    /// the stored checkpoint explicitly; when `false` (default), `sync_delta` transparently
    /// falls back to full reconciliation in-place.
    pub propagate_cursor_expired: bool,
}

impl GmailConfig {
    /// Construct a production [`GmailConfig`] targeting `https://gmail.googleapis.com/gmail/v1`.
    #[must_use]
    pub fn new(account_key: impl Into<String>) -> Self {
        let account_key = account_key.into();
        let quota_bucket_key = format!("gmail:{account_key}");
        Self {
            base_url: GMAIL_API_BASE_URL.to_owned(),
            user_id: "me".to_owned(),
            account_key,
            audience_key: GMAIL_TOKEN_AUDIENCE.to_owned(),
            quota_bucket_key,
            quota_config: QuotaBucketConfig::gmail_default(),
            retry_policy: RetryPolicy::default(),
            max_results_per_page: 100,
            full_sync_page_size: DEFAULT_FULL_SYNC_PAGE_SIZE,
            max_pagination_pages: DEFAULT_MAX_PAGINATION_PAGES,
            propagate_cursor_expired: false,
        }
    }

    /// Override the Gmail API base URL (e.g. for mock servers).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_owned();
        self
    }

    /// Override the Gmail user path identifier (default `"me"`).
    #[must_use]
    pub fn with_user_id(mut self, user_id: impl Into<String>) -> Self {
        self.user_id = user_id.into();
        self
    }

    /// Override the OAuth audience key used in [`TokenBroker`].
    #[must_use]
    pub fn with_audience_key(mut self, audience_key: impl Into<String>) -> Self {
        self.audience_key = audience_key.into();
        self
    }

    /// Override the per-user [`QuotaBucketConfig`].
    #[must_use]
    pub const fn with_quota_config(mut self, quota_config: QuotaBucketConfig) -> Self {
        self.quota_config = quota_config;
        self
    }

    /// Override the retry/backoff policy.
    #[must_use]
    pub const fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Override page size (`maxResults`, clamped to `1..=500`).
    #[must_use]
    pub const fn with_max_results_per_page(mut self, max_results: u32) -> Self {
        self.max_results_per_page = if max_results == 0 {
            1
        } else if max_results > 500 {
            500
        } else {
            max_results
        };
        self
    }

    /// Override the maximum number of pages followed in a single incremental `history.list` pass.
    #[must_use]
    pub const fn with_max_pagination_pages(mut self, max_pages: usize) -> Self {
        self.max_pagination_pages = if max_pages == 0 { 1 } else { max_pages };
        self
    }

    /// Configures whether expired `startHistoryId` (`404`) responses propagate directly as
    /// [`DriverError::CursorExpired`] instead of falling back to full reconciliation internally.
    #[must_use]
    pub const fn with_propagate_cursor_expired(mut self, propagate: bool) -> Self {
        self.propagate_cursor_expired = propagate;
        self
    }
}

/// Gmail REST API v1 implementation of [`engine::MailDriver`].
pub struct GmailRestDriver<B: TokenRefreshBackend> {
    client: GmailClient<B>,
    storage: Option<storage_core::StorageBundle>,
}

impl<B: TokenRefreshBackend> GmailRestDriver<B> {
    /// Construct a new [`GmailRestDriver`] using `ctx.runtime.http_client()` (SSRF-safe).
    pub fn new(config: GmailConfig, token_broker: Arc<TokenBroker<B>>) -> DriverResult<Self> {
        let client = GmailClient::new(config, token_broker, HttpTransport::RuntimeSsrf)?;
        Ok(Self {
            client,
            storage: None,
        })
    }

    /// Construct a [`GmailRestDriver`] with a custom `reqwest::Client` (for in-process
    /// mock-server integration tests or local reverse proxies).
    pub fn with_http_client(
        config: GmailConfig,
        token_broker: Arc<TokenBroker<B>>,
        http_client: reqwest::Client,
    ) -> DriverResult<Self> {
        let client = GmailClient::new(config, token_broker, HttpTransport::Custom(http_client))?;
        Ok(Self {
            client,
            storage: None,
        })
    }

    /// Attaches a [`storage_core::StorageBundle`] so `sync_containers` and `sync_delta`
    /// persist Gmail labels, parsed messages, bodies, attachments, threads, locators,
    /// and outbox events directly into Corvus storage.
    #[must_use]
    pub fn with_storage(mut self, storage: storage_core::StorageBundle) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Fetches the authenticated Gmail profile (`GET /gmail/v1/users/{userId}/profile`).
    pub async fn fetch_profile(&self, ctx: &DriverCtx) -> DriverResult<GmailUserProfile> {
        sync::fetch_profile(&self.client, ctx).await
    }

    /// Lets the account try again at once, after it was given a new login.
    pub fn forget_login_refusals(&self, ctx: &DriverCtx) {
        self.client.forget_login_refusals(ctx);
    }

    /// Returns cumulative Gmail API quota units consumed by this driver instance.
    #[must_use]
    pub fn quota_units_consumed(&self) -> u64 {
        self.client.quota_units_consumed()
    }

    /// Borrows the active [`GmailConfig`].
    #[must_use]
    pub fn config(&self) -> &GmailConfig {
        self.client.config()
    }

    /// Registers or renews a Gmail `users.watch` Pub/Sub subscription (`< 7d` expiration).
    pub async fn watch_mailbox(
        &self,
        ctx: &DriverCtx,
        request: &GmailWatchRequest,
    ) -> DriverResult<GmailWatchResponse> {
        watch::watch_mailbox(&self.client, ctx, request).await
    }

    /// Stops an active Gmail `users.watch` subscription for this mailbox.
    pub async fn stop_watch(&self, ctx: &DriverCtx) -> DriverResult<()> {
        watch::stop_watch(&self.client, ctx).await
    }

    /// Dispatches an existing Gmail draft via `drafts/send`, strictly requiring a
    /// compile-time [`VerifiedOutbound<RawMimePayload>`] witness.
    pub async fn send_draft(
        &self,
        ctx: &DriverCtx,
        draft_id: &str,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        mutations::send_draft(&self.client, ctx, draft_id, outbound).await
    }

    /// Dispatches a verified [`OutboundSubmission`] witness directly through `messages/send`,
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
impl<B: TokenRefreshBackend + 'static> MailDriver for GmailRestDriver<B> {
    fn capabilities(&self) -> MailDriverCapabilities {
        MailDriverCapabilities {
            multi_mailbox_per_message: true,
            server_threading: true,
            supports_push: true,
            syncs_drafts_to_server: true,
            submission_auto_files_sent: true,
            supports_server_held_send: false,
            supports_server_search: true,
            quirks: ServerQuirkProfile {
                profile_name: "gmail-rest-v1".to_owned(),
                max_concurrent_connections: 8,
                supports_move: false,
                supports_expunge: true,
                delegated_shared_mailbox: false,
                max_message_size_bytes: Some(25 * 1024 * 1024),
                max_held_send_secs: None,
            },
        }
    }

    async fn sync_containers(&self, ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        let pairs = sync::sync_containers_with_remote_ids(&self.client, ctx).await?;
        if let Some(ref storage) = self.storage {
            ingest::persist_gmail_containers(storage, ctx.account_id, &pairs).await?;
        }
        Ok(pairs.into_iter().map(|(_, c)| c).collect())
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
        sync::sync_delta(&self.client, ctx, checkpoint, self.storage.as_ref()).await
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
            detail: "Gmail REST API does not support server-side held send cancellation".to_owned(),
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
