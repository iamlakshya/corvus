#![forbid(unsafe_code)]

//! `crates/drivers-jmap` — JMAP RFC 8620 / RFC 8621 [`MailDriver`] implementation.
//!
//! Provides:
//! - RFC 8620 session discovery (`/.well-known/jmap` or explicit session URL), capability
//!   introspection, RFC 6570 URI template expansion, and `#resultOf` batched method calls.
//! - Hardened networking on `runtime-net` [`runtime_net::EndpointRuntime`] (SSRF-enforced HTTP client,
//!   Bearer/Basic/OAuth [`runtime_net::TokenBroker`] auth, circuit breakers, quota pacing, and `Retry-After`).
//! - RFC 8621 `Mailbox/get`/`set`/`changes` hierarchy + role mapping, `Email/changes` delta sync
//!   with `cannotCalculateChanges` fallback, chunked `Email/get` with MIME `bodyStructure` /
//!   attachments / blob streaming, `Email/set` keyword & `mailboxIds` mutations, and `Email/query`
//!   remote search.
//! - RFC 8621 `Identity/get` discovery with exact-match precedence + strict domain-boundary
//!   wildcard matching (`*@example.com`), `EmailSubmission/set` with atomic `onSuccessUpdateEmail`,
//!   `HOLDFOR` delayed sends (clamped to `maxDelayedSend`) + cancellation, and crash-safe
//!   [`engine::DriverError::AmbiguousSend`] handling.
//! - RFC 8620 `EventSource` SSE push stream emitting `StateChange` wakeups with exponential
//!   backoff + jitter and `Last-Event-ID` resumption.

pub mod client;
pub mod email_model;
pub mod identities;
pub mod mailboxes;
pub mod mutations;
pub mod protocol;
pub mod push;
pub mod search;
pub mod session;
pub mod submission;
pub mod sync;
pub mod transport;
pub mod uri;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use core_model::{Container, Keyword, SearchQueryAst};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult, DriverCtx,
    DriverResult, MailDriver, MailDriverCapabilities, MessageMutation, RawMimePayload, SendResult,
    ServerQuirkProfile, SyncBatch, VerifiedOutbound,
};

pub use client::{
    BlobUploadResponse, DirectReqwestTransport, Invocation, JmapAuth, JmapBatchBuilder, JmapClient,
    JmapHttpTransport, JmapMethodError, JmapRequest, JmapResponse, JmapTokenProvider,
    ResultReference, RuntimeNetTransport, SetError,
};
pub use identities::{IdentityMatchKind, JmapIdentity, ResolvedIdentity, match_identity};
pub use push::{
    CloseAfter, EventSourceConfig, JmapPushStream, PushEvent, SseFrame, SseParser, StateChangeEvent,
};
pub use search::{
    FilterCondition, FilterOperator, JmapEmailFilter, MailboxSearchLookup, compile_search_filter,
};
pub use session::{
    BlobCapabilities, CAPABILITY_BLOB, CAPABILITY_CORE, CAPABILITY_MAIL, CAPABILITY_SUBMISSION,
    CAPABILITY_VACATION, CoreCapabilities, JmapAccountInfo, JmapSession, MailCapabilities,
    SubmissionCapabilities, resolve_session_url,
};
pub use submission::clamp_hold_for_secs;
pub use sync::{
    JmapBodyPart, JmapBodyValue, JmapDeltaSyncResult, JmapEmail, JmapEmailAddress, JmapMailbox,
    JmapMailboxRights, JmapSyncCheckpoint,
};

/// Configuration for constructing a [`JmapMailDriver`].
#[derive(Debug, Clone)]
pub struct JmapDriverConfig {
    /// JMAP server origin (auto-discovers `/.well-known/jmap`) or explicit session URL.
    pub session_url: String,
    /// Authentication strategy (`Bearer`, `Basic`, or `runtime-net` OAuth `TokenBroker`).
    pub auth: JmapAuth,
    /// Optional explicit JMAP `accountId` override (defaults to `primaryAccounts[mail]`).
    pub account_id: Option<String>,
    /// Optional cap for inline `429 Retry-After` wait before surfacing `DriverError::RateLimited`.
    pub max_inline_retry_wait: Option<Duration>,
    /// Optional trusted host patterns (exact host or `*.domain`) allowed for session endpoints
    /// (`apiUrl`, `uploadUrl`, `downloadUrl`, `eventSourceUrl`) outside the session origin.
    pub allowed_endpoint_hosts: Vec<String>,
}

impl JmapDriverConfig {
    /// Creates a [`JmapDriverConfig`] authenticated with a Bearer token.
    #[must_use]
    pub fn bearer(session_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            session_url: session_url.into(),
            auth: JmapAuth::Bearer(token.into()),
            account_id: None,
            max_inline_retry_wait: None,
            allowed_endpoint_hosts: Vec::new(),
        }
    }

    /// Creates a [`JmapDriverConfig`] authenticated via `runtime-net` [`runtime_net::TokenBroker`].
    #[must_use]
    pub fn oauth(
        session_url: impl Into<String>,
        broker: Arc<dyn JmapTokenProvider>,
        account_key: impl Into<String>,
        audience_key: impl Into<String>,
    ) -> Self {
        Self {
            session_url: session_url.into(),
            auth: JmapAuth::OAuth {
                broker,
                account_key: account_key.into(),
                audience_key: audience_key.into(),
            },
            account_id: None,
            max_inline_retry_wait: None,
            allowed_endpoint_hosts: Vec::new(),
        }
    }

    /// Sets an explicit JMAP `accountId` override.
    #[must_use]
    pub fn with_account_id(mut self, account_id: impl Into<String>) -> Self {
        self.account_id = Some(account_id.into());
        self
    }

    /// Sets the maximum inline retry wait for `429 Retry-After` responses.
    #[must_use]
    pub const fn with_max_inline_retry_wait(mut self, wait: Duration) -> Self {
        self.max_inline_retry_wait = Some(wait);
        self
    }

    /// Allows an additional trusted endpoint host or wildcard suffix (e.g. `*.fastmailusercontent.com`).
    #[must_use]
    pub fn with_allowed_endpoint_host(mut self, host: impl Into<String>) -> Self {
        self.allowed_endpoint_hosts.push(host.into());
        self
    }
}

/// RFC 8620 / RFC 8621 JMAP [`MailDriver`] implementation.
#[derive(Debug, Clone)]
pub struct JmapMailDriver {
    client: Arc<JmapClient>,
}

impl JmapMailDriver {
    /// Creates a new [`JmapMailDriver`] using `runtime-net`'s SSRF-enforced HTTP transport.
    pub fn new(config: JmapDriverConfig) -> DriverResult<Self> {
        Self::with_transport(config, Arc::new(RuntimeNetTransport))
    }

    /// Creates a [`JmapMailDriver`] with a custom [`JmapHttpTransport`].
    pub fn with_transport(
        config: JmapDriverConfig,
        transport: Arc<dyn JmapHttpTransport>,
    ) -> DriverResult<Self> {
        let mut client = JmapClient::with_transport(
            &config.session_url,
            config.auth,
            config.account_id,
            transport,
        )?;
        if let Some(wait) = config.max_inline_retry_wait {
            client = client.with_max_inline_retry_wait(wait);
        }
        if !config.allowed_endpoint_hosts.is_empty() {
            client = client.with_allowed_endpoint_hosts(config.allowed_endpoint_hosts);
        }
        Ok(Self {
            client: Arc::new(client),
        })
    }

    /// Borrows the underlying [`JmapClient`].
    #[must_use]
    pub fn client(&self) -> &Arc<JmapClient> {
        &self.client
    }

    /// Discovers (or returns cached) RFC 8620 [`JmapSession`].
    pub async fn discover_session(&self, ctx: &DriverCtx) -> DriverResult<JmapSession> {
        self.client.session(ctx).await
    }

    /// Executes full delta sync (`Mailbox/changes` + `Email/changes` + chunked `Email/get`)
    /// returning both the canonical [`SyncBatch`] and decoded [`JmapEmail`] objects.
    pub async fn sync_changes_detailed(
        &self,
        ctx: &DriverCtx,
        checkpoint: Option<&str>,
    ) -> DriverResult<JmapDeltaSyncResult> {
        sync::sync_changes(&self.client, ctx, checkpoint).await
    }

    /// Lists all JMAP mailboxes with raw RFC 8621 metadata.
    pub async fn list_mailboxes(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<(Vec<JmapMailbox>, String)> {
        sync::fetch_mailboxes(&self.client, ctx).await
    }

    /// Lists all sender identities via RFC 8621 `Identity/get`.
    pub async fn list_identities(&self, ctx: &DriverCtx) -> DriverResult<Vec<JmapIdentity>> {
        identities::list_identities(&self.client, ctx).await
    }

    /// Resolves `from_address` against the account's discovered JMAP identities using
    /// exact-match precedence and strict wildcard domain matching.
    pub async fn resolve_identity(
        &self,
        ctx: &DriverCtx,
        from_address: &str,
    ) -> DriverResult<Option<ResolvedIdentity>> {
        let list = identities::list_identities(&self.client, ctx).await?;
        Ok(identities::match_identity(&list, from_address))
    }

    /// Downloads an arbitrary JMAP blob by `blob_id` via the session `downloadUrl` template.
    pub async fn download_blob(
        &self,
        ctx: &DriverCtx,
        blob_id: &str,
        name: &str,
        content_type: &str,
    ) -> DriverResult<Bytes> {
        let (_session, account_id) = self.client.mail_session_and_account(ctx).await?;
        self.client
            .download_blob_bytes(ctx, &account_id, blob_id, name, content_type)
            .await
    }

    /// Opens an RFC 8620 `EventSource` SSE push stream for live `StateChange` wakeups.
    pub async fn open_push_stream(
        &self,
        ctx: &DriverCtx,
        config: EventSourceConfig,
    ) -> DriverResult<JmapPushStream> {
        JmapPushStream::connect(Arc::clone(&self.client), ctx.clone(), config).await
    }
}

#[async_trait]
impl MailDriver for JmapMailDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        if let Some(session) = self.client.cached_session() {
            let acc_id = session
                .resolve_mail_account_id(self.client.account_override())
                .ok();
            return session.to_mail_capabilities(acc_id.as_deref());
        }
        MailDriverCapabilities {
            multi_mailbox_per_message: true,
            server_threading: true,
            supports_push: true,
            syncs_drafts_to_server: true,
            submission_auto_files_sent: true,
            supports_server_held_send: true,
            supports_server_search: true,
            quirks: ServerQuirkProfile {
                profile_name: "jmap".to_owned(),
                max_concurrent_connections: 4,
                supports_move: true,
                supports_expunge: true,
                delegated_shared_mailbox: false,
                max_message_size_bytes: None,
                max_held_send_secs: None,
            },
        }
    }

    async fn sync_containers(&self, ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        sync::list_containers(&self.client, ctx).await
    }

    async fn create_container(
        &self,
        ctx: &DriverCtx,
        input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        sync::create_mailbox(&self.client, ctx, input).await
    }

    async fn update_container(
        &self,
        ctx: &DriverCtx,
        remote_id: &str,
        input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        sync::update_mailbox(&self.client, ctx, remote_id, input).await
    }

    async fn delete_container(&self, ctx: &DriverCtx, remote_id: &str) -> DriverResult<()> {
        sync::delete_mailbox(&self.client, ctx, remote_id).await
    }

    async fn sync_delta(
        &self,
        ctx: &DriverCtx,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let detailed = sync::sync_changes(&self.client, ctx, checkpoint).await?;
        Ok(detailed.batch)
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
        mutations::apply_mutation(&self.client, ctx, remote_id, mutation).await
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
        submission::send_raw(&self.client, ctx, outbound).await
    }

    async fn cancel_held_send(
        &self,
        ctx: &DriverCtx,
        remote_submission_id: &str,
    ) -> DriverResult<bool> {
        submission::cancel_held_send(&self.client, ctx, remote_submission_id).await
    }

    async fn server_search(
        &self,
        ctx: &DriverCtx,
        query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        search::search_remote(&self.client, ctx, query).await
    }
}
