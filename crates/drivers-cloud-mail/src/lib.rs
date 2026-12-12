#![forbid(unsafe_code)]

//! `drivers-cloud-mail` — Cloud REST [`engine::MailDriver`] implementations for Corvus:
//!
//! - **Gmail REST API v1 (`gmail`)**: May 2026 per-user quota-unit pacing via
//!   [`runtime_net::QuotaBucket`], label-first container mapping, incremental
//!   `history.list` synchronization with draft-churn coalescing and `404`
//!   reconciliation, Pub/Sub `users.watch` / notification wakeup decoding,
//!   Gmail `q=` search translation, and `VerifiedOutbound`-guarded sending.
//! - **Native Microsoft Graph Mail (`graph`)**: Mandatory `Prefer: IdType="ImmutableId"`
//!   header on every request, `/me` and delegated `/users/{shared_mailbox}` routing,
//!   folder hierarchy and well-known role mapping, `@odata.nextLink` / `@odata.deltaLink`
//!   delta synchronization with `@removed` tombstones and `410 Gone` recovery,
//!   `sendMail` + large-draft upload sessions, and `$search`/`$filter` translation.
//!
//! Zero SQL or database-driver imports exist anywhere in this crate.

pub mod common;
pub mod gmail;
pub mod graph;
pub(crate) mod http_core;

pub use common::{HttpTransport, RetryPolicy};
pub use gmail::{
    CoalescedHistoryDelta, DEFAULT_GMAIL_SCOPES, GMAIL_API_BASE_URL, GMAIL_SCOPE_COMPOSE,
    GMAIL_SCOPE_FULL, GMAIL_SCOPE_LABELS, GMAIL_SCOPE_METADATA, GMAIL_SCOPE_MODIFY,
    GMAIL_SCOPE_READONLY, GMAIL_SCOPE_SEND, GMAIL_SCOPE_SETTINGS_BASIC, GMAIL_TOKEN_AUDIENCE,
    GOOGLE_OAUTH_AUTH_URL, GOOGLE_OAUTH_REVOKE_URL, GOOGLE_OAUTH_TOKEN_URL, GmailConfig,
    GmailOAuthCredentials, GmailQuotaCost, GmailRestDriver, GmailSyncCursor, GmailSyncMode,
    GmailUserProfile, GmailWakeupTrigger, GmailWatchRequest, GmailWatchResponse,
    GoogleAuthCodeExchange, GoogleOAuthStart, LabelFilterBehavior, PubSubMessage,
    PubSubNotification, PubSubPushEnvelope, VaultBackedGoogleTokenBackend, activate_gmail_driver,
    build_gmail_driver_for_account, coalesce_history_records, decode_pubsub_notification,
    decode_pubsub_payload_bytes, dispatch_pubsub_wakeup, exchange_google_auth_code,
    gmail_scopes_to_grant_ceiling, needs_watch_renewal, prepare_google_oauth_start,
    prepare_google_oauth_start_with_policy, refresh_google_access_token,
    restore_gmail_drivers_from_storage, revoke_google_token, seal_gmail_credentials,
    translate_gmail_search_query, unseal_gmail_credentials, upsert_gmail_binding,
    verify_gmail_credentials_and_profile,
};
pub use graph::{
    GRAPH_API_BASE_URL, GRAPH_IMMUTABLE_ID_HEADER, GRAPH_SIMPLE_SEND_LIMIT_BYTES,
    GRAPH_TOKEN_AUDIENCE, GraphConfig, GraphDeltaCheckpoint, GraphDeltaPage, GraphFolderCursor,
    GraphMailDriver, GraphMailboxTarget, GraphMessageMetadata, GraphSearchPlan,
    translate_graph_search_query,
};
