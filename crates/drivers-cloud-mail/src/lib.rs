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
    CoalescedHistoryDelta, GMAIL_API_BASE_URL, GMAIL_TOKEN_AUDIENCE, GmailConfig, GmailQuotaCost,
    GmailRestDriver, GmailSyncCursor, GmailSyncMode, GmailWakeupTrigger, GmailWatchRequest,
    GmailWatchResponse, LabelFilterBehavior, PubSubMessage, PubSubNotification, PubSubPushEnvelope,
    coalesce_history_records, decode_pubsub_notification, decode_pubsub_payload_bytes,
    dispatch_pubsub_wakeup, needs_watch_renewal, translate_gmail_search_query,
};
pub use graph::{
    GRAPH_API_BASE_URL, GRAPH_IMMUTABLE_ID_HEADER, GRAPH_SIMPLE_SEND_LIMIT_BYTES,
    GRAPH_TOKEN_AUDIENCE, GraphConfig, GraphDeltaCheckpoint, GraphDeltaPage, GraphFolderCursor,
    GraphMailDriver, GraphMailboxTarget, GraphMessageMetadata, GraphSearchPlan,
    translate_graph_search_query,
};
