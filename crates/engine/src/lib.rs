#![forbid(unsafe_code)]

//! `crates/engine` — Corvus provider-agnostic, database-agnostic domain engine.
//!
//! Coordinates [`storage_core::StorageBundle`], [`runtime_net::EndpointRuntime`],
//! `mime_context`, and the five coarse domain-slice driver traits behind
//! [`ScopedWorkspace`] and the unforgeable [`VerifiedOutbound<T>`] witness.

pub mod accounts_scope;
pub mod agent_mail;
mod audit;
pub mod audit_scope;
pub mod drivers;
pub mod guardrails;
pub mod mail;
pub mod search;
pub mod signals;
pub mod sync_status;
pub mod sync_supervisor;
pub mod threading;
pub mod workflows;
pub mod workspace;

pub use agent_mail::{
    A2A_MAILBOX_EXTENSION_URI, A2aMessagePartInput, A2aSenderHint, AgentThreadDetail,
    AuthorizedTask, AuthorizedTaskEntry, CreateChannelInput, DEFAULT_HEARTBEAT_TTL_SECS,
    DEFAULT_RESUME_RECENT_LIMIT, EnableMailboxInput, HeartbeatResult, MAX_A2A_DISCOVER_BYTES,
    MAX_A2A_SEND_RESPONSE_BYTES, MAX_AGENT_BLOB_BYTES, MAX_HEARTBEAT_TTL_SECS, MAX_MESSAGE_PARTS,
    MAX_METADATA_BYTES, MAX_RECIPIENT_SELECTORS, MAX_RESOLVED_RECIPIENTS, MAX_SESSION_ID_CHARS,
    MAX_SUBJECT_CHARS, RemoteA2aDiscoverInput, RemoteA2aResponse, RemoteA2aSendInput,
    ScopedAgentMail, SendA2aMessageInput, SendA2aMessageResult, SendAgentMessageInput,
    SendAgentMessageResult, normalize_channel_slug, normalize_handle, sweep_agent_mail_maintenance,
};
pub use audit_scope::BulkUndoReceipt;
pub use drivers::{
    AccountDrivers, BoxAsyncRead, CalendarCapabilities, CalendarDriver, ContactsCapabilities,
    ContactsDriver, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult, DriverCtx,
    DriverError, DriverRegistry, DriverResult, FilesCapabilities, FilesDriver, MailDriver,
    MailDriverCapabilities, MessageMutation, MtaRelayDriver, RawMimePayload, SchedulingPayload,
    SendResult, SentCopyPolicy, ServerQuirkProfile, ServerRulesCapabilities, ServerRulesDriver,
    ShareLinkRequest, SyncBatch,
};
pub use guardrails::{
    GuardrailGate, MailOutboundVerifyInput, OutboundDecision, OutboundSubmission, VerifiedOutbound,
    ensure_auto_submitted_bytes, hash_bearer_token,
};
pub use mail::{
    AttachmentFile, AutomaticCopies, BulkTriageReceipt, DraftInput, DraftKind, DraftPatch,
    MAX_BULK_MESSAGES, MAX_DRAFT_ATTACHMENT_BYTES, MarkAllReadReceipt, MarkAllReadScope,
    MessageContent, NewAttachment, PreflightInput, ReplyMailRequest, ScheduledSend,
    ScheduledSendReport, ScopedMail, SendMailOutcome, SendMailRequest, SendOptions,
    SenderIdentityInput, SignatureInput, TemplateInput, ThreadContext, ThreadContextTurn,
    ThreadMessage, ThreadQuery, TransferRequest, TriageAction, TriageFailure, TriageReceipt,
    process_due_scheduled_sends,
};
pub use search::{
    CompiledServerPlan, CorvusResult, CreateSavedSearchInput, DiagnosticSeverity,
    EmbeddingHttpResponse, EmbeddingHttpTransport, EmbeddingProvider, GraphQueryPlan,
    HashDeterministicEmbedder, IndexMessageOutcome, LocalEvalContext, OpenAiCompatibleConfig,
    OpenAiCompatibleEmbedder, ParseDiagnostic, ParsedSearchQuery, RichFilterField, RichSearchExpr,
    RunSavedSearchOptions, RuntimeNetEmbeddingTransport, ScopedSearch, SearchHit, SearchMode,
    SearchRequest, SearchResponse, ServerQueryPlan, compile_gmail_query, compile_gmail_query_rich,
    compile_graph_query, compile_graph_query_rich, compile_imap_search, compile_imap_search_rich,
    compile_jmap_filter, compile_jmap_filter_rich, compile_remote_ast_plan, eval_ast_locally,
    eval_ast_locally_with_context, eval_rich_locally, eval_rich_structured_only, l2_normalize,
    parse_byte_size, parse_date_or_duration, parse_relative_duration, parse_search_query,
    parse_search_query_at, project_rich_to_core_expr, store_message_body,
};
pub use signals::message_signals;
pub use sync_status::{SyncPhase, SyncStatus};
pub use sync_supervisor::{SyncPassOutcome, SyncSupervisor};
pub use threading::{
    SUBJECT_FALLBACK_WINDOW_DAYS, ThreadMatchKind, ThreadResolution, ThreadResolutionInput,
    ThreadResolver, normalize_rfc_message_id, normalize_thread_subject, refresh_thread,
};
pub use workflows::{
    ApprovedSendOutcome, IncomingMailReport, ScopedApprovals, ScopedWorkflows,
    auto_unsnooze_on_incoming_reply, check_due_reminders, disarm_on_human_reply,
    handle_incoming_message, is_human_reply, wake_due_snoozes,
};
pub use workspace::{
    AccountCapabilitySummary, CorvusEngine, MAX_BEARER_TOKEN_LEN, ScopedAccounts, ScopedAudit,
    ScopedWorkspace, is_valid_bearer_token, parse_bearer_header_value,
};
