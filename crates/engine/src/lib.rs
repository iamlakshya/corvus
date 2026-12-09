#![forbid(unsafe_code)]

//! `crates/engine` — Corvus provider-agnostic, database-agnostic domain engine.
//!
//! Coordinates [`storage_core::StorageBundle`], [`runtime_net::EndpointRuntime`],
//! `mime_context`, and the five coarse domain-slice driver traits behind
//! [`ScopedWorkspace`] and the unforgeable [`VerifiedOutbound<T>`] witness.

mod audit;
pub mod drivers;
pub mod guardrails;
pub mod mail;
pub mod sync_supervisor;
pub mod threading;
pub mod workflows;
pub mod workspace;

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
};
pub use mail::{
    AutomaticCopies, DraftInput, DraftPatch, MarkAllReadReceipt, MarkAllReadScope, PreflightInput,
    ReplyMailRequest, ScopedMail, SendMailOutcome, SendMailRequest, SendOptions, ThreadContext,
    ThreadContextTurn, TransferRequest, TriageReceipt,
};
pub use sync_supervisor::{SyncPassOutcome, SyncSupervisor};
pub use threading::{
    SUBJECT_FALLBACK_WINDOW_DAYS, ThreadMatchKind, ThreadResolution, ThreadResolutionInput,
    ThreadResolver, normalize_rfc_message_id, normalize_thread_subject,
};
pub use workflows::{
    ApprovedSendOutcome, ScopedApprovals, ScopedWorkflows, auto_unsnooze_on_incoming_reply,
    check_due_reminders, disarm_on_human_reply, is_human_reply, wake_due_snoozes,
};
pub use workspace::{
    AccountCapabilitySummary, CorvusEngine, ScopedAccounts, ScopedAudit, ScopedWorkspace,
};
