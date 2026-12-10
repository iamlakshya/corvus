#![forbid(unsafe_code)]

//! `crates/rules-engine` — Canonical `MailRule` 2-Phase Sync Sorter,
//! Longest-Prefix Server-Rule Offload Compiler (RFC 5228 Sieve, Gmail Filters,
//! Microsoft Graph `messageRule`), 4 [`engine::ServerRulesDriver`] backends
//! (ManageSieve RFC 5804, JMAP Sieve RFC 9661, Gmail Filters, MS Graph Rules),
//! Pure-Rust Local Sieve Evaluator, 5-Backend Vacation/OOO Service, and
//! SSRF-safe Cloud Share Links (Google Drive, OneDrive/SharePoint, Nextcloud/OwnCloud).
//!
//! Zero SQL or database-driver imports; persists exclusively through `storage-core` traits.

pub mod cloud_links;
pub mod compiler;
pub mod drivers;
pub mod ooo;
pub mod sieve_eval;
pub mod sorter;
pub mod transport;

pub use cloud_links::{
    CloudLinkProvider, DEFAULT_UPLOAD_CHUNK_BYTES, GoogleDriveConfig, GoogleDriveLinkProvider,
    NextcloudConfig, NextcloudLinkProvider, OneDriveConfig, OneDriveLinkProvider,
};
pub use compiler::{
    CompiledServerRules, CompiledSieveScript, CompilerError, GmailFilterAction,
    GmailFilterCriteria, GmailFilterPayload, GraphMessageRulePayload, GraphRuleActions,
    GraphRuleConditions, GraphSizeRange, OffloadNameMap, OffloadPartition, OffloadStopReason,
    OffloadTarget, SieveExtensionProfile, compile_gmail_filters, compile_graph_message_rules,
    compile_longest_prefix, compile_sieve_script, escape_sieve_string, validate_sieve_header_name,
};
pub use drivers::{
    GmailFiltersConfig, GmailFiltersDriver, GraphRulesConfig, GraphRulesDriver, JmapSieveConfig,
    JmapSieveDriver, JmapSieveScriptInfo, JmapSieveValidateResult, ManageSieveAuth,
    ManageSieveCapabilities, ManageSieveConfig, ManageSieveDriver, ManageSieveTlsMode,
    ManageSieveTransport, SieveScriptInfo, SieveValidationResult, parse_vacation_metadata,
    synthesize_vacation_sieve,
};
pub use ooo::{
    LocalOooDispatcher, LocalOooInboundRequest, LocalOooOutcome, OooBackend, OooBackendKind,
    OooService, VacationResponderConfig, evaluate_rfc3834_safety,
};
pub use sieve_eval::{
    AddressPart, MAX_SIEVE_AST_DEPTH, MAX_SIEVE_SCRIPT_BYTES, MAX_SIEVE_TOKENS, MatchType,
    SieveCommand, SieveError, SieveEvalOutcome, SieveExecutedAction, SieveFileInto, SieveProgram,
    SieveTest, evaluate_sieve_program, evaluate_sieve_script, parse_sieve,
};
pub use sorter::{
    MAX_EXPR_DEPTH, NetSortPlan, RuleExpr, SortAction, SortApplyReceipt, SortError,
    SortMessageContext, SortRule, TerminalDisposition, TextPredicate, TwoPhaseSorter,
};
pub use transport::{HttpAuth, RulesHttpTransport};
