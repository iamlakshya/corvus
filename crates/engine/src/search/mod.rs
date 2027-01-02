//! Hybrid search engine orchestrator (`ScopedSearch`), Gmail-syntax query
//! parser, 3-valued monotonic server-search algebra, provider-agnostic
//! [`EmbeddingProvider`] implementations, and scoped Saved Searches.
//!
//! Strictly adheres to the database-agnostic storage boundary: zero SQL/DB-driver imports and
//! zero `match provider` logic. All persistence flows through
//! [`storage_core::SearchAndVectorStore`] and [`storage_core::MailStore`], and
//! remote search flows through [`crate::MailDriver::server_search`].

mod ast;
pub mod embeddings;
mod enrich;
mod index;
mod local_eval;
mod orchestrator;
pub mod parser;
mod parser_lexer;
pub mod saved;
pub mod server_algebra;
mod server_compilers;

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ContainerId, EmailAddress, Keyword, MessageId, PageCursor, ProfileId,
    SearchMode as CoreSearchMode, SearchQueryAst, ThreadId,
};
use serde::{Deserialize, Serialize};
use storage_core::RrfConfig;

use crate::workspace::ScopedWorkspace;

pub use embeddings::{
    CorvusResult, EmbeddingHttpResponse, EmbeddingHttpTransport, EmbeddingProvider,
    HashDeterministicEmbedder, MAX_EMBEDDING_BATCH_SIZE, MAX_EMBEDDING_DIMENSIONS,
    MAX_EMBEDDING_RESPONSE_BYTES, MAX_EMBEDDING_RETRIES, MAX_EMBEDDING_TOTAL_INPUTS,
    OpenAiCompatibleConfig, OpenAiCompatibleEmbedder, RuntimeNetEmbeddingTransport, l2_normalize,
};
pub use index::store_message_body;
pub use parser::{
    DiagnosticSeverity, MAX_DEPTH, MAX_QUERY_LEN, MAX_QUERY_TOKENS, ParseDiagnostic,
    ParsedSearchQuery, RichFilterField, RichSearchExpr, parse_byte_size, parse_date_or_duration,
    parse_relative_duration, parse_search_query, parse_search_query_at, project_rich_to_core_expr,
};
pub use saved::{CreateSavedSearchInput, RunSavedSearchOptions};
pub use server_algebra::{
    CompiledServerPlan, GraphQueryPlan, LocalEvalContext, ServerQueryPlan, compile_gmail_query,
    compile_gmail_query_rich, compile_graph_query, compile_graph_query_rich, compile_imap_search,
    compile_imap_search_rich, compile_jmap_filter, compile_jmap_filter_rich,
    compile_remote_ast_plan, eval_ast_locally, eval_ast_locally_with_context, eval_rich_locally,
    eval_rich_structured_only,
};

pub(super) const DEFAULT_SEARCH_LIMIT: u32 = 50;
pub(super) const MAX_SEARCH_LIMIT: u32 = 200;
/// Most results a search can be paged through.
pub(super) const MAX_SEARCH_DEPTH: u32 = 1_000;

/// Execution mode for [`ScopedSearch::search`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    Lexical,
    Semantic,
    #[default]
    Hybrid,
    Remote,
}

impl SearchMode {
    /// Projects this engine execution mode into the wire-level [`core_model::SearchMode`].
    #[must_use]
    pub const fn to_core_mode(self) -> CoreSearchMode {
        match self {
            Self::Lexical | Self::Semantic => CoreSearchMode::Local,
            Self::Hybrid => CoreSearchMode::Hybrid,
            Self::Remote => CoreSearchMode::Server,
        }
    }
}

impl From<CoreSearchMode> for SearchMode {
    fn from(mode: CoreSearchMode) -> Self {
        match mode {
            CoreSearchMode::Local => Self::Lexical,
            CoreSearchMode::Hybrid => Self::Hybrid,
            CoreSearchMode::Server => Self::Remote,
        }
    }
}

/// Canonical request accepted by [`ScopedSearch::search`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchRequest {
    pub query: String,
    #[serde(default)]
    pub mode: SearchMode,
    #[serde(default)]
    pub account_ids: Vec<AccountId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<ProfileId>,
    /// Defaults to `false`; spam/trash hits are excluded unless explicitly requested and permitted.
    #[serde(default)]
    pub include_spam_trash: bool,
    #[serde(default = "default_search_limit")]
    pub limit: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<PageCursor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rrf_config: Option<RrfConfig>,
}

const fn default_search_limit() -> u32 {
    DEFAULT_SEARCH_LIMIT
}

impl Default for SearchRequest {
    fn default() -> Self {
        Self {
            query: String::new(),
            mode: SearchMode::Hybrid,
            account_ids: Vec::new(),
            profile_id: None,
            include_spam_trash: false,
            limit: DEFAULT_SEARCH_LIMIT,
            cursor: None,
            rrf_config: None,
        }
    }
}

/// Enriched search hit returned by [`ScopedSearch::search`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    pub message_id: MessageId,
    pub account_id: AccountId,
    pub thread_id: ThreadId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub snippet: String,
    pub highlights: Vec<String>,
    pub from: Vec<EmailAddress>,
    pub container_ids: Vec<ContainerId>,
    pub keywords: Vec<Keyword>,
    pub has_attachments: bool,
    pub received_at: DateTime<Utc>,
    pub score: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lexical_rank: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_rank: Option<usize>,
    pub matched_remotely: bool,
}

/// Structured search response including parsed AST, execution telemetry, and diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchResponse {
    pub hits: Vec<SearchHit>,
    pub parsed_ast: SearchQueryAst,
    pub mode_requested: SearchMode,
    pub mode_executed: SearchMode,
    pub degraded_to_lexical: bool,
    pub diagnostics: Vec<ParseDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<PageCursor>,
    /// More messages match than `limit` allowed. Narrow the query or raise the limit.
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_estimate: Option<u64>,
}

/// Outcome returned by [`ScopedSearch::index_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexMessageOutcome {
    pub message_id: MessageId,
    pub account_id: AccountId,
    pub lexical_indexed: bool,
    pub embedding_indexed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedding_model_id: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct RawCandidate {
    pub message_id: MessageId,
    pub account_id: AccountId,
    pub score: f32,
    pub lexical_rank: Option<usize>,
    pub semantic_rank: Option<usize>,
    pub matched_remotely: bool,
    pub semantic_only: bool,
}

/// Workspace-scoped search handle enforcing `PermissionSet::MAIL_READ`, strict
/// account & container visibility intersection, hybrid BM25+Vector RRF fusion,
/// 3-valued monotonic remote server search, and scoped Saved Searches.
#[derive(Clone, Copy)]
pub struct ScopedSearch<'a> {
    pub(crate) workspace: &'a ScopedWorkspace,
}

impl<'a> ScopedSearch<'a> {
    #[must_use]
    pub(crate) const fn new(workspace: &'a ScopedWorkspace) -> Self {
        Self { workspace }
    }
}
