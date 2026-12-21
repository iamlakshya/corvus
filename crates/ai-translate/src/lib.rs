#![forbid(unsafe_code)]

//! `crates/ai-translate` — Privacy-first DOM-safe email translation (DeepL,
//! LibreTranslate, OpenAI-compatible LLM) with 15-day content-hashed caching,
//! plus a streaming OpenAI-compatible AI assistant featuring CSPRNG prompt
//! spotlighting, hallucination link/email/phone diffing, and 4-tier inbox routing.
//!
//! Strictly database-agnostic: imports **zero** `sqlx`, `storage-sqlite`, or
//! `storage-postgres` dependencies.

pub mod ai;
pub mod translate;

use core_model::CorvusError;
use thiserror::Error;

pub use ai::{
    AiAssistant, AiClientConfig, ChatCompletionRequest, ChatHttpTransport, ChatMessage, ChatRole,
    ChatStreamChunk, DEFAULT_LOCAL_CLI_TIMEOUT, DraftReplyRequest, DraftReplyResult,
    HallucinationReport, InboxRouter, InboxTier, LocalCliAiBackend, LocalCliConfig, LocalCliOutput,
    LocalCliStatus, LocalCliTask, LocalCliTool, MAX_AI_RESPONSE_BYTES, MAX_LOCAL_CLI_TIMEOUT,
    MIN_LOCAL_CLI_TIMEOUT, OpenAiChatClient, PROBE_STATUS_TIMEOUT, RoutingDecision, RoutingInput,
    RuntimeNetChatTransport, SpotlightedText, SummarizeThreadRequest, SummaryResult,
    check_hallucinations, classify_deterministic, spotlight_untrusted_text,
    strip_fabricated_entities,
};
pub use translate::{
    ContentKind, DEFAULT_TRANSLATION_CACHE_TTL_DAYS, DeepLConfig, DeepLProvider,
    DefaultPiiRedactor, DomSafePlan, LibreTranslateConfig, LibreTranslateProvider,
    OpenAiTranslateConfig, OpenAiTranslateProvider, PiiRedactionHook, PiiRedactionResult,
    RuntimeNetTranslationTransport, TranslateRequest, TranslateResult, TranslationBatchOutput,
    TranslationCache, TranslationCacheKey, TranslationCacheStats, TranslationHttpResponse,
    TranslationHttpTransport, TranslationPrivacyPolicy, TranslationProvider, TranslationService,
};

/// Unified error returned by `ai-translate` translation and AI assistant workflows.
#[derive(Debug, Error)]
pub enum AiTranslateError {
    #[error("privacy policy denied provider '{provider_id}': {reason}")]
    PrivacyPolicyDenied { provider_id: String, reason: String },

    #[error("translation provider '{provider_id}' not registered")]
    ProviderNotFound { provider_id: String },

    #[error("invalid configuration or input: {0}")]
    InvalidInput(String),

    #[error("SSRF or network policy blocked request: {0}")]
    NetworkBlocked(String),

    #[error("upstream HTTP transport failed: {0}")]
    Transport(String),

    #[error("upstream provider returned HTTP {status}: {detail}")]
    UpstreamStatus { status: u16, detail: String },

    #[error("response exceeded safety cap of {limit} bytes")]
    ResponseLimitExceeded { limit: usize },

    #[error("failed to parse upstream response: {0}")]
    InvalidResponse(String),
}

impl From<AiTranslateError> for CorvusError {
    fn from(err: AiTranslateError) -> Self {
        match err {
            AiTranslateError::PrivacyPolicyDenied {
                provider_id,
                reason,
            } => Self::Validation {
                code: "ai_translate.privacy_denied".to_owned(),
                detail: format!("provider '{provider_id}': {reason}"),
            },
            AiTranslateError::ProviderNotFound { provider_id } => Self::NotFound {
                resource: "translation_provider",
                id: provider_id,
            },
            AiTranslateError::InvalidInput(detail) | AiTranslateError::NetworkBlocked(detail) => {
                Self::Validation {
                    code: "ai_translate.invalid_input".to_owned(),
                    detail,
                }
            }
            AiTranslateError::Transport(detail)
            | AiTranslateError::InvalidResponse(detail)
            | AiTranslateError::UpstreamStatus { detail, .. } => Self::Internal { detail },
            AiTranslateError::ResponseLimitExceeded { limit } => Self::Internal {
                detail: format!("AI/translation response exceeded {limit} byte limit"),
            },
        }
    }
}
