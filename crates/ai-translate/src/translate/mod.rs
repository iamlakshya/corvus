//! Privacy-first DOM-safe translation service combining explicit provider opt-in,
//! local-only enforcement, PII redaction hooks, DOM-safe HTML/Markdown AST walking,
//! and 15-day content-hashed translation caching.

pub mod cache;
pub mod dom_safe;
pub mod providers;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::AiTranslateError;

pub use cache::{
    CachedTranslation, DEFAULT_TRANSLATION_CACHE_MAX_ENTRIES, DEFAULT_TRANSLATION_CACHE_TTL_DAYS,
    TranslationCache, TranslationCacheKey, TranslationCacheStats,
};
pub use dom_safe::{ContentKind, DomSafePlan};
pub use providers::{
    DeepLConfig, DeepLProvider, LibreTranslateConfig, LibreTranslateProvider,
    MAX_TRANSLATE_RESPONSE_BYTES, OpenAiTranslateConfig, OpenAiTranslateProvider,
    RuntimeNetTranslationTransport, TranslationBatchOutput, TranslationHttpResponse,
    TranslationHttpTransport, TranslationProvider,
};

/// Result of running a [`PiiRedactionHook`] over a single text segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiiRedactionResult {
    pub redacted_text: String,
    /// `(placeholder, original_value)` pairs so redacted values can optionally be restored locally.
    pub replacements: Vec<(String, String)>,
}

/// Extensible PII redaction hook invoked prior to sending text to external translators.
pub trait PiiRedactionHook: Send + Sync {
    fn redact(&self, text: &str) -> PiiRedactionResult;
}

/// Built-in zero-regex PII redactor masking US SSN-like tokens, payment card digit
/// runs (13–19 digits with Luhn validation), and Bearer/API-key style tokens.
#[derive(Debug, Clone, Default)]
pub struct DefaultPiiRedactor;

impl PiiRedactionHook for DefaultPiiRedactor {
    fn redact(&self, text: &str) -> PiiRedactionResult {
        let prefix = unique_pii_prefix(text);
        let mut replacements = Vec::new();
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0usize;

        while i < bytes.len() {
            if let Some(end) = match_ssn_at(text, i)
                .or_else(|| match_api_token_at(text, i))
                .or_else(|| match_card_number_at(text, i))
            {
                let placeholder = format!("{prefix}{}]]", replacements.len());
                replacements.push((placeholder.clone(), text[i..end].to_owned()));
                out.push_str(&placeholder);
                i = end;
                continue;
            }

            if let Some(ch) = text[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }

        PiiRedactionResult {
            redacted_text: out,
            replacements,
        }
    }
}

/// Generates a per-call placeholder prefix guaranteed absent from `text` so
/// attacker-supplied `[[PII_0]]` literals can never collide with redacted secrets.
fn unique_pii_prefix(text: &str) -> String {
    let mut nonce = [0u8; 4];
    loop {
        rand::rng().fill_bytes(&mut nonce);
        let prefix = format!("[[PII_{}_", core_model::hex_encode(&nonce));
        if !text.contains(&prefix) {
            return prefix;
        }
    }
}

/// Performs single-pass non-overlapping restoration of PII placeholders so
/// restored values containing another placeholder string are never re-expanded.
fn restore_pii_placeholders(text: &str, replacements: &[(String, String)]) -> String {
    if replacements.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while cursor < text.len() {
        let rest = &text[cursor..];
        let matched = replacements
            .iter()
            .filter(|(placeholder, _)| !placeholder.is_empty() && rest.starts_with(placeholder))
            .max_by_key(|(placeholder, _)| placeholder.len());
        if let Some((placeholder, original)) = matched {
            out.push_str(original);
            cursor += placeholder.len();
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            cursor += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn match_ssn_at(text: &str, start: usize) -> Option<usize> {
    if start > 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let slice = text.as_bytes().get(start..start + 11)?;
    let ok = slice[0].is_ascii_digit()
        && slice[1].is_ascii_digit()
        && slice[2].is_ascii_digit()
        && slice[3] == b'-'
        && slice[4].is_ascii_digit()
        && slice[5].is_ascii_digit()
        && slice[6] == b'-'
        && slice[7].is_ascii_digit()
        && slice[8].is_ascii_digit()
        && slice[9].is_ascii_digit()
        && slice[10].is_ascii_digit();
    if !ok {
        return None;
    }
    if text
        .as_bytes()
        .get(start + 11)
        .is_some_and(u8::is_ascii_alphanumeric)
    {
        return None;
    }
    Some(start + 11)
}

fn match_api_token_at(text: &str, start: usize) -> Option<usize> {
    if start > 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let rest = &text[start..];
    let matched_prefix = ["sk-", "cvk_", "ghp_", "AKIA"]
        .iter()
        .find(|p| rest.starts_with(**p))?;
    let mut end = start + matched_prefix.len();
    let bytes = text.as_bytes();
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
    {
        end += 1;
    }
    (end - start >= 12).then_some(end)
}

fn match_card_number_at(text: &str, start: usize) -> Option<usize> {
    if start > 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let bytes = text.as_bytes();
    if !bytes[start].is_ascii_digit() {
        return None;
    }
    let mut i = start;
    let mut digits = Vec::new();
    let mut last_was_sep = false;
    while i < bytes.len() && digits.len() <= 19 {
        let b = bytes[i];
        if b.is_ascii_digit() {
            digits.push(b - b'0');
            last_was_sep = false;
            i += 1;
        } else if (b == b'-' || b == b' ') && !last_was_sep {
            last_was_sep = true;
            i += 1;
        } else {
            break;
        }
    }
    while i > start && matches!(bytes[i - 1], b'-' | b' ') {
        i -= 1;
    }
    if !(13..=19).contains(&digits.len()) {
        return None;
    }
    if bytes.get(i).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
    }
    luhn_valid(&digits).then_some(i)
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        let mut val = u32::from(d);
        if idx % 2 == 1 {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
    }
    sum.is_multiple_of(10)
}

/// Explicit opt-in privacy policy gating all outbound translation requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationPrivacyPolicy {
    /// Providers explicitly opted into by the operator/user (deny-by-default!).
    #[serde(default)]
    pub approved_providers: BTreeSet<String>,
    /// When `true`, refuses any provider where `is_local() == false`.
    #[serde(default)]
    pub local_only: bool,
    /// When `true`, invokes the registered [`PiiRedactionHook`] before transmitting text.
    #[serde(default = "default_true")]
    pub redact_pii: bool,
    /// When `true`, restores redacted placeholders locally after translation completes.
    #[serde(default = "default_true")]
    pub restore_pii_locally: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for TranslationPrivacyPolicy {
    fn default() -> Self {
        Self {
            approved_providers: BTreeSet::new(),
            local_only: false,
            redact_pii: true,
            restore_pii_locally: true,
        }
    }
}

impl TranslationPrivacyPolicy {
    /// Approves `provider_id` for translation requests.
    #[must_use]
    pub fn approve_provider(mut self, provider_id: impl Into<String>) -> Self {
        self.approved_providers
            .insert(provider_id.into().trim().to_ascii_lowercase());
        self
    }

    /// Restricts translation strictly to self-hosted / local providers (`is_local() == true`).
    #[must_use]
    pub const fn local_only(mut self, enabled: bool) -> Self {
        self.local_only = enabled;
        self
    }

    /// Validates whether `provider` is allowed under this policy.
    pub fn verify_provider(
        &self,
        provider: &dyn TranslationProvider,
    ) -> Result<(), AiTranslateError> {
        let id = provider.provider_id().trim().to_ascii_lowercase();
        if !self.approved_providers.contains(&id) {
            return Err(AiTranslateError::PrivacyPolicyDenied {
                provider_id: id,
                reason: "explicit opt-in approval is required before sending content to this translation provider".to_owned(),
            });
        }
        if self.local_only {
            let endpoint_is_external = provider
                .endpoint_url()
                .is_some_and(|u| !providers::is_local_endpoint_url(u));
            if !provider.is_local() || endpoint_is_external {
                return Err(AiTranslateError::PrivacyPolicyDenied {
                    provider_id: id,
                    reason:
                        "local_only privacy policy forbids non-local or external-host translation providers"
                            .to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Request accepted by [`TranslationService::translate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslateRequest {
    pub provider_id: String,
    pub content: String,
    #[serde(default)]
    pub content_kind: ContentKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_lang: Option<String>,
    pub target_lang: String,
}

/// Result returned by [`TranslationService::translate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslateResult {
    pub translated_content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected_source_lang: Option<String>,
    pub target_lang: String,
    pub provider_id: String,
    pub cache_hit: bool,
    pub translated_segments: usize,
    pub pii_redactions_applied: usize,
}

/// Privacy-enforcing, DOM-safe, cached translation service.
pub struct TranslationService {
    policy: TranslationPrivacyPolicy,
    cache: Arc<TranslationCache>,
    pii_hook: Option<Arc<dyn PiiRedactionHook>>,
    providers: HashMap<String, Arc<dyn TranslationProvider>>,
}

impl TranslationService {
    #[must_use]
    pub fn new(policy: TranslationPrivacyPolicy) -> Self {
        Self {
            policy,
            cache: Arc::new(TranslationCache::default()),
            pii_hook: Some(Arc::new(DefaultPiiRedactor)),
            providers: HashMap::new(),
        }
    }

    #[must_use]
    pub fn with_cache(mut self, cache: Arc<TranslationCache>) -> Self {
        self.cache = cache;
        self
    }

    #[must_use]
    pub fn with_pii_hook(mut self, hook: Option<Arc<dyn PiiRedactionHook>>) -> Self {
        self.pii_hook = hook;
        self
    }

    #[must_use]
    pub fn register_provider(mut self, provider: Arc<dyn TranslationProvider>) -> Self {
        let key = provider.provider_id().trim().to_ascii_lowercase();
        self.providers.insert(key, provider);
        self
    }

    #[must_use]
    pub const fn cache(&self) -> &Arc<TranslationCache> {
        &self.cache
    }

    #[must_use]
    pub const fn policy(&self) -> &TranslationPrivacyPolicy {
        &self.policy
    }

    /// Translates `req` using `Utc::now()` for 15-day cache TTL checks.
    pub async fn translate(
        &self,
        req: &TranslateRequest,
    ) -> Result<TranslateResult, AiTranslateError> {
        self.translate_at(req, Utc::now()).await
    }

    /// Translates `req` using explicit clock `now` (for deterministic 15-day TTL testing).
    pub async fn translate_at(
        &self,
        req: &TranslateRequest,
        now: DateTime<Utc>,
    ) -> Result<TranslateResult, AiTranslateError> {
        let target_lang = req.target_lang.trim();
        if target_lang.is_empty() {
            return Err(AiTranslateError::InvalidInput(
                "target_lang must not be empty".to_owned(),
            ));
        }

        let provider_key = req.provider_id.trim().to_ascii_lowercase();
        let provider = self.providers.get(&provider_key).ok_or_else(|| {
            AiTranslateError::ProviderNotFound {
                provider_id: provider_key.clone(),
            }
        })?;

        self.policy.verify_provider(provider.as_ref())?;

        let cache_key = TranslationCacheKey::compute_for_request(
            &req.content,
            req.content_kind,
            req.source_lang.as_deref(),
            target_lang,
            &provider_key,
            self.policy.redact_pii,
            self.policy.restore_pii_locally,
        );
        if let Some(cached) = self.cache.get_at(&cache_key, now) {
            return Ok(TranslateResult {
                translated_content: cached.translated_content,
                detected_source_lang: cached.detected_source_lang,
                target_lang: target_lang.to_owned(),
                provider_id: provider_key,
                cache_hit: true,
                translated_segments: 0,
                pii_redactions_applied: 0,
            });
        }

        let plan = DomSafePlan::build(req.content_kind, &req.content);
        if plan.segments().is_empty() {
            let reconstructed = plan.apply(&[])?;
            self.cache.put_at(
                cache_key,
                reconstructed.clone(),
                req.source_lang.clone(),
                now,
            );
            return Ok(TranslateResult {
                translated_content: reconstructed,
                detected_source_lang: req.source_lang.clone(),
                target_lang: target_lang.to_owned(),
                provider_id: provider_key,
                cache_hit: false,
                translated_segments: 0,
                pii_redactions_applied: 0,
            });
        }

        let mut outbound_segments = Vec::with_capacity(plan.segments().len());
        let mut segment_replacements: Vec<Vec<(String, String)>> =
            Vec::with_capacity(plan.segments().len());
        let mut pii_redactions_applied = 0usize;

        for seg in plan.segments() {
            if self.policy.redact_pii
                && let Some(hook) = &self.pii_hook
            {
                let res = hook.redact(seg);
                pii_redactions_applied += res.replacements.len();
                outbound_segments.push(res.redacted_text);
                segment_replacements.push(res.replacements);
            } else {
                outbound_segments.push(seg.clone());
                segment_replacements.push(Vec::new());
            }
        }

        let batch = provider
            .translate_batch(&outbound_segments, req.source_lang.as_deref(), target_lang)
            .await?;

        let mut final_segments = batch.translations;
        if self.policy.restore_pii_locally {
            for (seg, reps) in final_segments.iter_mut().zip(segment_replacements.iter()) {
                if !reps.is_empty() {
                    *seg = restore_pii_placeholders(seg, reps);
                }
            }
        }

        let translated_segments = final_segments.len();
        let translated_content = plan.apply(&final_segments)?;

        self.cache.put_at(
            cache_key,
            translated_content.clone(),
            batch.detected_source_lang.clone(),
            now,
        );

        Ok(TranslateResult {
            translated_content,
            detected_source_lang: batch.detected_source_lang,
            target_lang: target_lang.to_owned(),
            provider_id: provider_key,
            cache_hit: false,
            translated_segments,
            pii_redactions_applied,
        })
    }
}
