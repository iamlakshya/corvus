//! 15-day content-hashed translation cache keyed by
//! `sha256(source_text + target_lang + provider_id)`.

use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::translate::dom_safe::ContentKind;

/// Default cache retention period (15 days).
pub const DEFAULT_TRANSLATION_CACHE_TTL_DAYS: i64 = 15;

/// Default maximum number of cached translations kept in memory.
pub const DEFAULT_TRANSLATION_CACHE_MAX_ENTRIES: usize = 10_000;

/// Deterministic content-hashed cache key (`sha256(source_text + target_lang + provider_id + options)`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TranslationCacheKey(String);

impl TranslationCacheKey {
    /// Computes the canonical SHA-256 hex digest for `(source_text, target_lang, provider_id)`.
    #[must_use]
    pub fn compute(source_text: &str, target_lang: &str, provider_id: &str) -> Self {
        Self::compute_for_request(
            source_text,
            ContentKind::PlainText,
            None,
            target_lang,
            provider_id,
            true,
            true,
        )
    }

    /// Computes a collision-free length-prefixed SHA-256 cache key incorporating
    /// `content_kind`, optional `source_lang`, and PII handling flags.
    #[must_use]
    pub fn compute_for_request(
        source_text: &str,
        content_kind: ContentKind,
        source_lang: Option<&str>,
        target_lang: &str,
        provider_id: &str,
        redact_pii: bool,
        restore_pii_locally: bool,
    ) -> Self {
        let mut hasher = Sha256::new();
        update_len_prefixed(&mut hasher, source_text.as_bytes());
        let kind_tag: &[u8] = match content_kind {
            ContentKind::PlainText => b"plain_text",
            ContentKind::Html => b"html",
            ContentKind::Markdown => b"markdown",
        };
        update_len_prefixed(&mut hasher, kind_tag);
        let norm_src = source_lang
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "auto")
            .unwrap_or_default();
        update_len_prefixed(&mut hasher, norm_src.as_bytes());
        let norm_target = target_lang.trim().to_ascii_lowercase();
        update_len_prefixed(&mut hasher, norm_target.as_bytes());
        let norm_provider = provider_id.trim().to_ascii_lowercase();
        update_len_prefixed(&mut hasher, norm_provider.as_bytes());
        hasher.update([u8::from(redact_pii), u8::from(restore_pii_locally)]);
        Self(core_model::hex_encode(&hasher.finalize()))
    }

    #[must_use]
    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Cached translation payload stored alongside expiry metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedTranslation {
    pub translated_content: String,
    pub detected_source_lang: Option<String>,
    pub cached_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Hit/miss telemetry counters for [`TranslationCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
}

#[derive(Debug, Default)]
struct CacheInner {
    entries: HashMap<TranslationCacheKey, CachedTranslation>,
    hits: u64,
    misses: u64,
}

/// Thread-safe, bounded, 15-day TTL content-hashed translation cache.
#[derive(Debug)]
pub struct TranslationCache {
    ttl: Duration,
    max_entries: usize,
    inner: RwLock<CacheInner>,
}

impl Default for TranslationCache {
    fn default() -> Self {
        Self::new(
            Duration::days(DEFAULT_TRANSLATION_CACHE_TTL_DAYS),
            DEFAULT_TRANSLATION_CACHE_MAX_ENTRIES,
        )
    }
}

impl TranslationCache {
    #[must_use]
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl: ttl.max(Duration::seconds(1)),
            max_entries: max_entries.max(1),
            inner: RwLock::new(CacheInner::default()),
        }
    }

    /// Looks up a non-expired cached entry as of `Utc::now()`.
    #[must_use]
    pub fn get(&self, key: &TranslationCacheKey) -> Option<CachedTranslation> {
        self.get_at(key, Utc::now())
    }

    /// Looks up a non-expired cached entry using an explicit clock `now` (for deterministic tests).
    #[must_use]
    pub fn get_at(
        &self,
        key: &TranslationCacheKey,
        now: DateTime<Utc>,
    ) -> Option<CachedTranslation> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let found = match guard.entries.get(key) {
            Some(entry) if entry.expires_at > now => Some(entry.clone()),
            Some(_) => {
                guard.entries.remove(key);
                None
            }
            None => None,
        };
        if found.is_some() {
            guard.hits = guard.hits.saturating_add(1);
        } else {
            guard.misses = guard.misses.saturating_add(1);
        }
        found
    }

    /// Inserts or refreshes a cached entry as of `Utc::now()`.
    pub fn put(
        &self,
        key: TranslationCacheKey,
        translated_content: String,
        detected_source_lang: Option<String>,
    ) {
        self.put_at(key, translated_content, detected_source_lang, Utc::now());
    }

    /// Inserts or refreshes a cached entry using an explicit clock `now`.
    pub fn put_at(
        &self,
        key: TranslationCacheKey,
        translated_content: String,
        detected_source_lang: Option<String>,
        now: DateTime<Utc>,
    ) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.entries.retain(|_, v| v.expires_at > now);

        if guard.entries.len() >= self.max_entries && !guard.entries.contains_key(&key) {
            // Evict the entry closest to expiry.
            if let Some(oldest_key) = guard
                .entries
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                guard.entries.remove(&oldest_key);
            }
        }

        guard.entries.insert(
            key,
            CachedTranslation {
                translated_content,
                detected_source_lang,
                cached_at: now,
                expires_at: now + self.ttl,
            },
        );
    }

    /// Removes all entries expired as of `now` and returns how many were removed.
    pub fn purge_expired(&self, now: DateTime<Utc>) -> usize {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let before = guard.entries.len();
        guard.entries.retain(|_, v| v.expires_at > now);
        before.saturating_sub(guard.entries.len())
    }

    /// Returns current hit/miss/entry statistics.
    #[must_use]
    pub fn stats(&self) -> TranslationCacheStats {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        TranslationCacheStats {
            hits: guard.hits,
            misses: guard.misses,
            entries: guard.entries.len(),
        }
    }
}
