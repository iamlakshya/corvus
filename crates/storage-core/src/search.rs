use std::collections::HashMap;

use async_trait::async_trait;
use core_model::{AccountId, MessageId, ProfileId, SavedSearch, SearchQueryAst};
use serde::{Deserialize, Serialize};

use crate::StorageResult;

/// Standard Reciprocal Rank Fusion smoothing constant (`K = 60`).
pub const DEFAULT_RRF_K: f32 = 60.0;

/// Single lexical (BM25 / FTS5 / tsvector) search hit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LexicalHit {
    pub message_id: MessageId,
    pub account_id: AccountId,
    /// 1-indexed rank in the lexical candidate list.
    pub rank: usize,
    pub bm25_score: f32,
}

/// Single semantic vector (cosine similarity) search hit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VectorHit {
    pub message_id: MessageId,
    pub account_id: AccountId,
    /// 1-indexed rank in the vector candidate list.
    pub rank: usize,
    pub cosine_similarity: f32,
}

/// Optional per-message personalization signals blended into RRF scores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AffinityBoost {
    pub message_id: MessageId,
    /// Derived from `LearnedContact::score()` (`send_count * 3 + recv_count`).
    pub sender_affinity_score: u64,
    /// Age of the message in fractional days (`>= 0.0`).
    pub age_days: f32,
    pub is_unread: bool,
}

/// Tuning parameters for [`compute_rrf_fusion`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RrfConfig {
    pub k: f32,
    pub lexical_weight: f32,
    pub semantic_weight: f32,
    pub affinity_weight: f32,
    pub recency_weight: f32,
    pub unread_bonus: f32,
}

impl Default for RrfConfig {
    fn default() -> Self {
        Self {
            k: DEFAULT_RRF_K,
            lexical_weight: 1.0,
            semantic_weight: 1.0,
            affinity_weight: 0.002,
            recency_weight: 0.005,
            unread_bonus: 0.001,
        }
    }
}

/// Fused hybrid search hit returned by [`compute_rrf_fusion`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FusedSearchHit {
    pub message_id: MessageId,
    pub account_id: AccountId,
    pub score: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lexical_rank: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_rank: Option<usize>,
}

/// Pure backend-agnostic Reciprocal Rank Fusion (`K = 60` default) combining
/// lexical ranks, semantic vector ranks, sender affinity, and recency boosts.
///
/// Guarantees deterministic descending ordering without `NaN` panics.
#[must_use]
pub fn compute_rrf_fusion(
    lexical: &[LexicalHit],
    semantic: &[VectorHit],
    boosts: &HashMap<MessageId, AffinityBoost>,
    config: &RrfConfig,
) -> Vec<FusedSearchHit> {
    let k = if config.k.is_finite() && config.k > 0.0 {
        config.k
    } else {
        DEFAULT_RRF_K
    };

    let mut acc: HashMap<MessageId, FusedSearchHit> =
        HashMap::with_capacity(lexical.len().saturating_add(semantic.len()));

    for hit in lexical {
        let rank = hit.rank.max(1) as f32;
        let contribution = config.lexical_weight / (k + rank);
        let entry = acc.entry(hit.message_id).or_insert_with(|| FusedSearchHit {
            message_id: hit.message_id,
            account_id: hit.account_id,
            score: 0.0,
            lexical_rank: None,
            semantic_rank: None,
        });
        entry.score += contribution;
        entry.lexical_rank = Some(match entry.lexical_rank {
            Some(prev) => prev.min(hit.rank.max(1)),
            None => hit.rank.max(1),
        });
    }

    for hit in semantic {
        let rank = hit.rank.max(1) as f32;
        let contribution = config.semantic_weight / (k + rank);
        let entry = acc.entry(hit.message_id).or_insert_with(|| FusedSearchHit {
            message_id: hit.message_id,
            account_id: hit.account_id,
            score: 0.0,
            lexical_rank: None,
            semantic_rank: None,
        });
        entry.score += contribution;
        entry.semantic_rank = Some(match entry.semantic_rank {
            Some(prev) => prev.min(hit.rank.max(1)),
            None => hit.rank.max(1),
        });
    }

    for hit in acc.values_mut() {
        if let Some(boost) = boosts.get(&hit.message_id) {
            let affinity_term =
                config.affinity_weight * (1.0 + boost.sender_affinity_score as f32).ln();
            let clamped_age = if boost.age_days.is_finite() {
                boost.age_days.max(0.0)
            } else {
                3650.0
            };
            let recency_term = config.recency_weight / (1.0 + clamped_age / 30.0);
            let unread_term = if boost.is_unread {
                config.unread_bonus
            } else {
                0.0
            };
            hit.score += affinity_term + recency_term + unread_term;
        }
    }

    let mut results: Vec<FusedSearchHit> = acc.into_values().collect();
    results.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.message_id.cmp(&b.message_id))
    });
    results
}

/// Segregated persistence port for full-text indexing, vector embeddings, hybrid search,
/// and saved searches.
#[async_trait]
pub trait SearchAndVectorStore: Send + Sync {
    async fn index_message_lexical(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        subject: &str,
        body_text: &str,
        participants_text: &str,
    ) -> StorageResult<()>;

    async fn remove_message_index(&self, message_id: MessageId) -> StorageResult<()>;

    async fn upsert_message_embedding(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        model_id: &str,
        embedding: &[f32],
    ) -> StorageResult<()>;

    async fn search_lexical(
        &self,
        query: &SearchQueryAst,
        limit: u32,
    ) -> StorageResult<Vec<LexicalHit>>;

    async fn search_vector(
        &self,
        account_ids: &[AccountId],
        model_id: &str,
        query_embedding: &[f32],
        limit: u32,
    ) -> StorageResult<Vec<VectorHit>>;

    async fn search_hybrid(
        &self,
        query: &SearchQueryAst,
        model_id: Option<&str>,
        query_embedding: Option<&[f32]>,
        rrf_config: &RrfConfig,
        limit: u32,
    ) -> StorageResult<Vec<FusedSearchHit>>;

    // Saved searches
    async fn upsert_saved_search(&self, saved: &SavedSearch) -> StorageResult<()>;
    async fn get_saved_search(&self, id: &str) -> StorageResult<Option<SavedSearch>>;
    async fn list_saved_searches(
        &self,
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<SavedSearch>>;
    async fn delete_saved_search(&self, id: &str) -> StorageResult<bool>;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn rrf_fusion_combines_lexical_and_semantic_with_k60() {
        let acc = AccountId::new_v7();
        let m_both = MessageId::new_v7();
        let m_lex_only = MessageId::new_v7();
        let m_sem_only = MessageId::new_v7();

        let lexical = vec![
            LexicalHit {
                message_id: m_lex_only,
                account_id: acc,
                rank: 1,
                bm25_score: 12.5,
            },
            LexicalHit {
                message_id: m_both,
                account_id: acc,
                rank: 2,
                bm25_score: 10.0,
            },
        ];

        let semantic = vec![
            VectorHit {
                message_id: m_sem_only,
                account_id: acc,
                rank: 1,
                cosine_similarity: 0.94,
            },
            VectorHit {
                message_id: m_both,
                account_id: acc,
                rank: 2,
                cosine_similarity: 0.91,
            },
        ];

        let cfg = RrfConfig {
            affinity_weight: 0.0,
            recency_weight: 0.0,
            unread_bonus: 0.0,
            ..RrfConfig::default()
        };

        let fused = compute_rrf_fusion(&lexical, &semantic, &HashMap::new(), &cfg);
        assert_eq!(fused.len(), 3);
        // m_both appears at rank 2 in both -> 2 / 62 = 0.032258 > 1 / 61 = 0.016393
        assert_eq!(fused[0].message_id, m_both);
        assert_eq!(fused[0].lexical_rank, Some(2));
        assert_eq!(fused[0].semantic_rank, Some(2));
        assert!((fused[0].score - (2.0 / 62.0)).abs() < 1e-6);
    }

    #[test]
    fn rrf_fusion_applies_sender_affinity_and_recency_boosts() {
        let acc = AccountId::new_v7();
        let m_old_stranger = MessageId::new_v7();
        let m_recent_friend = MessageId::new_v7();

        let lexical = vec![
            LexicalHit {
                message_id: m_old_stranger,
                account_id: acc,
                rank: 1,
                bm25_score: 10.0,
            },
            LexicalHit {
                message_id: m_recent_friend,
                account_id: acc,
                rank: 2,
                bm25_score: 9.8,
            },
        ];

        let mut boosts = HashMap::new();
        boosts.insert(
            m_old_stranger,
            AffinityBoost {
                message_id: m_old_stranger,
                sender_affinity_score: 0,
                age_days: 365.0,
                is_unread: false,
            },
        );
        boosts.insert(
            m_recent_friend,
            AffinityBoost {
                message_id: m_recent_friend,
                sender_affinity_score: 50,
                age_days: 0.5,
                is_unread: true,
            },
        );

        let fused = compute_rrf_fusion(&lexical, &[], &boosts, &RrfConfig::default());
        assert_eq!(fused[0].message_id, m_recent_friend);
        assert!(fused[0].score > fused[1].score);
    }

    #[test]
    fn rrf_fusion_handles_empty_inputs_and_deterministic_ties() {
        assert!(compute_rrf_fusion(&[], &[], &HashMap::new(), &RrfConfig::default()).is_empty());

        let acc = AccountId::new_v7();
        let a = MessageId::new_v7();
        let b = MessageId::new_v7();
        let (smaller, larger) = if a < b { (a, b) } else { (b, a) };

        let lexical = vec![LexicalHit {
            message_id: larger,
            account_id: acc,
            rank: 1,
            bm25_score: 5.0,
        }];
        let semantic = vec![VectorHit {
            message_id: smaller,
            account_id: acc,
            rank: 1,
            cosine_similarity: 0.8,
        }];

        let fused = compute_rrf_fusion(&lexical, &semantic, &HashMap::new(), &RrfConfig::default());
        assert_eq!(fused[0].message_id, smaller);
        assert_eq!(fused[1].message_id, larger);
    }

    #[test]
    fn rrf_fusion_sanitizes_non_finite_k_and_age_without_panicking() {
        let acc = AccountId::new_v7();
        let m = MessageId::new_v7();
        let lexical = vec![LexicalHit {
            message_id: m,
            account_id: acc,
            rank: 0,
            bm25_score: 1.0,
        }];
        let mut boosts = HashMap::new();
        boosts.insert(
            m,
            AffinityBoost {
                message_id: m,
                sender_affinity_score: 10,
                age_days: f32::NAN,
                is_unread: false,
            },
        );
        let cfg = RrfConfig {
            k: f32::NAN,
            ..RrfConfig::default()
        };
        let fused = compute_rrf_fusion(&lexical, &[], &boosts, &cfg);
        assert_eq!(fused.len(), 1);
        assert!(fused[0].score.is_finite());
        assert_eq!(fused[0].lexical_rank, Some(1));
    }
}
