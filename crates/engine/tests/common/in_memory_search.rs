#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Full in-memory [`SearchAndVectorStore`] implementation for fast engine
//! integration tests (lexical scoring, cosine vector search, RRF fusion, and
//! saved search CRUD).

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::Utc;
use core_model::{
    AccountId, Keyword, MessageId, ProfileId, SavedSearch, SearchExpr, SearchQueryAst,
};
use engine::{LocalEvalContext, eval_ast_locally_with_context};
use storage_core::{
    AffinityBoost, FusedSearchHit, LexicalHit, QueryEmbedding, RrfConfig, SearchAndVectorStore,
    StorageError, StorageResult, VectorHit, compute_rrf_fusion,
};

use super::in_memory_storage::InMemoryStorage;

#[derive(Debug, Clone)]
pub(super) struct LexicalDoc {
    pub account_id: AccountId,
    pub subject: String,
    pub body_text: String,
    pub participants_text: String,
}

#[derive(Debug, Clone)]
pub(super) struct EmbeddingDoc {
    pub account_id: AccountId,
    pub vector: Vec<f32>,
}

fn cosine_sim(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut na = 0.0_f64;
    let mut nb = 0.0_f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += f64::from(x) * f64::from(y);
        na += f64::from(x) * f64::from(x);
        nb += f64::from(y) * f64::from(y);
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom <= f64::EPSILON {
        0.0
    } else {
        (dot / denom) as f32
    }
}

fn collect_terms(expr: &SearchExpr, out: &mut Vec<String>) {
    match expr {
        SearchExpr::And { children } | SearchExpr::Or { children } => {
            for c in children {
                collect_terms(c, out);
            }
        }
        SearchExpr::Term { value } | SearchExpr::Phrase { value } => {
            out.push(value.to_lowercase());
        }
        SearchExpr::Filter { value, .. } => {
            out.push(value.to_lowercase());
        }
        SearchExpr::Not { .. } => {}
    }
}

fn lexical_score(doc: &LexicalDoc, terms: &[String]) -> f32 {
    if terms.is_empty() {
        return 1.0;
    }
    let subj = doc.subject.to_lowercase();
    let body = doc.body_text.to_lowercase();
    let part = doc.participants_text.to_lowercase();
    let mut score = 0.0_f32;
    for term in terms {
        if subj.contains(term) {
            score += 3.0;
        }
        if part.contains(term) {
            score += 2.0;
        }
        if body.contains(term) {
            score += 1.0;
        }
    }
    score
}

#[async_trait]
impl SearchAndVectorStore for InMemoryStorage {
    async fn index_message_lexical(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        subject: &str,
        body_text: &str,
        participants_text: &str,
    ) -> StorageResult<()> {
        self.state.lock().unwrap().lexical_index.insert(
            message_id,
            LexicalDoc {
                account_id,
                subject: subject.to_owned(),
                body_text: body_text.to_owned(),
                participants_text: participants_text.to_owned(),
            },
        );
        Ok(())
    }

    async fn remove_message_index(&self, message_id: MessageId) -> StorageResult<()> {
        let mut st = self.state.lock().unwrap();
        st.lexical_index.remove(&message_id);
        st.embeddings.retain(|(mid, _), _| *mid != message_id);
        Ok(())
    }

    async fn upsert_message_embedding(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        model_id: &str,
        embedding: &[f32],
    ) -> StorageResult<()> {
        if embedding.is_empty() || embedding.iter().any(|v| !v.is_finite()) {
            return Err(StorageError::InvalidInput {
                detail: "invalid embedding vector".to_owned(),
            });
        }
        self.state.lock().unwrap().embeddings.insert(
            (message_id, model_id.to_owned()),
            EmbeddingDoc {
                account_id,
                vector: embedding.to_vec(),
            },
        );
        Ok(())
    }

    async fn search_lexical(
        &self,
        query: &SearchQueryAst,
        limit: u32,
    ) -> StorageResult<Vec<LexicalHit>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let st = self.state.lock().unwrap();
        let allowed_accounts: Option<HashSet<AccountId>> =
            if query.account_ids.is_empty() && query.profile_id.is_none() {
                None
            } else {
                let mut set: HashSet<AccountId> = query.account_ids.iter().copied().collect();
                if let Some(pid) = query.profile_id {
                    for acc in st.accounts.values() {
                        if acc.profile_ids.contains(&pid) {
                            set.insert(acc.id);
                        }
                    }
                }
                Some(set)
            };

        let mut terms = Vec::new();
        if let Some(ref expr) = query.expr {
            collect_terms(expr, &mut terms);
        } else if !query.raw_query.trim().is_empty() {
            terms.extend(query.raw_query.split_whitespace().map(str::to_lowercase));
        }

        let all_containers: Vec<_> = st.containers.values().cloned().collect();
        let all_labels: Vec<_> = st.labels.values().cloned().collect();

        let mut scored: Vec<(MessageId, AccountId, f32)> = Vec::new();
        for (&mid, doc) in &st.lexical_index {
            if let Some(ref accs) = allowed_accounts
                && !accs.contains(&doc.account_id)
            {
                continue;
            }
            if let Some(ref expr) = query.expr {
                if let Some(msg) = st.messages.get(&mid) {
                    let body = st.bodies.get(&mid);
                    let attachments: Vec<_> = st
                        .attachments
                        .values()
                        .filter(|a| a.message_id == Some(mid))
                        .cloned()
                        .collect();
                    let profile_ids = st
                        .accounts
                        .get(&doc.account_id)
                        .map(|a| a.profile_ids.as_slice())
                        .unwrap_or(&[]);
                    let eval_ctx = LocalEvalContext {
                        containers: &all_containers,
                        labels: &all_labels,
                        attachments: &attachments,
                        account_profile_ids: profile_ids,
                    };
                    if !eval_ast_locally_with_context(expr, msg, body, &eval_ctx) {
                        continue;
                    }
                } else {
                    let score = lexical_score(doc, &terms);
                    if score <= 0.0 {
                        continue;
                    }
                }
            }
            let score = lexical_score(doc, &terms).max(0.1);
            scored.push((mid, doc.account_id, score));
        }

        scored.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        scored.truncate(limit as usize);
        Ok(scored
            .into_iter()
            .enumerate()
            .map(|(idx, (message_id, account_id, bm25_score))| LexicalHit {
                message_id,
                account_id,
                rank: idx + 1,
                bm25_score,
            })
            .collect())
    }

    async fn search_vector(
        &self,
        account_ids: &[AccountId],
        embedding: QueryEmbedding<'_>,
        limit: u32,
    ) -> StorageResult<Vec<VectorHit>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let st = self.state.lock().unwrap();
        let mut scored: Vec<(MessageId, AccountId, f32)> = Vec::new();
        for ((mid, model), doc) in &st.embeddings {
            if model != embedding.model_id || doc.vector.len() != embedding.vector.len() {
                continue;
            }
            if !account_ids.is_empty() && !account_ids.contains(&doc.account_id) {
                continue;
            }
            let sim = cosine_sim(embedding.vector, &doc.vector);
            scored.push((*mid, doc.account_id, sim));
        }
        scored.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        scored.truncate(limit as usize);
        Ok(scored
            .into_iter()
            .enumerate()
            .map(
                |(idx, (message_id, account_id, cosine_similarity))| VectorHit {
                    message_id,
                    account_id,
                    rank: idx + 1,
                    cosine_similarity,
                },
            )
            .collect())
    }

    async fn search_hybrid(
        &self,
        query: &SearchQueryAst,
        embedding: Option<QueryEmbedding<'_>>,
        rrf_config: &RrfConfig,
        limit: u32,
    ) -> StorageResult<Vec<FusedSearchHit>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let candidate_limit = limit.saturating_mul(4).max(100);
        let lexical = self.search_lexical(query, candidate_limit).await?;
        let vector = if let Some(emb) = embedding {
            self.search_vector(&query.account_ids, emb, candidate_limit)
                .await?
        } else {
            Vec::new()
        };

        let now = Utc::now();
        let boosts = {
            let st = self.state.lock().unwrap();
            let mut map = HashMap::new();
            for mid in lexical
                .iter()
                .map(|h| h.message_id)
                .chain(vector.iter().map(|h| h.message_id))
            {
                if let Some(msg) = st.messages.get(&mid) {
                    let age_days = (now - msg.received_at).num_seconds().max(0) as f32 / 86_400.0;
                    map.insert(
                        mid,
                        AffinityBoost {
                            message_id: mid,
                            sender_affinity_score: 0,
                            age_days,
                            is_unread: !msg.keywords.contains(&Keyword::Seen),
                        },
                    );
                }
            }
            map
        };

        let mut fused = compute_rrf_fusion(&lexical, &vector, &boosts, rrf_config);
        fused.truncate(limit as usize);
        Ok(fused)
    }

    async fn upsert_saved_search(&self, saved: &SavedSearch) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .saved_searches
            .insert(saved.id.clone(), saved.clone());
        Ok(())
    }

    async fn get_saved_search(&self, id: &str) -> StorageResult<Option<SavedSearch>> {
        Ok(self.state.lock().unwrap().saved_searches.get(id).cloned())
    }

    async fn list_saved_searches(
        &self,
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<SavedSearch>> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<SavedSearch> = st
            .saved_searches
            .values()
            .filter(|s| profile_id.is_none_or(|pid| s.profile_id == Some(pid)))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    async fn delete_saved_search(&self, id: &str) -> StorageResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .saved_searches
            .remove(id)
            .is_some())
    }
}
