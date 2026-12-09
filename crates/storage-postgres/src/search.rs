#![forbid(unsafe_code)]

//! PostgreSQL implementation of [`storage_core::SearchAndVectorStore`] fusing weighted
//! `tsvector` + `pg_trgm` lexical hits with `pgvector` `halfvec` HNSW cosine hits via
//! [`storage_core::compute_rrf_fusion`].

use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{AccountId, MessageId, ProfileId, SavedSearch, SearchQueryAst};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, QueryBuilder};
use storage_core::{
    AffinityBoost, FusedSearchHit, LexicalHit, QueryEmbedding, RrfConfig, SearchAndVectorStore,
    StorageError, StorageResult, VectorHit, compute_rrf_fusion,
};
use uuid::Uuid;

use crate::search_sql::{
    SearchParam, build_lexical_search_plan, cosine_similarity, format_pgvector_literal,
};
use crate::{PostgresStorage, col, map_sqlx_error, u32_to_i32};

fn row_to_saved_search(row: &PgRow) -> StorageResult<SavedSearch> {
    let profile_id: Option<Uuid> = col(row, "profile_id", "saved_search")?;
    let acc_uuids: Vec<Uuid> = col(row, "account_ids", "saved_search")?;

    Ok(SavedSearch {
        id: col(row, "id", "saved_search")?,
        name: col(row, "name", "saved_search")?,
        profile_id: profile_id.map(ProfileId::from_uuid),
        account_ids: acc_uuids.into_iter().map(AccountId::from_uuid).collect(),
        query: col(row, "query", "saved_search")?,
        unread_badge_enabled: col(row, "unread_badge_enabled", "saved_search")?,
        created_at: col(row, "created_at", "saved_search")?,
        updated_at: col(row, "updated_at", "saved_search")?,
    })
}

impl PostgresStorage {
    async fn load_affinity_boosts(
        &self,
        message_ids: &[MessageId],
    ) -> StorageResult<HashMap<MessageId, AffinityBoost>> {
        if message_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let uuids: Vec<Uuid> = message_ids.iter().map(MessageId::as_uuid).collect();
        let rows = sqlx::query(
            r"
            SELECT m.id,
                   m.received_at,
                   NOT ('$seen' = ANY(m.keywords)) AS is_unread,
                   COALESCE(
                       (SELECT MAX(lc.send_count * 3 + lc.recv_count)
                        FROM learned_contacts lc
                        WHERE lc.account_id = m.account_id
                          AND lc.email = LOWER(COALESCE(m.from_json->0->>'address', ''))),
                       0
                   ) AS affinity_score
            FROM messages m
            WHERE m.id = ANY($1)
            ",
        )
        .bind(&uuids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "message", "affinity_boost"))?;

        let now = Utc::now();
        let mut boosts = HashMap::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = col(&row, "id", "message")?;
            let received_at: DateTime<Utc> = col(&row, "received_at", "message")?;
            let is_unread: bool = col(&row, "is_unread", "message")?;
            let affinity_i64: i64 = col(&row, "affinity_score", "message")?;
            let age_secs = (now - received_at).num_seconds().max(0);
            let age_days = (age_secs as f32) / 86_400.0;
            let mid = MessageId::from_uuid(id);
            boosts.insert(
                mid,
                AffinityBoost {
                    message_id: mid,
                    sender_affinity_score: u64::try_from(affinity_i64).unwrap_or(0),
                    age_days,
                    is_unread,
                },
            );
        }
        Ok(boosts)
    }
}

#[async_trait]
impl SearchAndVectorStore for PostgresStorage {
    async fn index_message_lexical(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        subject: &str,
        body_text: &str,
        participants_text: &str,
    ) -> StorageResult<()> {
        sqlx::query(
            r"
            INSERT INTO message_search_index (
                message_id, account_id, subject, body_text, participants_text, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, NOW())
            ON CONFLICT (message_id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                subject = EXCLUDED.subject,
                body_text = EXCLUDED.body_text,
                participants_text = EXCLUDED.participants_text,
                updated_at = NOW()
            ",
        )
        .bind(message_id.as_uuid())
        .bind(account_id.as_uuid())
        .bind(subject)
        .bind(body_text)
        .bind(participants_text)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "message_search_index", message_id.to_string()))?;
        Ok(())
    }

    async fn remove_message_index(&self, message_id: MessageId) -> StorageResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "message_search_index", message_id.to_string()))?;
        sqlx::query("DELETE FROM message_search_index WHERE message_id = $1")
            .bind(message_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "message_search_index", message_id.to_string()))?;
        sqlx::query("DELETE FROM message_embeddings WHERE message_id = $1")
            .bind(message_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "message_embedding", message_id.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "message_search_index", message_id.to_string()))?;
        Ok(())
    }

    async fn upsert_message_embedding(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        model_id: &str,
        embedding: &[f32],
    ) -> StorageResult<()> {
        let literal = format_pgvector_literal(embedding)?;
        let dims = u32_to_i32(
            u32::try_from(embedding.len()).map_err(|_| StorageError::InvalidInput {
                detail: "embedding dimension exceeds u32".to_owned(),
            })?,
            "message_embeddings.dimensions",
        )?;

        if self.extensions.has_pgvector {
            sqlx::query(
                r"
                INSERT INTO message_embeddings (
                    message_id, account_id, model_id, dimensions, embedding, updated_at
                )
                VALUES ($1, $2, $3, $4, $5::vector, NOW())
                ON CONFLICT (message_id) DO UPDATE
                SET account_id = EXCLUDED.account_id,
                    model_id = EXCLUDED.model_id,
                    dimensions = EXCLUDED.dimensions,
                    embedding = EXCLUDED.embedding,
                    updated_at = NOW()
                ",
            )
            .bind(message_id.as_uuid())
            .bind(account_id.as_uuid())
            .bind(model_id)
            .bind(dims)
            .bind(&literal)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "message_embedding", message_id.to_string()))?;
        } else {
            let raw_vec: Vec<f32> = embedding.to_vec();
            sqlx::query(
                r"
                INSERT INTO message_embeddings (
                    message_id, account_id, model_id, dimensions, embedding, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, NOW())
                ON CONFLICT (message_id) DO UPDATE
                SET account_id = EXCLUDED.account_id,
                    model_id = EXCLUDED.model_id,
                    dimensions = EXCLUDED.dimensions,
                    embedding = EXCLUDED.embedding,
                    updated_at = NOW()
                ",
            )
            .bind(message_id.as_uuid())
            .bind(account_id.as_uuid())
            .bind(model_id)
            .bind(dims)
            .bind(&raw_vec)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "message_embedding", message_id.to_string()))?;
        }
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
        let plan = build_lexical_search_plan(query, limit)?;
        let mut q = sqlx::query(&plan.sql);
        for param in &plan.params {
            q = match param {
                SearchParam::Text(v) => q.bind(v),
                SearchParam::Bool(v) => q.bind(*v),
                SearchParam::Int64(v) => q.bind(*v),
                SearchParam::Uuid(v) => q.bind(*v),
                SearchParam::UuidArray(v) => q.bind(v),
                SearchParam::Timestamp(v) => q.bind(*v),
            };
        }

        let rows = q
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "message_search_index", "search_lexical"))?;

        let mut hits = Vec::with_capacity(rows.len());
        for (idx, row) in rows.iter().enumerate() {
            let message_id: Uuid = col(row, "message_id", "message_search_index")?;
            let account_id: Uuid = col(row, "account_id", "message_search_index")?;
            let score: f32 = col(row, "score", "message_search_index")?;
            hits.push(LexicalHit {
                message_id: MessageId::from_uuid(message_id),
                account_id: AccountId::from_uuid(account_id),
                rank: idx + 1,
                bm25_score: score,
            });
        }
        Ok(hits)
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
        let literal = format_pgvector_literal(embedding.vector)?;
        let dims = u32_to_i32(
            u32::try_from(embedding.vector.len()).map_err(|_| StorageError::InvalidInput {
                detail: "embedding dimension exceeds u32".to_owned(),
            })?,
            "message_embeddings.dimensions",
        )?;

        if self.extensions.has_pgvector {
            let use_halfvec_index = self.extensions.has_halfvec && matches!(dims, 384 | 768 | 1536);
            let mut qb: QueryBuilder<'_, Postgres> =
                QueryBuilder::new("SELECT message_id, account_id, (1.0 - (embedding <=> ");
            qb.push_bind(&literal)
                .push("::vector))::real AS cosine_sim FROM message_embeddings WHERE model_id = ")
                .push_bind(embedding.model_id)
                .push(" AND dimensions = ")
                .push_bind(dims);

            if !account_ids.is_empty() {
                let uuids: Vec<Uuid> = account_ids.iter().map(AccountId::as_uuid).collect();
                qb.push(" AND account_id = ANY(").push_bind(uuids).push(")");
            }

            if use_halfvec_index {
                qb.push(" ORDER BY (embedding::halfvec(")
                    .push(dims.to_string())
                    .push(") <=> ")
                    .push_bind(&literal)
                    .push("::halfvec(")
                    .push(dims.to_string())
                    .push(")) ASC, message_id ASC LIMIT ")
                    .push_bind(i64::from(limit));
            } else {
                qb.push(" ORDER BY (embedding <=> ")
                    .push_bind(&literal)
                    .push("::vector) ASC, message_id ASC LIMIT ")
                    .push_bind(i64::from(limit));
            }

            let rows = qb
                .build()
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(e, "message_embedding", "search_vector"))?;

            let mut hits = Vec::with_capacity(rows.len());
            for (idx, row) in rows.iter().enumerate() {
                let message_id: Uuid = col(row, "message_id", "message_embedding")?;
                let account_id: Uuid = col(row, "account_id", "message_embedding")?;
                let cosine_sim: f32 = col(row, "cosine_sim", "message_embedding")?;
                hits.push(VectorHit {
                    message_id: MessageId::from_uuid(message_id),
                    account_id: AccountId::from_uuid(account_id),
                    rank: idx + 1,
                    cosine_similarity: cosine_sim,
                });
            }
            return Ok(hits);
        }

        let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
            "SELECT message_id, account_id, embedding FROM message_embeddings WHERE model_id = ",
        );
        qb.push_bind(embedding.model_id)
            .push(" AND dimensions = ")
            .push_bind(dims);
        if !account_ids.is_empty() {
            let uuids: Vec<Uuid> = account_ids.iter().map(AccountId::as_uuid).collect();
            qb.push(" AND account_id = ANY(").push_bind(uuids).push(")");
        }

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "message_embedding", "search_vector_fallback"))?;

        let mut scored: Vec<(MessageId, AccountId, f32)> = Vec::with_capacity(rows.len());
        for row in rows {
            let message_id: Uuid = col(&row, "message_id", "message_embedding")?;
            let account_id: Uuid = col(&row, "account_id", "message_embedding")?;
            let stored: Vec<f32> = col(&row, "embedding", "message_embedding")?;
            let sim = cosine_similarity(embedding.vector, &stored);
            scored.push((
                MessageId::from_uuid(message_id),
                AccountId::from_uuid(account_id),
                sim,
            ));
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
        let candidate_pool = limit.saturating_mul(4).max(50);
        let lexical = self.search_lexical(query, candidate_pool).await?;
        let semantic = match embedding {
            Some(emb) => {
                self.search_vector(&query.account_ids, emb, candidate_pool)
                    .await?
            }
            None => Vec::new(),
        };

        let mut candidate_ids: Vec<MessageId> = lexical
            .iter()
            .map(|h| h.message_id)
            .chain(semantic.iter().map(|h| h.message_id))
            .collect();
        candidate_ids.sort_unstable();
        candidate_ids.dedup();

        let boosts = self.load_affinity_boosts(&candidate_ids).await?;
        let mut fused = compute_rrf_fusion(&lexical, &semantic, &boosts, rrf_config);
        fused.truncate(limit as usize);
        Ok(fused)
    }

    async fn upsert_saved_search(&self, saved: &SavedSearch) -> StorageResult<()> {
        let acc_uuids: Vec<Uuid> = saved.account_ids.iter().map(AccountId::as_uuid).collect();
        sqlx::query(
            r"
            INSERT INTO saved_searches (
                id, name, profile_id, account_ids, query,
                unread_badge_enabled, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (id) DO UPDATE
            SET name = EXCLUDED.name,
                profile_id = EXCLUDED.profile_id,
                account_ids = EXCLUDED.account_ids,
                query = EXCLUDED.query,
                unread_badge_enabled = EXCLUDED.unread_badge_enabled,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(&saved.id)
        .bind(&saved.name)
        .bind(saved.profile_id.map(|p| p.as_uuid()))
        .bind(&acc_uuids)
        .bind(&saved.query)
        .bind(saved.unread_badge_enabled)
        .bind(saved.created_at)
        .bind(saved.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "saved_search", &saved.id))?;
        Ok(())
    }

    async fn get_saved_search(&self, id: &str) -> StorageResult<Option<SavedSearch>> {
        let row = sqlx::query(
            r"
            SELECT id, name, profile_id, account_ids, query,
                   unread_badge_enabled, created_at, updated_at
            FROM saved_searches
            WHERE id = $1
            ",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "saved_search", id))?;
        row.as_ref().map(row_to_saved_search).transpose()
    }

    async fn list_saved_searches(
        &self,
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<SavedSearch>> {
        let rows = if let Some(pid) = profile_id {
            sqlx::query(
                r"
                SELECT id, name, profile_id, account_ids, query,
                       unread_badge_enabled, created_at, updated_at
                FROM saved_searches
                WHERE profile_id = $1
                ORDER BY name ASC, id ASC
                ",
            )
            .bind(pid.as_uuid())
            .fetch_all(&self.pool)
            .await
        } else {
            sqlx::query(
                r"
                SELECT id, name, profile_id, account_ids, query,
                       unread_badge_enabled, created_at, updated_at
                FROM saved_searches
                ORDER BY name ASC, id ASC
                ",
            )
            .fetch_all(&self.pool)
            .await
        }
        .map_err(|e| map_sqlx_error(e, "saved_search", "list"))?;

        rows.iter().map(row_to_saved_search).collect()
    }

    async fn delete_saved_search(&self, id: &str) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM saved_searches WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "saved_search", id))?;
        Ok(res.rows_affected() > 0)
    }
}
