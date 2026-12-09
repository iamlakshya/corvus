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
use crate::{PostgresStorage, RowReader, map_sqlx_error, u32_to_i32};

fn row_to_saved_search(row: &PgRow) -> StorageResult<SavedSearch> {
    let r = RowReader::new(row, "saved_search");
    Ok(SavedSearch {
        id: r.get("id")?,
        name: r.get("name")?,
        profile_id: r.opt_id("profile_id", ProfileId::from_uuid)?,
        account_ids: r.id_vec("account_ids", AccountId::from_uuid)?,
        query: r.get("query")?,
        unread_badge_enabled: r.get("unread_badge_enabled")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn embedding_dims(embedding: &[f32]) -> StorageResult<i32> {
    let len_u32 = u32::try_from(embedding.len()).map_err(|_| StorageError::InvalidInput {
        detail: "embedding dimension exceeds u32".to_owned(),
    })?;
    u32_to_i32(len_u32, "message_embeddings.dimensions")
}

fn halfvec_index_dim(dims: i32) -> Option<&'static str> {
    match dims {
        384 => Some("384"),
        768 => Some("768"),
        1536 => Some("1536"),
        _ => None,
    }
}

fn push_vector_scope_filters<'a>(
    qb: &mut QueryBuilder<'a, Postgres>,
    account_ids: &[AccountId],
    profile_id: Option<ProfileId>,
    include_spam_trash: bool,
    model_id: &'a str,
    dims: i32,
) {
    qb.push(" WHERE me.model_id = ")
        .push_bind(model_id)
        .push(" AND me.dimensions = ")
        .push_bind(dims);

    if !account_ids.is_empty() {
        let uuids: Vec<Uuid> = account_ids.iter().map(AccountId::as_uuid).collect();
        qb.push(" AND me.account_id = ANY(")
            .push_bind(uuids)
            .push(")");
    }
    if let Some(pid) = profile_id {
        qb.push(
            " AND EXISTS (SELECT 1 FROM connected_accounts ca \
             WHERE ca.id = me.account_id AND ",
        )
        .push_bind(pid.as_uuid())
        .push(" = ANY(ca.profile_ids))");
    }
    if !include_spam_trash {
        qb.push(
            " AND NOT EXISTS (\
             SELECT 1 FROM messages m WHERE m.id = me.message_id \
             AND ('$junk' = ANY(m.keywords) OR EXISTS (\
                 SELECT 1 FROM containers c WHERE c.id = ANY(m.container_ids) \
                 AND COALESCE(c.role_override, c.role) IN ('trash', 'junk'))))",
        );
    }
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
            let r = RowReader::new(&row, "message");
            let mid = r.id("id", MessageId::from_uuid)?;
            let received_at: DateTime<Utc> = r.get("received_at")?;
            let is_unread: bool = r.get("is_unread")?;
            let affinity_i64: i64 = r.get("affinity_score")?;
            let age_secs = (now - received_at).num_seconds().max(0);
            let age_days = (age_secs as f32) / 86_400.0;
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

    async fn search_vector_scoped(
        &self,
        account_ids: &[AccountId],
        profile_id: Option<ProfileId>,
        include_spam_trash: bool,
        embedding: QueryEmbedding<'_>,
        limit: u32,
    ) -> StorageResult<Vec<VectorHit>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let literal = format_pgvector_literal(embedding.vector)?;
        let dims = embedding_dims(embedding.vector)?;

        if self.extensions.has_pgvector {
            let mut qb: QueryBuilder<'_, Postgres> =
                QueryBuilder::new("SELECT me.message_id, me.account_id, (1.0 - (me.embedding <=> ");
            qb.push_bind(&literal)
                .push("::vector))::real AS cosine_sim FROM message_embeddings me");
            push_vector_scope_filters(
                &mut qb,
                account_ids,
                profile_id,
                include_spam_trash,
                embedding.model_id,
                dims,
            );

            if let Some(dim_str) = self
                .extensions
                .has_halfvec
                .then(|| halfvec_index_dim(dims))
                .flatten()
            {
                qb.push(" ORDER BY (me.embedding::halfvec(")
                    .push(dim_str)
                    .push(") <=> ")
                    .push_bind(&literal)
                    .push("::halfvec(")
                    .push(dim_str)
                    .push(")) ASC, me.message_id ASC LIMIT ")
                    .push_bind(i64::from(limit));
            } else {
                qb.push(" ORDER BY (me.embedding <=> ")
                    .push_bind(&literal)
                    .push("::vector) ASC, me.message_id ASC LIMIT ")
                    .push_bind(i64::from(limit));
            }

            let rows = qb
                .build()
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_sqlx_error(e, "message_embedding", "search_vector"))?;

            return rows
                .iter()
                .enumerate()
                .map(|(idx, row)| {
                    let r = RowReader::new(row, "message_embedding");
                    Ok(VectorHit {
                        message_id: r.id("message_id", MessageId::from_uuid)?,
                        account_id: r.id("account_id", AccountId::from_uuid)?,
                        rank: idx + 1,
                        cosine_similarity: r.get("cosine_sim")?,
                    })
                })
                .collect();
        }

        let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
            "SELECT me.message_id, me.account_id, me.embedding FROM message_embeddings me",
        );
        push_vector_scope_filters(
            &mut qb,
            account_ids,
            profile_id,
            include_spam_trash,
            embedding.model_id,
            dims,
        );

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "message_embedding", "search_vector_fallback"))?;

        let mut scored: Vec<(MessageId, AccountId, f32)> = Vec::with_capacity(rows.len());
        for row in rows {
            let r = RowReader::new(&row, "message_embedding");
            let message_id = r.id("message_id", MessageId::from_uuid)?;
            let account_id = r.id("account_id", AccountId::from_uuid)?;
            let stored: Vec<f32> = r.get("embedding")?;
            let sim = cosine_similarity(embedding.vector, &stored);
            scored.push((message_id, account_id, sim));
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
        let dims = embedding_dims(embedding)?;

        let sql = if self.extensions.has_pgvector {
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
            "
        } else {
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
            "
        };

        let query = sqlx::query(sql)
            .bind(message_id.as_uuid())
            .bind(account_id.as_uuid())
            .bind(model_id)
            .bind(dims);

        let query = if self.extensions.has_pgvector {
            query.bind(literal)
        } else {
            query.bind(embedding)
        };

        query
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "message_embedding", message_id.to_string()))?;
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

        rows.iter()
            .enumerate()
            .map(|(idx, row)| {
                let r = RowReader::new(row, "message_search_index");
                Ok(LexicalHit {
                    message_id: r.id("message_id", MessageId::from_uuid)?,
                    account_id: r.id("account_id", AccountId::from_uuid)?,
                    rank: idx + 1,
                    bm25_score: r.get("score")?,
                })
            })
            .collect()
    }

    async fn search_vector(
        &self,
        account_ids: &[AccountId],
        embedding: QueryEmbedding<'_>,
        limit: u32,
    ) -> StorageResult<Vec<VectorHit>> {
        self.search_vector_scoped(account_ids, None, true, embedding, limit)
            .await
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

        let lexical_fut = self.search_lexical(query, candidate_pool);
        let semantic_fut = async {
            match embedding {
                Some(emb) => {
                    self.search_vector_scoped(
                        &query.account_ids,
                        query.profile_id,
                        query.include_spam_trash,
                        emb,
                        candidate_pool,
                    )
                    .await
                }
                None => Ok(Vec::new()),
            }
        };
        let (lexical, semantic) = futures::try_join!(lexical_fut, semantic_fut)?;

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
        let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
            "SELECT id, name, profile_id, account_ids, query, \
             unread_badge_enabled, created_at, updated_at FROM saved_searches",
        );
        if let Some(pid) = profile_id {
            qb.push(" WHERE profile_id = ").push_bind(pid.as_uuid());
        }
        qb.push(" ORDER BY name ASC, id ASC");

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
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
