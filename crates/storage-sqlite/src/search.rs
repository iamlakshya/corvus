use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::Utc;
use core_model::{AccountId, MessageId, ProfileId, SavedSearch, SearchQueryAst};
use sqlx::{QueryBuilder, Sqlite, SqliteConnection};
use storage_core::{
    AffinityBoost, FusedSearchHit, LexicalHit, QueryEmbedding, RrfConfig, SearchAndVectorStore,
    StorageResult, VectorHit, compute_rrf_fusion,
};

use crate::SqliteStorage;
use crate::codec::{i64_to_u64, map_sqlx, parse_id, parse_ts, to_json};
use crate::db::{
    begin_immediate, delete_by_key, fetch_json_all, fetch_json_by_key, fetch_json_opt,
    push_in_clause, row_get,
};
use crate::search_query::{
    apply_structured_filters, compile_query, cosine_from_le_bytes, encode_embedding,
};

/// Removes everything search stores about a message.
pub(crate) async fn delete_message_index(
    conn: &mut SqliteConnection,
    message_id: &str,
) -> StorageResult<()> {
    delete_lexical_entry(conn, message_id).await?;
    sqlx::query("DELETE FROM message_embeddings WHERE message_id = ?1")
        .bind(message_id)
        .execute(conn)
        .await
        .map_err(map_sqlx)?;
    Ok(())
}

async fn delete_lexical_entry(conn: &mut SqliteConnection, message_id: &str) -> StorageResult<()> {
    let entry: Option<i64> = sqlx::query_scalar(
        "DELETE FROM message_fts_rows WHERE message_id = ?1 RETURNING fts_rowid",
    )
    .bind(message_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_sqlx)?;
    if let Some(rowid) = entry {
        sqlx::query("DELETE FROM messages_fts WHERE rowid = ?1")
            .bind(rowid)
            .execute(conn)
            .await
            .map_err(map_sqlx)?;
    }
    Ok(())
}

#[async_trait]
impl SearchAndVectorStore for SqliteStorage {
    async fn index_message_lexical(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        subject: &str,
        body_text: &str,
        participants_text: &str,
    ) -> StorageResult<()> {
        let mut tx = begin_immediate(&self.pool).await?;
        let msg_str = message_id.to_string();
        delete_lexical_entry(&mut tx, &msg_str).await?;
        let entry = sqlx::query(
            "INSERT INTO messages_fts (message_id, account_id, subject, body_text, participants_text)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(&msg_str)
        .bind(account_id.to_string())
        .bind(subject)
        .bind(body_text)
        .bind(participants_text)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        sqlx::query("INSERT INTO message_fts_rows (message_id, fts_rowid) VALUES (?1, ?2)")
            .bind(&msg_str)
            .bind(entry.last_insert_rowid())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn remove_message_index(&self, message_id: MessageId) -> StorageResult<()> {
        let mut tx = begin_immediate(&self.pool).await?;
        delete_message_index(&mut tx, &message_id.to_string()).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn upsert_message_embedding(
        &self,
        account_id: AccountId,
        message_id: MessageId,
        model_id: &str,
        embedding: &[f32],
    ) -> StorageResult<()> {
        let (blob, norm) = encode_embedding(embedding)?;
        let dims = i64::try_from(embedding.len()).unwrap_or(i64::MAX);
        sqlx::query(
            "INSERT INTO message_embeddings (message_id, model_id, account_id, dims, l2_norm, vector_blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(message_id, model_id) DO UPDATE SET
                account_id = excluded.account_id,
                dims = excluded.dims,
                l2_norm = excluded.l2_norm,
                vector_blob = excluded.vector_blob",
        )
        .bind(message_id.to_string())
        .bind(model_id)
        .bind(account_id.to_string())
        .bind(dims)
        .bind(norm)
        .bind(blob)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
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
        let account_scope = self.resolve_query_accounts(query).await?;
        self.search_lexical_scoped(query, account_scope.as_deref(), limit)
            .await
    }

    async fn search_vector(
        &self,
        account_ids: &[AccountId],
        embedding: QueryEmbedding<'_>,
        limit: u32,
    ) -> StorageResult<Vec<VectorHit>> {
        let (_, query_norm) = encode_embedding(embedding.vector)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let dims = i64::try_from(embedding.vector.len()).unwrap_or(i64::MAX);

        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT message_id, account_id, l2_norm, vector_blob
             FROM message_embeddings
             WHERE model_id = ",
        );
        qb.push_bind(embedding.model_id)
            .push(" AND dims = ")
            .push_bind(dims);
        push_in_clause(&mut qb, "account_id", account_ids);

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let mut scored: Vec<(MessageId, AccountId, f32)> = Vec::with_capacity(rows.len());
        for row in rows {
            let msg_str: String = row_get(&row, "message_id")?;
            let acc_str: String = row_get(&row, "account_id")?;
            let row_norm: f64 = row_get(&row, "l2_norm")?;
            let blob: Vec<u8> = row_get(&row, "vector_blob")?;
            if let Some(sim) = cosine_from_le_bytes(embedding.vector, query_norm, &blob, row_norm) {
                scored.push((parse_id(&msg_str)?, parse_id(&acc_str)?, sim));
            }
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
        let account_scope = self.resolve_query_accounts(query).await?;
        if account_scope.as_ref().is_some_and(Vec::is_empty) {
            return Ok(Vec::new());
        }

        let candidate_limit = limit.saturating_mul(4).max(100);
        let lexical_hits = self
            .search_lexical_scoped(query, account_scope.as_deref(), candidate_limit)
            .await?;
        let vector_hits = if let Some(q_emb) = embedding {
            let scoped_slice = account_scope.as_deref().unwrap_or(&[]);
            self.search_vector(scoped_slice, q_emb, candidate_limit)
                .await?
        } else {
            Vec::new()
        };

        let needs_boosts = rrf_config.affinity_weight != 0.0
            || rrf_config.recency_weight != 0.0
            || rrf_config.unread_bonus != 0.0;
        let boosts = if needs_boosts {
            self.load_affinity_boosts(&lexical_hits, &vector_hits)
                .await?
        } else {
            HashMap::new()
        };

        let mut fused = compute_rrf_fusion(&lexical_hits, &vector_hits, &boosts, rrf_config);
        fused.truncate(limit as usize);
        Ok(fused)
    }

    async fn upsert_saved_search(&self, saved: &SavedSearch) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO saved_searches (id, profile_id, name, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                profile_id = excluded.profile_id,
                name = excluded.name,
                payload_json = excluded.payload_json",
        )
        .bind(&saved.id)
        .bind(saved.profile_id.map(|p| p.to_string()))
        .bind(&saved.name)
        .bind(to_json(saved)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_saved_search(&self, id: &str) -> StorageResult<Option<SavedSearch>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM saved_searches WHERE id = ?1",
            id,
        )
        .await
    }

    async fn list_saved_searches(
        &self,
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<SavedSearch>> {
        if let Some(pid) = profile_id {
            fetch_json_by_key(
                &self.pool,
                "SELECT payload_json FROM saved_searches WHERE profile_id = ?1 ORDER BY name ASC, id ASC",
                &pid.to_string(),
            )
            .await
        } else {
            fetch_json_all(
                &self.pool,
                "SELECT payload_json FROM saved_searches ORDER BY name ASC, id ASC",
            )
            .await
        }
    }

    async fn delete_saved_search(&self, id: &str) -> StorageResult<bool> {
        delete_by_key(&self.pool, "DELETE FROM saved_searches WHERE id = ?1", id).await
    }
}

impl SqliteStorage {
    /// Resolves effective account scope for a search query.
    ///
    /// Returns `None` when unscoped (neither `account_ids` nor `profile_id` supplied),
    /// or `Some(ids)` when explicitly scoped (an empty `Vec` MUST yield zero hits).
    async fn resolve_query_accounts(
        &self,
        query: &SearchQueryAst,
    ) -> StorageResult<Option<Vec<AccountId>>> {
        if query.account_ids.is_empty() && query.profile_id.is_none() {
            return Ok(None);
        }
        let mut set: HashSet<AccountId> = query.account_ids.iter().copied().collect();
        if let Some(pid) = query.profile_id {
            let rows: Vec<String> = sqlx::query_scalar(
                "SELECT a.id FROM connected_accounts a
                 WHERE EXISTS (SELECT 1 FROM json_each(a.profile_ids_json) WHERE value = ?1)
                    OR EXISTS (
                        SELECT 1 FROM profiles p, json_each(p.account_ids_json)
                        WHERE p.id = ?1 AND json_each.value = a.id
                    )",
            )
            .bind(pid.to_string())
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx)?;
            for raw in rows {
                set.insert(parse_id(&raw)?);
            }
        }
        let mut out: Vec<AccountId> = set.into_iter().collect();
        out.sort_unstable();
        Ok(Some(out))
    }

    async fn search_lexical_scoped(
        &self,
        query: &SearchQueryAst,
        account_scope: Option<&[AccountId]>,
        limit: u32,
    ) -> StorageResult<Vec<LexicalHit>> {
        if account_scope.is_some_and(<[AccountId]>::is_empty) {
            return Ok(Vec::new());
        }

        let compiled = compile_query(query);
        let mut qb: QueryBuilder<Sqlite> = if let Some(ref fts_q) = compiled.fts_match {
            let mut q = QueryBuilder::new(
                "SELECT f.message_id, f.account_id, -bm25(messages_fts) AS score
                 FROM messages_fts f
                 LEFT JOIN messages m ON m.id = f.message_id
                 WHERE messages_fts MATCH ",
            );
            q.push_bind(fts_q.clone());
            q
        } else {
            QueryBuilder::new(
                "SELECT f.message_id, f.account_id, 1.0 AS score
                 FROM (SELECT id AS message_id, account_id FROM messages) f
                 JOIN messages m ON m.id = f.message_id
                 WHERE 1=1",
            )
        };

        if let Some(accounts) = account_scope {
            push_in_clause(&mut qb, "f.account_id", accounts);
        }

        for neg_term in &compiled.negated_fts {
            qb.push(
                " AND f.message_id NOT IN (SELECT message_id FROM messages_fts WHERE messages_fts MATCH ",
            )
            .push_bind(neg_term.clone())
            .push(")");
        }

        apply_structured_filters(&mut qb, &compiled.filters);

        if compiled.fts_match.is_some() {
            qb.push(" ORDER BY bm25(messages_fts) ASC, f.message_id ASC LIMIT ");
        } else {
            qb.push(" ORDER BY m.received_at DESC, m.id DESC LIMIT ");
        }
        qb.push_bind(i64::from(limit));

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let mut hits = Vec::with_capacity(rows.len());
        for (idx, row) in rows.into_iter().enumerate() {
            let msg_str: String = row_get(&row, "message_id")?;
            let acc_str: String = row_get(&row, "account_id")?;
            let score: f64 = row_get(&row, "score")?;
            hits.push(LexicalHit {
                message_id: parse_id(&msg_str)?,
                account_id: parse_id(&acc_str)?,
                rank: idx + 1,
                bm25_score: score as f32,
            });
        }
        Ok(hits)
    }

    async fn load_affinity_boosts(
        &self,
        lexical: &[LexicalHit],
        vector: &[VectorHit],
    ) -> StorageResult<HashMap<MessageId, AffinityBoost>> {
        let ids: HashSet<MessageId> = lexical
            .iter()
            .map(|h| h.message_id)
            .chain(vector.iter().map(|h| h.message_id))
            .collect();
        if ids.is_empty() {
            return Ok(HashMap::new());
        }

        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT m.id, m.received_at,
                    EXISTS (SELECT 1 FROM message_keywords mk WHERE mk.message_id = m.id AND mk.keyword = '$seen') AS is_seen,
                    COALESCE(lc.send_count, 0) AS send_count,
                    COALESCE(lc.recv_count, 0) AS recv_count
             FROM messages m
             LEFT JOIN learned_contacts lc
               ON lc.account_id = m.account_id AND lc.email = m.sender_email
             WHERE m.id IN (",
        );
        let mut sep = qb.separated(", ");
        for mid in &ids {
            sep.push_bind(mid.to_string());
        }
        qb.push(")");

        let now = Utc::now();
        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let mut boosts = HashMap::with_capacity(rows.len());
        for row in rows {
            let id_str: String = row_get(&row, "id")?;
            let received_raw: String = row_get(&row, "received_at")?;
            let is_seen: i32 = row_get(&row, "is_seen")?;
            let sends: i64 = row_get(&row, "send_count")?;
            let recvs: i64 = row_get(&row, "recv_count")?;
            let msg_id: MessageId = parse_id(&id_str)?;
            let received_at = parse_ts(&received_raw)?;
            let age_secs = (now - received_at).num_seconds().max(0) as f32;
            let affinity = i64_to_u64(sends)
                .saturating_mul(3)
                .saturating_add(i64_to_u64(recvs));
            boosts.insert(
                msg_id,
                AffinityBoost {
                    message_id: msg_id,
                    sender_affinity_score: affinity,
                    age_days: age_secs / 86_400.0,
                    is_unread: is_seen == 0,
                },
            );
        }
        Ok(boosts)
    }
}
