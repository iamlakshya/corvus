use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::Utc;
use core_model::{
    AccountId, Keyword, MessageId, ProfileId, SavedSearch, SearchExpr, SearchFilterField,
    SearchQueryAst,
};
use sqlx::{QueryBuilder, Row, Sqlite};
use storage_core::{
    AffinityBoost, FusedSearchHit, LexicalHit, QueryEmbedding, RrfConfig, SearchAndVectorStore,
    StorageError, StorageResult, VectorHit, compute_rrf_fusion,
};

use crate::SqliteStorage;
use crate::codec::{from_json, i64_to_u64, map_sqlx, parse_id, parse_ts, to_json};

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
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let msg_str = message_id.to_string();
        sqlx::query("DELETE FROM messages_fts WHERE message_id = ?1")
            .bind(&msg_str)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        sqlx::query(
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
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn remove_message_index(&self, message_id: MessageId) -> StorageResult<()> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let msg_str = message_id.to_string();
        sqlx::query("DELETE FROM messages_fts WHERE message_id = ?1")
            .bind(&msg_str)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        sqlx::query("DELETE FROM message_embeddings WHERE message_id = ?1")
            .bind(&msg_str)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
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
        let dims = i64::try_from(embedding.len()).map_err(|_| StorageError::InvalidInput {
            detail: "embedding length exceeds i64".to_owned(),
        })?;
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
        let effective_accounts = self.resolve_query_accounts(query).await?;
        let mut compiled = CompiledSearch::default();
        if let Some(expr) = &query.expr {
            compile_expr(expr, &mut compiled);
        } else {
            let fallback = tokenize_raw_to_fts(&query.raw_query);
            if !fallback.is_empty() {
                compiled.fts_match = Some(fallback);
            }
        }

        let mut qb: QueryBuilder<Sqlite> = if compiled.fts_match.is_some() {
            QueryBuilder::new(
                "SELECT f.message_id, f.account_id, -bm25(messages_fts) AS score
                 FROM messages_fts f
                 LEFT JOIN messages m ON m.id = f.message_id
                 WHERE messages_fts MATCH ",
            )
        } else {
            QueryBuilder::new(
                "SELECT f.message_id, f.account_id, 1.0 AS score
                 FROM messages_fts f
                 LEFT JOIN messages m ON m.id = f.message_id
                 WHERE 1=1",
            )
        };
        if let Some(ref fts_q) = compiled.fts_match {
            qb.push_bind(fts_q.clone());
        }

        if !effective_accounts.is_empty() {
            qb.push(" AND f.account_id IN (");
            let mut sep = qb.separated(", ");
            for aid in &effective_accounts {
                sep.push_bind(aid.to_string());
            }
            qb.push(")");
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
            qb.push(" ORDER BY f.message_id ASC LIMIT ");
        }
        qb.push_bind(i64::from(limit));

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let mut hits = Vec::with_capacity(rows.len());
        for (idx, row) in rows.into_iter().enumerate() {
            let msg_str: String = row.try_get("message_id").map_err(map_sqlx)?;
            let acc_str: String = row.try_get("account_id").map_err(map_sqlx)?;
            let score: f64 = row.try_get("score").map_err(map_sqlx)?;
            hits.push(LexicalHit {
                message_id: parse_id(&msg_str)?,
                account_id: parse_id(&acc_str)?,
                rank: idx + 1,
                bm25_score: score as f32,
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
        let (_, query_norm) = encode_embedding(embedding.vector)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let dims =
            i64::try_from(embedding.vector.len()).map_err(|_| StorageError::InvalidInput {
                detail: "query embedding length exceeds i64".to_owned(),
            })?;

        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT message_id, account_id, l2_norm, vector_blob
             FROM message_embeddings
             WHERE model_id = ",
        );
        qb.push_bind(embedding.model_id)
            .push(" AND dims = ")
            .push_bind(dims);
        if !account_ids.is_empty() {
            qb.push(" AND account_id IN (");
            let mut sep = qb.separated(", ");
            for aid in account_ids {
                sep.push_bind(aid.to_string());
            }
            qb.push(")");
        }

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let mut scored: Vec<(MessageId, AccountId, f32)> = Vec::with_capacity(rows.len());
        for row in rows {
            let msg_str: String = row.try_get("message_id").map_err(map_sqlx)?;
            let acc_str: String = row.try_get("account_id").map_err(map_sqlx)?;
            let row_norm: f64 = row.try_get("l2_norm").map_err(map_sqlx)?;
            let blob: Vec<u8> = row.try_get("vector_blob").map_err(map_sqlx)?;
            if let Some(sim) = cosine_from_le_bytes(embedding.vector, query_norm, &blob, row_norm) {
                scored.push((parse_id(&msg_str)?, parse_id(&acc_str)?, sim));
            }
        }

        scored.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        scored.truncate(limit as usize);

        let hits = scored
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
            .collect();
        Ok(hits)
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
        let lexical_hits = self.search_lexical(query, candidate_limit).await?;
        let vector_hits = if let Some(q_emb) = embedding {
            let effective_accounts = self.resolve_query_accounts(query).await?;
            self.search_vector(&effective_accounts, q_emb, candidate_limit)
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
        let payload_json = to_json(saved)?;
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
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_saved_search(&self, id: &str) -> StorageResult<Option<SavedSearch>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM saved_searches WHERE id = ?1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_saved_searches(
        &self,
        profile_id: Option<ProfileId>,
    ) -> StorageResult<Vec<SavedSearch>> {
        let rows: Vec<String> = if let Some(pid) = profile_id {
            sqlx::query_scalar(
                "SELECT payload_json FROM saved_searches WHERE profile_id = ?1 ORDER BY name ASC, id ASC",
            )
            .bind(pid.to_string())
            .fetch_all(&self.pool)
            .await
            .map_err(map_sqlx)?
        } else {
            sqlx::query_scalar("SELECT payload_json FROM saved_searches ORDER BY name ASC, id ASC")
                .fetch_all(&self.pool)
                .await
                .map_err(map_sqlx)?
        };
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn delete_saved_search(&self, id: &str) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM saved_searches WHERE id = ?1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }
}

impl SqliteStorage {
    async fn resolve_query_accounts(
        &self,
        query: &SearchQueryAst,
    ) -> StorageResult<Vec<AccountId>> {
        let mut set: HashSet<AccountId> = query.account_ids.iter().copied().collect();
        if let Some(pid) = query.profile_id {
            let rows: Vec<String> = sqlx::query_scalar(
                "SELECT a.id FROM connected_accounts a
                 WHERE EXISTS (SELECT 1 FROM json_each(a.profile_ids_json) WHERE value = ?1)",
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
        Ok(out)
    }

    async fn load_affinity_boosts(
        &self,
        lexical: &[LexicalHit],
        vector: &[VectorHit],
    ) -> StorageResult<HashMap<MessageId, AffinityBoost>> {
        let mut ids: HashSet<MessageId> = HashSet::new();
        for h in lexical {
            ids.insert(h.message_id);
        }
        for h in vector {
            ids.insert(h.message_id);
        }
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
            let id_str: String = row.try_get("id").map_err(map_sqlx)?;
            let received_raw: String = row.try_get("received_at").map_err(map_sqlx)?;
            let is_seen: i32 = row.try_get("is_seen").map_err(map_sqlx)?;
            let sends: i64 = row.try_get("send_count").map_err(map_sqlx)?;
            let recvs: i64 = row.try_get("recv_count").map_err(map_sqlx)?;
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

#[derive(Default)]
struct CompiledSearch {
    fts_match: Option<String>,
    negated_fts: Vec<String>,
    filters: Vec<(SearchFilterField, String)>,
}

fn quote_fts(raw: &str) -> String {
    let escaped = raw.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

fn tokenize_raw_to_fts(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .map(quote_fts)
        .collect();
    tokens.join(" AND ")
}

fn compile_expr(expr: &SearchExpr, out: &mut CompiledSearch) {
    if let Some(clause) = build_fts_clause(expr, out) {
        out.fts_match = Some(match out.fts_match.take() {
            Some(prev) => format!("({prev}) AND ({clause})"),
            None => clause,
        });
    }
}

fn build_fts_clause(expr: &SearchExpr, out: &mut CompiledSearch) -> Option<String> {
    match expr {
        SearchExpr::Term { value } | SearchExpr::Phrase { value } => {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| quote_fts(trimmed))
        }
        SearchExpr::Filter { field, value } => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return None;
            }
            match field {
                SearchFilterField::From | SearchFilterField::To | SearchFilterField::Cc => {
                    Some(format!("participants_text : {}", quote_fts(trimmed)))
                }
                SearchFilterField::Subject => Some(format!("subject : {}", quote_fts(trimmed))),
                other => {
                    out.filters.push((*other, trimmed.to_owned()));
                    None
                }
            }
        }
        SearchExpr::And { children } => {
            let parts: Vec<String> = children
                .iter()
                .filter_map(|c| build_fts_clause(c, out))
                .collect();
            if parts.is_empty() {
                None
            } else if parts.len() == 1 {
                parts.into_iter().next()
            } else {
                Some(format!("({})", parts.join(" AND ")))
            }
        }
        SearchExpr::Or { children } => {
            let parts: Vec<String> = children
                .iter()
                .filter_map(|c| build_fts_clause(c, out))
                .collect();
            if parts.is_empty() {
                None
            } else if parts.len() == 1 {
                parts.into_iter().next()
            } else {
                Some(format!("({})", parts.join(" OR ")))
            }
        }
        SearchExpr::Not { child } => {
            let mut inner = CompiledSearch::default();
            if let Some(neg) = build_fts_clause(child, &mut inner) {
                out.negated_fts.push(neg);
            }
            None
        }
    }
}

fn apply_structured_filters(
    qb: &mut QueryBuilder<Sqlite>,
    filters: &[(SearchFilterField, String)],
) {
    for (field, val) in filters {
        match field {
            SearchFilterField::HasAttachment => {
                let want = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
                qb.push(" AND m.has_attachments = ")
                    .push_bind(i32::from(want));
            }
            SearchFilterField::IsUnread => {
                let want_unread = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
                if want_unread {
                    qb.push(" AND NOT EXISTS (SELECT 1 FROM message_keywords mk WHERE mk.message_id = f.message_id AND mk.keyword = ")
                        .push_bind(Keyword::Seen.as_str().to_owned())
                        .push(")");
                } else {
                    qb.push(" AND EXISTS (SELECT 1 FROM message_keywords mk WHERE mk.message_id = f.message_id AND mk.keyword = ")
                        .push_bind(Keyword::Seen.as_str().to_owned())
                        .push(")");
                }
            }
            SearchFilterField::IsStarred => {
                let want = matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
                if want {
                    qb.push(" AND EXISTS (SELECT 1 FROM message_keywords mk WHERE mk.message_id = f.message_id AND mk.keyword = ")
                        .push_bind(Keyword::Flagged.as_str().to_owned())
                        .push(")");
                }
            }
            SearchFilterField::Before => {
                qb.push(" AND m.received_at < ").push_bind(val.clone());
            }
            SearchFilterField::After => {
                qb.push(" AND m.received_at >= ").push_bind(val.clone());
            }
            SearchFilterField::LargerThan => {
                if let Ok(bytes) = val.parse::<i64>() {
                    qb.push(" AND m.size_bytes > ").push_bind(bytes);
                }
            }
            SearchFilterField::SmallerThan => {
                if let Ok(bytes) = val.parse::<i64>() {
                    qb.push(" AND m.size_bytes < ").push_bind(bytes);
                }
            }
            SearchFilterField::Category => {
                qb.push(" AND m.category = ")
                    .push_bind(val.to_ascii_lowercase());
            }
            SearchFilterField::Container => {
                qb.push(" AND EXISTS (SELECT 1 FROM message_containers mc WHERE mc.message_id = f.message_id AND mc.container_id = ")
                    .push_bind(val.clone())
                    .push(")");
            }
            SearchFilterField::Filename => {
                qb.push(" AND EXISTS (SELECT 1 FROM attachments_fts af WHERE af.message_id = f.message_id AND attachments_fts MATCH ")
                    .push_bind(quote_fts(val))
                    .push(")");
            }
            SearchFilterField::Account => {
                qb.push(" AND f.account_id = ").push_bind(val.clone());
            }
            SearchFilterField::Label
            | SearchFilterField::Profile
            | SearchFilterField::From
            | SearchFilterField::To
            | SearchFilterField::Cc
            | SearchFilterField::Subject => {}
        }
    }
}

fn encode_embedding(embedding: &[f32]) -> StorageResult<(Vec<u8>, f64)> {
    if embedding.is_empty() {
        return Err(StorageError::InvalidInput {
            detail: "embedding vector must not be empty".to_owned(),
        });
    }
    let mut sum_sq = 0.0_f64;
    let mut bytes = Vec::with_capacity(embedding.len().saturating_mul(4));
    for &v in embedding {
        if !v.is_finite() {
            return Err(StorageError::InvalidInput {
                detail: "embedding vector contains non-finite value".to_owned(),
            });
        }
        sum_sq += f64::from(v) * f64::from(v);
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    Ok((bytes, sum_sq.sqrt()))
}

fn cosine_from_le_bytes(query: &[f32], query_norm: f64, blob: &[u8], row_norm: f64) -> Option<f32> {
    if query_norm <= 0.0 || row_norm <= 0.0 || blob.len() != query.len().saturating_mul(4) {
        return None;
    }
    let mut acc0 = 0.0_f64;
    let mut acc1 = 0.0_f64;
    let mut acc2 = 0.0_f64;
    let mut acc3 = 0.0_f64;

    let (q_chunks, q_rem) = query.as_chunks::<4>();
    let (b_chunks, b_rem) = blob.as_chunks::<16>();
    for (qc, bc) in q_chunks.iter().zip(b_chunks.iter()) {
        let v0 = f32::from_le_bytes([bc[0], bc[1], bc[2], bc[3]]);
        let v1 = f32::from_le_bytes([bc[4], bc[5], bc[6], bc[7]]);
        let v2 = f32::from_le_bytes([bc[8], bc[9], bc[10], bc[11]]);
        let v3 = f32::from_le_bytes([bc[12], bc[13], bc[14], bc[15]]);
        acc0 += f64::from(qc[0]) * f64::from(v0);
        acc1 += f64::from(qc[1]) * f64::from(v1);
        acc2 += f64::from(qc[2]) * f64::from(v2);
        acc3 += f64::from(qc[3]) * f64::from(v3);
    }

    let mut dot = acc0 + acc1 + acc2 + acc3;
    let (b_tail, _) = b_rem.as_chunks::<4>();
    for (&q, &b) in q_rem.iter().zip(b_tail.iter()) {
        let v = f32::from_le_bytes(b);
        dot += f64::from(q) * f64::from(v);
    }
    let sim = (dot / (query_norm * row_norm)) as f32;
    sim.is_finite().then_some(sim)
}
