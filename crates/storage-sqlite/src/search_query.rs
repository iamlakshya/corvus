use chrono::NaiveDate;
use core_model::{Keyword, SearchExpr, SearchFilterField, SearchQueryAst};
use sqlx::{QueryBuilder, Sqlite};
use storage_core::{StorageError, StorageResult};

use crate::codec::{fmt_ts, parse_ts};

#[derive(Default)]
pub(crate) struct CompiledSearch {
    pub(crate) fts_match: Option<String>,
    pub(crate) negated_fts: Vec<String>,
    pub(crate) filters: Vec<(SearchFilterField, String, bool)>,
}

pub(crate) fn compile_query(query: &SearchQueryAst) -> CompiledSearch {
    let mut compiled = CompiledSearch::default();
    if let Some(expr) = &query.expr {
        if let Some(clause) = build_fts_clause(expr, &mut compiled) {
            compiled.fts_match = Some(clause);
        }
    } else {
        let fallback = tokenize_raw_to_fts(&query.raw_query);
        if !fallback.is_empty() {
            compiled.fts_match = Some(fallback);
        }
    }
    compiled
}

fn quote_fts(raw: &str) -> Option<String> {
    let cleaned = raw.replace('\0', "");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let escaped = trimmed.replace('"', "\"\"");
    Some(format!("\"{escaped}\""))
}

fn tokenize_raw_to_fts(raw: &str) -> String {
    let tokens: Vec<String> = raw.split_whitespace().filter_map(quote_fts).collect();
    tokens.join(" AND ")
}

fn build_fts_clause(expr: &SearchExpr, out: &mut CompiledSearch) -> Option<String> {
    match expr {
        SearchExpr::Term { value } | SearchExpr::Phrase { value } => quote_fts(value),
        SearchExpr::Filter { field, value } => {
            let cleaned = value.replace('\0', "");
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                return None;
            }
            match field {
                SearchFilterField::From | SearchFilterField::To | SearchFilterField::Cc => {
                    quote_fts(trimmed).map(|q| format!("participants_text : {q}"))
                }
                SearchFilterField::Subject => quote_fts(trimmed).map(|q| format!("subject : {q}")),
                other => {
                    out.filters.push((*other, trimmed.to_owned(), false));
                    None
                }
            }
        }
        SearchExpr::And { children } => combine_fts_children(children, " AND ", out),
        SearchExpr::Or { children } => combine_fts_children(children, " OR ", out),
        SearchExpr::Not { child } => {
            let mut inner = CompiledSearch::default();
            if let Some(neg) = build_fts_clause(child, &mut inner) {
                out.negated_fts.push(neg);
            }
            for (field, val, negated) in inner.filters {
                out.filters.push((field, val, !negated));
            }
            None
        }
    }
}

fn combine_fts_children(
    children: &[SearchExpr],
    op: &str,
    out: &mut CompiledSearch,
) -> Option<String> {
    let parts: Vec<String> = children
        .iter()
        .filter_map(|c| build_fts_clause(c, out))
        .collect();
    match parts.len() {
        0 => None,
        1 => parts.into_iter().next(),
        _ => Some(format!("({})", parts.join(op))),
    }
}

fn parse_bool_flag(val: &str) -> bool {
    matches!(val.to_ascii_lowercase().as_str(), "true" | "1" | "yes")
}

fn normalize_filter_ts(val: &str) -> String {
    if let Ok(dt) = parse_ts(val) {
        return fmt_ts(dt);
    }
    if let Ok(date) = NaiveDate::parse_from_str(val, "%Y-%m-%d")
        && let Some(naive_dt) = date.and_hms_opt(0, 0, 0)
    {
        return fmt_ts(naive_dt.and_utc());
    }
    val.to_owned()
}

fn push_keyword_filter(qb: &mut QueryBuilder<Sqlite>, keyword: Keyword, want_present: bool) {
    let clause = if want_present {
        " AND EXISTS (SELECT 1 FROM message_keywords mk WHERE mk.message_id = f.message_id AND mk.keyword = "
    } else {
        " AND NOT EXISTS (SELECT 1 FROM message_keywords mk WHERE mk.message_id = f.message_id AND mk.keyword = "
    };
    qb.push(clause)
        .push_bind(keyword.as_str().to_owned())
        .push(")");
}

pub(crate) fn apply_structured_filters(
    qb: &mut QueryBuilder<Sqlite>,
    filters: &[(SearchFilterField, String, bool)],
) {
    for (field, val, negated) in filters {
        let neg = *negated;
        match field {
            SearchFilterField::HasAttachment => {
                let want = parse_bool_flag(val) ^ neg;
                qb.push(" AND m.has_attachments = ")
                    .push_bind(i32::from(want));
            }
            SearchFilterField::IsUnread => {
                let want_unread = parse_bool_flag(val) ^ neg;
                push_keyword_filter(qb, Keyword::Seen, !want_unread);
            }
            SearchFilterField::IsStarred => {
                let want_starred = parse_bool_flag(val) ^ neg;
                push_keyword_filter(qb, Keyword::Flagged, want_starred);
            }
            SearchFilterField::Before => {
                let op = if neg {
                    " AND m.received_at >= "
                } else {
                    " AND m.received_at < "
                };
                qb.push(op).push_bind(normalize_filter_ts(val));
            }
            SearchFilterField::After => {
                let op = if neg {
                    " AND m.received_at < "
                } else {
                    " AND m.received_at >= "
                };
                qb.push(op).push_bind(normalize_filter_ts(val));
            }
            SearchFilterField::LargerThan => {
                if let Ok(bytes) = val.parse::<i64>() {
                    let op = if neg {
                        " AND m.size_bytes <= "
                    } else {
                        " AND m.size_bytes > "
                    };
                    qb.push(op).push_bind(bytes);
                }
            }
            SearchFilterField::SmallerThan => {
                if let Ok(bytes) = val.parse::<i64>() {
                    let op = if neg {
                        " AND m.size_bytes >= "
                    } else {
                        " AND m.size_bytes < "
                    };
                    qb.push(op).push_bind(bytes);
                }
            }
            SearchFilterField::Category => {
                let op = if neg {
                    " AND m.category != "
                } else {
                    " AND m.category = "
                };
                qb.push(op).push_bind(val.to_ascii_lowercase());
            }
            SearchFilterField::Container => {
                let prefix = if neg {
                    " AND NOT EXISTS "
                } else {
                    " AND EXISTS "
                };
                qb.push(prefix)
                    .push("(SELECT 1 FROM message_containers mc WHERE mc.message_id = f.message_id AND mc.container_id = ")
                    .push_bind(val.clone())
                    .push(")");
            }
            SearchFilterField::Filename => {
                if let Some(fts_name) = quote_fts(val) {
                    let prefix = if neg {
                        " AND NOT EXISTS "
                    } else {
                        " AND EXISTS "
                    };
                    qb.push(prefix)
                        .push("(SELECT 1 FROM attachments_fts af WHERE af.message_id = f.message_id AND attachments_fts MATCH ")
                        .push_bind(fts_name)
                        .push(")");
                }
            }
            SearchFilterField::Account => {
                let op = if neg {
                    " AND f.account_id != "
                } else {
                    " AND f.account_id = "
                };
                qb.push(op).push_bind(val.clone());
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

pub(crate) fn encode_embedding(embedding: &[f32]) -> StorageResult<(Vec<u8>, f64)> {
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

pub(crate) fn cosine_from_le_bytes(
    query: &[f32],
    query_norm: f64,
    blob: &[u8],
    row_norm: f64,
) -> Option<f32> {
    if query_norm <= 0.0 || row_norm <= 0.0 || blob.len() != query.len().saturating_mul(4) {
        return None;
    }
    let mut acc = [0.0_f64; 4];
    let (q_chunks, q_rem) = query.as_chunks::<4>();
    let (b_chunks, b_rem) = blob.as_chunks::<16>();
    for (qc, bc) in q_chunks.iter().zip(b_chunks.iter()) {
        for i in 0..4 {
            let off = i * 4;
            let v = f32::from_le_bytes([bc[off], bc[off + 1], bc[off + 2], bc[off + 3]]);
            acc[i] += f64::from(qc[i]) * f64::from(v);
        }
    }
    let mut dot = acc[0] + acc[1] + acc[2] + acc[3];
    let (b_tail, _) = b_rem.as_chunks::<4>();
    for (&q, &b) in q_rem.iter().zip(b_tail.iter()) {
        dot += f64::from(q) * f64::from(f32::from_le_bytes(b));
    }
    let sim = (dot / (query_norm * row_norm)) as f32;
    sim.is_finite().then_some(sim)
}
