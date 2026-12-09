#![forbid(unsafe_code)]

//! Pure PostgreSQL search SQL query compiler (`tsvector` + `pg_trgm`), `pgvector`
//! literal formatter, and cosine similarity fallback helper.

use std::fmt::Write as _;

use chrono::{DateTime, NaiveDate, Utc};
use core_model::{AccountId, ProfileId, SearchExpr, SearchFilterField, SearchQueryAst};
use storage_core::{StorageError, StorageResult};
use uuid::Uuid;

use crate::escape_like_pattern;

/// Parameterized value emitted by [`build_lexical_search_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchParam {
    Text(String),
    Bool(bool),
    Int64(i64),
    Uuid(Uuid),
    UuidArray(Vec<Uuid>),
    Timestamp(DateTime<Utc>),
}

/// Compiled SQL query and ordered parameters for lexical + structured search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQueryPlan {
    pub sql: String,
    pub params: Vec<SearchParam>,
}

/// Formats an `f32` embedding slice as a pgvector text literal (`[0.1,0.2,...]`),
/// rejecting empty slices and non-finite (`NaN`/`inf`) components.
pub fn format_pgvector_literal(embedding: &[f32]) -> StorageResult<String> {
    if embedding.is_empty() {
        return Err(StorageError::InvalidInput {
            detail: "embedding vector must not be empty".to_owned(),
        });
    }
    let mut out = String::with_capacity(embedding.len().saturating_mul(10) + 2);
    out.push('[');
    for (idx, &val) in embedding.iter().enumerate() {
        if !val.is_finite() {
            return Err(StorageError::InvalidInput {
                detail: format!("embedding vector contains non-finite value at index {idx}"),
            });
        }
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{val}");
    }
    out.push(']');
    Ok(out)
}

/// Computes exact cosine similarity in `[-1.0, 1.0]` for fallback when `pgvector` is absent.
#[must_use]
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xd = f64::from(x);
        let yd = f64::from(y);
        dot += xd * yd;
        norm_a += xd * xd;
        norm_b += yd * yd;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom <= f64::EPSILON || !denom.is_finite() {
        0.0
    } else {
        (dot / denom) as f32
    }
}

fn parse_bool_filter(raw: &str) -> bool {
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn parse_timestamp_filter(raw: &str) -> StorageResult<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
        && let Some(naive_dt) = date.and_hms_opt(0, 0, 0)
    {
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive_dt, Utc));
    }
    Err(StorageError::InvalidInput {
        detail: format!("invalid date/timestamp search filter '{raw}'"),
    })
}

/// Maximum supported nesting depth of [`SearchExpr`] boolean trees to prevent
/// stack overflow on adversarial queries.
const MAX_SEARCH_AST_DEPTH: usize = 64;

fn parse_size_bytes_filter(raw: &str) -> StorageResult<i64> {
    let trimmed = raw.trim().to_ascii_uppercase();
    let (num_str, multiplier): (&str, i64) = if let Some(s) = trimmed.strip_suffix("GB") {
        (s, 1024 * 1024 * 1024)
    } else if let Some(s) = trimmed.strip_suffix('G') {
        (s, 1024 * 1024 * 1024)
    } else if let Some(s) = trimmed.strip_suffix("MB") {
        (s, 1024 * 1024)
    } else if let Some(s) = trimmed.strip_suffix('M') {
        (s, 1024 * 1024)
    } else if let Some(s) = trimmed.strip_suffix("KB") {
        (s, 1024)
    } else if let Some(s) = trimmed.strip_suffix('K') {
        (s, 1024)
    } else if let Some(s) = trimmed.strip_suffix('B') {
        (s, 1)
    } else {
        (trimmed.as_str(), 1)
    };
    let base: i64 = num_str
        .trim()
        .parse()
        .map_err(|_| StorageError::InvalidInput {
            detail: format!("invalid byte size filter '{raw}'"),
        })?;
    if base < 0 {
        return Err(StorageError::InvalidInput {
            detail: format!("byte size filter must not be negative: '{raw}'"),
        });
    }
    base.checked_mul(multiplier)
        .ok_or_else(|| StorageError::InvalidInput {
            detail: format!("byte size filter overflows i64: '{raw}'"),
        })
}

fn push_param(params: &mut Vec<SearchParam>, param: SearchParam) -> String {
    params.push(param);
    format!("${}", params.len())
}

fn collect_rank_terms(expr: &SearchExpr, out: &mut Vec<String>) {
    match expr {
        SearchExpr::And { children } | SearchExpr::Or { children } => {
            for child in children {
                collect_rank_terms(child, out);
            }
        }
        SearchExpr::Not { .. } => {}
        SearchExpr::Term { value } | SearchExpr::Phrase { value } => {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
        SearchExpr::Filter {
            field: SearchFilterField::Subject,
            value,
        } => {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
        SearchExpr::Filter { .. } => {}
    }
}

fn compile_expr(
    expr: &SearchExpr,
    params: &mut Vec<SearchParam>,
    depth: usize,
) -> StorageResult<String> {
    if depth > MAX_SEARCH_AST_DEPTH {
        return Err(StorageError::InvalidInput {
            detail: format!("search query exceeds maximum nesting depth ({MAX_SEARCH_AST_DEPTH})"),
        });
    }
    match expr {
        SearchExpr::And { children } => {
            if children.is_empty() {
                return Ok("TRUE".to_owned());
            }
            let parts: Vec<String> = children
                .iter()
                .map(|c| compile_expr(c, params, depth + 1))
                .collect::<StorageResult<_>>()?;
            Ok(format!("({})", parts.join(" AND ")))
        }
        SearchExpr::Or { children } => {
            if children.is_empty() {
                return Ok("FALSE".to_owned());
            }
            let parts: Vec<String> = children
                .iter()
                .map(|c| compile_expr(c, params, depth + 1))
                .collect::<StorageResult<_>>()?;
            Ok(format!("({})", parts.join(" OR ")))
        }
        SearchExpr::Not { child } => {
            let inner = compile_expr(child, params, depth + 1)?;
            Ok(format!("(NOT ({inner}))"))
        }
        SearchExpr::Term { value } => {
            let p_ts = push_param(params, SearchParam::Text(value.clone()));
            let p_like = push_param(params, SearchParam::Text(escape_like_pattern(value)));
            Ok(format!(
                "(idx.search_tsv @@ plainto_tsquery('english', {p_ts}) OR idx.combined_trgm ILIKE {p_like} ESCAPE '\\')"
            ))
        }
        SearchExpr::Phrase { value } => {
            let p_ts = push_param(params, SearchParam::Text(value.clone()));
            let p_like = push_param(params, SearchParam::Text(escape_like_pattern(value)));
            Ok(format!(
                "(idx.search_tsv @@ phraseto_tsquery('english', {p_ts}) OR idx.combined_trgm ILIKE {p_like} ESCAPE '\\')"
            ))
        }
        SearchExpr::Filter { field, value } => compile_filter(*field, value, params),
    }
}

fn compile_filter(
    field: SearchFilterField,
    value: &str,
    params: &mut Vec<SearchParam>,
) -> StorageResult<String> {
    match field {
        SearchFilterField::From | SearchFilterField::To | SearchFilterField::Cc => {
            let col_name = match field {
                SearchFilterField::From => "from_json",
                SearchFilterField::To => "to_json",
                SearchFilterField::Cc => "cc_json",
                _ => unreachable!(),
            };
            let p = push_param(params, SearchParam::Text(escape_like_pattern(value)));
            Ok(format!(
                "((m.id IS NOT NULL AND COALESCE(m.{col_name}::text, '') ILIKE {p} ESCAPE '\\') \
                 OR (m.id IS NULL AND idx.participants_text ILIKE {p} ESCAPE '\\'))"
            ))
        }
        SearchFilterField::Subject => {
            let p = push_param(params, SearchParam::Text(escape_like_pattern(value)));
            Ok(format!("(idx.subject ILIKE {p} ESCAPE '\\')"))
        }
        SearchFilterField::Container => {
            if let Ok(cid) = value.parse::<core_model::ContainerId>() {
                let p = push_param(params, SearchParam::Uuid(cid.as_uuid()));
                Ok(format!("({p} = ANY(m.container_ids))"))
            } else {
                let p = push_param(params, SearchParam::Text(value.to_ascii_lowercase()));
                Ok(format!(
                    "EXISTS (SELECT 1 FROM containers c WHERE c.id = ANY(m.container_ids) AND (LOWER(c.name) = {p} OR LOWER(c.role) = {p} OR LOWER(c.role_override) = {p}))"
                ))
            }
        }
        SearchFilterField::Label => {
            let p_kw = push_param(params, SearchParam::Text(value.to_owned()));
            let p_lower = push_param(params, SearchParam::Text(value.to_ascii_lowercase()));
            Ok(format!(
                "({p_kw} = ANY(m.keywords) OR EXISTS (SELECT 1 FROM labels l WHERE l.account_id = idx.account_id AND LOWER(l.name) = {p_lower} AND l.container_id = ANY(m.container_ids)))"
            ))
        }
        SearchFilterField::HasAttachment => {
            let p = push_param(params, SearchParam::Bool(parse_bool_filter(value)));
            Ok(format!("(COALESCE(m.has_attachments, FALSE) = {p})"))
        }
        SearchFilterField::Filename => {
            let p = push_param(params, SearchParam::Text(escape_like_pattern(value)));
            Ok(format!(
                "EXISTS (SELECT 1 FROM attachments a WHERE a.message_id = idx.message_id AND a.filename ILIKE {p} ESCAPE '\\')"
            ))
        }
        SearchFilterField::IsUnread => {
            if parse_bool_filter(value) {
                Ok("(m.id IS NOT NULL AND NOT ('$seen' = ANY(m.keywords)))".to_owned())
            } else {
                Ok("(m.id IS NOT NULL AND '$seen' = ANY(m.keywords))".to_owned())
            }
        }
        SearchFilterField::IsStarred => {
            if parse_bool_filter(value) {
                Ok("(m.id IS NOT NULL AND '$flagged' = ANY(m.keywords))".to_owned())
            } else {
                Ok("(m.id IS NOT NULL AND NOT ('$flagged' = ANY(m.keywords)))".to_owned())
            }
        }
        SearchFilterField::Before => {
            let p = push_param(
                params,
                SearchParam::Timestamp(parse_timestamp_filter(value)?),
            );
            Ok(format!("(m.received_at < {p})"))
        }
        SearchFilterField::After => {
            let p = push_param(
                params,
                SearchParam::Timestamp(parse_timestamp_filter(value)?),
            );
            Ok(format!("(m.received_at >= {p})"))
        }
        SearchFilterField::LargerThan => {
            let p = push_param(params, SearchParam::Int64(parse_size_bytes_filter(value)?));
            Ok(format!("(m.size_bytes > {p})"))
        }
        SearchFilterField::SmallerThan => {
            let p = push_param(params, SearchParam::Int64(parse_size_bytes_filter(value)?));
            Ok(format!("(m.size_bytes < {p})"))
        }
        SearchFilterField::Category => {
            let p = push_param(params, SearchParam::Text(value.to_ascii_lowercase()));
            Ok(format!("(LOWER(m.signals_json->>'category') = {p})"))
        }
        SearchFilterField::Account => {
            let aid: AccountId = value.parse().map_err(|err| StorageError::InvalidInput {
                detail: format!("invalid account filter '{value}': {err}"),
            })?;
            let p = push_param(params, SearchParam::Uuid(aid.as_uuid()));
            Ok(format!("(idx.account_id = {p})"))
        }
        SearchFilterField::Profile => {
            let pid: ProfileId = value.parse().map_err(|err| StorageError::InvalidInput {
                detail: format!("invalid profile filter '{value}': {err}"),
            })?;
            let p = push_param(params, SearchParam::Uuid(pid.as_uuid()));
            Ok(format!(
                "EXISTS (SELECT 1 FROM connected_accounts ca WHERE ca.id = idx.account_id AND {p} = ANY(ca.profile_ids))"
            ))
        }
    }
}

/// Compiles a [`SearchQueryAst`] into a parameterized PostgreSQL query using weighted
/// `tsvector` ranking (`ts_rank_cd`) combined with `pg_trgm` trigram similarity.
pub fn build_lexical_search_plan(
    query: &SearchQueryAst,
    limit: u32,
) -> StorageResult<SearchQueryPlan> {
    let mut params = Vec::new();
    let mut rank_terms = Vec::new();
    if let Some(expr) = &query.expr {
        collect_rank_terms(expr, &mut rank_terms);
    }
    let rank_text = if !rank_terms.is_empty() {
        rank_terms.join(" ")
    } else {
        query.raw_query.trim().to_owned()
    };

    let p_rank = push_param(&mut params, SearchParam::Text(rank_text.clone()));
    let mut clauses = Vec::new();

    if !query.account_ids.is_empty() {
        let uuids: Vec<Uuid> = query.account_ids.iter().map(AccountId::as_uuid).collect();
        let p_acc = push_param(&mut params, SearchParam::UuidArray(uuids));
        clauses.push(format!("idx.account_id = ANY({p_acc})"));
    }

    if let Some(pid) = query.profile_id {
        let p_pid = push_param(&mut params, SearchParam::Uuid(pid.as_uuid()));
        clauses.push(format!(
            "EXISTS (SELECT 1 FROM connected_accounts ca WHERE ca.id = idx.account_id AND {p_pid} = ANY(ca.profile_ids))"
        ));
    }

    if !query.include_spam_trash {
        clauses.push(
            "(m.id IS NULL OR (NOT ('$junk' = ANY(m.keywords)) AND NOT EXISTS (\
             SELECT 1 FROM containers c WHERE c.id = ANY(m.container_ids) \
             AND COALESCE(c.role_override, c.role) IN ('trash', 'junk'))))"
                .to_owned(),
        );
    }

    if let Some(expr) = &query.expr {
        clauses.push(compile_expr(expr, &mut params, 0)?);
    } else if !rank_text.is_empty() {
        let p_like = push_param(
            &mut params,
            SearchParam::Text(escape_like_pattern(&rank_text)),
        );
        clauses.push(format!(
            "(idx.search_tsv @@ websearch_to_tsquery('english', {p_rank}) OR idx.combined_trgm ILIKE {p_like} ESCAPE '\\')"
        ));
    }

    let where_clause = if clauses.is_empty() {
        "TRUE".to_owned()
    } else {
        clauses.join(" AND ")
    };
    let p_limit = push_param(&mut params, SearchParam::Int64(i64::from(limit)));

    let sql = format!(
        "SELECT idx.message_id, idx.account_id, \
         (COALESCE(ts_rank_cd(idx.search_tsv, websearch_to_tsquery('english', {p_rank})), 0.0)::real \
          + COALESCE(similarity(idx.combined_trgm, {p_rank}), 0.0)::real) AS score \
         FROM message_search_index idx \
         LEFT JOIN messages m ON m.id = idx.message_id \
         WHERE {where_clause} \
         ORDER BY score DESC, idx.message_id ASC \
         LIMIT {p_limit}"
    );

    Ok(SearchQueryPlan { sql, params })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core_model::SearchMode;

    use super::*;

    #[test]
    fn format_pgvector_literal_validates_and_formats_cleanly() {
        assert_eq!(
            format_pgvector_literal(&[0.5, -1.25, 0.0]).unwrap(),
            "[0.5,-1.25,0]"
        );
        assert!(matches!(
            format_pgvector_literal(&[]),
            Err(StorageError::InvalidInput { .. })
        ));
        assert!(matches!(
            format_pgvector_literal(&[0.1, f32::NAN]),
            Err(StorageError::InvalidInput { .. })
        ));
        assert!(matches!(
            format_pgvector_literal(&[f32::INFINITY]),
            Err(StorageError::InvalidInput { .. })
        ));
    }

    #[test]
    fn lexical_search_plan_compiles_ast_with_tsvector_and_pg_trgm() {
        let acc = AccountId::new_v7();
        let query = SearchQueryAst {
            raw_query: "from:alice \"quarterly report\" has:attachment".to_owned(),
            mode: SearchMode::Hybrid,
            expr: Some(SearchExpr::And {
                children: vec![
                    SearchExpr::Filter {
                        field: SearchFilterField::From,
                        value: "alice".to_owned(),
                    },
                    SearchExpr::Phrase {
                        value: "quarterly report".to_owned(),
                    },
                    SearchExpr::Filter {
                        field: SearchFilterField::HasAttachment,
                        value: "true".to_owned(),
                    },
                    SearchExpr::Not {
                        child: Box::new(SearchExpr::Term {
                            value: "draft".to_owned(),
                        }),
                    },
                ],
            }),
            account_ids: vec![acc],
            profile_id: None,
            include_spam_trash: false,
            limit: 25,
            cursor: None,
        };

        let plan = build_lexical_search_plan(&query, 40).unwrap();
        assert!(plan.sql.contains("ts_rank_cd(idx.search_tsv"));
        assert!(plan.sql.contains("similarity(idx.combined_trgm"));
        assert!(plan.sql.contains("phraseto_tsquery('english'"));
        assert!(plan.sql.contains("plainto_tsquery('english'"));
        assert!(plan.sql.contains("idx.account_id = ANY("));
        assert!(plan.sql.contains("NOT ('$junk' = ANY(m.keywords))"));
        assert!(plan.sql.contains("LIMIT $"));
        assert_eq!(plan.params.last(), Some(&SearchParam::Int64(40)));
    }

    #[test]
    fn cosine_similarity_fallback_is_accurate() {
        let identical = cosine_similarity(&[1.0, 2.0, 3.0], &[2.0, 4.0, 6.0]);
        assert!((identical - 1.0).abs() < 1e-6);

        let ortho = cosine_similarity(&[1.0, 0.0], &[0.0, 1.0]);
        assert!(ortho.abs() < 1e-6);

        let opposite = cosine_similarity(&[1.0, 0.0], &[-1.0, 0.0]);
        assert!((opposite + 1.0).abs() < 1e-6);
    }

    #[test]
    fn search_sql_parameterizes_untrusted_input_and_enforces_bounds() {
        let injection = "'; DROP TABLE messages; --";
        let query = SearchQueryAst {
            raw_query: injection.to_owned(),
            mode: SearchMode::Hybrid,
            expr: Some(SearchExpr::And {
                children: vec![
                    SearchExpr::Filter {
                        field: SearchFilterField::From,
                        value: injection.to_owned(),
                    },
                    SearchExpr::Term {
                        value: injection.to_owned(),
                    },
                ],
            }),
            account_ids: Vec::new(),
            profile_id: None,
            include_spam_trash: true,
            limit: 10,
            cursor: None,
        };
        let plan = build_lexical_search_plan(&query, 10).unwrap();
        assert!(!plan.sql.contains("DROP TABLE"));
        assert!(
            plan.sql
                .contains("m.id IS NOT NULL AND COALESCE(m.from_json::text, '')")
        );

        // Reject negative size filters.
        let bad_size = SearchQueryAst {
            expr: Some(SearchExpr::Filter {
                field: SearchFilterField::LargerThan,
                value: "-5MB".to_owned(),
            }),
            ..query.clone()
        };
        assert!(matches!(
            build_lexical_search_plan(&bad_size, 10),
            Err(StorageError::InvalidInput { .. })
        ));

        // Reject excessive AST nesting depth.
        let mut deep = SearchExpr::Term {
            value: "leaf".to_owned(),
        };
        for _ in 0..=MAX_SEARCH_AST_DEPTH {
            deep = SearchExpr::Not {
                child: Box::new(deep),
            };
        }
        let deep_query = SearchQueryAst {
            expr: Some(deep),
            ..query
        };
        assert!(matches!(
            build_lexical_search_plan(&deep_query, 10),
            Err(StorageError::InvalidInput { .. })
        ));
    }
}
