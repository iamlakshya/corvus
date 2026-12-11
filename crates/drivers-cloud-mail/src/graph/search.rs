//! Injection-safe Microsoft Graph `$filter` (OData) and `$search` (KQL) query
//! translation and remote search execution.

use chrono::{DateTime, NaiveDate, Utc};
use core_model::{SearchExpr, SearchFilterField, SearchQueryAst};
use engine::{DriverCtx, DriverResult};
use reqwest::Method;
use runtime_net::TokenRefreshBackend;
use serde::Deserialize;

use crate::common::{
    encode_path_segment, is_falsy_flag, require_non_empty_segment, strip_control_chars,
};
use crate::graph::client::{GraphClient, GraphRequest, GraphRequestOptions};

#[derive(Debug, Deserialize)]
struct GraphSearchIdItem {
    id: String,
}

#[derive(Debug, Deserialize)]
struct GraphSearchListResponse {
    #[serde(default)]
    value: Vec<GraphSearchIdItem>,
}

/// Translated Microsoft Graph query plan (`$filter` or `$search` + optional folder scope).
///
/// Microsoft Graph forbids sending `$search` and `$filter` together on `/messages`,
/// so structured-only queries compile cleanly to OData `$filter` while free-text,
/// phrase, or boolean `OR`/`NOT` queries compile to KQL `$search`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphSearchPlan {
    Filter {
        filter: String,
        folder_scope: Option<String>,
    },
    Search {
        search: String,
        folder_scope: Option<String>,
    },
    Unfiltered {
        folder_scope: Option<String>,
    },
}

/// Executes a remote server search via Microsoft Graph `$filter` or `$search`.
pub async fn server_search<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    query: &SearchQueryAst,
) -> DriverResult<Vec<String>> {
    let plan = translate_graph_search_query(query);
    let top = query.limit.clamp(1, 250).to_string();

    let (folder_scope, params, eventual_consistency) = match &plan {
        GraphSearchPlan::Filter {
            filter,
            folder_scope,
        } => (
            folder_scope.as_deref(),
            vec![
                ("$select", "id"),
                ("$top", top.as_str()),
                ("$filter", filter.as_str()),
            ],
            false,
        ),
        GraphSearchPlan::Search {
            search,
            folder_scope,
        } => (
            folder_scope.as_deref(),
            vec![
                ("$select", "id"),
                ("$top", top.as_str()),
                ("$search", search.as_str()),
            ],
            true,
        ),
        GraphSearchPlan::Unfiltered { folder_scope } => (
            folder_scope.as_deref(),
            vec![("$select", "id"), ("$top", top.as_str())],
            false,
        ),
    };

    let path = match folder_scope {
        Some(folder) if !folder.trim().is_empty() => {
            let folder_id = require_non_empty_segment("Microsoft Graph mail folder", folder)?;
            format!("mailFolders/{}/messages", encode_path_segment(folder_id))
        }
        _ => "messages".to_owned(),
    };
    let url = client.mailbox_url(&path, &params)?;

    let resp: GraphSearchListResponse = client
        .request_json(
            ctx,
            GraphRequest::new(Method::GET, &url, "search", &path).with_options(
                GraphRequestOptions {
                    eventual_consistency,
                    ..GraphRequestOptions::default()
                },
            ),
        )
        .await?;

    Ok(resp.value.into_iter().map(|m| m.id).collect())
}

/// Translates a canonical [`SearchQueryAst`] into a [`GraphSearchPlan`] choosing
/// between OData `$filter` (for pure structured filters) and KQL `$search` (for
/// free-text / phrases / `OR` / `NOT` expressions).
#[must_use]
pub fn translate_graph_search_query(query: &SearchQueryAst) -> GraphSearchPlan {
    let Some(ref expr) = query.expr else {
        let trimmed = strip_control_chars(query.raw_query.trim());
        if trimmed.is_empty() {
            return GraphSearchPlan::Unfiltered { folder_scope: None };
        }
        return GraphSearchPlan::Search {
            search: format!("\"{}\"", escape_kql(&trimmed)),
            folder_scope: None,
        };
    };

    let mut folder_scope: Option<String> = None;
    let mut filter_clauses: Vec<String> = Vec::new();
    if try_collect_odata_filters(expr, &mut folder_scope, &mut filter_clauses) {
        if filter_clauses.is_empty() {
            return GraphSearchPlan::Unfiltered { folder_scope };
        }
        return GraphSearchPlan::Filter {
            filter: filter_clauses.join(" and "),
            folder_scope,
        };
    }

    let mut kql_folder_scope: Option<String> = None;
    let kql = build_kql(expr, &mut kql_folder_scope);
    if kql.is_empty() {
        GraphSearchPlan::Unfiltered {
            folder_scope: kql_folder_scope,
        }
    } else {
        GraphSearchPlan::Search {
            search: format!("\"{}\"", escape_kql(&kql)),
            folder_scope: kql_folder_scope,
        }
    }
}

fn try_collect_odata_filters(
    expr: &SearchExpr,
    folder_scope: &mut Option<String>,
    clauses: &mut Vec<String>,
) -> bool {
    match expr {
        SearchExpr::And { children } => children
            .iter()
            .all(|child| try_collect_odata_filters(child, folder_scope, clauses)),
        SearchExpr::Filter { field, value } => {
            let trimmed = value.trim();
            match field {
                SearchFilterField::Container => {
                    if !trimmed.is_empty() {
                        *folder_scope = Some(trimmed.to_owned());
                    }
                    true
                }
                SearchFilterField::Account | SearchFilterField::Profile => true,
                SearchFilterField::IsUnread => {
                    let is_read = is_falsy_flag(trimmed);
                    clauses.push(format!("isRead eq {is_read}"));
                    true
                }
                SearchFilterField::HasAttachment => {
                    let has_att = !is_falsy_flag(trimmed);
                    clauses.push(format!("hasAttachments eq {has_att}"));
                    true
                }
                SearchFilterField::IsStarred => {
                    let status = if is_falsy_flag(trimmed) {
                        "notFlagged"
                    } else {
                        "flagged"
                    };
                    clauses.push(format!("flag/flagStatus eq '{status}'"));
                    true
                }
                SearchFilterField::From => {
                    let escaped = escape_odata_str(trimmed);
                    if escaped.is_empty() {
                        return false;
                    }
                    clauses.push(format!("from/emailAddress/address eq '{escaped}'"));
                    true
                }
                SearchFilterField::Before => {
                    let Some(ts) = normalize_odata_timestamp(trimmed) else {
                        return false;
                    };
                    clauses.push(format!("receivedDateTime lt {ts}"));
                    true
                }
                SearchFilterField::After => {
                    let Some(ts) = normalize_odata_timestamp(trimmed) else {
                        return false;
                    };
                    clauses.push(format!("receivedDateTime ge {ts}"));
                    true
                }
                SearchFilterField::Category | SearchFilterField::Label => {
                    let escaped = escape_odata_str(trimmed);
                    if escaped.is_empty() {
                        return false;
                    }
                    clauses.push(format!("categories/any(c:c eq '{escaped}')"));
                    true
                }
                // Free-text or KQL-native fields use `$search`.
                SearchFilterField::To
                | SearchFilterField::Cc
                | SearchFilterField::Subject
                | SearchFilterField::Filename
                | SearchFilterField::LargerThan
                | SearchFilterField::SmallerThan => false,
            }
        }
        SearchExpr::Or { .. }
        | SearchExpr::Not { .. }
        | SearchExpr::Term { .. }
        | SearchExpr::Phrase { .. } => false,
    }
}

fn build_kql(expr: &SearchExpr, folder_scope: &mut Option<String>) -> String {
    match expr {
        SearchExpr::And { children } => {
            let parts: Vec<String> = children
                .iter()
                .map(|c| build_kql(c, folder_scope))
                .filter(|s| !s.is_empty())
                .collect();
            parts.join(" AND ")
        }
        SearchExpr::Or { children } => {
            let parts: Vec<String> = children
                .iter()
                .map(|c| build_kql(c, folder_scope))
                .filter(|s| !s.is_empty())
                .collect();
            match parts.len() {
                0 => String::new(),
                1 => parts[0].clone(),
                _ => format!("({})", parts.join(" OR ")),
            }
        }
        SearchExpr::Not { child } => {
            let inner = build_kql(child, folder_scope);
            if inner.is_empty() {
                String::new()
            } else {
                format!("NOT ({inner})")
            }
        }
        SearchExpr::Term { value } => format_kql_token(value),
        SearchExpr::Phrase { value } => format_kql_phrase(value),
        SearchExpr::Filter { field, value } => {
            let trimmed = value.trim();
            match field {
                SearchFilterField::Container => {
                    if !trimmed.is_empty() {
                        *folder_scope = Some(trimmed.to_owned());
                    }
                    String::new()
                }
                SearchFilterField::Account | SearchFilterField::Profile => String::new(),
                SearchFilterField::From => format_kql_field("from", trimmed),
                SearchFilterField::To => format_kql_field("to", trimmed),
                SearchFilterField::Cc => format_kql_field("cc", trimmed),
                SearchFilterField::Subject => format_kql_field("subject", trimmed),
                SearchFilterField::Filename => format_kql_field("attachment", trimmed),
                SearchFilterField::HasAttachment => {
                    if is_falsy_flag(trimmed) {
                        "hasAttachments:false".to_owned()
                    } else {
                        "hasAttachments:true".to_owned()
                    }
                }
                SearchFilterField::IsUnread => {
                    if is_falsy_flag(trimmed) {
                        "isRead:true".to_owned()
                    } else {
                        "isRead:false".to_owned()
                    }
                }
                SearchFilterField::IsStarred => {
                    if is_falsy_flag(trimmed) {
                        "NOT isFlagged:true".to_owned()
                    } else {
                        "isFlagged:true".to_owned()
                    }
                }
                SearchFilterField::Before => normalize_odata_timestamp(trimmed).map_or_else(
                    || format_kql_field("received<", trimmed),
                    |ts| format!("received<{ts}"),
                ),
                SearchFilterField::After => normalize_odata_timestamp(trimmed).map_or_else(
                    || format_kql_field("received>=", trimmed),
                    |ts| format!("received>={ts}"),
                ),
                SearchFilterField::LargerThan => format_kql_scalar("size>", trimmed),
                SearchFilterField::SmallerThan => format_kql_scalar("size<", trimmed),
                SearchFilterField::Category | SearchFilterField::Label => {
                    format_kql_field("category", trimmed)
                }
            }
        }
    }
}

fn escape_odata_str(raw: &str) -> String {
    strip_control_chars(raw).replace('\'', "''")
}

/// Escapes backslashes FIRST, then double quotes, preventing `\"` breakout from `$search="..."`.
fn escape_kql(raw: &str) -> String {
    strip_control_chars(raw)
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn format_kql_phrase(raw: &str) -> String {
    let cleaned = strip_control_chars(raw.trim()).replace(['\'', '"'], "");
    if cleaned.is_empty() {
        String::new()
    } else {
        format!("'{cleaned}'")
    }
}

fn format_kql_token(raw: &str) -> String {
    let cleaned = strip_control_chars(raw.trim());
    if cleaned.is_empty() {
        return String::new();
    }
    let is_kql_operator = matches!(cleaned.as_str(), "AND" | "OR" | "NOT");
    let has_meta = cleaned.chars().any(|c| {
        c.is_whitespace() || matches!(c, '(' | ')' | ':' | '"' | '\'' | '\\' | '<' | '>' | '=')
    });
    if is_kql_operator || has_meta {
        format_kql_phrase(&cleaned)
    } else {
        cleaned
    }
}

fn format_kql_field(prefix: &str, value: &str) -> String {
    let token = format_kql_token(value);
    if token.is_empty() {
        String::new()
    } else if prefix.ends_with('<') || prefix.ends_with('=') {
        format!("{prefix}{token}")
    } else {
        format!("{prefix}:{token}")
    }
}

fn format_kql_scalar(prefix: &str, value: &str) -> String {
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    if cleaned.is_empty() {
        String::new()
    } else {
        format!("{prefix}{cleaned}")
    }
}

/// Strictly parses an ISO-8601 / RFC 3339 timestamp or `YYYY-MM-DD` / `YYYY/MM/DD` date
/// into canonical UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`), returning `None` on invalid input
/// so untrusted strings can NEVER inject OData `$filter` operators.
fn normalize_odata_timestamp(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(
            dt.with_timezone(&Utc)
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
        );
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
        .or_else(|_| NaiveDate::parse_from_str(trimmed, "%Y/%m/%d"))
    {
        return Some(format!("{}T00:00:00Z", date.format("%Y-%m-%d")));
    }
    None
}
