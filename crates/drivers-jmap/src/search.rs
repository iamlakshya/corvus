//! RFC 8621 `Email/query` remote search compiler translating [`SearchQueryAst`]
//! into JMAP `FilterCondition` / `FilterOperator` trees with monotonic superset
//! polarity preservation under nested `NOT`.

use std::collections::HashMap;

use chrono::{DateTime, NaiveDate, TimeZone as _, Utc};
use core_model::{SearchExpr, SearchFilterField, SearchQueryAst};
use engine::{DriverCtx, DriverError, DriverResult};
use serde::{Deserialize, Serialize};

use crate::client::{Invocation, JmapClient};
use crate::session::{CAPABILITY_CORE, CAPABILITY_MAIL};
use crate::sync::{JmapMailbox, fetch_mailboxes};

/// Default search page size when `SearchQueryAst::limit` is `0`.
const DEFAULT_SEARCH_LIMIT: u32 = 50;

/// RFC 8620 Section 1.3 maximum `UnsignedInt` (`2^53 - 1`, IEEE 754 safe integer ceiling).
const JMAP_MAX_UNSIGNED_INT: u64 = (1u64 << 53) - 1;

/// RFC 8621 Section 4.4.1 `Email/query` filter node (`FilterOperator` or `FilterCondition`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JmapEmailFilter {
    Operator(FilterOperator),
    Condition(Box<FilterCondition>),
}

/// RFC 8621 `FilterOperator` (`AND`, `OR`, `NOT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterOperator {
    pub operator: String,
    pub conditions: Vec<JmapEmailFilter>,
}

/// RFC 8621 Section 4.4.1 `FilterCondition` for `Email/query`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterCondition {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_mailbox: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_mailbox_other_than: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_keyword: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_keyword: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attachment: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// Three-valued compiled filter preserving superset semantics even under `NOT(...)`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledFilter {
    /// Matches every message (unconstrained / cannot narrow safely).
    All,
    /// Matches no messages.
    Nothing,
    /// Exact or superset JMAP filter node.
    Some(JmapEmailFilter),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Polarity {
    Positive,
    Negative,
}

impl Polarity {
    const fn flip(self) -> Self {
        match self {
            Self::Positive => Self::Negative,
            Self::Negative => Self::Positive,
        }
    }
}

/// Mailbox lookup context used when compiling container/role filters and spam/trash exclusions.
#[derive(Debug, Default)]
pub struct MailboxSearchLookup {
    by_role_or_name: HashMap<String, String>,
    spam_trash_ids: Vec<String>,
}

impl MailboxSearchLookup {
    /// Constructs a lookup index from fetched [`JmapMailbox`] records.
    #[must_use]
    pub fn from_mailboxes(mailboxes: &[JmapMailbox]) -> Self {
        let mut by_role_or_name = HashMap::new();
        let mut spam_trash_ids = Vec::new();
        for mbx in mailboxes {
            by_role_or_name.insert(mbx.id.to_ascii_lowercase(), mbx.id.clone());
            by_role_or_name.insert(mbx.name.to_ascii_lowercase(), mbx.id.clone());
            if let Some(ref role) = mbx.role {
                let norm = role.to_ascii_lowercase();
                by_role_or_name.insert(norm.clone(), mbx.id.clone());
                if norm == "trash" || norm == "junk" {
                    spam_trash_ids.push(mbx.id.clone());
                }
            }
        }
        Self {
            by_role_or_name,
            spam_trash_ids,
        }
    }

    fn resolve_mailbox(&self, value: &str) -> String {
        let key = value.trim().to_ascii_lowercase();
        self.by_role_or_name
            .get(&key)
            .cloned()
            .unwrap_or_else(|| value.trim().to_owned())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailQueryResponse {
    ids: Vec<String>,
}

/// Compiles a [`SearchQueryAst`] into an optional RFC 8621 [`JmapEmailFilter`].
#[must_use]
pub fn compile_search_filter(
    query: &SearchQueryAst,
    lookup: &MailboxSearchLookup,
) -> Option<JmapEmailFilter> {
    match compile_search_query(query, lookup) {
        CompiledFilter::All => None,
        CompiledFilter::Nothing => Some(JmapEmailFilter::Condition(Box::new(FilterCondition {
            min_size: Some(JMAP_MAX_UNSIGNED_INT),
            ..FilterCondition::default()
        }))),
        CompiledFilter::Some(filter) => Some(filter),
    }
}

fn compile_search_query(query: &SearchQueryAst, lookup: &MailboxSearchLookup) -> CompiledFilter {
    let mut parts = Vec::new();

    if !query.include_spam_trash && !lookup.spam_trash_ids.is_empty() {
        parts.push(JmapEmailFilter::Condition(Box::new(FilterCondition {
            in_mailbox_other_than: Some(lookup.spam_trash_ids.clone()),
            ..FilterCondition::default()
        })));
    }

    if let Some(ref expr) = query.expr {
        match compile_expr(expr, lookup, Polarity::Positive) {
            CompiledFilter::All => {}
            CompiledFilter::Nothing => return CompiledFilter::Nothing,
            CompiledFilter::Some(filter) => parts.push(filter),
        }
    } else if !query.raw_query.trim().is_empty() {
        parts.push(JmapEmailFilter::Condition(Box::new(FilterCondition {
            text: Some(query.raw_query.trim().to_owned()),
            ..FilterCondition::default()
        })));
    }

    combine_operator("AND", parts, CompiledFilter::All)
}

fn compile_expr(
    expr: &SearchExpr,
    lookup: &MailboxSearchLookup,
    polarity: Polarity,
) -> CompiledFilter {
    match expr {
        SearchExpr::And { children } => {
            let mut compiled = Vec::new();
            for child in children {
                match compile_expr(child, lookup, polarity) {
                    CompiledFilter::All => {}
                    CompiledFilter::Nothing => return CompiledFilter::Nothing,
                    CompiledFilter::Some(f) => compiled.push(f),
                }
            }
            combine_operator("AND", compiled, CompiledFilter::All)
        }
        SearchExpr::Or { children } => {
            let mut compiled = Vec::new();
            for child in children {
                match compile_expr(child, lookup, polarity) {
                    CompiledFilter::All => return CompiledFilter::All,
                    CompiledFilter::Nothing => {}
                    CompiledFilter::Some(f) => compiled.push(f),
                }
            }
            combine_operator("OR", compiled, CompiledFilter::Nothing)
        }
        SearchExpr::Not { child } => match compile_expr(child, lookup, polarity.flip()) {
            CompiledFilter::All => CompiledFilter::Nothing,
            CompiledFilter::Nothing => CompiledFilter::All,
            CompiledFilter::Some(inner) => {
                CompiledFilter::Some(JmapEmailFilter::Operator(FilterOperator {
                    operator: "NOT".to_owned(),
                    conditions: vec![inner],
                }))
            }
        },
        SearchExpr::Term { value } | SearchExpr::Phrase { value } => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                CompiledFilter::All
            } else {
                CompiledFilter::Some(JmapEmailFilter::Condition(Box::new(FilterCondition {
                    text: Some(trimmed.to_owned()),
                    ..FilterCondition::default()
                })))
            }
        }
        SearchExpr::Filter { field, value } => compile_field(*field, value, lookup, polarity),
    }
}

fn combine_operator(
    op: &str,
    mut conditions: Vec<JmapEmailFilter>,
    empty_fallback: CompiledFilter,
) -> CompiledFilter {
    match conditions.len() {
        0 => empty_fallback,
        1 => conditions
            .pop()
            .map_or(empty_fallback, CompiledFilter::Some),
        _ => CompiledFilter::Some(JmapEmailFilter::Operator(FilterOperator {
            operator: op.to_owned(),
            conditions,
        })),
    }
}

fn compile_field(
    field: SearchFilterField,
    raw_value: &str,
    lookup: &MailboxSearchLookup,
    polarity: Polarity,
) -> CompiledFilter {
    let val = raw_value.trim();
    match field {
        SearchFilterField::From => cond(FilterCondition {
            from: Some(val.to_owned()),
            ..FilterCondition::default()
        }),
        SearchFilterField::To => cond(FilterCondition {
            to: Some(val.to_owned()),
            ..FilterCondition::default()
        }),
        SearchFilterField::Cc => cond(FilterCondition {
            cc: Some(val.to_owned()),
            ..FilterCondition::default()
        }),
        SearchFilterField::Subject => cond(FilterCondition {
            subject: Some(val.to_owned()),
            ..FilterCondition::default()
        }),
        SearchFilterField::Container => {
            if val.is_empty() {
                unknown_for_polarity(polarity)
            } else {
                cond(FilterCondition {
                    in_mailbox: Some(lookup.resolve_mailbox(val)),
                    ..FilterCondition::default()
                })
            }
        }
        SearchFilterField::Label => {
            if let Some(mbx_id) = lookup.by_role_or_name.get(&val.to_ascii_lowercase()) {
                cond(FilterCondition {
                    in_mailbox: Some(mbx_id.clone()),
                    ..FilterCondition::default()
                })
            } else {
                cond(FilterCondition {
                    has_keyword: Some(val.to_owned()),
                    ..FilterCondition::default()
                })
            }
        }
        SearchFilterField::HasAttachment => {
            let expected = parse_bool_flag(val).unwrap_or(true);
            cond(FilterCondition {
                has_attachment: Some(expected),
                ..FilterCondition::default()
            })
        }
        SearchFilterField::Filename => {
            // RFC 8621 core FilterCondition lacks exact `filename` filtering.
            // Preserve monotonic superset: in positive context approximate with `text`;
            // in negative context (inside NOT) drop to `Nothing` so NOT(Nothing) == All (never drops true hits).
            match polarity {
                Polarity::Positive => cond(FilterCondition {
                    text: Some(val.to_owned()),
                    ..FilterCondition::default()
                }),
                Polarity::Negative => CompiledFilter::Nothing,
            }
        }
        SearchFilterField::IsUnread => {
            let unread = parse_bool_flag(val).unwrap_or(true);
            if unread {
                cond(FilterCondition {
                    not_keyword: Some("$seen".to_owned()),
                    ..FilterCondition::default()
                })
            } else {
                cond(FilterCondition {
                    has_keyword: Some("$seen".to_owned()),
                    ..FilterCondition::default()
                })
            }
        }
        SearchFilterField::IsStarred => {
            let starred = parse_bool_flag(val).unwrap_or(true);
            if starred {
                cond(FilterCondition {
                    has_keyword: Some("$flagged".to_owned()),
                    ..FilterCondition::default()
                })
            } else {
                cond(FilterCondition {
                    not_keyword: Some("$flagged".to_owned()),
                    ..FilterCondition::default()
                })
            }
        }
        SearchFilterField::Before => match parse_jmap_utc_timestamp(val) {
            Some(ts) => cond(FilterCondition {
                before: Some(ts),
                ..FilterCondition::default()
            }),
            None => unknown_for_polarity(polarity),
        },
        SearchFilterField::After => match parse_jmap_utc_timestamp(val) {
            Some(ts) => cond(FilterCondition {
                after: Some(ts),
                ..FilterCondition::default()
            }),
            None => unknown_for_polarity(polarity),
        },
        SearchFilterField::LargerThan => match parse_size_bytes(val) {
            Some(bytes) => cond(FilterCondition {
                min_size: Some(bytes),
                ..FilterCondition::default()
            }),
            None => unknown_for_polarity(polarity),
        },
        SearchFilterField::SmallerThan => match parse_size_bytes(val) {
            Some(bytes) => cond(FilterCondition {
                max_size: Some(bytes),
                ..FilterCondition::default()
            }),
            None => unknown_for_polarity(polarity),
        },
        SearchFilterField::Category | SearchFilterField::Account | SearchFilterField::Profile => {
            unknown_for_polarity(polarity)
        }
    }
}

fn cond(condition: FilterCondition) -> CompiledFilter {
    CompiledFilter::Some(JmapEmailFilter::Condition(Box::new(condition)))
}

const fn unknown_for_polarity(polarity: Polarity) -> CompiledFilter {
    match polarity {
        Polarity::Positive => CompiledFilter::All,
        Polarity::Negative => CompiledFilter::Nothing,
    }
}

fn parse_bool_flag(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "" | "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn parse_jmap_utc_timestamp(val: &str) -> Option<String> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(val) {
        return Some(dt.with_timezone(&Utc).to_rfc3339());
    }
    if let Ok(date) = NaiveDate::parse_from_str(val, "%Y-%m-%d")
        && let Some(naive_dt) = date.and_hms_opt(0, 0, 0)
    {
        return Some(Utc.from_utc_datetime(&naive_dt).to_rfc3339());
    }
    None
}

fn parse_size_bytes(val: &str) -> Option<u64> {
    let lower = val.trim().to_ascii_lowercase();
    if let Some(num) = lower.strip_suffix("gb").or_else(|| lower.strip_suffix('g')) {
        return num
            .trim()
            .parse::<u64>()
            .ok()?
            .checked_mul(1024 * 1024 * 1024);
    }
    if let Some(num) = lower.strip_suffix("mb").or_else(|| lower.strip_suffix('m')) {
        return num.trim().parse::<u64>().ok()?.checked_mul(1024 * 1024);
    }
    if let Some(num) = lower.strip_suffix("kb").or_else(|| lower.strip_suffix('k')) {
        return num.trim().parse::<u64>().ok()?.checked_mul(1024);
    }
    lower
        .strip_suffix('b')
        .unwrap_or(&lower)
        .trim()
        .parse::<u64>()
        .ok()
}

/// Executes a server-side `Email/query` search for `query` and returns matching remote email IDs.
pub async fn search_remote(
    client: &JmapClient,
    ctx: &DriverCtx,
    query: &SearchQueryAst,
) -> DriverResult<Vec<String>> {
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let (mailboxes, _) = fetch_mailboxes(client, ctx).await?;
    let lookup = MailboxSearchLookup::from_mailboxes(&mailboxes);
    let filter = match compile_search_query(query, &lookup) {
        CompiledFilter::Nothing => return Ok(Vec::new()),
        CompiledFilter::All => None,
        CompiledFilter::Some(f) => Some(f),
    };
    let limit = if query.limit == 0 {
        DEFAULT_SEARCH_LIMIT
    } else {
        query.limit
    };

    let mut args = serde_json::Map::new();
    args.insert("accountId".to_owned(), serde_json::json!(account_id));
    args.insert(
        "sort".to_owned(),
        serde_json::json!([{ "property": "receivedAt", "isAscending": false }]),
    );
    args.insert("limit".to_owned(), serde_json::json!(limit));
    if let Some(f) = filter {
        let val = serde_json::to_value(f).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize JMAP Email/query filter: {err}"),
        })?;
        args.insert("filter".to_owned(), val);
    }

    let call = Invocation::new("Email/query", serde_json::Value::Object(args), "srch0");
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: EmailQueryResponse = resp.take_method_response("Email/query", "srch0")?;
    Ok(parsed.ids)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core_model::SearchMode;

    use super::*;

    #[test]
    fn compiles_nested_ast_with_spam_trash_exclusion_and_not_filename_superset() {
        let lookup = MailboxSearchLookup::from_mailboxes(&[
            JmapMailbox {
                id: "mbx-inbox".to_owned(),
                name: "Inbox".to_owned(),
                parent_id: None,
                role: Some("inbox".to_owned()),
                sort_order: 1,
                total_emails: 0,
                unread_emails: 0,
                total_threads: 0,
                unread_threads: 0,
                my_rights: None,
                is_subscribed: true,
            },
            JmapMailbox {
                id: "mbx-trash".to_owned(),
                name: "Trash".to_owned(),
                parent_id: None,
                role: Some("trash".to_owned()),
                sort_order: 2,
                total_emails: 0,
                unread_emails: 0,
                total_threads: 0,
                unread_threads: 0,
                my_rights: None,
                is_subscribed: true,
            },
        ]);

        let ast = SearchQueryAst {
            raw_query: "from:alice is:unread larger:5M -filename:secret.pdf".to_owned(),
            mode: SearchMode::Server,
            expr: Some(SearchExpr::And {
                children: vec![
                    SearchExpr::Filter {
                        field: SearchFilterField::From,
                        value: "alice@example.com".to_owned(),
                    },
                    SearchExpr::Filter {
                        field: SearchFilterField::IsUnread,
                        value: "true".to_owned(),
                    },
                    SearchExpr::Filter {
                        field: SearchFilterField::LargerThan,
                        value: "5M".to_owned(),
                    },
                    SearchExpr::Not {
                        child: Box::new(SearchExpr::Filter {
                            field: SearchFilterField::Filename,
                            value: "secret.pdf".to_owned(),
                        }),
                    },
                ],
            }),
            account_ids: Vec::new(),
            profile_id: None,
            include_spam_trash: false,
            limit: 20,
            cursor: None,
        };

        let compiled = compile_search_filter(&ast, &lookup).unwrap();
        let json = serde_json::to_value(&compiled).unwrap();
        assert_eq!(json["operator"], "AND");
        assert_eq!(
            json["conditions"][0]["inMailboxOtherThan"],
            serde_json::json!(["mbx-trash"])
        );
        // Inside AND: from, notKeyword:$seen, minSize:5242880; NOT(filename:...) collapsed safely to All!
        let inner = &json["conditions"][1]["conditions"];
        assert_eq!(inner.as_array().unwrap().len(), 3);
        assert_eq!(inner[0]["from"], "alice@example.com");
        assert_eq!(inner[1]["notKeyword"], "$seen");
        assert_eq!(inner[2]["minSize"], 5 * 1024 * 1024);
    }
}
