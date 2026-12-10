//! Target-protocol compilers for IMAP SEARCH, JMAP `FilterOperator`/`FilterCondition`,
//! Gmail REST `q=`, and Microsoft Graph `$filter`/`$search` built atop the 3-valued
//! monotonic algebra in [`crate::search::server_algebra`].

use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use core_model::SearchExpr;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::search::local_eval::{parse_bool_str, parse_filter_timestamp};
use crate::search::parser::{RichFilterField, RichSearchExpr, parse_byte_size};
use crate::search::server_algebra::{
    CompiledServerPlan, NnfAtom, ServerQueryPlan, eval_nnf, to_nnf,
};

/// Microsoft Graph search plan separating OData `$filter` and KQL `$search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQueryPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
}

// ---------------------------------------------------------------------------
// 1. IMAP SEARCH Compiler (RFC 3501 / RFC 9051)
// ---------------------------------------------------------------------------

/// Compiles a canonical [`SearchExpr`] into an IMAP `SEARCH` criteria plan.
#[must_use]
pub fn compile_imap_search(expr: &SearchExpr) -> CompiledServerPlan<String> {
    compile_imap_search_rich(&RichSearchExpr::from_core_expr(expr))
}

/// Compiles a [`RichSearchExpr`] into an IMAP `SEARCH` criteria plan.
#[must_use]
pub fn compile_imap_search_rich(expr: &RichSearchExpr) -> CompiledServerPlan<String> {
    let Some(nnf) = to_nnf(expr, false, 0) else {
        return CompiledServerPlan::unknown();
    };
    eval_nnf(
        &nnf,
        &compile_imap_lit,
        &|a, b| (ServerQueryPlan::Some(format!("{a} {b}")), true),
        &|a, b| (ServerQueryPlan::Some(format!("OR ({a}) ({b})")), true),
    )
}

fn compile_imap_lit(atom: &NnfAtom, negated: bool) -> CompiledServerPlan<String> {
    let compiled = match atom {
        NnfAtom::Term(v) | NnfAtom::Phrase(v) => {
            CompiledServerPlan::exact_filter(format!("TEXT {}", imap_quote(v)))
        }
        NnfAtom::Filter(field, v) => match field {
            RichFilterField::From => {
                CompiledServerPlan::exact_filter(format!("FROM {}", imap_quote(v)))
            }
            RichFilterField::To => {
                CompiledServerPlan::exact_filter(format!("TO {}", imap_quote(v)))
            }
            RichFilterField::Cc => {
                CompiledServerPlan::exact_filter(format!("CC {}", imap_quote(v)))
            }
            RichFilterField::Bcc => {
                CompiledServerPlan::exact_filter(format!("BCC {}", imap_quote(v)))
            }
            RichFilterField::Subject => {
                CompiledServerPlan::exact_filter(format!("SUBJECT {}", imap_quote(v)))
            }
            RichFilterField::RfcMessageId => {
                CompiledServerPlan::exact_filter(format!("HEADER Message-ID {}", imap_quote(v)))
            }
            RichFilterField::IsUnread => {
                let want_unread = parse_bool_str(v) ^ negated;
                return CompiledServerPlan::exact_filter(if want_unread {
                    "UNSEEN".to_owned()
                } else {
                    "SEEN".to_owned()
                });
            }
            RichFilterField::IsStarred => {
                let want_starred = parse_bool_str(v) ^ negated;
                return CompiledServerPlan::exact_filter(if want_starred {
                    "FLAGGED".to_owned()
                } else {
                    "UNFLAGGED".to_owned()
                });
            }
            RichFilterField::LargerThan => match parse_byte_size(v) {
                Some(bytes) => CompiledServerPlan::exact_filter(format!("LARGER {bytes}")),
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::SmallerThan => match parse_byte_size(v) {
                Some(bytes) => CompiledServerPlan::exact_filter(format!("SMALLER {bytes}")),
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::After => compile_imap_after(v),
            RichFilterField::Before => compile_imap_before(v),
            RichFilterField::HasAttachment
            | RichFilterField::Filename
            | RichFilterField::Container
            | RichFilterField::Label
            | RichFilterField::IsImportant
            | RichFilterField::Category
            | RichFilterField::Account
            | RichFilterField::Profile => CompiledServerPlan::unknown(),
        },
    };

    if negated {
        compiled.negate(|f| Some(format!("NOT ({f})")))
    } else {
        compiled
    }
}

fn compile_imap_after(raw: &str) -> CompiledServerPlan<String> {
    let Some(dt) = parse_filter_timestamp(raw) else {
        return CompiledServerPlan::unknown();
    };
    let criterion = format!("SINCE {}", format_imap_date(dt));
    if is_utc_midnight(dt) {
        CompiledServerPlan::exact_filter(criterion)
    } else {
        CompiledServerPlan::approx_filter(criterion)
    }
}

fn compile_imap_before(raw: &str) -> CompiledServerPlan<String> {
    let Some(dt) = parse_filter_timestamp(raw) else {
        return CompiledServerPlan::unknown();
    };
    if is_utc_midnight(dt) {
        CompiledServerPlan::exact_filter(format!("BEFORE {}", format_imap_date(dt)))
    } else {
        let Some(next_day) = dt.checked_add_signed(Duration::days(1)) else {
            return CompiledServerPlan::unknown();
        };
        CompiledServerPlan::approx_filter(format!("BEFORE {}", format_imap_date(next_day)))
    }
}

fn is_utc_midnight(dt: DateTime<Utc>) -> bool {
    dt.hour() == 0 && dt.minute() == 0 && dt.second() == 0 && dt.nanosecond() == 0
}

fn format_imap_date(dt: DateTime<Utc>) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = MONTHS.get(dt.month0() as usize).copied().unwrap_or("Jan");
    format!("{:02}-{month}-{:04}", dt.day(), dt.year())
}

fn imap_quote(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len() + 2);
    escaped.push('"');
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' | '\0' => escaped.push(' '),
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}

// ---------------------------------------------------------------------------
// 2. JMAP FilterOperator / FilterCondition JSON Compiler (RFC 8621)
// ---------------------------------------------------------------------------

/// Compiles a canonical [`SearchExpr`] into an RFC 8621 JMAP `Email/query` filter JSON plan.
#[must_use]
pub fn compile_jmap_filter(expr: &SearchExpr) -> CompiledServerPlan<Value> {
    compile_jmap_filter_rich(&RichSearchExpr::from_core_expr(expr))
}

/// Compiles a [`RichSearchExpr`] into an RFC 8621 JMAP `Email/query` filter JSON plan.
#[must_use]
pub fn compile_jmap_filter_rich(expr: &RichSearchExpr) -> CompiledServerPlan<Value> {
    let Some(nnf) = to_nnf(expr, false, 0) else {
        return CompiledServerPlan::unknown();
    };
    eval_nnf(
        &nnf,
        &compile_jmap_lit,
        &|a, b| (ServerQueryPlan::Some(jmap_op("AND", a, b)), true),
        &|a, b| (ServerQueryPlan::Some(jmap_op("OR", a, b)), true),
    )
}

fn jmap_op(operator: &str, a: Value, b: Value) -> Value {
    let mut conditions = Vec::new();
    append_jmap_branch(operator, a, &mut conditions);
    append_jmap_branch(operator, b, &mut conditions);
    let mut obj = Map::new();
    obj.insert("operator".to_owned(), Value::String(operator.to_owned()));
    obj.insert("conditions".to_owned(), Value::Array(conditions));
    Value::Object(obj)
}

fn append_jmap_branch(operator: &str, val: Value, out: &mut Vec<Value>) {
    if let Value::Object(mut map) = val {
        if map.get("operator").and_then(Value::as_str) == Some(operator)
            && let Some(Value::Array(items)) = map.remove("conditions")
        {
            out.extend(items);
            return;
        }
        out.push(Value::Object(map));
    } else {
        out.push(val);
    }
}

fn jmap_cond(key: &str, val: Value) -> Value {
    let mut obj = Map::new();
    obj.insert(key.to_owned(), val);
    Value::Object(obj)
}

fn compile_jmap_lit(atom: &NnfAtom, negated: bool) -> CompiledServerPlan<Value> {
    let compiled = match atom {
        NnfAtom::Term(v) | NnfAtom::Phrase(v) => {
            CompiledServerPlan::exact_filter(jmap_cond("text", Value::String(v.clone())))
        }
        NnfAtom::Filter(field, v) => match field {
            RichFilterField::From => {
                CompiledServerPlan::exact_filter(jmap_cond("from", Value::String(v.clone())))
            }
            RichFilterField::To => {
                CompiledServerPlan::exact_filter(jmap_cond("to", Value::String(v.clone())))
            }
            RichFilterField::Cc => {
                CompiledServerPlan::exact_filter(jmap_cond("cc", Value::String(v.clone())))
            }
            RichFilterField::Bcc => {
                CompiledServerPlan::exact_filter(jmap_cond("bcc", Value::String(v.clone())))
            }
            RichFilterField::Subject => {
                CompiledServerPlan::exact_filter(jmap_cond("subject", Value::String(v.clone())))
            }
            RichFilterField::HasAttachment => {
                let want = parse_bool_str(v) ^ negated;
                return CompiledServerPlan::exact_filter(jmap_cond(
                    "hasAttachment",
                    Value::Bool(want),
                ));
            }
            RichFilterField::IsUnread => {
                let key = if parse_bool_str(v) ^ negated {
                    "notKeyword"
                } else {
                    "hasKeyword"
                };
                return CompiledServerPlan::exact_filter(jmap_cond(
                    key,
                    Value::String("$seen".to_owned()),
                ));
            }
            RichFilterField::IsStarred => {
                let key = if parse_bool_str(v) ^ negated {
                    "hasKeyword"
                } else {
                    "notKeyword"
                };
                return CompiledServerPlan::exact_filter(jmap_cond(
                    key,
                    Value::String("$flagged".to_owned()),
                ));
            }
            RichFilterField::Before => match parse_filter_timestamp(v) {
                Some(dt) => CompiledServerPlan::exact_filter(jmap_cond(
                    "before",
                    Value::String(dt.to_rfc3339()),
                )),
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::After => match parse_filter_timestamp(v) {
                Some(dt) => CompiledServerPlan::exact_filter(jmap_cond(
                    "after",
                    Value::String(dt.to_rfc3339()),
                )),
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::LargerThan => match parse_byte_size(v) {
                Some(bytes) => CompiledServerPlan::exact_filter(jmap_cond(
                    "minSize",
                    Value::from(bytes.saturating_add(1)),
                )),
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::SmallerThan => match parse_byte_size(v) {
                Some(bytes) => {
                    CompiledServerPlan::exact_filter(jmap_cond("maxSize", Value::from(bytes)))
                }
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::RfcMessageId => CompiledServerPlan::exact_filter(jmap_cond(
                "header",
                Value::Array(vec![
                    Value::String("Message-ID".to_owned()),
                    Value::String(v.clone()),
                ]),
            )),
            RichFilterField::Filename
            | RichFilterField::Container
            | RichFilterField::Label
            | RichFilterField::IsImportant
            | RichFilterField::Category
            | RichFilterField::Account
            | RichFilterField::Profile => CompiledServerPlan::unknown(),
        },
    };

    if negated {
        compiled.negate(|f| {
            let mut obj = Map::new();
            obj.insert("operator".to_owned(), Value::String("NOT".to_owned()));
            obj.insert("conditions".to_owned(), Value::Array(vec![f]));
            Some(Value::Object(obj))
        })
    } else {
        compiled
    }
}

// ---------------------------------------------------------------------------
// 3. Gmail REST `q=` Query String Compiler
// ---------------------------------------------------------------------------

/// Compiles a canonical [`SearchExpr`] into a Gmail REST `q=` query string plan.
#[must_use]
pub fn compile_gmail_query(expr: &SearchExpr) -> CompiledServerPlan<String> {
    compile_gmail_query_rich(&RichSearchExpr::from_core_expr(expr))
}

/// Compiles a [`RichSearchExpr`] into a Gmail REST `q=` query string plan.
#[must_use]
pub fn compile_gmail_query_rich(expr: &RichSearchExpr) -> CompiledServerPlan<String> {
    let Some(nnf) = to_nnf(expr, false, 0) else {
        return CompiledServerPlan::unknown();
    };
    eval_nnf(
        &nnf,
        &compile_gmail_lit,
        &|a, b| (ServerQueryPlan::Some(format!("{a} {b}")), true),
        &|a, b| (ServerQueryPlan::Some(format!("({a} OR {b})")), true),
    )
}

fn compile_gmail_lit(atom: &NnfAtom, negated: bool) -> CompiledServerPlan<String> {
    let compiled = match atom {
        NnfAtom::Term(v) => CompiledServerPlan::exact_filter(gmail_term(v)),
        NnfAtom::Phrase(v) => CompiledServerPlan::exact_filter(gmail_quote(v)),
        NnfAtom::Filter(field, v) => match field {
            RichFilterField::From => {
                CompiledServerPlan::exact_filter(format!("from:{}", gmail_term(v)))
            }
            RichFilterField::To => {
                CompiledServerPlan::exact_filter(format!("to:{}", gmail_term(v)))
            }
            RichFilterField::Cc => {
                CompiledServerPlan::exact_filter(format!("cc:{}", gmail_term(v)))
            }
            RichFilterField::Bcc => {
                CompiledServerPlan::exact_filter(format!("bcc:{}", gmail_term(v)))
            }
            RichFilterField::Subject => {
                CompiledServerPlan::exact_filter(format!("subject:{}", gmail_quote(v)))
            }
            RichFilterField::Filename => {
                CompiledServerPlan::exact_filter(format!("filename:{}", gmail_quote(v)))
            }
            RichFilterField::RfcMessageId => {
                CompiledServerPlan::exact_filter(format!("rfc822msgid:{}", gmail_term(v)))
            }
            RichFilterField::HasAttachment => {
                return CompiledServerPlan::exact_filter(if parse_bool_str(v) ^ negated {
                    "has:attachment".to_owned()
                } else {
                    "-has:attachment".to_owned()
                });
            }
            RichFilterField::IsUnread => {
                return CompiledServerPlan::exact_filter(if parse_bool_str(v) ^ negated {
                    "is:unread".to_owned()
                } else {
                    "is:read".to_owned()
                });
            }
            RichFilterField::IsStarred => {
                return CompiledServerPlan::exact_filter(if parse_bool_str(v) ^ negated {
                    "is:starred".to_owned()
                } else {
                    "-is:starred".to_owned()
                });
            }
            RichFilterField::IsImportant => {
                return CompiledServerPlan::exact_filter(if parse_bool_str(v) ^ negated {
                    "is:important".to_owned()
                } else {
                    "-is:important".to_owned()
                });
            }
            RichFilterField::After => match parse_filter_timestamp(v) {
                Some(dt) => CompiledServerPlan::exact_filter(format!("after:{}", dt.timestamp())),
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::Before => match parse_filter_timestamp(v) {
                Some(dt) => CompiledServerPlan::exact_filter(format!("before:{}", dt.timestamp())),
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::LargerThan => match parse_byte_size(v) {
                Some(bytes) => CompiledServerPlan::exact_filter(format!("larger:{bytes}")),
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::SmallerThan => match parse_byte_size(v) {
                Some(bytes) => CompiledServerPlan::exact_filter(format!("smaller:{bytes}")),
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::Container
            | RichFilterField::Label
            | RichFilterField::Category
            | RichFilterField::Account
            | RichFilterField::Profile => CompiledServerPlan::unknown(),
        },
    };

    if negated {
        compiled.negate(|f| Some(format!("-{f}")))
    } else {
        compiled
    }
}

fn gmail_term(raw: &str) -> String {
    let clean = raw.replace(['\r', '\n', '\0'], " ");
    if clean.is_empty()
        || clean
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '(' | ')' | '{' | '}'))
    {
        gmail_quote(&clean)
    } else {
        clean
    }
}

fn gmail_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' | '\0' => out.push(' '),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// 4. Microsoft Graph `$filter` / `$search` Compiler
// ---------------------------------------------------------------------------

/// Compiles a canonical [`SearchExpr`] into a Microsoft Graph `$filter`/`$search` plan.
#[must_use]
pub fn compile_graph_query(expr: &SearchExpr) -> CompiledServerPlan<GraphQueryPlan> {
    compile_graph_query_rich(&RichSearchExpr::from_core_expr(expr))
}

/// Compiles a [`RichSearchExpr`] into a Microsoft Graph `$filter`/`$search` plan.
#[must_use]
pub fn compile_graph_query_rich(expr: &RichSearchExpr) -> CompiledServerPlan<GraphQueryPlan> {
    let Some(nnf) = to_nnf(expr, false, 0) else {
        return CompiledServerPlan::unknown();
    };
    eval_nnf(
        &nnf,
        &compile_graph_lit,
        &combine_graph_and,
        &combine_graph_or,
    )
}

fn combine_graph_and(
    a: GraphQueryPlan,
    b: GraphQueryPlan,
) -> (ServerQueryPlan<GraphQueryPlan>, bool) {
    match (a.filter, a.search, b.filter, b.search) {
        (Some(fa), None, Some(fb), None) => (
            ServerQueryPlan::Some(GraphQueryPlan {
                filter: Some(format!("({fa}) and ({fb})")),
                search: None,
            }),
            true,
        ),
        (None, Some(sa), None, Some(sb)) => (
            ServerQueryPlan::Some(GraphQueryPlan {
                filter: None,
                search: Some(format!("({sa}) AND ({sb})")),
            }),
            true,
        ),
        (Some(_), None, None, Some(sb)) => (
            ServerQueryPlan::Some(GraphQueryPlan {
                filter: None,
                search: Some(sb),
            }),
            false,
        ),
        (None, Some(sa), Some(_), None) => (
            ServerQueryPlan::Some(GraphQueryPlan {
                filter: None,
                search: Some(sa),
            }),
            false,
        ),
        _ => (ServerQueryPlan::All, false),
    }
}

fn combine_graph_or(
    a: GraphQueryPlan,
    b: GraphQueryPlan,
) -> (ServerQueryPlan<GraphQueryPlan>, bool) {
    match (a.filter, a.search, b.filter, b.search) {
        (Some(fa), None, Some(fb), None) => (
            ServerQueryPlan::Some(GraphQueryPlan {
                filter: Some(format!("({fa}) or ({fb})")),
                search: None,
            }),
            true,
        ),
        (None, Some(sa), None, Some(sb)) => (
            ServerQueryPlan::Some(GraphQueryPlan {
                filter: None,
                search: Some(format!("({sa}) OR ({sb})")),
            }),
            true,
        ),
        _ => (ServerQueryPlan::All, false),
    }
}

fn graph_filter(expr: String) -> CompiledServerPlan<GraphQueryPlan> {
    CompiledServerPlan::exact_filter(GraphQueryPlan {
        filter: Some(expr),
        search: None,
    })
}

fn graph_search(expr: String) -> CompiledServerPlan<GraphQueryPlan> {
    CompiledServerPlan::exact_filter(GraphQueryPlan {
        filter: None,
        search: Some(expr),
    })
}

fn compile_graph_lit(atom: &NnfAtom, negated: bool) -> CompiledServerPlan<GraphQueryPlan> {
    let compiled = match atom {
        NnfAtom::Term(v) | NnfAtom::Phrase(v) => graph_search(kql_quote(v)),
        NnfAtom::Filter(field, v) => match field {
            RichFilterField::From => graph_search(format!("from:{}", kql_quote(v))),
            RichFilterField::To => graph_search(format!("to:{}", kql_quote(v))),
            RichFilterField::Cc => graph_search(format!("cc:{}", kql_quote(v))),
            RichFilterField::Subject => graph_search(format!("subject:{}", kql_quote(v))),
            RichFilterField::HasAttachment => {
                let want = parse_bool_str(v) ^ negated;
                return graph_filter(format!("hasAttachments eq {want}"));
            }
            RichFilterField::IsUnread => {
                let is_read = !(parse_bool_str(v) ^ negated);
                return graph_filter(format!("isRead eq {is_read}"));
            }
            RichFilterField::IsStarred => {
                let op = if parse_bool_str(v) ^ negated {
                    "eq"
                } else {
                    "ne"
                };
                return graph_filter(format!("flag/flagStatus {op} 'flagged'"));
            }
            RichFilterField::IsImportant => {
                let op = if parse_bool_str(v) ^ negated {
                    "eq"
                } else {
                    "ne"
                };
                return graph_filter(format!("importance {op} 'high'"));
            }
            RichFilterField::After => match parse_filter_timestamp(v) {
                Some(dt) => {
                    let op = if negated { "lt" } else { "ge" };
                    return graph_filter(format!("receivedDateTime {op} {}", dt.to_rfc3339()));
                }
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::Before => match parse_filter_timestamp(v) {
                Some(dt) => {
                    let op = if negated { "ge" } else { "lt" };
                    return graph_filter(format!("receivedDateTime {op} {}", dt.to_rfc3339()));
                }
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::RfcMessageId => {
                let op = if negated { "ne" } else { "eq" };
                return graph_filter(format!(
                    "internetMessageId {op} '{}'",
                    odata_escape_single_quotes(v)
                ));
            }
            RichFilterField::Bcc
            | RichFilterField::LargerThan
            | RichFilterField::SmallerThan
            | RichFilterField::Filename
            | RichFilterField::Container
            | RichFilterField::Label
            | RichFilterField::Category
            | RichFilterField::Account
            | RichFilterField::Profile => CompiledServerPlan::unknown(),
        },
    };

    if negated {
        compiled.negate(|plan| match (plan.filter, plan.search) {
            (Some(f), None) => Some(GraphQueryPlan {
                filter: Some(format!("not ({f})")),
                search: None,
            }),
            _ => None,
        })
    } else {
        compiled
    }
}

fn kql_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' | '\0' | '\\' | '"' => out.push(' '),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn odata_escape_single_quotes(raw: &str) -> String {
    raw.replace(['\r', '\n', '\0'], " ").replace('\'', "''")
}
