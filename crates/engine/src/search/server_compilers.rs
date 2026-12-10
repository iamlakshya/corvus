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
    CompiledServerPlan, NnfAtom, ServerQueryPlan, eval_nnf, is_empty_atom, to_nnf,
};
use crate::threading::normalize_rfc_message_id;

/// Microsoft Graph search plan separating OData `$filter` and KQL `$search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQueryPlan {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
}

const fn empty_atom_plan<F>(negated: bool) -> CompiledServerPlan<F> {
    if negated {
        CompiledServerPlan::nothing()
    } else {
        CompiledServerPlan::all_exact()
    }
}

fn contains_unsafe_wire_chars(raw: &str) -> bool {
    raw.chars().any(|ch| matches!(ch, '\r' | '\n' | '\0'))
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
    if is_empty_atom(atom) {
        return empty_atom_plan(negated);
    }

    let compiled = match atom {
        NnfAtom::Term(v) => imap_quoted_plan("TEXT", v, true),
        NnfAtom::Phrase(v) => imap_quoted_plan("TEXT", v, false),
        NnfAtom::Filter(field, v) => match field {
            RichFilterField::From => imap_quoted_plan("FROM", v, true),
            RichFilterField::To => imap_quoted_plan("TO", v, true),
            RichFilterField::Cc => imap_quoted_plan("CC", v, true),
            RichFilterField::Bcc => imap_quoted_plan("BCC", v, true),
            RichFilterField::Subject => imap_quoted_plan("SUBJECT", v, true),
            RichFilterField::RfcMessageId => {
                let norm = normalize_rfc_message_id(v).unwrap_or_else(|| v.trim().to_owned());
                imap_quoted_plan("HEADER Message-ID", &norm, false)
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
            RichFilterField::LargerThan => {
                match parse_byte_size(v).and_then(|b| u32::try_from(b).ok()) {
                    Some(bytes) => CompiledServerPlan::exact_filter(format!("LARGER {bytes}")),
                    None => CompiledServerPlan::unknown(),
                }
            }
            RichFilterField::SmallerThan => {
                match parse_byte_size(v).and_then(|b| u32::try_from(b).ok()) {
                    Some(bytes) => CompiledServerPlan::exact_filter(format!("SMALLER {bytes}")),
                    None => CompiledServerPlan::unknown(),
                }
            }
            RichFilterField::After => {
                return if negated {
                    compile_imap_before(v)
                } else {
                    compile_imap_after(v)
                };
            }
            RichFilterField::Before => {
                return if negated {
                    compile_imap_after(v)
                } else {
                    compile_imap_before(v)
                };
            }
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

fn imap_quoted_plan(prefix: &str, raw: &str, exact: bool) -> CompiledServerPlan<String> {
    if contains_unsafe_wire_chars(raw) {
        return CompiledServerPlan::unknown();
    }
    let criterion = format!("{prefix} {}", imap_quote(raw));
    if exact {
        CompiledServerPlan::exact_filter(criterion)
    } else {
        CompiledServerPlan::approx_filter(criterion)
    }
}

fn compile_imap_after(raw: &str) -> CompiledServerPlan<String> {
    let Some(dt) = parse_filter_timestamp(raw) else {
        return CompiledServerPlan::unknown();
    };
    // Widen by 1 day to absorb non-UTC server INTERNALDATE timezone offsets (UTC-12..UTC+14).
    let Some(safe_day) = dt.checked_sub_signed(Duration::days(1)) else {
        return CompiledServerPlan::unknown();
    };
    CompiledServerPlan::approx_filter(format!("SINCE {}", format_imap_date(safe_day)))
}

fn compile_imap_before(raw: &str) -> CompiledServerPlan<String> {
    let Some(dt) = parse_filter_timestamp(raw) else {
        return CompiledServerPlan::unknown();
    };
    // Widen by 1 day (UTC midnight) or 2 days (sub-day timestamp) for non-UTC server timezones.
    let margin_days = if is_utc_midnight(dt) { 1 } else { 2 };
    let Some(safe_day) = dt.checked_add_signed(Duration::days(margin_days)) else {
        return CompiledServerPlan::unknown();
    };
    CompiledServerPlan::approx_filter(format!("BEFORE {}", format_imap_date(safe_day)))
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
    if is_empty_atom(atom) {
        return empty_atom_plan(negated);
    }

    let compiled = match atom {
        NnfAtom::Term(v) => {
            CompiledServerPlan::exact_filter(jmap_cond("text", Value::String(v.clone())))
        }
        NnfAtom::Phrase(v) => {
            // JMAP `text` matches non-contiguous tokens; mark approx so `NOT phrase` widens to All.
            CompiledServerPlan::approx_filter(jmap_cond("text", Value::String(v.clone())))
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
                Some(bytes) => match bytes.checked_add(1) {
                    Some(min_size) => CompiledServerPlan::exact_filter(jmap_cond(
                        "minSize",
                        Value::from(min_size),
                    )),
                    None => {
                        return if negated {
                            CompiledServerPlan::all_exact()
                        } else {
                            CompiledServerPlan::nothing()
                        };
                    }
                },
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::SmallerThan => match parse_byte_size(v) {
                Some(bytes) => {
                    CompiledServerPlan::exact_filter(jmap_cond("maxSize", Value::from(bytes)))
                }
                None => CompiledServerPlan::unknown(),
            },
            RichFilterField::RfcMessageId => {
                let norm = normalize_rfc_message_id(v).unwrap_or_else(|| v.trim().to_owned());
                // RFC 8621 header match is substring-based; mark approx so `NOT` widens to All.
                CompiledServerPlan::approx_filter(jmap_cond(
                    "header",
                    Value::Array(vec![
                        Value::String("Message-ID".to_owned()),
                        Value::String(norm),
                    ]),
                ))
            }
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
    if is_empty_atom(atom) {
        return empty_atom_plan(negated);
    }

    let compiled = match atom {
        NnfAtom::Term(v) => gmail_value_plan(None, v, false),
        NnfAtom::Phrase(v) => gmail_value_plan(None, v, true),
        NnfAtom::Filter(field, v) => match field {
            RichFilterField::From => gmail_value_plan(Some("from"), v, false),
            RichFilterField::To => gmail_value_plan(Some("to"), v, false),
            RichFilterField::Cc => gmail_value_plan(Some("cc"), v, false),
            RichFilterField::Bcc => gmail_value_plan(Some("bcc"), v, false),
            RichFilterField::Subject => gmail_value_plan(Some("subject"), v, true),
            RichFilterField::Filename => gmail_value_plan(Some("filename"), v, true),
            RichFilterField::RfcMessageId => {
                let norm = normalize_rfc_message_id(v).unwrap_or_else(|| v.trim().to_owned());
                gmail_value_plan(Some("rfc822msgid"), &norm, false)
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
            RichFilterField::After => compile_gmail_timestamp("after", v, false),
            RichFilterField::Before => compile_gmail_timestamp("before", v, true),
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

fn compile_gmail_timestamp(
    op: &str,
    raw: &str,
    round_up_subsec: bool,
) -> CompiledServerPlan<String> {
    let Some(dt) = parse_filter_timestamp(raw) else {
        return CompiledServerPlan::unknown();
    };
    let ts = dt.timestamp();
    if ts < 0 {
        return CompiledServerPlan::unknown();
    }
    if dt.nanosecond() == 0 {
        CompiledServerPlan::exact_filter(format!("{op}:{ts}"))
    } else {
        let adjusted = if round_up_subsec {
            let Some(next) = ts.checked_add(1) else {
                return CompiledServerPlan::unknown();
            };
            next
        } else {
            ts
        };
        CompiledServerPlan::approx_filter(format!("{op}:{adjusted}"))
    }
}

fn gmail_value_plan(
    prefix: Option<&str>,
    raw: &str,
    always_quote: bool,
) -> CompiledServerPlan<String> {
    if contains_unsafe_wire_chars(raw) {
        return CompiledServerPlan::unknown();
    }
    let rendered = if always_quote {
        gmail_quote(raw)
    } else {
        gmail_term(raw)
    };
    let criterion = match prefix {
        Some(op) => format!("{op}:{rendered}"),
        None => rendered,
    };
    CompiledServerPlan::exact_filter(criterion)
}

fn gmail_term(raw: &str) -> String {
    let needs_quote = raw.is_empty()
        || raw.starts_with('-')
        || raw.starts_with('+')
        || raw.eq_ignore_ascii_case("AND")
        || raw.eq_ignore_ascii_case("OR")
        || raw.eq_ignore_ascii_case("NOT")
        || raw.eq_ignore_ascii_case("AROUND")
        || raw
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\\' | '(' | ')' | '{' | '}' | ':'));
    if needs_quote {
        gmail_quote(raw)
    } else {
        raw.to_owned()
    }
}

fn gmail_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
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

fn graph_kql_plan(prefix: Option<&str>, raw: &str) -> CompiledServerPlan<GraphQueryPlan> {
    let Some(quoted) = kql_safe_quote(raw) else {
        return CompiledServerPlan::unknown();
    };
    let expr = match prefix {
        Some(op) => format!("{op}:{quoted}"),
        None => quoted,
    };
    CompiledServerPlan::exact_filter(GraphQueryPlan {
        filter: None,
        search: Some(expr),
    })
}

fn compile_graph_lit(atom: &NnfAtom, negated: bool) -> CompiledServerPlan<GraphQueryPlan> {
    if is_empty_atom(atom) {
        return empty_atom_plan(negated);
    }

    let compiled = match atom {
        NnfAtom::Term(v) | NnfAtom::Phrase(v) => graph_kql_plan(None, v),
        NnfAtom::Filter(field, v) => match field {
            RichFilterField::From => graph_kql_plan(Some("from"), v),
            RichFilterField::To => graph_kql_plan(Some("to"), v),
            RichFilterField::Cc => graph_kql_plan(Some("cc"), v),
            RichFilterField::Subject => graph_kql_plan(Some("subject"), v),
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
            RichFilterField::RfcMessageId
            | RichFilterField::Bcc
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

fn kql_safe_quote(raw: &str) -> Option<String> {
    if raw
        .chars()
        .any(|ch| matches!(ch, '\r' | '\n' | '\0' | '\\' | '"'))
    {
        return None;
    }
    Some(format!("\"{raw}\""))
}
