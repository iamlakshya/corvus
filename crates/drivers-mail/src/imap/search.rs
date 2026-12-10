//! Compiler translating Corvus [`core_model::SearchQueryAst`] expressions into RFC 9051 /
//! RFC 3501 IMAP `UID SEARCH` criteria (with `CHARSET UTF-8` detection and optional Gmail
//! `X-GM-RAW` support).

use chrono::{DateTime, NaiveDate};
use core_model::{SearchExpr, SearchFilterField, SearchQueryAst};
use engine::{DriverError, DriverResult};

use crate::quirks::DetectedQuirkProfile;

/// Compiled IMAP `UID SEARCH` criterion payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledImapSearch {
    /// Whether the query contains non-ASCII characters requiring `CHARSET UTF-8`
    /// (unless `UTF8=ACCEPT` is already active on the session).
    pub requires_utf8_charset: bool,
    /// Optional target container name extracted from `container:` / `in:` filters.
    pub target_container: Option<String>,
    /// RFC 9051 / RFC 3501 search criteria string (without leading `UID SEARCH`).
    pub criteria: String,
}

/// Compiles a canonical [`SearchQueryAst`] into an IMAP `UID SEARCH` expression.
pub fn compile_imap_search(
    query: &SearchQueryAst,
    profile: &DetectedQuirkProfile,
) -> DriverResult<CompiledImapSearch> {
    let mut target_container: Option<String> = None;

    let criteria = if let Some(expr) = &query.expr {
        compile_expr(expr, profile, &mut target_container)?
    } else if !query.raw_query.trim().is_empty() {
        let raw = query.raw_query.trim();
        validate_search_text(raw)?;
        if profile.supports_gmail_extensions {
            format!("X-GM-RAW {}", quote_search_string(raw))
        } else {
            format!("TEXT {}", quote_search_string(raw))
        }
    } else {
        "ALL".to_owned()
    };

    let requires_utf8_charset = !criteria.is_ascii();
    Ok(CompiledImapSearch {
        requires_utf8_charset,
        target_container,
        criteria,
    })
}

fn compile_expr(
    expr: &SearchExpr,
    profile: &DetectedQuirkProfile,
    target_container: &mut Option<String>,
) -> DriverResult<String> {
    match expr {
        SearchExpr::And { children } => {
            let mut parts = Vec::new();
            for child in children {
                let compiled = compile_expr(child, profile, target_container)?;
                if compiled != "ALL" {
                    parts.push(compiled);
                }
            }
            if parts.is_empty() {
                Ok("ALL".to_owned())
            } else {
                Ok(parts.join(" "))
            }
        }
        SearchExpr::Or { children } => {
            if children.is_empty() {
                return Ok("ALL".to_owned());
            }
            let mut compiled_children = Vec::with_capacity(children.len());
            for child in children {
                compiled_children.push(compile_expr(child, profile, target_container)?);
            }
            // IMAP `OR` is a binary prefix operator: `OR (a) (OR (b) (c))`.
            let mut iter = compiled_children.into_iter().rev();
            let Some(mut acc) = iter.next() else {
                return Ok("ALL".to_owned());
            };
            for item in iter {
                acc = format!("OR ({item}) ({acc})");
            }
            Ok(acc)
        }
        SearchExpr::Not { child } => {
            let inner = compile_expr(child, profile, target_container)?;
            Ok(format!("NOT ({inner})"))
        }
        SearchExpr::Term { value } | SearchExpr::Phrase { value } => {
            validate_search_text(value)?;
            Ok(format!("TEXT {}", quote_search_string(value)))
        }
        SearchExpr::Filter { field, value } => {
            compile_filter(*field, value, profile, target_container)
        }
    }
}

fn compile_filter(
    field: SearchFilterField,
    value: &str,
    profile: &DetectedQuirkProfile,
    target_container: &mut Option<String>,
) -> DriverResult<String> {
    validate_search_text(value)?;
    let trimmed = value.trim();

    match field {
        SearchFilterField::From => Ok(format!("FROM {}", quote_search_string(trimmed))),
        SearchFilterField::To => Ok(format!("TO {}", quote_search_string(trimmed))),
        SearchFilterField::Cc => Ok(format!("CC {}", quote_search_string(trimmed))),
        SearchFilterField::Subject => Ok(format!("SUBJECT {}", quote_search_string(trimmed))),
        SearchFilterField::Container => {
            *target_container = Some(trimmed.to_owned());
            Ok("ALL".to_owned())
        }
        SearchFilterField::Label => {
            if profile.supports_gmail_extensions {
                Ok(format!("X-GM-LABELS {}", quote_search_string(trimmed)))
            } else {
                Ok(format!("KEYWORD {}", sanitize_imap_atom(trimmed)?))
            }
        }
        SearchFilterField::IsUnread => {
            if is_truthy(trimmed) {
                Ok("UNSEEN".to_owned())
            } else {
                Ok("SEEN".to_owned())
            }
        }
        SearchFilterField::IsStarred => {
            if is_truthy(trimmed) {
                Ok("FLAGGED".to_owned())
            } else {
                Ok("UNFLAGGED".to_owned())
            }
        }
        SearchFilterField::Before => {
            let imap_date = format_imap_date(trimmed)?;
            Ok(format!("BEFORE {imap_date}"))
        }
        SearchFilterField::After => {
            let imap_date = format_imap_date(trimmed)?;
            Ok(format!("SINCE {imap_date}"))
        }
        SearchFilterField::LargerThan => {
            let bytes = parse_size_bytes(trimmed)?;
            Ok(format!("LARGER {bytes}"))
        }
        SearchFilterField::SmallerThan => {
            let bytes = parse_size_bytes(trimmed)?;
            Ok(format!("SMALLER {bytes}"))
        }
        SearchFilterField::HasAttachment => {
            if profile.supports_gmail_extensions && is_truthy(trimmed) {
                Ok("X-GM-RAW \"has:attachment\"".to_owned())
            } else if is_truthy(trimmed) {
                Ok("HEADER Content-Type \"multipart/mixed\"".to_owned())
            } else {
                Ok("NOT (HEADER Content-Type \"multipart/mixed\")".to_owned())
            }
        }
        SearchFilterField::Filename => {
            if profile.supports_gmail_extensions {
                let raw = format!("filename:{trimmed}");
                Ok(format!("X-GM-RAW {}", quote_search_string(&raw)))
            } else {
                Ok(format!("TEXT {}", quote_search_string(trimmed)))
            }
        }
        SearchFilterField::Category => {
            if profile.supports_gmail_extensions {
                let raw = format!("category:{trimmed}");
                Ok(format!("X-GM-RAW {}", quote_search_string(&raw)))
            } else {
                Ok(format!("TEXT {}", quote_search_string(trimmed)))
            }
        }
        SearchFilterField::Account | SearchFilterField::Profile => Ok("ALL".to_owned()),
    }
}

fn validate_search_text(value: &str) -> DriverResult<()> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(DriverError::InvalidInput {
            detail: "IMAP search criterion contains forbidden CR, LF, or NUL byte".to_owned(),
        });
    }
    Ok(())
}

fn quote_search_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn sanitize_imap_atom(value: &str) -> DriverResult<String> {
    if value.is_empty()
        || value
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'(' | b')' | b'{' | b'"' | b'\\'))
    {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid IMAP keyword atom '{value}'"),
        });
    }
    Ok(value.to_owned())
}

fn is_truthy(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "" | "1" | "true" | "yes" | "on"
    )
}

fn format_imap_date(raw: &str) -> DriverResult<String> {
    let date = if let Ok(d) = NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
        d
    } else if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        dt.date_naive()
    } else if let Ok(d) = NaiveDate::parse_from_str(raw, "%d-%b-%Y") {
        d
    } else {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid IMAP date filter '{raw}' (expected YYYY-MM-DD or RFC 3339)"),
        });
    };
    Ok(date.format("%d-%b-%Y").to_string())
}

fn parse_size_bytes(raw: &str) -> DriverResult<u64> {
    let lower = raw.to_ascii_lowercase();
    let (digits, mult) = if let Some(v) = lower.strip_suffix("mb") {
        (v, 1024 * 1024)
    } else if let Some(v) = lower.strip_suffix('m') {
        (v, 1024 * 1024)
    } else if let Some(v) = lower.strip_suffix("kb") {
        (v, 1024)
    } else if let Some(v) = lower.strip_suffix('k') {
        (v, 1024)
    } else if let Some(v) = lower.strip_suffix('b') {
        (v, 1)
    } else {
        (lower.as_str(), 1)
    };
    let n = digits
        .trim()
        .parse::<u64>()
        .map_err(|_| DriverError::InvalidInput {
            detail: format!("invalid IMAP size filter '{raw}'"),
        })?;
    Ok(n.saturating_mul(mult))
}
