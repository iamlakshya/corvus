//! Lexer and literal parsers (dates, relative durations, byte sizes) backing
//! [`crate::search::parser`].

use chrono::{DateTime, Duration, Months, NaiveDate, Utc};

use crate::search::ast::{DiagnosticSeverity, MAX_QUERY_TOKENS, ParseDiagnostic};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TokenKind {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Minus,
    Phrase(String),
    Word(String),
    Field { name: String, value: String },
}

#[derive(Debug, Clone)]
pub(super) struct Token {
    pub kind: TokenKind,
    pub span: (usize, usize),
}

pub(super) fn is_known_operator(name: &str) -> bool {
    matches!(
        name,
        "from"
            | "to"
            | "cc"
            | "bcc"
            | "subject"
            | "has"
            | "is"
            | "in"
            | "folder"
            | "label"
            | "after"
            | "before"
            | "older_than"
            | "newer_than"
            | "larger"
            | "smaller"
            | "size"
            | "filename"
            | "rfc822msgid"
            | "msgid"
            | "category"
            | "account"
            | "profile"
    )
}

pub(super) fn tokenize(input: &str, diagnostics: &mut Vec<ParseDiagnostic>) -> Vec<Token> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = Vec::new();

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        if out.len() >= MAX_QUERY_TOKENS {
            diagnostics.push(ParseDiagnostic {
                code: "search.too_many_terms".to_owned(),
                message: format!("query exceeded maximum token limit ({MAX_QUERY_TOKENS})"),
                span: Some((i, len)),
                severity: DiagnosticSeverity::Error,
            });
            break;
        }

        let start = i;
        match bytes[i] {
            b'(' => {
                i += 1;
                out.push(Token {
                    kind: TokenKind::LParen,
                    span: (start, i),
                });
            }
            b')' => {
                i += 1;
                out.push(Token {
                    kind: TokenKind::RParen,
                    span: (start, i),
                });
            }
            b'"' => {
                let (phrase, next_i) = read_quoted(input, i, diagnostics);
                i = next_i;
                out.push(Token {
                    kind: TokenKind::Phrase(phrase),
                    span: (start, i),
                });
            }
            b'-' => {
                if i + 1 < len && !bytes[i + 1].is_ascii_whitespace() && bytes[i + 1] != b')' {
                    i += 1;
                    out.push(Token {
                        kind: TokenKind::Minus,
                        span: (start, i),
                    });
                } else {
                    i += 1;
                    diagnostics.push(ParseDiagnostic {
                        code: "search.dangling_negation".to_owned(),
                        message: "ignored standalone '-' without a following term".to_owned(),
                        span: Some((start, i)),
                        severity: DiagnosticSeverity::Warning,
                    });
                }
            }
            _ => {
                let word_start = i;
                while i < len
                    && !bytes[i].is_ascii_whitespace()
                    && bytes[i] != b'('
                    && bytes[i] != b')'
                    && bytes[i] != b'"'
                    && bytes[i] != b':'
                {
                    i += 1;
                }

                if i < len && bytes[i] == b':' {
                    let op_lower = input[word_start..i].to_ascii_lowercase();
                    if is_known_operator(&op_lower) {
                        i += 1;
                        let value = if i < len && bytes[i] == b'"' {
                            let (quoted, next_i) = read_quoted(input, i, diagnostics);
                            i = next_i;
                            quoted
                        } else {
                            let val_start = i;
                            while i < len
                                && !bytes[i].is_ascii_whitespace()
                                && bytes[i] != b'('
                                && bytes[i] != b')'
                            {
                                i += 1;
                            }
                            input[val_start..i].to_owned()
                        };
                        out.push(Token {
                            kind: TokenKind::Field {
                                name: op_lower,
                                value,
                            },
                            span: (start, i),
                        });
                        continue;
                    }
                    while i < len
                        && !bytes[i].is_ascii_whitespace()
                        && bytes[i] != b'('
                        && bytes[i] != b')'
                    {
                        i += 1;
                    }
                }

                let word = &input[word_start..i];
                let kind = match word {
                    "AND" => TokenKind::And,
                    "OR" => TokenKind::Or,
                    "NOT" => TokenKind::Not,
                    _ => TokenKind::Word(word.to_owned()),
                };
                out.push(Token {
                    kind,
                    span: (start, i),
                });
            }
        }
    }

    out
}

fn read_quoted(
    input: &str,
    start_quote: usize,
    diagnostics: &mut Vec<ParseDiagnostic>,
) -> (String, usize) {
    let mut out = String::new();
    let mut chars = input[start_quote + 1..].char_indices().peekable();
    while let Some((rel_idx, ch)) = chars.next() {
        match ch {
            '\\' => {
                if let Some((_, escaped)) = chars.next() {
                    out.push(escaped);
                } else {
                    out.push('\\');
                }
            }
            '"' => return (out, start_quote + 1 + rel_idx + 1),
            other => out.push(other),
        }
    }

    diagnostics.push(ParseDiagnostic {
        code: "search.unclosed_quote".to_owned(),
        message: "unclosed double quote; treated remaining input as phrase".to_owned(),
        span: Some((start_quote, input.len())),
        severity: DiagnosticSeverity::Warning,
    });
    (out, input.len())
}

/// Parses a Gmail-style byte-size literal (`10K`, `5M`, `1G`, `512B`, `1.5M`, `4096`).
pub fn parse_byte_size(raw: &str) -> Option<u64> {
    const SUFFIXES: &[(&str, f64)] = &[
        ("GB", 1024.0 * 1024.0 * 1024.0),
        ("G", 1024.0 * 1024.0 * 1024.0),
        ("MB", 1024.0 * 1024.0),
        ("M", 1024.0 * 1024.0),
        ("KB", 1024.0),
        ("K", 1024.0),
        ("B", 1.0),
    ];

    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    let (num_part, mult) = SUFFIXES
        .iter()
        .find_map(|&(suffix, m)| upper.strip_suffix(suffix).map(|s| (s.trim(), m)))
        .unwrap_or((upper.as_str(), 1.0));
    if num_part.is_empty() {
        return None;
    }

    if let Ok(int_val) = num_part.parse::<u64>() {
        return int_val.checked_mul(mult as u64);
    }

    let float_val = num_part.parse::<f64>().ok()?;
    if !float_val.is_finite() || float_val < 0.0 {
        return None;
    }
    let scaled = (float_val * mult).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled >= (u64::MAX as f64) {
        return None;
    }
    Some(scaled as u64)
}

/// Parses an absolute RFC 3339 timestamp or ISO date (`YYYY-MM-DD`, `YYYY/MM/DD`) as UTC.
pub(crate) fn parse_absolute_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%d", "%Y/%m/%d"] {
        if let Ok(date) = NaiveDate::parse_from_str(trimmed, fmt)
            && let Some(naive_dt) = date.and_hms_opt(0, 0, 0)
        {
            return Some(DateTime::<Utc>::from_naive_utc_and_offset(naive_dt, Utc));
        }
    }
    None
}

/// Parses an ISO date (`YYYY-MM-DD`, `YYYY/MM/DD`), RFC 3339 timestamp, or
/// relative duration (`7d`, `2m`, `1y`, `12h`, `3w`) relative to `now`.
pub fn parse_date_or_duration(raw: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    parse_absolute_timestamp(raw).or_else(|| parse_relative_duration(raw, now))
}

/// Parses a relative duration token (`7d`, `2m`, `1y`, `12h`, `3w`) subtracted from `now`.
pub fn parse_relative_duration(raw: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 {
        return None;
    }
    let last_byte = trimmed.as_bytes()[trimmed.len() - 1];
    if !last_byte.is_ascii_alphabetic() {
        return None;
    }
    let unit = (last_byte as char).to_ascii_lowercase();
    let num_str = &trimmed[..trimmed.len() - 1];
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let amount: u64 = num_str.parse().ok()?;
    if amount == 0 {
        return Some(now);
    }

    match unit {
        'h' => now.checked_sub_signed(Duration::try_hours(i64::try_from(amount).ok()?)?),
        'd' => now.checked_sub_signed(Duration::try_days(i64::try_from(amount).ok()?)?),
        'w' => now.checked_sub_signed(Duration::try_weeks(i64::try_from(amount).ok()?)?),
        'm' => now.checked_sub_months(Months::new(u32::try_from(amount).ok()?)),
        'y' => now.checked_sub_months(Months::new(u32::try_from(amount).ok()?.checked_mul(12)?)),
        _ => None,
    }
}
