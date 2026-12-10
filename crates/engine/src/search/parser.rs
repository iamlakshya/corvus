//! Recursive-descent Gmail-syntax search query parser with bounded depth
//! (`MAX_DEPTH = 64`), bounded query length (`MAX_QUERY_LEN = 8_192`), bounded
//! token count (`MAX_QUERY_TOKENS = 256`), deterministic diagnostics for
//! malformed syntax, and sound projection into [`core_model::SearchQueryAst`].

use chrono::{DateTime, SecondsFormat, Utc};

use crate::search::parser_lexer::{Token, TokenKind, tokenize};
use crate::threading::normalize_rfc_message_id;

pub use crate::search::ast::{
    DiagnosticSeverity, MAX_DEPTH, MAX_QUERY_LEN, MAX_QUERY_TOKENS, ParseDiagnostic,
    ParsedSearchQuery, RichFilterField, RichSearchExpr, project_rich_to_core_expr,
};
pub use crate::search::parser_lexer::{
    parse_byte_size, parse_date_or_duration, parse_relative_duration,
};

/// Parses a Gmail-syntax search query using `Utc::now()` for relative durations.
#[must_use]
pub fn parse_search_query(raw: &str) -> ParsedSearchQuery {
    parse_search_query_at(raw, Utc::now())
}

/// Parses a Gmail-syntax search query deterministically against `now`.
#[must_use]
pub fn parse_search_query_at(raw: &str, now: DateTime<Utc>) -> ParsedSearchQuery {
    if raw.len() > MAX_QUERY_LEN {
        return ParsedSearchQuery {
            raw_query: raw.to_owned(),
            expr: None,
            rich_expr: None,
            diagnostics: vec![ParseDiagnostic {
                code: "search.query_too_long".to_owned(),
                message: format!(
                    "query length ({} bytes) exceeded maximum allowed ({MAX_QUERY_LEN} bytes)",
                    raw.len()
                ),
                span: Some((MAX_QUERY_LEN, raw.len())),
                severity: DiagnosticSeverity::Error,
            }],
            text_terms: Vec::new(),
            explicit_spam_trash: false,
        };
    }

    let mut diagnostics = Vec::new();
    let tokens = tokenize(raw, &mut diagnostics);
    let mut parser = Parser {
        tokens,
        pos: 0,
        now,
        diagnostics,
        explicit_spam_trash: false,
        depth_exceeded: false,
    };
    let rich_expr = parser.parse_root();
    let expr = rich_expr.as_ref().and_then(project_rich_to_core_expr);
    let mut text_terms = Vec::new();
    if let Some(ref rich) = rich_expr {
        collect_positive_text_terms(rich, &mut text_terms, 0);
    }

    ParsedSearchQuery {
        raw_query: raw.to_owned(),
        expr,
        rich_expr,
        diagnostics: parser.diagnostics,
        text_terms,
        explicit_spam_trash: parser.explicit_spam_trash,
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    now: DateTime<Utc>,
    diagnostics: Vec<ParseDiagnostic>,
    explicit_spam_trash: bool,
    depth_exceeded: bool,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn fail_max_depth(&mut self, span: (usize, usize)) {
        if !self.depth_exceeded {
            self.depth_exceeded = true;
            self.diagnostics.push(ParseDiagnostic {
                code: "search.max_depth_exceeded".to_owned(),
                message: format!("query nesting exceeded maximum recursion depth ({MAX_DEPTH})"),
                span: Some(span),
                severity: DiagnosticSeverity::Error,
            });
        }
        self.pos = self.tokens.len();
    }

    fn parse_root(&mut self) -> Option<RichSearchExpr> {
        let mut parts = Vec::new();
        while let Some(tok) = self.peek() {
            if matches!(tok.kind, TokenKind::RParen) {
                if let Some(t) = self.advance() {
                    self.diagnostics.push(ParseDiagnostic {
                        code: "search.unexpected_closing_paren".to_owned(),
                        message: "unexpected closing parenthesis ')' ignored".to_owned(),
                        span: Some(t.span),
                        severity: DiagnosticSeverity::Warning,
                    });
                }
                continue;
            }
            let before = self.pos;
            if let Some(expr) = self.parse_or(0) {
                parts.push(expr);
            } else if self.pos == before {
                let _ = self.advance();
            }
        }
        combine_and(parts)
    }

    fn parse_or(&mut self, depth: usize) -> Option<RichSearchExpr> {
        let first = self.parse_and(depth)?;
        let mut branches = vec![first];

        while let Some(tok) = self.peek() {
            if !matches!(tok.kind, TokenKind::Or) {
                break;
            }
            let or_tok = self.advance();
            if let Some(rhs) = self.parse_and(depth) {
                branches.push(rhs);
            } else if !self.depth_exceeded
                && let Some(t) = or_tok
            {
                self.diagnostics.push(ParseDiagnostic {
                    code: "search.dangling_boolean_operator".to_owned(),
                    message: "dangling 'OR' operator without right-hand operand".to_owned(),
                    span: Some(t.span),
                    severity: DiagnosticSeverity::Warning,
                });
            }
        }

        combine_or(branches)
    }

    fn parse_and(&mut self, depth: usize) -> Option<RichSearchExpr> {
        let mut terms = Vec::new();

        while let Some(tok) = self.peek() {
            match tok.kind {
                TokenKind::RParen | TokenKind::Or => break,
                TokenKind::And => {
                    let and_tok = self.advance();
                    if terms.is_empty()
                        && let Some(t) = and_tok
                    {
                        self.diagnostics.push(ParseDiagnostic {
                            code: "search.dangling_boolean_operator".to_owned(),
                            message: "leading 'AND' operator without left-hand operand".to_owned(),
                            span: Some(t.span),
                            severity: DiagnosticSeverity::Warning,
                        });
                    } else if self
                        .peek()
                        .is_none_or(|n| matches!(n.kind, TokenKind::RParen | TokenKind::Or))
                        && let Some(t) = and_tok
                    {
                        self.diagnostics.push(ParseDiagnostic {
                            code: "search.dangling_boolean_operator".to_owned(),
                            message: "dangling 'AND' operator without right-hand operand"
                                .to_owned(),
                            span: Some(t.span),
                            severity: DiagnosticSeverity::Warning,
                        });
                    }
                }
                _ => {
                    let before = self.pos;
                    if let Some(expr) = self.parse_not(depth) {
                        terms.push(expr);
                    } else if self.pos == before {
                        break;
                    }
                }
            }
        }

        combine_and(terms)
    }

    fn parse_not(&mut self, depth: usize) -> Option<RichSearchExpr> {
        let is_neg = self
            .peek()
            .is_some_and(|t| matches!(t.kind, TokenKind::Minus | TokenKind::Not));
        if is_neg {
            let neg_tok = self.advance()?;
            if depth >= MAX_DEPTH {
                self.fail_max_depth(neg_tok.span);
                return None;
            }
            if let Some(child) = self.parse_not(depth + 1) {
                return Some(RichSearchExpr::Not {
                    child: Box::new(child),
                });
            }
            if !self.depth_exceeded {
                self.diagnostics.push(ParseDiagnostic {
                    code: "search.dangling_negation".to_owned(),
                    message: "negation operator without an operand".to_owned(),
                    span: Some(neg_tok.span),
                    severity: DiagnosticSeverity::Warning,
                });
            }
            return None;
        }

        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Option<RichSearchExpr> {
        let tok = self.peek()?.clone();
        match tok.kind {
            TokenKind::LParen => {
                let open = self.advance()?;
                if depth >= MAX_DEPTH {
                    self.fail_max_depth(open.span);
                    return None;
                }
                let inner = self.parse_or(depth + 1);
                if self.depth_exceeded {
                    return None;
                }
                if self
                    .peek()
                    .is_some_and(|t| matches!(t.kind, TokenKind::RParen))
                {
                    let _ = self.advance();
                } else {
                    self.diagnostics.push(ParseDiagnostic {
                        code: "search.unclosed_paren".to_owned(),
                        message: "missing closing parenthesis ')' for group".to_owned(),
                        span: Some(open.span),
                        severity: DiagnosticSeverity::Warning,
                    });
                }
                if inner.is_none() {
                    self.diagnostics.push(ParseDiagnostic {
                        code: "search.empty_group".to_owned(),
                        message: "empty parenthesized group '()' ignored".to_owned(),
                        span: Some(open.span),
                        severity: DiagnosticSeverity::Warning,
                    });
                }
                inner
            }
            TokenKind::Phrase(val) => {
                let _ = self.advance();
                let trimmed = val.trim();
                (!trimmed.is_empty()).then(|| RichSearchExpr::Phrase {
                    value: trimmed.to_owned(),
                })
            }
            TokenKind::Word(val) => {
                let _ = self.advance();
                let trimmed = val.trim();
                (!trimmed.is_empty()).then(|| RichSearchExpr::Term {
                    value: trimmed.to_owned(),
                })
            }
            TokenKind::Field { name, value } => {
                let _ = self.advance();
                self.parse_field_operator(&name, &value, tok.span)
            }
            TokenKind::And
            | TokenKind::Or
            | TokenKind::Not
            | TokenKind::Minus
            | TokenKind::RParen => None,
        }
    }

    fn parse_field_operator(
        &mut self,
        name: &str,
        raw_value: &str,
        span: (usize, usize),
    ) -> Option<RichSearchExpr> {
        let val = raw_value.trim();
        if val.is_empty() {
            self.diagnostics.push(ParseDiagnostic {
                code: "search.missing_operator_value".to_owned(),
                message: format!("operator '{name}:' is missing a value"),
                span: Some(span),
                severity: DiagnosticSeverity::Warning,
            });
            return None;
        }

        match name {
            "from" => Some(filter(RichFilterField::From, val)),
            "to" => Some(filter(RichFilterField::To, val)),
            "cc" => Some(filter(RichFilterField::Cc, val)),
            "bcc" => Some(filter(RichFilterField::Bcc, val)),
            "subject" => Some(filter(RichFilterField::Subject, val)),
            "filename" => Some(filter(RichFilterField::Filename, val)),
            "label" => Some(filter(RichFilterField::Label, val)),
            "category" => Some(filter(RichFilterField::Category, val.to_ascii_lowercase())),
            "account" => Some(filter(RichFilterField::Account, val)),
            "profile" => Some(filter(RichFilterField::Profile, val)),
            "rfc822msgid" | "msgid" => {
                let normalized = normalize_rfc_message_id(val).unwrap_or_else(|| val.to_owned());
                Some(filter(RichFilterField::RfcMessageId, normalized))
            }
            "in" | "folder" => self.parse_in_operator(val),
            "has" => self.parse_has_operator(val, span),
            "is" => self.parse_is_operator(val, span),
            "after" => self.parse_time_op(
                RichFilterField::After,
                name,
                val,
                "search.invalid_date",
                span,
            ),
            "before" => self.parse_time_op(
                RichFilterField::Before,
                name,
                val,
                "search.invalid_date",
                span,
            ),
            "newer_than" => self.parse_time_op(
                RichFilterField::After,
                name,
                val,
                "search.invalid_duration",
                span,
            ),
            "older_than" => self.parse_time_op(
                RichFilterField::Before,
                name,
                val,
                "search.invalid_duration",
                span,
            ),
            "larger" | "size" => self.parse_size_op(RichFilterField::LargerThan, name, val, span),
            "smaller" => self.parse_size_op(RichFilterField::SmallerThan, name, val, span),
            _ => Some(RichSearchExpr::Term {
                value: format!("{name}:{val}"),
            }),
        }
    }

    fn parse_in_operator(&mut self, val: &str) -> Option<RichSearchExpr> {
        match val.to_ascii_lowercase().as_str() {
            "anywhere" => {
                self.explicit_spam_trash = true;
                None
            }
            "spam" | "junk" => {
                self.explicit_spam_trash = true;
                Some(filter(RichFilterField::Container, "junk"))
            }
            "trash" | "bin" => {
                self.explicit_spam_trash = true;
                Some(filter(RichFilterField::Container, "trash"))
            }
            _ => Some(filter(RichFilterField::Container, val)),
        }
    }

    fn parse_has_operator(&mut self, val: &str, span: (usize, usize)) -> Option<RichSearchExpr> {
        match val.to_ascii_lowercase().as_str() {
            "attachment" | "attachments" => Some(filter(RichFilterField::HasAttachment, "true")),
            "star" | "starred" | "yellow-star" | "flag" | "flagged" => {
                Some(filter(RichFilterField::IsStarred, "true"))
            }
            _ => {
                self.diagnostics.push(ParseDiagnostic {
                    code: "search.unknown_has_operator".to_owned(),
                    message: format!("unsupported operator 'has:{val}'; falling back to term"),
                    span: Some(span),
                    severity: DiagnosticSeverity::Warning,
                });
                Some(RichSearchExpr::Term {
                    value: format!("has:{val}"),
                })
            }
        }
    }

    fn parse_is_operator(&mut self, val: &str, span: (usize, usize)) -> Option<RichSearchExpr> {
        match val.to_ascii_lowercase().as_str() {
            "unread" => Some(filter(RichFilterField::IsUnread, "true")),
            "read" => Some(filter(RichFilterField::IsUnread, "false")),
            "starred" | "flagged" => Some(filter(RichFilterField::IsStarred, "true")),
            "unstarred" | "unflagged" => Some(filter(RichFilterField::IsStarred, "false")),
            "important" => Some(filter(RichFilterField::IsImportant, "true")),
            "spam" | "junk" => {
                self.explicit_spam_trash = true;
                Some(filter(RichFilterField::Container, "junk"))
            }
            "trash" => {
                self.explicit_spam_trash = true;
                Some(filter(RichFilterField::Container, "trash"))
            }
            _ => {
                self.diagnostics.push(ParseDiagnostic {
                    code: "search.unknown_is_operator".to_owned(),
                    message: format!("unsupported operator 'is:{val}'; falling back to term"),
                    span: Some(span),
                    severity: DiagnosticSeverity::Warning,
                });
                Some(RichSearchExpr::Term {
                    value: format!("is:{val}"),
                })
            }
        }
    }

    fn parse_time_op(
        &mut self,
        field: RichFilterField,
        name: &str,
        val: &str,
        err_code: &str,
        span: (usize, usize),
    ) -> Option<RichSearchExpr> {
        if let Some(dt) = parse_date_or_duration(val, self.now) {
            Some(filter(field, dt.to_rfc3339_opts(SecondsFormat::Secs, true)))
        } else {
            self.diagnostics.push(ParseDiagnostic {
                code: err_code.to_owned(),
                message: format!("invalid date or duration '{val}' for '{name}:'"),
                span: Some(span),
                severity: DiagnosticSeverity::Warning,
            });
            None
        }
    }

    fn parse_size_op(
        &mut self,
        field: RichFilterField,
        name: &str,
        val: &str,
        span: (usize, usize),
    ) -> Option<RichSearchExpr> {
        if let Some(bytes) = parse_byte_size(val) {
            Some(filter(field, bytes.to_string()))
        } else {
            self.diagnostics.push(ParseDiagnostic {
                code: "search.invalid_size".to_owned(),
                message: format!("invalid byte size '{val}' for '{name}:'"),
                span: Some(span),
                severity: DiagnosticSeverity::Warning,
            });
            None
        }
    }
}

fn filter(field: RichFilterField, value: impl Into<String>) -> RichSearchExpr {
    RichSearchExpr::Filter {
        field,
        value: value.into(),
    }
}

fn combine_and(mut items: Vec<RichSearchExpr>) -> Option<RichSearchExpr> {
    match items.len() {
        0 => None,
        1 => items.pop(),
        _ => Some(RichSearchExpr::And { children: items }),
    }
}

fn combine_or(mut items: Vec<RichSearchExpr>) -> Option<RichSearchExpr> {
    match items.len() {
        0 => None,
        1 => items.pop(),
        _ => Some(RichSearchExpr::Or { children: items }),
    }
}

fn collect_positive_text_terms(expr: &RichSearchExpr, out: &mut Vec<String>, depth: usize) {
    if depth > MAX_DEPTH {
        return;
    }
    match expr {
        RichSearchExpr::And { children } | RichSearchExpr::Or { children } => {
            for child in children {
                collect_positive_text_terms(child, out, depth + 1);
            }
        }
        RichSearchExpr::Term { value }
        | RichSearchExpr::Phrase { value }
        | RichSearchExpr::Filter {
            field: RichFilterField::Subject,
            value,
        } => {
            let trimmed = value.trim();
            if !trimmed.is_empty()
                && !out
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(trimmed))
            {
                out.push(trimmed.to_owned());
            }
        }
        RichSearchExpr::Not { .. } | RichSearchExpr::Filter { .. } => {}
    }
}
