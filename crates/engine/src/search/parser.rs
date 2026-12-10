//! Recursive-descent Gmail-syntax search query parser with bounded depth
//! (`MAX_DEPTH = 64`), deterministic diagnostics for malformed syntax, and sound
//! projection into [`core_model::SearchQueryAst`] / [`core_model::SearchExpr`].

use chrono::{DateTime, SecondsFormat, Utc};
use core_model::{
    AccountId, PageCursor, ProfileId, SearchExpr, SearchFilterField, SearchMode as CoreSearchMode,
    SearchQueryAst,
};
use serde::{Deserialize, Serialize};

use crate::search::parser_lexer::{Token, TokenKind, tokenize};
use crate::threading::normalize_rfc_message_id;

pub use crate::search::parser_lexer::{
    parse_byte_size, parse_date_or_duration, parse_relative_duration,
};

/// Maximum permitted nesting depth for parenthesized groups and chained negations.
pub const MAX_DEPTH: usize = 64;

/// Severity of a [`ParseDiagnostic`] emitted while parsing a search query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Warning,
    Error,
}

/// Deterministic diagnostic produced when recovering from malformed query syntax.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseDiagnostic {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span: Option<(usize, usize)>,
    pub severity: DiagnosticSeverity,
}

/// Extended search filter field capturing all Gmail-syntax operators, including
/// `bcc:`, `is:important`, and `rfc822msgid:`/`msgid:` beyond [`SearchFilterField`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RichFilterField {
    From,
    To,
    Cc,
    Bcc,
    Subject,
    Container,
    Label,
    HasAttachment,
    Filename,
    IsUnread,
    IsStarred,
    IsImportant,
    Before,
    After,
    LargerThan,
    SmallerThan,
    RfcMessageId,
    Category,
    Account,
    Profile,
}

impl RichFilterField {
    /// Maps this field directly to [`SearchFilterField`] when representable in `core-model`.
    #[must_use]
    pub const fn to_core_field(self) -> Option<SearchFilterField> {
        match self {
            Self::From => Some(SearchFilterField::From),
            Self::To => Some(SearchFilterField::To),
            Self::Cc => Some(SearchFilterField::Cc),
            Self::Subject => Some(SearchFilterField::Subject),
            Self::Container => Some(SearchFilterField::Container),
            Self::Label => Some(SearchFilterField::Label),
            Self::HasAttachment => Some(SearchFilterField::HasAttachment),
            Self::Filename => Some(SearchFilterField::Filename),
            Self::IsUnread => Some(SearchFilterField::IsUnread),
            Self::IsStarred => Some(SearchFilterField::IsStarred),
            Self::Before => Some(SearchFilterField::Before),
            Self::After => Some(SearchFilterField::After),
            Self::LargerThan => Some(SearchFilterField::LargerThan),
            Self::SmallerThan => Some(SearchFilterField::SmallerThan),
            Self::Category => Some(SearchFilterField::Category),
            Self::Account => Some(SearchFilterField::Account),
            Self::Profile => Some(SearchFilterField::Profile),
            Self::Bcc | Self::IsImportant | Self::RfcMessageId => None,
        }
    }

    /// Converts a [`SearchFilterField`] into the corresponding [`RichFilterField`].
    #[must_use]
    pub const fn from_core_field(field: SearchFilterField) -> Self {
        match field {
            SearchFilterField::From => Self::From,
            SearchFilterField::To => Self::To,
            SearchFilterField::Cc => Self::Cc,
            SearchFilterField::Subject => Self::Subject,
            SearchFilterField::Container => Self::Container,
            SearchFilterField::Label => Self::Label,
            SearchFilterField::HasAttachment => Self::HasAttachment,
            SearchFilterField::Filename => Self::Filename,
            SearchFilterField::IsUnread => Self::IsUnread,
            SearchFilterField::IsStarred => Self::IsStarred,
            SearchFilterField::Before => Self::Before,
            SearchFilterField::After => Self::After,
            SearchFilterField::LargerThan => Self::LargerThan,
            SearchFilterField::SmallerThan => Self::SmallerThan,
            SearchFilterField::Category => Self::Category,
            SearchFilterField::Account => Self::Account,
            SearchFilterField::Profile => Self::Profile,
        }
    }
}

/// Full recursive boolean AST preserving every Gmail-syntax operator before
/// sound projection into [`core_model::SearchExpr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RichSearchExpr {
    And {
        children: Vec<RichSearchExpr>,
    },
    Or {
        children: Vec<RichSearchExpr>,
    },
    Not {
        child: Box<RichSearchExpr>,
    },
    Term {
        value: String,
    },
    Phrase {
        value: String,
    },
    Filter {
        field: RichFilterField,
        value: String,
    },
}

impl RichSearchExpr {
    /// Converts a canonical [`core_model::SearchExpr`] into a [`RichSearchExpr`].
    #[must_use]
    pub fn from_core_expr(expr: &SearchExpr) -> Self {
        match expr {
            SearchExpr::And { children } => Self::And {
                children: children.iter().map(Self::from_core_expr).collect(),
            },
            SearchExpr::Or { children } => Self::Or {
                children: children.iter().map(Self::from_core_expr).collect(),
            },
            SearchExpr::Not { child } => Self::Not {
                child: Box::new(Self::from_core_expr(child)),
            },
            SearchExpr::Term { value } => Self::Term {
                value: value.clone(),
            },
            SearchExpr::Phrase { value } => Self::Phrase {
                value: value.clone(),
            },
            SearchExpr::Filter { field, value } => Self::Filter {
                field: RichFilterField::from_core_field(*field),
                value: value.clone(),
            },
        }
    }
}

/// Complete output of parsing a Gmail-syntax search query string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSearchQuery {
    pub raw_query: String,
    /// Soundly projected canonical [`SearchExpr`] (never drops matches under negation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expr: Option<SearchExpr>,
    /// Exact full AST retaining `bcc:`, `is:important`, and `rfc822msgid:`/`msgid:`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rich_expr: Option<RichSearchExpr>,
    /// Deterministic diagnostics for recovered syntax warnings/errors.
    pub diagnostics: Vec<ParseDiagnostic>,
    /// Positive text terms & phrases extracted for semantic embedding & highlighting.
    pub text_terms: Vec<String>,
    /// True if the query explicitly referenced `in:spam`/`in:junk`/`in:trash`/`in:anywhere`.
    pub explicit_spam_trash: bool,
}

impl ParsedSearchQuery {
    /// Materializes a [`SearchQueryAst`] using the provided scope and pagination metadata.
    #[must_use]
    pub fn to_ast(
        &self,
        mode: CoreSearchMode,
        account_ids: Vec<AccountId>,
        profile_id: Option<ProfileId>,
        include_spam_trash: bool,
        limit: u32,
        cursor: Option<PageCursor>,
    ) -> SearchQueryAst {
        SearchQueryAst {
            raw_query: self.raw_query.clone(),
            mode,
            expr: self.expr.clone(),
            account_ids,
            profile_id,
            include_spam_trash,
            limit,
            cursor,
        }
    }

    /// Returns a semantic query string suitable for embedding providers.
    #[must_use]
    pub fn semantic_text(&self) -> String {
        if !self.text_terms.is_empty() {
            return self.text_terms.join(" ");
        }
        self.raw_query.trim().to_owned()
    }
}

/// Parses a Gmail-syntax search query using `Utc::now()` for relative durations.
#[must_use]
pub fn parse_search_query(raw: &str) -> ParsedSearchQuery {
    parse_search_query_at(raw, Utc::now())
}

/// Parses a Gmail-syntax search query deterministically against `now`.
#[must_use]
pub fn parse_search_query_at(raw: &str, now: DateTime<Utc>) -> ParsedSearchQuery {
    let mut diagnostics = Vec::new();
    let tokens = tokenize(raw, &mut diagnostics);
    let mut parser = Parser {
        tokens,
        pos: 0,
        now,
        diagnostics,
        explicit_spam_trash: false,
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
            } else if let Some(t) = or_tok {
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
                self.diagnostics.push(ParseDiagnostic {
                    code: "search.max_depth_exceeded".to_owned(),
                    message: format!(
                        "query nesting exceeded maximum recursion depth ({MAX_DEPTH})"
                    ),
                    span: Some(neg_tok.span),
                    severity: DiagnosticSeverity::Error,
                });
                self.pos = self.tokens.len();
                return None;
            }
            if let Some(child) = self.parse_not(depth + 1) {
                return Some(RichSearchExpr::Not {
                    child: Box::new(child),
                });
            }
            self.diagnostics.push(ParseDiagnostic {
                code: "search.dangling_negation".to_owned(),
                message: "negation operator without an operand".to_owned(),
                span: Some(neg_tok.span),
                severity: DiagnosticSeverity::Warning,
            });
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
                    self.diagnostics.push(ParseDiagnostic {
                        code: "search.max_depth_exceeded".to_owned(),
                        message: format!(
                            "query nesting exceeded maximum recursion depth ({MAX_DEPTH})"
                        ),
                        span: Some(open.span),
                        severity: DiagnosticSeverity::Error,
                    });
                    self.pos = self.tokens.len();
                    return None;
                }
                let inner = self.parse_or(depth + 1);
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

/// Soundly projects a [`RichSearchExpr`] into [`core_model::SearchExpr`].
///
/// Uses De Morgan negation pushdown so fields absent from [`SearchFilterField`]
/// (`Bcc`, `RfcMessageId`) widen safely to `All` (`None`) without ever causing
/// false negatives under `NOT`.
#[must_use]
pub fn project_rich_to_core_expr(expr: &RichSearchExpr) -> Option<SearchExpr> {
    project_with_polarity(expr, false, 0)
}

fn project_with_polarity(expr: &RichSearchExpr, negated: bool, depth: usize) -> Option<SearchExpr> {
    if depth > MAX_DEPTH {
        return None;
    }
    match expr {
        RichSearchExpr::Not { child } => project_with_polarity(child, !negated, depth + 1),
        RichSearchExpr::And { children } => {
            if !negated {
                let projected: Vec<SearchExpr> = children
                    .iter()
                    .filter_map(|c| project_with_polarity(c, false, depth + 1))
                    .collect();
                combine_core_and(projected)
            } else {
                let mut projected = Vec::with_capacity(children.len());
                for child in children {
                    projected.push(project_with_polarity(child, true, depth + 1)?);
                }
                combine_core_or(projected)
            }
        }
        RichSearchExpr::Or { children } => {
            if !negated {
                let mut projected = Vec::with_capacity(children.len());
                for child in children {
                    projected.push(project_with_polarity(child, false, depth + 1)?);
                }
                combine_core_or(projected)
            } else {
                let projected: Vec<SearchExpr> = children
                    .iter()
                    .filter_map(|c| project_with_polarity(c, true, depth + 1))
                    .collect();
                combine_core_and(projected)
            }
        }
        RichSearchExpr::Term { value } => Some(wrap_negated(
            SearchExpr::Term {
                value: value.clone(),
            },
            negated,
        )),
        RichSearchExpr::Phrase { value } => Some(wrap_negated(
            SearchExpr::Phrase {
                value: value.clone(),
            },
            negated,
        )),
        RichSearchExpr::Filter { field, value } => {
            let core_leaf = match field.to_core_field() {
                Some(core_field) => SearchExpr::Filter {
                    field: core_field,
                    value: value.clone(),
                },
                None => match field {
                    RichFilterField::IsImportant => SearchExpr::Filter {
                        field: SearchFilterField::Label,
                        value: "important".to_owned(),
                    },
                    RichFilterField::Bcc | RichFilterField::RfcMessageId => return None,
                    _ => return None,
                },
            };
            Some(wrap_negated(core_leaf, negated))
        }
    }
}

fn wrap_negated(expr: SearchExpr, negated: bool) -> SearchExpr {
    if negated {
        SearchExpr::Not {
            child: Box::new(expr),
        }
    } else {
        expr
    }
}

fn combine_core_and(mut items: Vec<SearchExpr>) -> Option<SearchExpr> {
    match items.len() {
        0 => None,
        1 => items.pop(),
        _ => Some(SearchExpr::And { children: items }),
    }
}

fn combine_core_or(mut items: Vec<SearchExpr>) -> Option<SearchExpr> {
    match items.len() {
        0 => None,
        1 => items.pop(),
        _ => Some(SearchExpr::Or { children: items }),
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
