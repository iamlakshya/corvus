//! Search query AST types (`RichFilterField`, `RichSearchExpr`, `ParsedSearchQuery`),
//! parse diagnostics, and polarity-aware sound projection into [`core_model::SearchExpr`].

use core_model::{
    AccountId, PageCursor, ProfileId, SearchExpr, SearchFilterField, SearchMode as CoreSearchMode,
    SearchQueryAst,
};
use serde::{Deserialize, Serialize};

/// Maximum permitted nesting depth for parenthesized groups and chained negations.
pub const MAX_DEPTH: usize = 64;

/// Maximum permitted raw query string length in bytes (CPU/memory DoS guard).
pub const MAX_QUERY_LEN: usize = 8_192;

/// Maximum permitted lexer token count per query (prevents quadratic planning DoS).
pub const MAX_QUERY_TOKENS: usize = 256;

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

    /// Returns the first fatal [`DiagnosticSeverity::Error`] diagnostic, if any.
    #[must_use]
    pub fn first_error(&self) -> Option<&ParseDiagnostic> {
        self.diagnostics
            .iter()
            .find(|d| d.severity == DiagnosticSeverity::Error)
    }
}

/// Soundly projects a [`RichSearchExpr`] into [`core_model::SearchExpr`].
///
/// Uses De Morgan negation pushdown so fields absent from [`SearchFilterField`]
/// (`Bcc`, `IsImportant`, `RfcMessageId`) widen safely to `All` (`None`) without
/// ever causing false negatives under positive or negative polarity.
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
            let core_field = field.to_core_field()?;
            Some(wrap_negated(
                SearchExpr::Filter {
                    field: core_field,
                    value: value.clone(),
                },
                negated,
            ))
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
