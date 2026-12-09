use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::{AccountId, ProfileId};

/// Structured search filter field supported by the Gmail-style search DSL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchFilterField {
    From,
    To,
    Cc,
    Subject,
    Container,
    Label,
    HasAttachment,
    Filename,
    IsUnread,
    IsStarred,
    Before,
    After,
    LargerThan,
    SmallerThan,
    Category,
    Account,
    Profile,
}

/// Recursive boolean search expression AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SearchExpr {
    And {
        children: Vec<SearchExpr>,
    },
    Or {
        children: Vec<SearchExpr>,
    },
    Not {
        child: Box<SearchExpr>,
    },
    Term {
        value: String,
    },
    Phrase {
        value: String,
    },
    Filter {
        field: SearchFilterField,
        value: String,
    },
}

/// Execution strategy for a [`SearchQueryAst`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    Local,
    #[default]
    Hybrid,
    Server,
}

/// Canonical parsed search request spanning lexical, semantic, and remote server search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQueryAst {
    pub raw_query: String,
    pub mode: SearchMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expr: Option<SearchExpr>,
    pub account_ids: Vec<AccountId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<ProfileId>,
    pub include_spam_trash: bool,
    pub limit: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<PageCursor>,
}

/// Persisted named search query optionally displaying an unread count badge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSearch {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<ProfileId>,
    pub account_ids: Vec<AccountId>,
    pub query: String,
    pub unread_badge_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Opaque keyset pagination cursor token (HMAC-signed at the HTTP boundary).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PageCursor(pub String);

impl PageCursor {
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PageCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PageCursor {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.to_owned()))
    }
}

/// Paginated response envelope returned by list and search queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<PageCursor>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_estimate: Option<u64>,
}

impl<T> Page<T> {
    /// Constructs a page while keeping `has_more` synchronized with `next_cursor`.
    #[must_use]
    pub fn new(
        items: Vec<T>,
        next_cursor: Option<PageCursor>,
        total_estimate: Option<u64>,
    ) -> Self {
        let has_more = next_cursor.is_some();
        Self {
            items,
            next_cursor,
            has_more,
            total_estimate,
        }
    }

    #[must_use]
    pub fn empty() -> Self {
        Self::new(Vec::new(), None, Some(0))
    }
}

impl<T> Default for Page<T> {
    fn default() -> Self {
        Self::empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn search_ast_and_page_serde_roundtrip() {
        let ast = SearchQueryAst {
            raw_query: "from:alice \"quarterly report\" -is:spam".to_owned(),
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
                    SearchExpr::Not {
                        child: Box::new(SearchExpr::Term {
                            value: "spam".to_owned(),
                        }),
                    },
                ],
            }),
            account_ids: vec![AccountId::new_v7()],
            profile_id: None,
            include_spam_trash: false,
            limit: 25,
            cursor: Some(PageCursor::new("cur_abc123")),
        };

        let json = serde_json::to_string(&ast).unwrap();
        let parsed: SearchQueryAst = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, ast);

        let page: Page<String> = Page::empty();
        assert!(page.items.is_empty());
        assert!(!page.has_more);
    }
}
