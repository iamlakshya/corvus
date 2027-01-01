//! Mail search across the caller's accounts.

use axum::Json;
use axum::extract::Query;
use engine::SearchRequest;
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::dto::SearchResultsDto;
use crate::problem::{ApiError, parse_optional_id};

/// Query parameters for `GET /v1/search`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct SearchQuery {
    /// Words to find, with Gmail-style filters such as `from:`, `has:attachment`, and `before:`.
    pub q: String,
    /// Searches one account instead of every account the caller can read.
    pub account_id: Option<String>,
    #[serde(default)]
    pub include_spam_trash: bool,
    /// Most results to return (default 50, maximum 200).
    pub limit: Option<u32>,
}

/// Searches stored mail.
#[utoipa::path(
    get,
    path = "/v1/search",
    tag = "Mail",
    params(SearchQuery),
    responses(
        (status = 200, description = "Matching messages, best first", body = SearchResultsDto),
        (status = 422, description = "Invalid query", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn search_mail(
    auth: AuthContext,
    Query(query): Query<SearchQuery>,
) -> Result<Json<SearchResultsDto>, ApiError> {
    let defaults = SearchRequest::default();
    let results = auth
        .workspace
        .search()
        .search(SearchRequest {
            query: query.q,
            account_ids: parse_optional_id(query.account_id.as_deref())?
                .into_iter()
                .collect(),
            include_spam_trash: query.include_spam_trash,
            limit: query.limit.unwrap_or(defaults.limit),
            ..defaults
        })
        .await?;
    Ok(Json(results.into()))
}
