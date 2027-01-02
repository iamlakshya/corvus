//! Mail search across the caller's accounts, and searches saved under a name.

use axum::Json;
use axum::extract::{Path, Query};
use axum::http::StatusCode;
use core_model::AccountId;
use engine::{CreateSavedSearchInput, RunSavedSearchOptions, SearchRequest};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::cursor::decode_cursor;
use crate::dto::{CreateSavedSearchRequest, SavedSearchDto, SearchResultsDto};
use crate::problem::{ApiError, parse_id, parse_optional_id};

/// Query parameters for `GET /v1/search`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct SearchQuery {
    /// Words to find, with Gmail-style filters such as `from:`, `has:attachment`, and `before:`.
    pub q: String,
    /// Searches one account instead of every account the caller can read.
    pub account_id: Option<String>,
    /// Also searches spam and trash.
    #[serde(default)]
    pub include_spam_trash: bool,
    /// Most results to return (default 50, maximum 200).
    pub limit: Option<u32>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Query parameters for `GET /v1/saved-searches/{id}/results`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct SavedSearchResultsQuery {
    /// Also searches spam and trash.
    #[serde(default)]
    pub include_spam_trash: bool,
    /// Most results to return (default 50, maximum 200).
    pub limit: Option<u32>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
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
            cursor: decode_cursor(query.cursor.as_deref())?,
            ..defaults
        })
        .await?;
    Ok(Json(results.into()))
}

/// Lists the saved searches whose accounts the caller can read.
#[utoipa::path(
    get,
    path = "/v1/saved-searches",
    tag = "Mail",
    responses(
        (status = 200, description = "Saved searches", body = [SavedSearchDto]),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_saved_searches(auth: AuthContext) -> Result<Json<Vec<SavedSearchDto>>, ApiError> {
    let saved = auth.workspace.search().list_saved_searches(None).await?;
    Ok(Json(saved.into_iter().map(Into::into).collect()))
}

/// Saves a search under a name.
#[utoipa::path(
    post,
    path = "/v1/saved-searches",
    tag = "Mail",
    request_body = CreateSavedSearchRequest,
    responses(
        (status = 201, description = "Search saved", body = SavedSearchDto),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails),
        (status = 422, description = "Invalid name or query", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_saved_search(
    auth: AuthContext,
    Json(req): Json<CreateSavedSearchRequest>,
) -> Result<(StatusCode, Json<SavedSearchDto>), ApiError> {
    let account_ids = req
        .account_ids
        .iter()
        .map(|id| parse_id(id))
        .collect::<Result<Vec<AccountId>, _>>()?;
    let saved = auth
        .workspace
        .search()
        .create_saved_search(CreateSavedSearchInput {
            name: req.name,
            profile_id: parse_optional_id(req.profile_id.as_deref())?,
            account_ids,
            query: req.query,
            unread_badge_enabled: false,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(saved.into())))
}

/// Deletes a saved search.
#[utoipa::path(
    delete,
    path = "/v1/saved-searches/{id}",
    tag = "Mail",
    params(("id" = String, Path, description = "Saved search ID (svr_...)")),
    responses(
        (status = 204, description = "Saved search deleted"),
        (status = 404, description = "Saved search not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_saved_search(
    auth: AuthContext,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.workspace.search().delete_saved_search(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Runs a saved search.
#[utoipa::path(
    get,
    path = "/v1/saved-searches/{id}/results",
    tag = "Mail",
    params(
        ("id" = String, Path, description = "Saved search ID (svr_...)"),
        SavedSearchResultsQuery
    ),
    responses(
        (status = 200, description = "Matching messages, best first", body = SearchResultsDto),
        (status = 404, description = "Saved search not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn run_saved_search(
    auth: AuthContext,
    Path(id): Path<String>,
    Query(query): Query<SavedSearchResultsQuery>,
) -> Result<Json<SearchResultsDto>, ApiError> {
    let results = auth
        .workspace
        .search()
        .run_saved_search(
            &id,
            RunSavedSearchOptions {
                include_spam_trash: query.include_spam_trash,
                limit: query.limit,
                cursor: decode_cursor(query.cursor.as_deref())?,
                ..RunSavedSearchOptions::default()
            },
        )
        .await?;
    Ok(Json(results.into()))
}
