//! Accounts, Profiles, and Principals management endpoints.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ConnectedAccount, ContentFraming, E2eePolicy, GuardrailConfig,
    PermissionSet, PolicyLayer, Principal, PrincipalId, Profile, ProfileId,
};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::auth::{AuthContext, generate_bearer_token};
use crate::dto::{
    AccountDto, CreateAccountRequest, CreatePrincipalRequest, CreatePrincipalResponse,
    CreateProfileRequest, DeleteResponse, PrincipalDto, ProfileDto, SyncStatusDto,
    UpdateAccountRequest, parse_actor_kind, parse_capability_list, parse_send_mode,
};
use crate::problem::{ApiError, parse_id, parse_optional_id};
use crate::state::AppState;

/// Query filter for `GET /v1/accounts`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListAccountsQuery {
    /// Optional profile identifier (`prf_...`) scoping returned accounts.
    pub profile_id: Option<String>,
}

/// Lists connected accounts visible to the authenticated principal.
#[utoipa::path(
    get,
    path = "/v1/accounts",
    tag = "Accounts",
    params(ListAccountsQuery),
    responses(
        (status = 200, description = "Visible connected accounts", body = [AccountDto]),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_accounts(
    auth: AuthContext,
    Query(query): Query<ListAccountsQuery>,
) -> Result<Json<Vec<AccountDto>>, ApiError> {
    let profile_id: Option<ProfileId> = parse_optional_id(query.profile_id.as_deref())?;
    let accounts = auth.workspace.accounts().list_accounts(profile_id).await?;
    Ok(Json(accounts.into_iter().map(AccountDto::from).collect()))
}

/// Creates a new connected account (defaults to `PermissionPreset::Standard`).
#[utoipa::path(
    post,
    path = "/v1/accounts",
    tag = "Accounts",
    request_body = CreateAccountRequest,
    responses(
        (status = 201, description = "Connected account created", body = AccountDto),
        (status = 400, description = "Validation error", body = crate::problem::ProblemDetails),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_account(
    auth: AuthContext,
    Json(req): Json<CreateAccountRequest>,
) -> Result<(StatusCode, Json<AccountDto>), ApiError> {
    if req.display_name.trim().is_empty() || req.primary_email.trim().is_empty() {
        return Err(ApiError::bad_request(
            "account.invalid_input",
            "display_name and primary_email must not be empty",
        ));
    }

    let policy = match &req.policy {
        Some(dto) => dto.into_domain()?,
        None => PolicyLayer::default(),
    };
    let grant_ceiling = match req.grant_ceiling.as_deref() {
        Some(names) => parse_capability_list(names)?,
        None => PermissionSet::all(),
    };
    let profile_ids = req
        .profile_ids
        .iter()
        .map(|s| parse_id::<ProfileId>(s))
        .collect::<Result<Vec<_>, _>>()?;
    let now = Utc::now();

    let account = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: req.display_name,
        primary_email: req.primary_email,
        provider_hint: req.provider_hint,
        status: AccountStatus::Active,
        policy,
        grant_ceiling,
        profile_ids,
        created_at: now,
        updated_at: now,
    };

    auth.workspace.accounts().upsert_account(&account).await?;
    Ok((StatusCode::CREATED, Json(AccountDto::from(account))))
}

/// Retrieves a single connected account by identifier (`acc_...`).
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}",
    tag = "Accounts",
    params(("id" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Connected account", body = AccountDto),
        (status = 404, description = "Account not found or out of scope", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_account(
    auth: AuthContext,
    Path(id): Path<String>,
) -> Result<Json<AccountDto>, ApiError> {
    let acc_id: AccountId = parse_id(&id)?;
    let account = auth.workspace.accounts().get_account(acc_id).await?;
    Ok(Json(AccountDto::from(account)))
}

/// Changes the name of an account, which is also the sender name of its mail (requires `admin`).
#[utoipa::path(
    patch,
    path = "/v1/accounts/{id}",
    tag = "Accounts",
    params(("id" = String, Path, description = "Account ID (acc_...)")),
    request_body = UpdateAccountRequest,
    responses(
        (status = 200, description = "Account updated", body = AccountDto),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails),
        (status = 404, description = "Account not found", body = crate::problem::ProblemDetails),
        (status = 422, description = "Invalid name", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_account(
    auth: AuthContext,
    Path(id): Path<String>,
    Json(req): Json<UpdateAccountRequest>,
) -> Result<Json<AccountDto>, ApiError> {
    let account_id: AccountId = parse_id(&id)?;
    let account = auth
        .workspace
        .accounts()
        .rename_account(account_id, &req.display_name)
        .await?;
    Ok(Json(account.into()))
}

/// Reports how far mail sync has got, and whether the account must be connected again.
#[utoipa::path(
    get,
    path = "/v1/accounts/{acc}/sync",
    tag = "Accounts",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Sync state", body = SyncStatusDto),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Account not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_sync_status(
    auth: AuthContext,
    Path(acc): Path<String>,
) -> Result<Json<SyncStatusDto>, ApiError> {
    let account_id: AccountId = parse_id(&acc)?;
    let mail = auth.workspace.mail(account_id).await?;
    let (status, stored_messages) = mail.sync_status().await?;
    Ok(Json(SyncStatusDto::new(
        account_id,
        status,
        stored_messages,
    )))
}

/// Deletes a connected account (requires effective `admin` capability).
#[utoipa::path(
    delete,
    path = "/v1/accounts/{id}",
    tag = "Accounts",
    params(("id" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Account deleted", body = DeleteResponse),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails),
        (status = 404, description = "Account not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_account(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<DeleteResponse>, ApiError> {
    auth.require_admin()?;
    let acc_id: AccountId = parse_id(&id)?;
    // Verify visibility before deletion so out-of-scope IDs return 404.
    let _ = auth.workspace.accounts().get_account(acc_id).await?;
    let deleted = state
        .engine
        .storage()
        .accounts
        .delete_account(acc_id)
        .await?;
    if !deleted {
        return Err(ApiError::not_found("account", id));
    }
    state.engine.drivers().unregister_account(acc_id);
    Ok(Json(DeleteResponse { deleted, id }))
}

/// Lists profiles visible to the authenticated principal.
#[utoipa::path(
    get,
    path = "/v1/profiles",
    tag = "Profiles",
    responses(
        (status = 200, description = "Visible profiles", body = [ProfileDto]),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_profiles(auth: AuthContext) -> Result<Json<Vec<ProfileDto>>, ApiError> {
    let profiles = auth.workspace.accounts().list_profiles().await?;
    Ok(Json(profiles.into_iter().map(ProfileDto::from).collect()))
}

/// Creates a new named profile grouping connected accounts.
#[utoipa::path(
    post,
    path = "/v1/profiles",
    tag = "Profiles",
    request_body = CreateProfileRequest,
    responses(
        (status = 201, description = "Profile created", body = ProfileDto),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_profile(
    auth: AuthContext,
    Json(req): Json<CreateProfileRequest>,
) -> Result<(StatusCode, Json<ProfileDto>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError::bad_request(
            "profile.empty_name",
            "profile name must not be empty",
        ));
    }
    let account_ids = req
        .account_ids
        .iter()
        .map(|s| parse_id::<AccountId>(s))
        .collect::<Result<Vec<_>, _>>()?;
    let now = Utc::now();
    let profile = Profile {
        id: ProfileId::new_v7(),
        name: req.name,
        color: req.color,
        account_ids,
        is_default: req.is_default,
        created_at: now,
        updated_at: now,
    };
    auth.workspace.accounts().upsert_profile(&profile).await?;
    Ok((StatusCode::CREATED, Json(ProfileDto::from(profile))))
}

/// Lists all registered principals (requires `admin`).
#[utoipa::path(
    get,
    path = "/v1/principals",
    tag = "Principals",
    responses(
        (status = 200, description = "Registered principals", body = [PrincipalDto]),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_principals(
    auth: AuthContext,
    State(state): State<AppState>,
) -> Result<Json<Vec<PrincipalDto>>, ApiError> {
    auth.require_admin()?;
    let principals = state.engine.storage().accounts.list_principals().await?;
    Ok(Json(
        principals.into_iter().map(PrincipalDto::from).collect(),
    ))
}

/// Creates a new scoped principal and returns its plaintext Bearer token once (requires `admin`).
#[utoipa::path(
    post,
    path = "/v1/principals",
    tag = "Principals",
    request_body = CreatePrincipalRequest,
    responses(
        (status = 201, description = "Principal created with one-time Bearer token", body = CreatePrincipalResponse),
        (status = 400, description = "Validation error", body = crate::problem::ProblemDetails),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_principal(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<CreatePrincipalRequest>,
) -> Result<(StatusCode, Json<CreatePrincipalResponse>), ApiError> {
    auth.require_admin()?;
    if req.name.trim().is_empty() {
        return Err(ApiError::bad_request(
            "principal.empty_name",
            "principal name must not be empty",
        ));
    }
    let actor_kind = parse_actor_kind(&req.actor_kind)?;
    let send_mode = parse_send_mode(&req.send_mode)?;
    let policy = match &req.policy {
        Some(dto) => dto.into_domain()?,
        None => PolicyLayer::default(),
    };
    let scope = req.scope.into_domain()?;
    let guardrails = req
        .guardrails
        .map(GuardrailConfig::from)
        .unwrap_or_default();
    let (bearer_token, token_hash) = generate_bearer_token();
    let now = Utc::now();

    let principal = Principal {
        id: PrincipalId::new_v7(),
        name: req.name,
        actor_kind,
        policy,
        scope,
        send_mode,
        e2ee_policy: E2eePolicy::DecryptIfConfigured,
        content_framing: ContentFraming::StructuredJson,
        guardrails,
        token_hash,
        revoked: false,
        expires_at: req.expires_at,
        created_at: now,
        updated_at: now,
    };

    state
        .engine
        .storage()
        .accounts
        .upsert_principal(&principal)
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreatePrincipalResponse {
            principal: PrincipalDto::from(principal),
            bearer_token,
        }),
    ))
}

/// Revokes a principal immediately so its Bearer token is rejected (requires `admin`).
#[utoipa::path(
    post,
    path = "/v1/principals/{id}/revoke",
    tag = "Principals",
    params(("id" = String, Path, description = "Principal ID (tok_...)")),
    responses(
        (status = 200, description = "Principal revoked", body = PrincipalDto),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails),
        (status = 404, description = "Principal not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn revoke_principal(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<PrincipalDto>, ApiError> {
    auth.require_admin()?;
    let principal_id: PrincipalId = parse_id(&id)?;
    let revoked = state
        .engine
        .storage()
        .accounts
        .revoke_principal(principal_id, Utc::now())
        .await?;
    if !revoked {
        return Err(ApiError::not_found("principal", id));
    }
    let updated = state
        .engine
        .storage()
        .accounts
        .get_principal(principal_id)
        .await?
        .ok_or_else(|| ApiError::not_found("principal", id))?;
    Ok(Json(PrincipalDto::from(updated)))
}
