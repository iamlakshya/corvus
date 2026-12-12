//! Google OAuth 2.0 and Gmail REST API v1 enrollment, sync, watch, and Pub/Sub wakeup routes.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use chrono::Utc;
use core_model::{AccountId, PermissionSet, ProtocolKind, ResourceDomain};
use drivers_cloud_mail::{
    DEFAULT_GMAIL_SCOPES, GMAIL_API_BASE_URL, GMAIL_TOKEN_AUDIENCE, GOOGLE_OAUTH_AUTH_URL,
    GOOGLE_OAUTH_REVOKE_URL, GOOGLE_OAUTH_TOKEN_URL, GmailConfig, GmailOAuthCredentials,
    GmailRestDriver, GmailWatchRequest, GoogleAuthCodeExchange, GoogleOAuthStart, HttpTransport,
    LabelFilterBehavior, PubSubMessage, PubSubPushEnvelope, VaultBackedGoogleTokenBackend,
    activate_gmail_driver, build_gmail_driver_for_account, decode_pubsub_notification,
    dispatch_pubsub_wakeup, exchange_google_auth_code, gmail_scopes_to_grant_ceiling,
    prepare_google_oauth_start, refresh_google_access_token, revoke_google_token,
    unseal_gmail_credentials, upsert_gmail_binding,
};
use engine::{DriverCtx, SyncSupervisor};
use runtime_net::{
    AuthorizationUrlParams, IpPolicy, TokenBroker, build_authorization_url_with_policy,
    generate_oauth_state, generate_pkce_s256,
};
use serde::Deserialize;
use tracing::warn;
use url::Url;
use utoipa::IntoParams;

const GOOGLE_AUTH_HOSTS: &[&str] = &["accounts.google.com"];
const GOOGLE_TOKEN_HOSTS: &[&str] = &["oauth2.googleapis.com", "www.googleapis.com"];
const GOOGLE_GMAIL_API_HOSTS: &[&str] = &["gmail.googleapis.com"];
const PUBSUB_PUSH_PERMS: PermissionSet = PermissionSet::ADMIN.union(PermissionSet::WEBHOOKS_MANAGE);

use crate::auth::AuthContext;
use crate::dto::{
    GmailConnectRequest, GmailConnectResponse, GmailDisconnectResponse, GmailPubSubAckResponse,
    GmailPubSubPushRequest, GmailWatchApiRequest, GmailWatchApiResponse, GoogleOAuthStartRequest,
    GoogleOAuthStartResponse, SyncOutcomeDto,
};
use crate::problem::{ApiError, parse_id};
use crate::state::AppState;

/// Query parameters for `DELETE /v1/accounts/{acc}/gmail/disconnect`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct GmailDisconnectQuery {
    /// When `true`, also sends a best-effort revocation request to Google's OAuth revoke endpoint.
    #[serde(default)]
    pub revoke_remote: Option<bool>,
}

/// Generates a Google OAuth 2.0 PKCE `S256` authorization URL requesting offline access for Gmail.
#[utoipa::path(
    post,
    path = "/v1/providers/google/oauth/start",
    tag = "Gmail",
    request_body = GoogleOAuthStartRequest,
    responses(
        (status = 200, description = "Prepared Google OAuth 2.0 authorization URL and PKCE verifier", body = GoogleOAuthStartResponse),
        (status = 400, description = "Invalid OAuth parameters", body = crate::problem::ProblemDetails),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn google_oauth_start(
    auth: AuthContext,
    State(state): State<AppState>,
    Json(req): Json<GoogleOAuthStartRequest>,
) -> Result<Json<GoogleOAuthStartResponse>, ApiError> {
    auth.require_admin()?;
    let custom_auth_endpoint = req
        .authorization_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let start = if matches!(state.gmail_http_transport, HttpTransport::RuntimeSsrf) {
        if let Some(endpoint) = custom_auth_endpoint {
            validate_google_https_endpoint(
                endpoint,
                GOOGLE_AUTH_HOSTS,
                state.engine.runtime().policy(),
                "authorization_endpoint",
            )?;
        }
        prepare_google_oauth_start(
            &req.client_id,
            &req.redirect_uri,
            &req.scopes,
            req.login_hint.as_deref(),
            custom_auth_endpoint,
        )
        .map_err(|err| ApiError::bad_request("gmail.invalid_oauth_start", err.to_string()))?
    } else {
        prepare_test_google_oauth_start(
            &req.client_id,
            &req.redirect_uri,
            &req.scopes,
            req.login_hint.as_deref(),
            custom_auth_endpoint,
        )?
    };
    Ok(Json(GoogleOAuthStartResponse::from(start)))
}

/// Enrolls or updates Gmail REST API v1 OAuth 2.0 credentials for an account, seals them in the
/// vault, registers the live driver, verifies connectivity, and optionally runs an initial sync.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/gmail/connect",
    tag = "Gmail",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = GmailConnectRequest,
    responses(
        (status = 200, description = "Gmail REST API v1 connected and driver activated", body = GmailConnectResponse),
        (status = 400, description = "Invalid OAuth credentials or parameters", body = crate::problem::ProblemDetails),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails),
        (status = 404, description = "Account not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn gmail_connect(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(acc): Path<String>,
    Json(req): Json<GmailConnectRequest>,
) -> Result<Json<GmailConnectResponse>, ApiError> {
    auth.require_admin()?;
    let acc_id: AccountId = parse_id(&acc)?;
    let mut account = auth.workspace.accounts().get_account(acc_id).await?;

    let client_id = req.client_id.trim();
    if client_id.is_empty() {
        return Err(ApiError::bad_request(
            "gmail.missing_client_id",
            "client_id must not be empty",
        ));
    }

    let token_endpoint = req
        .token_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(GOOGLE_OAUTH_TOKEN_URL)
        .to_owned();
    let api_base_url = req
        .api_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(GMAIL_API_BASE_URL)
        .to_owned();
    let user_id = req
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("me")
        .to_owned();

    // P0-5: Validate token_endpoint and api_base_url strictly under RuntimeSsrf BEFORE any
    // network call or credential/binding persistence, regardless of verify/sync_now flags.
    if matches!(state.gmail_http_transport, HttpTransport::RuntimeSsrf) {
        let policy = state.engine.runtime().policy();
        validate_google_https_endpoint(
            &token_endpoint,
            GOOGLE_TOKEN_HOSTS,
            policy,
            "token_endpoint",
        )?;
        validate_google_https_endpoint(
            &api_base_url,
            GOOGLE_GMAIL_API_HOSTS,
            policy,
            "api_base_url",
        )?;
    } else {
        parse_http_endpoint(&token_endpoint, "token_endpoint")?;
        parse_http_endpoint(&api_base_url, "api_base_url")?;
    }

    let auth_code = req
        .auth_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let direct_refresh = req
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (refresh_token, initial_grant, granted_scopes) = match (auth_code, direct_refresh) {
        (Some(code), None) => {
            let redirect_uri = req
                .redirect_uri
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::bad_request(
                        "gmail.missing_redirect_uri",
                        "redirect_uri is required when exchanging auth_code",
                    )
                })?;

            let grant = exchange_google_auth_code(
                state.engine.runtime().as_ref(),
                &state.gmail_http_transport,
                &GoogleAuthCodeExchange {
                    token_endpoint: &token_endpoint,
                    client_id,
                    client_secret: req.client_secret.as_deref(),
                    auth_code: code,
                    redirect_uri,
                    code_verifier: req.code_verifier.as_deref(),
                },
            )
            .await
            .map_err(|err| ApiError::bad_request("gmail.oauth_exchange_failed", err.to_string()))?;

            let refresh = grant
                .rotated_refresh_token
                .clone()
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| {
                    ApiError::bad_request(
                        "gmail.missing_refresh_token",
                        "Google token exchange did not return a refresh_token; re-authorize with access_type=offline and prompt=consent",
                    )
                })?;
            let scopes: Vec<String> = if grant.granted_scopes.is_empty() {
                req.scopes.clone()
            } else {
                grant.granted_scopes.iter().cloned().collect()
            };
            (refresh, Some(grant), scopes)
        }
        (None, Some(rt)) => {
            if req.verify.unwrap_or(true) {
                let grant = refresh_google_access_token(
                    state.engine.runtime().as_ref(),
                    &state.gmail_http_transport,
                    &token_endpoint,
                    client_id,
                    req.client_secret.as_deref(),
                    rt,
                )
                .await
                .map_err(|err| {
                    ApiError::bad_request("gmail.oauth_refresh_failed", err.to_string())
                })?;
                let effective_rt = grant
                    .rotated_refresh_token
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| rt.to_owned());
                let scopes = if grant.granted_scopes.is_empty() {
                    req.scopes.clone()
                } else {
                    grant.granted_scopes.iter().cloned().collect()
                };
                (effective_rt, Some(grant), scopes)
            } else {
                (rt.to_owned(), None, req.scopes.clone())
            }
        }
        (Some(_), Some(_)) => {
            return Err(ApiError::bad_request(
                "gmail.ambiguous_credentials",
                "supply either auth_code or refresh_token, not both",
            ));
        }
        (None, None) => {
            return Err(ApiError::bad_request(
                "gmail.missing_credentials",
                "supply either auth_code (+ redirect_uri) or refresh_token",
            ));
        }
    };

    let should_verify = req.verify.unwrap_or(true);
    let mut email_address = None;
    let mut history_id = None;
    // P1-6: Verify profile connectivity using an ephemeral driver BEFORE persisting any
    // binding, mutating account.grant_ceiling, or registering a live driver on the engine.
    if should_verify {
        let verify_backend = Arc::new(VaultBackedGoogleTokenBackend::new(
            acc_id,
            state.engine.storage().clone(),
            Arc::clone(state.engine.runtime()),
            state.gmail_http_transport.clone(),
        ));
        let verify_broker = Arc::new(TokenBroker::with_refresh_skew(
            verify_backend,
            chrono::Duration::zero(),
        ));
        let account_key = acc_id.to_string();
        if let Some(grant) = initial_grant.clone() {
            verify_broker
                .seed_token(&account_key, GMAIL_TOKEN_AUDIENCE, grant)
                .await;
        }
        let verify_cfg = GmailConfig::new(account_key)
            .with_base_url(&api_base_url)
            .with_user_id(&user_id);
        let verify_driver = match &state.gmail_http_transport {
            HttpTransport::RuntimeSsrf => GmailRestDriver::new(verify_cfg, verify_broker),
            HttpTransport::Custom(client) => {
                GmailRestDriver::with_http_client(verify_cfg, verify_broker, client.clone())
            }
        }
        .map_err(core_model::CorvusError::from)?;

        let ctx = DriverCtx::new(acc_id, Arc::clone(state.engine.runtime()));
        let profile = verify_driver
            .fetch_profile(&ctx)
            .await
            .map_err(core_model::CorvusError::from)?;
        if !profile.email_address.is_empty() {
            email_address = Some(profile.email_address);
        }
        history_id = Some(profile.history_id);
    }

    let creds = GmailOAuthCredentials {
        client_id: client_id.to_owned(),
        client_secret: req
            .client_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        refresh_token,
        token_endpoint,
        user_id: user_id.clone(),
        granted_scopes: granted_scopes.clone(),
    };

    let binding =
        upsert_gmail_binding(state.engine.storage(), acc_id, &api_base_url, &creds).await?;

    account.provider_hint = Some("gmail".to_owned());
    // Fail-closed: always update grant_ceiling from granted_scopes (empty -> PermissionSet::empty()).
    account.grant_ceiling = gmail_scopes_to_grant_ceiling(&granted_scopes);
    account.updated_at = Utc::now();
    state
        .engine
        .storage()
        .accounts
        .upsert_account(&account)
        .await?;

    let _driver = activate_gmail_driver(
        &state.engine,
        acc_id,
        &binding.endpoint_url,
        &user_id,
        initial_grant,
        state.gmail_http_transport.clone(),
    )
    .await
    .map_err(core_model::CorvusError::from)?;

    let should_sync = req.sync_now.unwrap_or(true);
    let initial_sync = if should_sync {
        let supervisor = SyncSupervisor::new(
            state.engine.storage().clone(),
            Arc::clone(state.engine.drivers()),
            Arc::clone(state.engine.runtime()),
            format!("api-connect-{}", auth.principal.id),
        );
        let outcome = supervisor.sync_mail_account(acc_id).await?;
        state.flush_outbox_events().await;
        Some(match outcome {
            Some(o) => SyncOutcomeDto::from(o),
            None => SyncOutcomeDto {
                account_id: acc_id.to_string(),
                synced: false,
                passes_executed: 0,
                final_checkpoint: None,
                processed_wakeup_seq: 0,
                pending_wakeup_seq: 0,
            },
        })
    } else {
        None
    };

    Ok(Json(GmailConnectResponse {
        account_id: acc_id.to_string(),
        binding_id: binding.id.to_string(),
        connected: true,
        verified: should_verify,
        email_address,
        history_id,
        granted_scopes,
        initial_sync,
    }))
}

/// Disconnects Gmail REST API v1 from an account, removing the sealed binding and unregistering the driver.
#[utoipa::path(
    delete,
    path = "/v1/accounts/{acc}/gmail/disconnect",
    tag = "Gmail",
    params(
        ("acc" = String, Path, description = "Account ID (acc_...)"),
        GmailDisconnectQuery
    ),
    responses(
        (status = 200, description = "Gmail driver unregistered and binding removed", body = GmailDisconnectResponse),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails),
        (status = 404, description = "Account not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn gmail_disconnect(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(acc): Path<String>,
    Query(query): Query<GmailDisconnectQuery>,
) -> Result<Json<GmailDisconnectResponse>, ApiError> {
    auth.require_admin()?;
    let acc_id: AccountId = parse_id(&acc)?;
    let _ = auth.workspace.accounts().get_account(acc_id).await?;

    let bindings = state
        .engine
        .storage()
        .accounts
        .list_bindings_for_account(acc_id)
        .await?;
    let mut disconnected = false;
    let mut remote_revoked = false;

    for binding in bindings
        .into_iter()
        .filter(|b| b.domain == ResourceDomain::Mail && b.protocol == ProtocolKind::GmailRest)
    {
        if query.revoke_remote.unwrap_or(false)
            && let Some(ref cred_ref) = binding.credential_ref
            && let Ok(creds) =
                unseal_gmail_credentials(state.engine.storage().vault.as_ref(), acc_id, cred_ref)
                    .await
        {
            match revoke_google_token(
                state.engine.runtime().as_ref(),
                &state.gmail_http_transport,
                GOOGLE_OAUTH_REVOKE_URL,
                &creds.refresh_token,
            )
            .await
            {
                Ok(()) => remote_revoked = true,
                Err(err) => {
                    warn!(account_id = %acc_id, %err, "best-effort Google token revocation failed");
                }
            }
        }
        if state
            .engine
            .storage()
            .accounts
            .delete_binding(binding.id)
            .await?
        {
            disconnected = true;
        }
    }

    if let Some(mut existing) = state.engine.drivers().account_drivers(acc_id) {
        existing.mail = None;
        state.engine.drivers().register_account(acc_id, existing);
    }

    Ok(Json(GmailDisconnectResponse {
        account_id: acc_id.to_string(),
        disconnected,
        remote_revoked,
    }))
}

/// Triggers an immediate fenced mail delta sync for an account with an active mail driver.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/sync",
    tag = "Accounts",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    responses(
        (status = 200, description = "Mail sync pass executed (or skipped if another worker holds the lease)", body = SyncOutcomeDto),
        (status = 403, description = "Missing mail:read capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Account or mail driver not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn sync_account_mail(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(acc): Path<String>,
) -> Result<Json<SyncOutcomeDto>, ApiError> {
    let acc_id: AccountId = parse_id(&acc)?;
    // P1-6: Enforce full 4-layer effective permissions (L1 Instance ∩ L2 Account ∩ L3 Grant ∩ L4 Principal).
    let (_, effective) = auth.workspace.resolve_account_permissions(acc_id).await?;
    if let Err(layer) = effective.require(PermissionSet::MAIL_READ) {
        return Err(ApiError::forbidden(
            "policy.mail_read_denied",
            format!("account '{acc_id}' sync requires effective mail:read capability"),
            Some(layer),
            Some("mail:read".to_owned()),
        ));
    }

    let supervisor = SyncSupervisor::new(
        state.engine.storage().clone(),
        Arc::clone(state.engine.drivers()),
        Arc::clone(state.engine.runtime()),
        format!("api-sync-{}", auth.principal.id),
    );
    let outcome = supervisor.sync_mail_account(acc_id).await?;
    state.flush_outbox_events().await;

    Ok(Json(match outcome {
        Some(o) => SyncOutcomeDto::from(o),
        None => SyncOutcomeDto {
            account_id: acc_id.to_string(),
            synced: false,
            passes_executed: 0,
            final_checkpoint: None,
            processed_wakeup_seq: 0,
            pending_wakeup_seq: 0,
        },
    }))
}

/// Registers or renews a Gmail `users.watch` Google Cloud Pub/Sub channel (< 7-day expiration).
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/gmail/watch",
    tag = "Gmail",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = GmailWatchApiRequest,
    responses(
        (status = 200, description = "Gmail watch channel registered", body = GmailWatchApiResponse),
        (status = 400, description = "Invalid watch topic or filter parameters", body = crate::problem::ProblemDetails),
        (status = 403, description = "Admin capability required", body = crate::problem::ProblemDetails),
        (status = 404, description = "Account or Gmail binding not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn gmail_watch(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(acc): Path<String>,
    Json(req): Json<GmailWatchApiRequest>,
) -> Result<Json<GmailWatchApiResponse>, ApiError> {
    auth.require_admin()?;
    let acc_id: AccountId = parse_id(&acc)?;
    let _ = auth.workspace.accounts().get_account(acc_id).await?;

    let behavior = match req
        .label_filter_behavior
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => LabelFilterBehavior::Include,
        Some(s) if s.eq_ignore_ascii_case("include") => LabelFilterBehavior::Include,
        Some(s) if s.eq_ignore_ascii_case("exclude") => LabelFilterBehavior::Exclude,
        Some(other) => {
            return Err(ApiError::bad_request(
                "gmail.invalid_label_filter_behavior",
                format!("unknown label_filter_behavior '{other}'; expected include or exclude"),
            ));
        }
    };

    let driver =
        build_gmail_driver_for_account(&state.engine, acc_id, state.gmail_http_transport.clone())
            .await
            .map_err(core_model::CorvusError::from)?;

    let ctx = DriverCtx::new(acc_id, Arc::clone(state.engine.runtime()));
    let watch_req = GmailWatchRequest {
        topic_name: req.topic_name,
        label_ids: req.label_ids,
        label_filter_behavior: behavior,
    };
    let resp = driver
        .watch_mailbox(&ctx, &watch_req)
        .await
        .map_err(core_model::CorvusError::from)?;

    Ok(Json(GmailWatchApiResponse::from_watch(
        acc_id.to_string(),
        resp,
    )))
}

/// Receives an authenticated Google Cloud Pub/Sub push envelope for Gmail and wakes `SyncSupervisor`.
#[utoipa::path(
    post,
    path = "/v1/accounts/{acc}/gmail/pubsub",
    tag = "Gmail",
    params(("acc" = String, Path, description = "Account ID (acc_...)")),
    request_body = GmailPubSubPushRequest,
    responses(
        (status = 200, description = "Pub/Sub wakeup accepted and queued for SyncSupervisor", body = GmailPubSubAckResponse),
        (status = 400, description = "Malformed Pub/Sub push payload or mismatched emailAddress", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing webhooks:manage or admin capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Account not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn gmail_pubsub_push(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(acc): Path<String>,
    Json(req): Json<GmailPubSubPushRequest>,
) -> Result<Json<GmailPubSubAckResponse>, ApiError> {
    auth.require_any_workspace_capability(PUBSUB_PUSH_PERMS, PermissionSet::WEBHOOKS_MANAGE)?;
    let acc_id: AccountId = parse_id(&acc)?;
    let account = auth.workspace.accounts().get_account(acc_id).await?;

    let envelope = PubSubPushEnvelope {
        message: PubSubMessage {
            data: req.message.data,
            message_id: req.message.message_id,
            publish_time: req.message.publish_time,
        },
        subscription: req.subscription,
    };

    let notif = decode_pubsub_notification(&envelope).map_err(core_model::CorvusError::from)?;
    let expected_email = account.primary_email.trim();
    if !expected_email.is_empty()
        && !notif
            .email_address
            .trim()
            .eq_ignore_ascii_case(expected_email)
    {
        return Err(ApiError::bad_request(
            "gmail.pubsub_email_mismatch",
            format!(
                "Pub/Sub notification emailAddress '{}' does not match account primary email",
                notif.email_address
            ),
        ));
    }

    let supervisor = SyncSupervisor::new(
        state.engine.storage().clone(),
        Arc::clone(state.engine.drivers()),
        Arc::clone(state.engine.runtime()),
        format!("api-pubsub-{}", auth.principal.id),
    );
    let (trigger, wakeup_seq) = dispatch_pubsub_wakeup(&supervisor, acc_id, &envelope).await?;

    Ok(Json(GmailPubSubAckResponse {
        accepted: true,
        account_id: acc_id.to_string(),
        email_address: trigger.email_address,
        history_id: trigger.history_id,
        wakeup_seq,
    }))
}

fn validate_google_https_endpoint(
    raw: &str,
    allowed_hosts: &[&str],
    policy: &IpPolicy,
    field: &str,
) -> Result<(), ApiError> {
    let parsed = Url::parse(raw).map_err(|err| {
        ApiError::bad_request(
            "gmail.invalid_endpoint",
            format!("invalid {field} URL: {err}"),
        )
    })?;
    if parsed.scheme() != "https" {
        return Err(ApiError::bad_request(
            "gmail.https_required",
            format!("{field} must use https:// scheme"),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::bad_request(
            "gmail.invalid_endpoint",
            format!("{field} must not contain embedded credentials"),
        ));
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .ok_or_else(|| {
            ApiError::bad_request(
                "gmail.invalid_endpoint",
                format!("{field} must specify a host"),
            )
        })?;
    if !allowed_hosts.iter().any(|&allowed| host == allowed) {
        return Err(ApiError::bad_request(
            "gmail.disallowed_endpoint_host",
            format!(
                "{field} host '{host}' is not an official Google endpoint (expected one of: {})",
                allowed_hosts.join(", ")
            ),
        ));
    }
    policy.verify_url(&parsed).map_err(|err| {
        ApiError::bad_request(
            "gmail.ssrf_blocked",
            format!("{field} rejected by SSRF policy: {err}"),
        )
    })?;
    Ok(())
}

fn parse_http_endpoint(raw: &str, field: &str) -> Result<(), ApiError> {
    let parsed = Url::parse(raw).map_err(|err| {
        ApiError::bad_request(
            "gmail.invalid_endpoint",
            format!("invalid {field} URL: {err}"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ApiError::bad_request(
            "gmail.invalid_endpoint",
            format!("{field} must be a valid http(s) URL with a host"),
        ));
    }
    Ok(())
}

fn prepare_test_google_oauth_start(
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    login_hint: Option<&str>,
    authorization_endpoint: Option<&str>,
) -> Result<GoogleOAuthStart, ApiError> {
    let client_id = client_id.trim();
    if client_id.is_empty() {
        return Err(ApiError::bad_request(
            "gmail.invalid_oauth_start",
            "Google OAuth client_id must not be empty",
        ));
    }
    let redirect_uri = redirect_uri.trim();
    if redirect_uri.is_empty() {
        return Err(ApiError::bad_request(
            "gmail.invalid_oauth_start",
            "Google OAuth redirect_uri must not be empty",
        ));
    }
    let effective_scopes: Vec<String> = if scopes.is_empty() {
        DEFAULT_GMAIL_SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    } else {
        scopes
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let scope_refs: Vec<&str> = effective_scopes.iter().map(String::as_str).collect();
    let pkce = generate_pkce_s256();
    let state = generate_oauth_state();
    let endpoint = authorization_endpoint.unwrap_or(GOOGLE_OAUTH_AUTH_URL);

    let url = build_authorization_url_with_policy(
        &AuthorizationUrlParams {
            authorization_endpoint: endpoint,
            client_id,
            redirect_uri,
            scopes: &scope_refs,
            state: &state,
            nonce: None,
            pkce_challenge: &pkce.challenge,
            login_hint: login_hint.map(str::trim).filter(|s| !s.is_empty()),
            prompt: Some("consent"),
            include_granted_scopes: Some(true),
            access_type: Some("offline"),
        },
        true,
    )
    .map_err(|err| ApiError::bad_request("gmail.invalid_oauth_start", err.to_string()))?;

    Ok(GoogleOAuthStart {
        authorization_url: url.to_string(),
        state,
        code_verifier: pkce.verifier,
        code_challenge: pkce.challenge,
        code_challenge_method: pkce.method.to_owned(),
        scopes: effective_scopes,
        redirect_uri: redirect_uri.to_owned(),
    })
}
