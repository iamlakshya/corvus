//! Gmail REST HTTP transport client with May 2026 per-user quota-unit pacing,
//! single-flight OAuth `TokenBroker` auth, circuit-breaker tracking, `429` /
//! `403 rateLimitExceeded` `Retry-After` backoff, and safe post-dispatch send semantics.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::{Method, StatusCode};
use runtime_net::{QuotaBucket, TokenBroker, TokenRefreshBackend};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::Url;

use crate::common::{
    HttpTransport, build_scoped_url, encode_path_segment, parse_api_base_url,
    require_non_empty_segment, truncate_body_snippet,
};
use crate::gmail::GmailConfig;
use crate::http_core::{
    CloudAuthClient, IdempotentOutcome, IdempotentRequest, NonSuccessDisposition,
};

/// Typed specification for an idempotent Gmail REST API request.
#[derive(Debug, Clone)]
pub struct GmailRequest<'a> {
    pub method: Method,
    pub url: &'a Url,
    pub json_body: Option<&'a serde_json::Value>,
    pub quota_units: u64,
    pub is_background: bool,
    pub resource_kind: &'static str,
    pub resource_id: &'a str,
}

impl<'a> GmailRequest<'a> {
    /// Creates an idempotent Gmail request specification without a JSON body.
    #[must_use]
    pub const fn new(
        method: Method,
        url: &'a Url,
        quota_units: u64,
        resource_kind: &'static str,
        resource_id: &'a str,
    ) -> Self {
        Self {
            method,
            url,
            json_body: None,
            quota_units,
            is_background: false,
            resource_kind,
            resource_id,
        }
    }

    /// Attaches a JSON request payload.
    #[must_use]
    pub const fn with_json(mut self, body: &'a serde_json::Value) -> Self {
        self.json_body = Some(body);
        self
    }

    /// Marks whether this request should draw from background quota pacing.
    #[must_use]
    pub const fn background(mut self, is_background: bool) -> Self {
        self.is_background = is_background;
        self
    }
}

/// Parsed Google API error envelope (`{ "error": { "code": ..., "message": ..., "status": ..., "errors": [...] } }`).
#[derive(Debug, Deserialize)]
struct GoogleErrorEnvelope {
    error: Option<GoogleErrorBody>,
}

#[derive(Debug, Deserialize)]
struct GoogleErrorBody {
    message: Option<String>,
    status: Option<String>,
    #[serde(default)]
    errors: Vec<GoogleErrorItem>,
}

#[derive(Debug, Deserialize)]
struct GoogleErrorItem {
    reason: Option<String>,
}

/// Gmail REST API v1 HTTP client backing [`crate::gmail::GmailRestDriver`].
pub struct GmailClient<B: TokenRefreshBackend> {
    config: GmailConfig,
    http: CloudAuthClient<B>,
    quota_units_spent: Arc<AtomicU64>,
}

impl<B: TokenRefreshBackend> GmailClient<B> {
    /// Construct a new [`GmailClient`] after validating `config.base_url` and `config.user_id`.
    pub fn new(
        config: GmailConfig,
        token_broker: Arc<TokenBroker<B>>,
        transport: HttpTransport,
    ) -> DriverResult<Self> {
        let base_url = parse_api_base_url("Gmail", &config.base_url)?;
        require_non_empty_segment("Gmail user_id", &config.user_id)?;
        let endpoint_key = format!("gmail:{}", base_url.host_str().unwrap_or("gmail"));

        let http = CloudAuthClient {
            provider_name: "Gmail",
            base_url,
            endpoint_key,
            account_key: config.account_key.clone(),
            audience_key: config.audience_key.clone(),
            retry_policy: config.retry_policy,
            token_broker,
            transport,
        };

        Ok(Self {
            config,
            http,
            quota_units_spent: Arc::new(AtomicU64::new(0)),
        })
    }

    pub(crate) fn forget_login_refusals(&self, ctx: &DriverCtx) {
        self.http.forget_login_refusals(ctx);
    }

    /// Borrow the active [`GmailConfig`].
    #[must_use]
    pub const fn config(&self) -> &GmailConfig {
        &self.config
    }

    /// Total quota units charged against the per-user Gmail quota bucket.
    #[must_use]
    pub fn quota_units_consumed(&self) -> u64 {
        self.quota_units_spent.load(Ordering::Relaxed)
    }

    /// Build a Gmail endpoint URL scoped to `/users/{userId}/{relative_path}` with query pairs.
    pub fn user_url(&self, relative_path: &str, query_pairs: &[(&str, &str)]) -> DriverResult<Url> {
        let user = encode_path_segment(self.config.user_id.trim());
        let rel = relative_path.trim_start_matches('/');
        let scoped_path = if rel.is_empty() {
            format!("users/{user}")
        } else {
            format!("users/{user}/{rel}")
        };
        build_scoped_url("Gmail", &self.http.base_url, &scoped_path, query_pairs)
    }

    /// Execute an idempotent Gmail REST API request returning a JSON-deserialized body.
    pub async fn request_json<T: DeserializeOwned>(
        &self,
        ctx: &DriverCtx,
        request: GmailRequest<'_>,
    ) -> DriverResult<T> {
        let resource_kind = request.resource_kind;
        let bytes = self.execute_with_retry(ctx, request).await?;
        serde_json::from_slice(&bytes).map_err(|err| DriverError::Transient {
            detail: format!("failed to decode Gmail JSON response for {resource_kind}: {err}"),
        })
    }

    /// Execute an idempotent Gmail REST API request expecting an empty / ignored response body.
    pub async fn request_empty(
        &self,
        ctx: &DriverCtx,
        request: GmailRequest<'_>,
    ) -> DriverResult<()> {
        self.execute_with_retry(ctx, request).await?;
        Ok(())
    }

    /// Execute a non-idempotent outbound send (`messages/send` or `drafts/send`).
    ///
    /// Never blindly retries after transmitting request bytes: any post-dispatch transport
    /// failure, timeout, `5xx`, or truncated/unparseable response returns [`DriverError::AmbiguousSend`].
    pub async fn execute_send<T: DeserializeOwned>(
        &self,
        ctx: &DriverCtx,
        url: &Url,
        json_body: &serde_json::Value,
        quota_units: u64,
    ) -> DriverResult<T> {
        let payload_bytes =
            serde_json::to_vec(json_body).map_err(|err| DriverError::InvalidInput {
                detail: format!("failed to serialize Gmail outbound send payload: {err}"),
            })?;

        let body = self
            .http
            .execute_send(
                ctx,
                url,
                Some(Bytes::from(payload_bytes)),
                &[("Content-Type", "application/json")],
                || self.acquire_quota(ctx, quota_units, false),
                classify_gmail_error,
            )
            .await?;

        serde_json::from_slice(&body).map_err(|err| DriverError::AmbiguousSend {
            reason: format!("Gmail send returned HTTP 2xx with unparseable response body: {err}"),
        })
    }

    async fn execute_with_retry(
        &self,
        ctx: &DriverCtx,
        request: GmailRequest<'_>,
    ) -> DriverResult<Bytes> {
        let (body, headers): (Option<Bytes>, &[(&str, &str)]) = match request.json_body {
            Some(val) => {
                let raw = serde_json::to_vec(val).map_err(|err| DriverError::InvalidInput {
                    detail: format!("failed to serialize Gmail JSON body: {err}"),
                })?;
                (
                    Some(Bytes::from(raw)),
                    &[("Content-Type", "application/json")],
                )
            }
            None => (None, &[]),
        };

        let quota_units = request.quota_units;
        let is_background = request.is_background;
        match self
            .http
            .execute_idempotent(
                ctx,
                IdempotentRequest {
                    method: request.method,
                    url: request.url,
                    body,
                    headers,
                    resource_kind: request.resource_kind,
                    resource_id: request.resource_id,
                },
                || self.acquire_quota(ctx, quota_units, is_background),
                classify_gmail_error,
            )
            .await?
        {
            IdempotentOutcome::Ok(bytes) => Ok(bytes),
            IdempotentOutcome::DeltaSyncExpired { detail } => {
                Err(DriverError::CursorExpired { detail })
            }
        }
    }

    async fn acquire_quota(
        &self,
        ctx: &DriverCtx,
        units: u64,
        is_background: bool,
    ) -> DriverResult<()> {
        let bucket = self.get_or_register_quota_bucket(ctx)?;
        tokio::select! {
            () = ctx.cancel.cancelled() => Err(DriverError::Transient {
                detail: "Gmail quota wait cancelled".to_owned(),
            }),
            res = bucket.acquire(units as f64, is_background) => {
                res.map_err(DriverError::from)?;
                self.quota_units_spent.fetch_add(units, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    fn get_or_register_quota_bucket(&self, ctx: &DriverCtx) -> DriverResult<Arc<QuotaBucket>> {
        if let Some(existing) = ctx.runtime.quota_bucket(&self.config.quota_bucket_key) {
            return Ok(existing);
        }
        ctx.runtime
            .register_quota_bucket(&self.config.quota_bucket_key, self.config.quota_config)
            .map_err(DriverError::from)
    }
}

/// Returns `true` when Gmail indicates rate limiting (`429` or `403` with
/// `rateLimitExceeded` / `userRateLimitExceeded` / `quotaExceeded` / `dailyLimitExceeded` /
/// `RESOURCE_EXHAUSTED`).
#[must_use]
pub fn is_gmail_rate_limit(status: StatusCode, body: &[u8]) -> bool {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return true;
    }
    if status != StatusCode::FORBIDDEN {
        return false;
    }
    let Ok(env) = serde_json::from_slice::<GoogleErrorEnvelope>(body) else {
        return false;
    };
    let Some(err) = env.error else {
        return false;
    };
    if err.status.as_deref() == Some("RESOURCE_EXHAUSTED") {
        return true;
    }
    err.errors.iter().any(|item| {
        matches!(
            item.reason.as_deref(),
            Some(
                "rateLimitExceeded"
                    | "userRateLimitExceeded"
                    | "quotaExceeded"
                    | "dailyLimitExceeded"
            )
        )
    })
}

/// Returns `true` when Gmail returned a permanent non-auth `403` policy rejection
/// (distinct from OAuth scope/token auth failures and rate-limit quota errors).
#[must_use]
pub fn is_gmail_policy_rejection(status: StatusCode, body: &[u8]) -> bool {
    if status != StatusCode::FORBIDDEN {
        return false;
    }
    let Ok(env) = serde_json::from_slice::<GoogleErrorEnvelope>(body) else {
        return false;
    };
    let Some(err) = env.error else {
        return false;
    };
    if err.status.as_deref() == Some("FAILED_PRECONDITION") {
        return true;
    }
    err.errors.iter().any(|item| {
        matches!(
            item.reason.as_deref(),
            Some(
                "failedPrecondition"
                    | "mailServiceNotEnabled"
                    | "sendingBlocked"
                    | "messageTooLarge"
                    | "policyViolation"
                    | "rejected"
            )
        )
    })
}

fn classify_gmail_error(status: StatusCode, body: &[u8]) -> NonSuccessDisposition {
    let detail = extract_google_error_message(body)
        .unwrap_or_else(|| format!("Gmail API returned HTTP {status}"));
    if is_gmail_rate_limit(status, body) {
        NonSuccessDisposition::RateLimited { detail }
    } else if is_gmail_policy_rejection(status, body) {
        NonSuccessDisposition::Rejected { detail }
    } else {
        NonSuccessDisposition::Error { detail }
    }
}

fn extract_google_error_message(body: &[u8]) -> Option<String> {
    if let Ok(env) = serde_json::from_slice::<GoogleErrorEnvelope>(body)
        && let Some(err) = env.error
        && let Some(msg) = err.message
        && !msg.trim().is_empty()
    {
        return Some(msg);
    }
    truncate_body_snippet(body)
}
