//! Gmail REST HTTP transport client with May 2026 per-user quota-unit pacing,
//! single-flight OAuth `TokenBroker` auth, circuit-breaker tracking, `429` /
//! `403 rateLimitExceeded` `Retry-After` backoff, and safe post-dispatch send semantics.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::{Method, StatusCode};
use runtime_net::{QuotaBucket, TokenBroker, TokenRefreshBackend, compute_rate_limit_backoff};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tracing::{debug, warn};
use url::Url;

use crate::common::{
    HttpTransport, check_cancelled, classify_outbound_send_error, encode_path_segment,
    extract_retry_after, map_net_error, sleep_cancellable, transient_backoff_delay,
};
use crate::gmail::GmailConfig;

/// Parsed Google API error envelope (`{ "error": { "code": ..., "message": ..., "errors": [...] } }`).
#[derive(Debug, Deserialize)]
struct GoogleErrorEnvelope {
    error: Option<GoogleErrorBody>,
}

#[derive(Debug, Deserialize)]
struct GoogleErrorBody {
    #[allow(dead_code)]
    code: Option<u16>,
    message: Option<String>,
    #[serde(default)]
    errors: Vec<GoogleErrorItem>,
}

#[derive(Debug, Deserialize)]
struct GoogleErrorItem {
    reason: Option<String>,
    #[allow(dead_code)]
    domain: Option<String>,
}

/// Gmail REST API v1 HTTP client backing [`crate::gmail::GmailRestDriver`].
pub struct GmailClient<B: TokenRefreshBackend> {
    config: GmailConfig,
    base_url: Url,
    token_broker: Arc<TokenBroker<B>>,
    transport: HttpTransport,
    quota_units_spent: Arc<AtomicU64>,
}

impl<B: TokenRefreshBackend> GmailClient<B> {
    /// Construct a new [`GmailClient`] after validating `config.base_url`.
    pub fn new(
        config: GmailConfig,
        token_broker: Arc<TokenBroker<B>>,
        transport: HttpTransport,
    ) -> DriverResult<Self> {
        let base_url = Url::parse(&config.base_url).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid Gmail base URL '{}': {err}", config.base_url),
        })?;
        Ok(Self {
            config,
            base_url,
            token_broker,
            transport,
            quota_units_spent: Arc::new(AtomicU64::new(0)),
        })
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
        let base = self.base_url.as_str().trim_end_matches('/');
        let user = encode_path_segment(&self.config.user_id);
        let rel = relative_path.trim_start_matches('/');
        let full = if rel.is_empty() {
            format!("{base}/users/{user}")
        } else {
            format!("{base}/users/{user}/{rel}")
        };
        let mut url = Url::parse(&full).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to construct Gmail URL '{full}': {err}"),
        })?;
        if !query_pairs.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query_pairs {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    /// Execute an idempotent Gmail REST API request returning a JSON-deserialized body.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_json<T: DeserializeOwned>(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        json_body: Option<&serde_json::Value>,
        quota_units: u64,
        is_background: bool,
        resource_kind: &'static str,
        resource_id: &str,
    ) -> DriverResult<T> {
        let bytes = self
            .execute_with_retry(
                ctx,
                method,
                url,
                json_body,
                quota_units,
                is_background,
                resource_kind,
                resource_id,
            )
            .await?;
        serde_json::from_slice(&bytes).map_err(|err| DriverError::Transient {
            detail: format!("failed to decode Gmail JSON response for {resource_kind}: {err}"),
        })
    }

    /// Execute an idempotent Gmail REST API request expecting an empty / ignored response body.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_empty(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        json_body: Option<&serde_json::Value>,
        quota_units: u64,
        is_background: bool,
        resource_kind: &'static str,
        resource_id: &str,
    ) -> DriverResult<()> {
        let _ = self
            .execute_with_retry(
                ctx,
                method,
                url,
                json_body,
                quota_units,
                is_background,
                resource_kind,
                resource_id,
            )
            .await?;
        Ok(())
    }

    /// Execute a non-idempotent outbound send (`messages/send` or `drafts/send`).
    ///
    /// Never blindly retries after transmitting request bytes: any post-connect transport
    /// failure, timeout, or truncated response returns [`DriverError::AmbiguousSend`].
    pub async fn execute_send<T: DeserializeOwned>(
        &self,
        ctx: &DriverCtx,
        url: &Url,
        json_body: &serde_json::Value,
        quota_units: u64,
    ) -> DriverResult<T> {
        check_cancelled(ctx)?;

        let endpoint_key = self.endpoint_key();
        let breaker = ctx.runtime.circuit_breaker(&endpoint_key);
        breaker.check_allowed().map_err(map_net_error)?;

        let mut refreshed_after_401 = false;
        let payload_bytes =
            serde_json::to_vec(json_body).map_err(|err| DriverError::InvalidInput {
                detail: format!("failed to serialize Gmail outbound send payload: {err}"),
            })?;

        loop {
            check_cancelled(ctx)?;
            self.acquire_quota(ctx, quota_units, false).await?;

            let token = self
                .token_broker
                .get_token(&self.config.account_key, &self.config.audience_key)
                .await
                .map_err(map_net_error)?;

            let req = self
                .transport
                .prepare_request(ctx, Method::POST, url)?
                .bearer_auth(&token.access_token)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(payload_bytes.clone());

            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    breaker.record_failure();
                    return Err(classify_outbound_send_error(&err));
                }
            };

            let status = resp.status();
            let headers = resp.headers().clone();

            if status == StatusCode::UNAUTHORIZED && !refreshed_after_401 {
                refreshed_after_401 = true;
                let _ = self
                    .token_broker
                    .refresh_after_rejection(
                        &self.config.account_key,
                        &self.config.audience_key,
                        &token.access_token,
                    )
                    .await
                    .map_err(|err| {
                        let _ = breaker.record_auth_refusal();
                        map_net_error(err)
                    })?;
                continue;
            }

            let body = match resp.bytes().await {
                Ok(b) => b,
                Err(err) => {
                    breaker.record_failure();
                    return Err(DriverError::AmbiguousSend {
                        reason: format!(
                            "failed reading Gmail send response body after status {status}: {err}"
                        ),
                    });
                }
            };

            if status.is_success() {
                breaker.record_success();
                return serde_json::from_slice(&body).map_err(|err| DriverError::AmbiguousSend {
                    reason: format!(
                        "Gmail send returned HTTP {status} with unparseable response body: {err}"
                    ),
                });
            }

            // Explicit HTTP error responses (4xx/5xx) before acceptance are mapped cleanly.
            if status == StatusCode::UNAUTHORIZED {
                let _ = breaker.record_auth_refusal();
            } else if status.is_server_error() {
                breaker.record_failure();
            }
            return Err(map_gmail_http_error(
                status, &headers, &body, 0, "message", "send",
            ));
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_with_retry(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        json_body: Option<&serde_json::Value>,
        quota_units: u64,
        is_background: bool,
        resource_kind: &'static str,
        resource_id: &str,
    ) -> DriverResult<bytes::Bytes> {
        check_cancelled(ctx)?;

        let endpoint_key = self.endpoint_key();
        let breaker = ctx.runtime.circuit_breaker(&endpoint_key);
        breaker.check_allowed().map_err(map_net_error)?;

        let serialized_body = match json_body {
            Some(val) => {
                Some(
                    serde_json::to_vec(val).map_err(|err| DriverError::InvalidInput {
                        detail: format!("failed to serialize Gmail JSON body: {err}"),
                    })?,
                )
            }
            None => None,
        };

        let mut refreshed_after_401 = false;
        let mut retry_attempt = 0u32;

        loop {
            check_cancelled(ctx)?;
            self.acquire_quota(ctx, quota_units, is_background).await?;

            let token = self
                .token_broker
                .get_token(&self.config.account_key, &self.config.audience_key)
                .await
                .map_err(map_net_error)?;

            let mut req = self
                .transport
                .prepare_request(ctx, method.clone(), url)?
                .bearer_auth(&token.access_token);

            if let Some(ref raw) = serialized_body {
                req = req
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(raw.clone());
            }

            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    breaker.record_failure();
                    if retry_attempt < self.config.retry_policy.max_retries {
                        let delay = transient_backoff_delay(
                            self.config.retry_policy.transient_base_delay,
                            retry_attempt,
                            self.config.retry_policy.max_inline_sleep,
                        );
                        retry_attempt = retry_attempt.saturating_add(1);
                        sleep_cancellable(ctx, delay).await?;
                        continue;
                    }
                    return Err(DriverError::Transport {
                        detail: format!("Gmail HTTP transport error: {err}"),
                    });
                }
            };

            let status = resp.status();
            let headers = resp.headers().clone();

            if status == StatusCode::UNAUTHORIZED && !refreshed_after_401 {
                refreshed_after_401 = true;
                debug!(
                    account = %self.config.account_key,
                    "Gmail returned 401; performing single-flight OAuth refresh"
                );
                let _ = self
                    .token_broker
                    .refresh_after_rejection(
                        &self.config.account_key,
                        &self.config.audience_key,
                        &token.access_token,
                    )
                    .await
                    .map_err(|err| {
                        let _ = breaker.record_auth_refusal();
                        map_net_error(err)
                    })?;
                continue;
            }

            let body = resp.bytes().await.map_err(|err| {
                breaker.record_failure();
                DriverError::Transport {
                    detail: format!("failed reading Gmail HTTP response body: {err}"),
                }
            })?;

            if status.is_success() {
                breaker.record_success();
                return Ok(body);
            }

            if status == StatusCode::UNAUTHORIZED {
                let _ = breaker.record_auth_refusal();
                return Err(DriverError::AuthRequired {
                    detail: extract_google_error_message(&body)
                        .unwrap_or_else(|| "Gmail returned 401 Unauthorized".to_owned()),
                });
            }

            if is_gmail_rate_limit(status, &body) {
                let retry_header = extract_retry_after(&headers);
                let decision = compute_rate_limit_backoff(retry_header, retry_attempt, Utc::now());
                if retry_attempt < self.config.retry_policy.max_retries
                    && decision.delay_with_jitter <= self.config.retry_policy.max_inline_sleep
                {
                    warn!(
                        status = %status,
                        retry_attempt,
                        delay_ms = decision.delay_with_jitter.as_millis(),
                        "Gmail rate limit hit; sleeping before retry"
                    );
                    retry_attempt = retry_attempt.saturating_add(1);
                    sleep_cancellable(ctx, decision.delay_with_jitter).await?;
                    continue;
                }
                return Err(DriverError::RateLimited {
                    detail: extract_google_error_message(&body)
                        .unwrap_or_else(|| format!("Gmail rate limit exceeded (HTTP {status})")),
                    retry_after_secs: Some(decision.base_delay.as_secs()),
                });
            }

            if status.is_server_error() {
                breaker.record_failure();
                if retry_attempt < self.config.retry_policy.max_retries {
                    let delay = transient_backoff_delay(
                        self.config.retry_policy.transient_base_delay,
                        retry_attempt,
                        self.config.retry_policy.max_inline_sleep,
                    );
                    retry_attempt = retry_attempt.saturating_add(1);
                    sleep_cancellable(ctx, delay).await?;
                    continue;
                }
            }

            return Err(map_gmail_http_error(
                status,
                &headers,
                &body,
                retry_attempt,
                resource_kind,
                resource_id,
            ));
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
                res.map_err(map_net_error)?;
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
            .map_err(map_net_error)
    }

    fn endpoint_key(&self) -> String {
        format!("gmail:{}", self.base_url.host_str().unwrap_or("gmail"))
    }
}

/// Returns `true` when Gmail indicates rate limiting (`429` or `403` with
/// `rateLimitExceeded` / `userRateLimitExceeded` / `quotaExceeded`).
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

fn extract_google_error_message(body: &[u8]) -> Option<String> {
    if let Ok(env) = serde_json::from_slice::<GoogleErrorEnvelope>(body)
        && let Some(err) = env.error
        && let Some(msg) = err.message
        && !msg.trim().is_empty()
    {
        return Some(msg);
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.chars().take(256).collect())
}

fn map_gmail_http_error(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: &[u8],
    attempt: u32,
    resource_kind: &'static str,
    resource_id: &str,
) -> DriverError {
    let detail = extract_google_error_message(body)
        .unwrap_or_else(|| format!("Gmail API returned HTTP {status}"));

    if is_gmail_rate_limit(status, body) {
        let decision =
            compute_rate_limit_backoff(extract_retry_after(headers), attempt, Utc::now());
        return DriverError::RateLimited {
            detail,
            retry_after_secs: Some(decision.base_delay.as_secs()),
        };
    }

    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => DriverError::AuthRequired { detail },
        StatusCode::NOT_FOUND => DriverError::NotFound {
            resource: resource_kind,
            id: resource_id.to_owned(),
        },
        StatusCode::CONFLICT => DriverError::Conflict { detail },
        StatusCode::PRECONDITION_FAILED => DriverError::PreconditionFailed { detail },
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            DriverError::InvalidInput { detail }
        }
        s if s.is_server_error() => DriverError::Transient { detail },
        _ => DriverError::Transport { detail },
    }
}
