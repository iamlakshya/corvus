//! Shared authenticated cloud HTTP execution engine backing both
//! [`crate::gmail::GmailClient`] and [`crate::graph::GraphClient`].
//!
//! Centralizes:
//! - Circuit-breaker gating and failure/success/auth-refusal accounting
//! - Single-flight `401 Unauthorized` OAuth token refresh (strictly bounded to 1 attempt)
//! - RFC 9110 `Retry-After` rate-limit backoff & inline sleep vs `DriverError::RateLimited`
//! - Exponential backoff for idempotent `5xx` and transport errors
//! - Zero-retry non-idempotent outbound send execution mapping ALL post-dispatch
//!   transport, timeout, body-read, and `5xx` responses strictly to [`DriverError::AmbiguousSend`]

use std::future::Future;
use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::header::{AUTHORIZATION, HeaderMap};
use reqwest::{Method, StatusCode};
use runtime_net::http_util::{
    HttpUtilError, build_bearer_auth_header_value, read_bounded_bytes, read_truncated_bytes,
};
use runtime_net::{CircuitBreaker, TokenBroker, TokenRefreshBackend, compute_rate_limit_backoff};
use tracing::{debug, warn};
use url::Url;

use crate::common::{
    HttpTransport, RetryPolicy, classify_outbound_send_error, extract_retry_after,
    map_common_http_status, rate_limit_retry_after_secs, sleep_cancellable,
    transient_backoff_delay,
};

/// Maximum HTTP response body size for idempotent cloud mail API requests (64 MiB).
const MAX_CLOUD_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum HTTP error response body size read for diagnostics (64 KiB).
const MAX_CLOUD_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Maximum HTTP response body size for outbound mail send requests (64 KiB).
const MAX_SEND_RESPONSE_BYTES: usize = 64 * 1024;

/// Provider-specific error classification hook for non-2xx responses.
pub(crate) enum NonSuccessDisposition {
    /// Provider indicated rate limiting (e.g. Gmail `429`/`403 rateLimitExceeded`, Graph `429`/`503`).
    RateLimited { detail: String },
    /// Provider-specific special non-error outcome (e.g. Graph `410 Gone` / `syncStateNotFound`).
    DeltaSyncExpired { detail: String },
    /// Permanent non-auth policy or validation rejection (never retryable).
    Rejected { detail: String },
    /// Ordinary HTTP error with extracted provider message.
    Error { detail: String },
}

impl NonSuccessDisposition {
    fn into_detail(self) -> String {
        match self {
            Self::RateLimited { detail }
            | Self::DeltaSyncExpired { detail }
            | Self::Rejected { detail }
            | Self::Error { detail } => detail,
        }
    }
}

/// Outcome returned by [`CloudAuthClient::execute_idempotent`].
pub(crate) enum IdempotentOutcome {
    Ok(Bytes),
    DeltaSyncExpired { detail: String },
}

/// Parameters describing an idempotent authenticated cloud HTTP request.
pub(crate) struct IdempotentRequest<'a> {
    pub method: Method,
    pub url: &'a Url,
    pub body: Option<Bytes>,
    pub headers: &'a [(&'a str, &'a str)],
    pub resource_kind: &'static str,
    pub resource_id: &'a str,
}

/// Shared authenticated cloud REST executor parameterized over [`TokenRefreshBackend`].
pub(crate) struct CloudAuthClient<B: TokenRefreshBackend> {
    pub provider_name: &'static str,
    pub base_url: Url,
    pub endpoint_key: String,
    pub account_key: String,
    pub audience_key: String,
    pub retry_policy: RetryPolicy,
    pub token_broker: Arc<TokenBroker<B>>,
    pub transport: HttpTransport,
}

impl<B: TokenRefreshBackend> CloudAuthClient<B> {
    /// Each account has its own breaker, so one expired login cannot stop the other accounts of
    /// the same provider.
    fn breaker(&self, ctx: &DriverCtx) -> Arc<CircuitBreaker> {
        ctx.runtime
            .circuit_breaker(&format!("{}:{}", self.endpoint_key, self.account_key))
    }

    /// Lets the account try again at once, after it was given a new login.
    pub fn forget_login_refusals(&self, ctx: &DriverCtx) {
        self.breaker(ctx).clear_auth_lockout();
    }

    /// Executes an idempotent HTTP request with circuit-breaker gating, single-flight
    /// `401` OAuth refresh (bounded to 1 attempt), `Retry-After` throttling backoff,
    /// and bounded exponential retries on transient `5xx` / transport errors.
    pub async fn execute_idempotent<FPre, FutPre, FClassify>(
        &self,
        ctx: &DriverCtx,
        request: IdempotentRequest<'_>,
        mut pre_attempt: FPre,
        classify_non_success: FClassify,
    ) -> DriverResult<IdempotentOutcome>
    where
        FPre: FnMut() -> FutPre,
        FutPre: Future<Output = DriverResult<()>>,
        FClassify: Fn(StatusCode, &[u8]) -> NonSuccessDisposition,
    {
        ctx.check_cancelled()?;

        let breaker = self.breaker(ctx);
        breaker.check_allowed().map_err(DriverError::from)?;

        let mut refreshed_after_401 = false;
        let mut retry_attempt = 0u32;

        loop {
            ctx.check_cancelled()?;
            pre_attempt().await?;

            let (access_token, req) = self
                .build_authenticated_request(
                    ctx,
                    request.method.clone(),
                    request.url,
                    request.body.as_ref(),
                    request.headers,
                )
                .await?;

            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    if err.is_builder() {
                        let err = err.without_url();
                        return Err(DriverError::InvalidInput {
                            detail: format!(
                                "{} HTTP request build error: {err}",
                                self.provider_name
                            ),
                        });
                    }
                    breaker.record_failure();
                    if self
                        .maybe_backoff_transient(ctx, &mut retry_attempt)
                        .await?
                    {
                        continue;
                    }
                    let err = err.without_url();
                    return Err(DriverError::Transport {
                        detail: format!("{} HTTP transport error: {err}", self.provider_name),
                    });
                }
            };

            let status = resp.status();
            let resp_headers = resp.headers().clone();

            if status == StatusCode::UNAUTHORIZED && !refreshed_after_401 {
                refreshed_after_401 = true;
                debug!(
                    provider = self.provider_name,
                    account = %self.account_key,
                    "upstream returned 401; performing single-flight OAuth refresh"
                );
                self.refresh_after_401(&breaker, &access_token).await?;
                continue;
            }

            if status.is_success() {
                let resp_body = read_bounded_bytes(resp, MAX_CLOUD_RESPONSE_BYTES)
                    .await
                    .map(Bytes::from)
                    .map_err(|err| {
                        breaker.record_failure();
                        match err {
                            HttpUtilError::ResponseTooLarge { limit } => DriverError::Transport {
                                detail: format!(
                                    "{} HTTP response body exceeded maximum size of {limit} bytes",
                                    self.provider_name
                                ),
                            },
                            other => DriverError::Transport {
                                detail: format!(
                                    "failed reading {} HTTP response body: {other}",
                                    self.provider_name
                                ),
                            },
                        }
                    })?;
                breaker.record_success();
                return Ok(IdempotentOutcome::Ok(resp_body));
            }

            let resp_body =
                Bytes::from(read_truncated_bytes(resp, MAX_CLOUD_ERROR_BODY_BYTES).await);

            if status == StatusCode::UNAUTHORIZED {
                let _ = breaker.record_auth_refusal();
                return Err(DriverError::AuthRequired {
                    detail: classify_non_success(status, &resp_body).into_detail(),
                });
            }

            match classify_non_success(status, &resp_body) {
                NonSuccessDisposition::DeltaSyncExpired { detail } => {
                    return Ok(IdempotentOutcome::DeltaSyncExpired { detail });
                }
                NonSuccessDisposition::RateLimited { detail } => {
                    if self
                        .maybe_sleep_rate_limit(ctx, status, &resp_headers, retry_attempt)
                        .await?
                    {
                        retry_attempt = retry_attempt.saturating_add(1);
                        continue;
                    }
                    let decision = compute_rate_limit_backoff(
                        extract_retry_after(&resp_headers),
                        retry_attempt,
                        Utc::now(),
                    );
                    return Err(DriverError::RateLimited {
                        detail,
                        retry_after_secs: Some(rate_limit_retry_after_secs(decision.base_delay)),
                    });
                }
                NonSuccessDisposition::Rejected { detail } => {
                    return Err(DriverError::Rejected { detail });
                }
                NonSuccessDisposition::Error { detail } => {
                    if status.is_server_error() {
                        breaker.record_failure();
                        if self
                            .maybe_backoff_transient(ctx, &mut retry_attempt)
                            .await?
                        {
                            continue;
                        }
                    }
                    return Err(map_common_http_status(
                        status,
                        detail,
                        request.resource_kind,
                        request.resource_id,
                    ));
                }
            }
        }
    }

    /// Executes a non-idempotent outbound mail send (`messages/send`, `drafts/send`,
    /// `sendMail`, or `messages/{id}/send`).
    ///
    /// Security & duplicate-prevention invariants:
    /// - Performs at most ONE single-flight OAuth refresh on `401 Unauthorized`
    ///   (auth gateway rejected credentials before accepting the message).
    /// - NEVER blindly retries after request transmission begins.
    /// - Maps EVERY post-dispatch transport error, timeout, response body read failure,
    ///   and `5xx` server error strictly to [`DriverError::AmbiguousSend`].
    pub async fn execute_send<FPre, FutPre, FClassify>(
        &self,
        ctx: &DriverCtx,
        url: &Url,
        body: Option<Bytes>,
        headers: &[(&str, &str)],
        mut pre_attempt: FPre,
        classify_non_success: FClassify,
    ) -> DriverResult<Bytes>
    where
        FPre: FnMut() -> FutPre,
        FutPre: Future<Output = DriverResult<()>>,
        FClassify: Fn(StatusCode, &[u8]) -> NonSuccessDisposition,
    {
        ctx.check_cancelled()?;

        let breaker = self.breaker(ctx);
        breaker.check_allowed().map_err(DriverError::from)?;

        let mut refreshed_after_401 = false;

        loop {
            ctx.check_cancelled()?;
            pre_attempt().await?;

            let (access_token, req) = self
                .build_authenticated_request(ctx, Method::POST, url, body.as_ref(), headers)
                .await?;

            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    if !err.is_builder() {
                        breaker.record_failure();
                    }
                    return Err(classify_outbound_send_error(err));
                }
            };

            let status = resp.status();
            let resp_headers = resp.headers().clone();

            if status == StatusCode::UNAUTHORIZED && !refreshed_after_401 {
                refreshed_after_401 = true;
                self.refresh_after_401(&breaker, &access_token).await?;
                continue;
            }

            if status.is_success() {
                let resp_body = read_bounded_bytes(resp, MAX_SEND_RESPONSE_BYTES)
                    .await
                    .map(Bytes::from)
                    .map_err(|err| {
                        breaker.record_failure();
                        DriverError::AmbiguousSend {
                            reason: format!(
                                "failed reading {} send response body after status {status}: {err}",
                                self.provider_name
                            ),
                        }
                    })?;
                breaker.record_success();
                return Ok(resp_body);
            }

            let resp_body =
                Bytes::from(read_truncated_bytes(resp, MAX_CLOUD_ERROR_BODY_BYTES).await);

            // Any 5xx after transmitting the send request means the backend may have
            // already enqueued delivery before failing to respond -> ALWAYS AmbiguousSend.
            if status.is_server_error() {
                breaker.record_failure();
                let detail = classify_non_success(status, &resp_body).into_detail();
                return Err(DriverError::AmbiguousSend {
                    reason: format!(
                        "{} send returned HTTP {status} after dispatch: {detail}",
                        self.provider_name
                    ),
                });
            }

            if status == StatusCode::UNAUTHORIZED {
                let _ = breaker.record_auth_refusal();
            }

            return match classify_non_success(status, &resp_body) {
                NonSuccessDisposition::RateLimited { detail } => {
                    let decision = compute_rate_limit_backoff(
                        extract_retry_after(&resp_headers),
                        0,
                        Utc::now(),
                    );
                    Err(DriverError::RateLimited {
                        detail,
                        retry_after_secs: Some(rate_limit_retry_after_secs(decision.base_delay)),
                    })
                }
                NonSuccessDisposition::Rejected { detail } => Err(DriverError::Rejected { detail }),
                NonSuccessDisposition::Error { detail }
                | NonSuccessDisposition::DeltaSyncExpired { detail } => {
                    if matches!(
                        status,
                        StatusCode::BAD_REQUEST
                            | StatusCode::UNPROCESSABLE_ENTITY
                            | StatusCode::PAYLOAD_TOO_LARGE
                    ) {
                        Err(DriverError::Rejected { detail })
                    } else {
                        Err(map_common_http_status(status, detail, "message", "send"))
                    }
                }
            };
        }
    }

    async fn build_authenticated_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<&Bytes>,
        headers: &[(&str, &str)],
    ) -> DriverResult<(String, reqwest::RequestBuilder)> {
        let token = self
            .token_broker
            .get_token(&self.account_key, &self.audience_key)
            .await
            .map_err(DriverError::from)?;

        let auth_header = build_bearer_auth_header_value(&token.access_token).map_err(|err| {
            DriverError::InvalidInput {
                detail: format!("invalid {} OAuth access token: {err}", self.provider_name),
            }
        })?;
        let mut req = self
            .transport
            .prepare_request(ctx, method, url)?
            .header(AUTHORIZATION, auth_header);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        if let Some(payload) = body {
            req = req.body(payload.clone());
        }
        Ok((token.access_token, req))
    }

    async fn maybe_backoff_transient(
        &self,
        ctx: &DriverCtx,
        retry_attempt: &mut u32,
    ) -> DriverResult<bool> {
        if *retry_attempt >= self.retry_policy.max_retries {
            return Ok(false);
        }
        let delay = transient_backoff_delay(
            self.retry_policy.transient_base_delay,
            *retry_attempt,
            self.retry_policy.max_inline_sleep,
        );
        *retry_attempt = retry_attempt.saturating_add(1);
        sleep_cancellable(ctx, delay).await?;
        Ok(true)
    }

    async fn refresh_after_401(
        &self,
        breaker: &CircuitBreaker,
        rejected_token: &str,
    ) -> DriverResult<()> {
        let _ = self
            .token_broker
            .refresh_after_rejection(&self.account_key, &self.audience_key, rejected_token)
            .await
            .map_err(|err| {
                let _ = breaker.record_auth_refusal();
                DriverError::from(err)
            })?;
        Ok(())
    }

    async fn maybe_sleep_rate_limit(
        &self,
        ctx: &DriverCtx,
        status: StatusCode,
        headers: &HeaderMap,
        retry_attempt: u32,
    ) -> DriverResult<bool> {
        let decision =
            compute_rate_limit_backoff(extract_retry_after(headers), retry_attempt, Utc::now());
        if retry_attempt < self.retry_policy.max_retries
            && decision.delay_with_jitter <= self.retry_policy.max_inline_sleep
        {
            warn!(
                provider = self.provider_name,
                status = %status,
                retry_attempt,
                delay_ms = decision.delay_with_jitter.as_millis(),
                "upstream rate limit hit; honoring Retry-After backoff"
            );
            sleep_cancellable(ctx, decision.delay_with_jitter).await?;
            return Ok(true);
        }
        Ok(false)
    }
}
