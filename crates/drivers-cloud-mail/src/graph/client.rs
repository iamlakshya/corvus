//! Microsoft Graph Mail HTTP client enforcing mandatory `Prefer: IdType="ImmutableId"`
//! on every single request, Entra ID `TokenBroker` auth, `429`/`503` `Retry-After`
//! throttling compliance, `410 Gone` / `syncStateNotFound` detection, and safe
//! post-dispatch send semantics.

use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::{Method, StatusCode};
use runtime_net::{TokenBroker, TokenRefreshBackend, compute_rate_limit_backoff};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tracing::{debug, warn};
use url::Url;

use crate::common::{
    HttpTransport, check_cancelled, classify_outbound_send_error, extract_retry_after,
    map_net_error, sleep_cancellable, transient_backoff_delay, validate_same_origin,
};
use crate::graph::{GRAPH_IMMUTABLE_ID_HEADER, GraphConfig};

/// Parsed Microsoft Graph error envelope (`{ "error": { "code": "...", "message": "..." } }`).
#[derive(Debug, Deserialize)]
struct GraphErrorEnvelope {
    error: Option<GraphErrorBody>,
}

#[derive(Debug, Deserialize)]
struct GraphErrorBody {
    code: Option<String>,
    message: Option<String>,
}

/// Optional per-request headers layered on top of mandatory `Prefer: IdType="ImmutableId"`.
#[derive(Debug, Clone, Default)]
pub struct GraphRequestOptions<'a> {
    pub content_type: Option<&'a str>,
    pub max_page_size: Option<u32>,
    pub eventual_consistency: bool,
    pub content_range: Option<&'a str>,
}

/// Outcome of a Graph API request allowing delta sync callers to distinguish an
/// expired sync token (`410 Gone` / `syncStateNotFound`) from ordinary errors.
#[derive(Debug)]
pub enum GraphRequestOutcome<T> {
    Ok(T),
    /// Delta token expired (`410 Gone` or Graph `syncStateNotFound` / `syncStateInvalid`).
    DeltaSyncExpired {
        detail: String,
    },
}

/// Microsoft Graph HTTP client backing [`crate::graph::GraphMailDriver`].
pub struct GraphClient<B: TokenRefreshBackend> {
    config: GraphConfig,
    base_url: Url,
    token_broker: Arc<TokenBroker<B>>,
    transport: HttpTransport,
}

impl<B: TokenRefreshBackend> GraphClient<B> {
    /// Construct a new [`GraphClient`] after validating `config.base_url`.
    pub fn new(
        config: GraphConfig,
        token_broker: Arc<TokenBroker<B>>,
        transport: HttpTransport,
    ) -> DriverResult<Self> {
        let base_url = Url::parse(&config.base_url).map_err(|err| DriverError::InvalidInput {
            detail: format!(
                "invalid Microsoft Graph base URL '{}': {err}",
                config.base_url
            ),
        })?;
        Ok(Self {
            config,
            base_url,
            token_broker,
            transport,
        })
    }

    /// Borrow the active [`GraphConfig`].
    #[must_use]
    pub const fn config(&self) -> &GraphConfig {
        &self.config
    }

    /// Build a mailbox-scoped Graph URL (`{base_url}/me/{rel}` or `{base_url}/users/{mailbox}/{rel}`).
    pub fn mailbox_url(
        &self,
        relative_path: &str,
        query_pairs: &[(&str, &str)],
    ) -> DriverResult<Url> {
        let base = self.base_url.as_str().trim_end_matches('/');
        let prefix = self.config.mailbox.path_prefix();
        let rel = relative_path.trim_start_matches('/');
        let full = if rel.is_empty() {
            format!("{base}{prefix}")
        } else {
            format!("{base}{prefix}/{rel}")
        };
        let mut url = Url::parse(&full).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to construct Graph URL '{full}': {err}"),
        })?;
        if !query_pairs.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query_pairs {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    /// Parses and origin-validates a server-supplied `@odata.nextLink` or `@odata.deltaLink`.
    pub fn parse_odata_link(&self, raw_link: &str) -> DriverResult<Url> {
        let candidate = Url::parse(raw_link).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid Graph @odata pagination URL '{raw_link}': {err}"),
        })?;
        validate_same_origin(&self.base_url, &candidate)?;
        Ok(candidate)
    }

    /// Executes an idempotent Graph request returning a JSON-deserialized body.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_json<T: DeserializeOwned>(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<Bytes>,
        opts: &GraphRequestOptions<'_>,
        resource_kind: &'static str,
        resource_id: &str,
    ) -> DriverResult<T> {
        let raw = self
            .execute_raw(ctx, method, url, body, opts, resource_kind, resource_id)
            .await?;
        serde_json::from_slice(&raw).map_err(|err| DriverError::Transient {
            detail: format!("failed to decode Graph JSON response for {resource_kind}: {err}"),
        })
    }

    /// Executes a Graph delta request, surfacing `410 Gone` / `syncStateNotFound`
    /// as [`GraphRequestOutcome::DeltaSyncExpired`] so delta sync can reset cleanly.
    pub async fn request_delta_json<T: DeserializeOwned>(
        &self,
        ctx: &DriverCtx,
        url: &Url,
        folder_id: &str,
    ) -> DriverResult<GraphRequestOutcome<T>> {
        let opts = GraphRequestOptions {
            max_page_size: Some(self.config.delta_page_size),
            ..GraphRequestOptions::default()
        };
        match self
            .execute_raw_checked(ctx, Method::GET, url, None, &opts, "delta", folder_id, true)
            .await?
        {
            GraphRequestOutcome::Ok(bytes) => {
                let parsed =
                    serde_json::from_slice(&bytes).map_err(|err| DriverError::Transient {
                        detail: format!("failed to decode Graph delta JSON response: {err}"),
                    })?;
                Ok(GraphRequestOutcome::Ok(parsed))
            }
            GraphRequestOutcome::DeltaSyncExpired { detail } => {
                Ok(GraphRequestOutcome::DeltaSyncExpired { detail })
            }
        }
    }

    /// Executes an idempotent Graph request returning raw response bytes (e.g. `/$value` MIME).
    #[allow(clippy::too_many_arguments)]
    pub async fn request_bytes(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<Bytes>,
        opts: &GraphRequestOptions<'_>,
        resource_kind: &'static str,
        resource_id: &str,
    ) -> DriverResult<Bytes> {
        self.execute_raw(ctx, method, url, body, opts, resource_kind, resource_id)
            .await
    }

    /// Executes an idempotent Graph request expecting `202`/`204` or an ignored response body.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_empty(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<Bytes>,
        opts: &GraphRequestOptions<'_>,
        resource_kind: &'static str,
        resource_id: &str,
    ) -> DriverResult<()> {
        let _ = self
            .execute_raw(ctx, method, url, body, opts, resource_kind, resource_id)
            .await?;
        Ok(())
    }

    /// Executes a non-idempotent outbound mail send (`POST /sendMail` or `POST /messages/{id}/send`).
    ///
    /// Always attaches `Prefer: IdType="ImmutableId"` and NEVER auto-retries after
    /// transmitting request bytes; ambiguous post-dispatch failures return [`DriverError::AmbiguousSend`].
    pub async fn execute_send(
        &self,
        ctx: &DriverCtx,
        url: &Url,
        body: Option<Bytes>,
        content_type: Option<&str>,
    ) -> DriverResult<()> {
        check_cancelled(ctx)?;

        let endpoint_key = self.endpoint_key();
        let breaker = ctx.runtime.circuit_breaker(&endpoint_key);
        breaker.check_allowed().map_err(map_net_error)?;

        let mut refreshed_after_401 = false;

        loop {
            check_cancelled(ctx)?;

            let token = self
                .token_broker
                .get_token(&self.config.account_key, &self.config.audience_key)
                .await
                .map_err(map_net_error)?;

            let mut req = self
                .transport
                .prepare_request(ctx, Method::POST, url)?
                .bearer_auth(&token.access_token)
                .header("Prefer", GRAPH_IMMUTABLE_ID_HEADER);

            if let Some(ct) = content_type {
                req = req.header(reqwest::header::CONTENT_TYPE, ct);
            }
            if let Some(ref payload) = body {
                req = req.body(payload.clone());
            }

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

            let resp_body = match resp.bytes().await {
                Ok(b) => b,
                Err(err) => {
                    breaker.record_failure();
                    return Err(DriverError::AmbiguousSend {
                        reason: format!(
                            "failed reading Graph send response after status {status}: {err}"
                        ),
                    });
                }
            };

            if status.is_success() {
                breaker.record_success();
                return Ok(());
            }

            if status == StatusCode::UNAUTHORIZED {
                let _ = breaker.record_auth_refusal();
            } else if status.is_server_error() {
                breaker.record_failure();
            }
            return Err(map_graph_http_error(
                status, &headers, &resp_body, 0, "message", "send",
            ));
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_raw(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<Bytes>,
        opts: &GraphRequestOptions<'_>,
        resource_kind: &'static str,
        resource_id: &str,
    ) -> DriverResult<Bytes> {
        match self
            .execute_raw_checked(
                ctx,
                method,
                url,
                body,
                opts,
                resource_kind,
                resource_id,
                false,
            )
            .await?
        {
            GraphRequestOutcome::Ok(bytes) => Ok(bytes),
            GraphRequestOutcome::DeltaSyncExpired { detail } => {
                Err(DriverError::PreconditionFailed { detail })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_raw_checked(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<Bytes>,
        opts: &GraphRequestOptions<'_>,
        resource_kind: &'static str,
        resource_id: &str,
        detect_delta_expiry: bool,
    ) -> DriverResult<GraphRequestOutcome<Bytes>> {
        check_cancelled(ctx)?;

        let endpoint_key = self.endpoint_key();
        let breaker = ctx.runtime.circuit_breaker(&endpoint_key);
        breaker.check_allowed().map_err(map_net_error)?;

        let prefer_value = build_prefer_header(opts.max_page_size);
        let mut refreshed_after_401 = false;
        let mut retry_attempt = 0u32;

        loop {
            check_cancelled(ctx)?;

            let token = self
                .token_broker
                .get_token(&self.config.account_key, &self.config.audience_key)
                .await
                .map_err(map_net_error)?;

            let mut req = self
                .transport
                .prepare_request(ctx, method.clone(), url)?
                .bearer_auth(&token.access_token)
                // Mandatory on EVERY Microsoft Graph mail request!
                .header("Prefer", &prefer_value);

            if let Some(ct) = opts.content_type {
                req = req.header(reqwest::header::CONTENT_TYPE, ct);
            }
            if opts.eventual_consistency {
                req = req.header("ConsistencyLevel", "eventual");
            }
            if let Some(range) = opts.content_range {
                req = req.header(reqwest::header::CONTENT_RANGE, range);
            }
            if let Some(ref payload) = body {
                req = req.body(payload.clone());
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
                        detail: format!("Microsoft Graph HTTP transport error: {err}"),
                    });
                }
            };

            let status = resp.status();
            let headers = resp.headers().clone();

            if status == StatusCode::UNAUTHORIZED && !refreshed_after_401 {
                refreshed_after_401 = true;
                debug!(
                    account = %self.config.account_key,
                    "Microsoft Graph returned 401; performing single-flight Entra OAuth refresh"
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

            let resp_body = resp.bytes().await.map_err(|err| {
                breaker.record_failure();
                DriverError::Transport {
                    detail: format!("failed reading Graph HTTP response body: {err}"),
                }
            })?;

            if status.is_success() {
                breaker.record_success();
                return Ok(GraphRequestOutcome::Ok(resp_body));
            }

            if status == StatusCode::UNAUTHORIZED {
                let _ = breaker.record_auth_refusal();
                return Err(DriverError::AuthRequired {
                    detail: extract_graph_error(&resp_body)
                        .1
                        .unwrap_or_else(|| "Microsoft Graph returned 401 Unauthorized".to_owned()),
                });
            }

            if detect_delta_expiry && is_graph_delta_expired(status, &resp_body) {
                let (_, msg) = extract_graph_error(&resp_body);
                return Ok(GraphRequestOutcome::DeltaSyncExpired {
                    detail: msg.unwrap_or_else(|| format!("Graph delta state expired ({status})")),
                });
            }

            // Microsoft Graph throttling: 429 Too Many Requests OR 503 Service Unavailable
            // with Retry-After header.
            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                let retry_header = extract_retry_after(&headers);
                let decision = compute_rate_limit_backoff(retry_header, retry_attempt, Utc::now());
                if retry_attempt < self.config.retry_policy.max_retries
                    && decision.delay_with_jitter <= self.config.retry_policy.max_inline_sleep
                {
                    warn!(
                        status = %status,
                        retry_attempt,
                        delay_ms = decision.delay_with_jitter.as_millis(),
                        "Microsoft Graph throttled request; honoring Retry-After backoff"
                    );
                    retry_attempt = retry_attempt.saturating_add(1);
                    sleep_cancellable(ctx, decision.delay_with_jitter).await?;
                    continue;
                }
                return Err(DriverError::RateLimited {
                    detail: extract_graph_error(&resp_body)
                        .1
                        .unwrap_or_else(|| format!("Microsoft Graph throttled (HTTP {status})")),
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

            return Err(map_graph_http_error(
                status,
                &headers,
                &resp_body,
                retry_attempt,
                resource_kind,
                resource_id,
            ));
        }
    }

    fn endpoint_key(&self) -> String {
        format!("graph:{}", self.base_url.host_str().unwrap_or("graph"))
    }
}

/// Builds the mandatory `Prefer` header value, always starting with `IdType="ImmutableId"`.
#[must_use]
pub fn build_prefer_header(max_page_size: Option<u32>) -> String {
    match max_page_size {
        Some(size) if size > 0 => format!("{GRAPH_IMMUTABLE_ID_HEADER}, odata.maxpagesize={size}"),
        _ => GRAPH_IMMUTABLE_ID_HEADER.to_owned(),
    }
}

/// Returns `true` when Graph reports that a delta sync token is expired or invalid
/// (`410 Gone` or error code `syncStateNotFound` / `syncStateInvalid` / `ResyncRequired`).
#[must_use]
pub fn is_graph_delta_expired(status: StatusCode, body: &[u8]) -> bool {
    if status == StatusCode::GONE {
        return true;
    }
    let (code, _) = extract_graph_error(body);
    matches!(
        code.as_deref().map(str::to_ascii_lowercase).as_deref(),
        Some("syncstatenotfound" | "syncstateinvalid" | "resyncrequired" | "errorinvalidwatermark")
    )
}

fn extract_graph_error(body: &[u8]) -> (Option<String>, Option<String>) {
    if let Ok(env) = serde_json::from_slice::<GraphErrorEnvelope>(body)
        && let Some(err) = env.error
    {
        return (err.code, err.message);
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        (None, None)
    } else {
        (None, Some(trimmed.chars().take(256).collect()))
    }
}

fn map_graph_http_error(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: &[u8],
    attempt: u32,
    resource_kind: &'static str,
    resource_id: &str,
) -> DriverError {
    let (code, msg) = extract_graph_error(body);
    let detail = match (code.as_deref(), msg) {
        (Some(c), Some(m)) => format!("{c}: {m}"),
        (Some(c), None) => format!("Microsoft Graph error '{c}' (HTTP {status})"),
        (None, Some(m)) => m,
        (None, None) => format!("Microsoft Graph API returned HTTP {status}"),
    };

    if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE {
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
        StatusCode::PRECONDITION_FAILED | StatusCode::GONE => {
            DriverError::PreconditionFailed { detail }
        }
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            DriverError::InvalidInput { detail }
        }
        s if s.is_server_error() => DriverError::Transient { detail },
        _ => DriverError::Transport { detail },
    }
}
