//! RFC 8620 JMAP HTTP client built on `runtime-net`'s [`runtime_net::EndpointRuntime`]:
//! SSRF-validated transport, session endpoint origin/downgrade validation,
//! Bearer / Basic / OAuth `TokenBroker` auth with single-flight 401 refresh,
//! circuit-breaker & quota pacing, RFC 9110 `Retry-After` handling, blob upload/streaming
//! download, and crash-safe zero-retry `AmbiguousSend` protection for `EmailSubmission/set`.

use std::io;
use std::sync::{Arc, PoisonError, RwLock as StdRwLock};
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use engine::{BoxAsyncRead, DriverCtx, DriverError, DriverResult};
use futures_util::TryStreamExt as _;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use runtime_net::compute_rate_limit_backoff;
use runtime_net::http_util::{HttpUtilError, read_bounded_bytes, read_truncated_bytes};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::io::StreamReader;
use url::Url;

pub use crate::protocol::{
    BlobUploadResponse, Invocation, JmapBatchBuilder, JmapMethodError, JmapRequest, JmapResponse,
    ResultReference, SetError, escape_json_pointer_segment, map_http_error, map_method_error,
    map_set_error,
};
use crate::session::{JmapSession, resolve_session_url, validate_endpoint_url};
pub use crate::transport::{
    DirectReqwestTransport, JmapAuth, JmapHttpTransport, JmapTokenProvider, RuntimeNetTransport,
    validate_last_event_id_header,
};

/// Maximum inline wait duration for automatic `429` retry before surfacing `DriverError::RateLimited`.
const DEFAULT_MAX_INLINE_RETRY_WAIT: Duration = Duration::from_secs(2);
/// Maximum JMAP HTTP response body size buffered in memory (64 MiB).
const MAX_JMAP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum JMAP HTTP error response body size buffered for diagnostics (64 KiB).
const MAX_JMAP_ERROR_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchSemantics {
    Standard,
    SubmissionOnce,
}

enum RequestPayload<'a> {
    Get,
    Post { content_type: &'a str, body: Bytes },
    EventStream { last_event_id: Option<&'a str> },
}

/// Shared RFC 8620 JMAP HTTP client with session caching, endpoint validation,
/// auth brokering, pacing, and SSRF defense.
pub struct JmapClient {
    session_url: Url,
    endpoint_key: String,
    auth: JmapAuth,
    account_override: Option<String>,
    allowed_endpoint_hosts: Vec<String>,
    transport: Arc<dyn JmapHttpTransport>,
    session_cache: StdRwLock<Option<JmapSession>>,
    session_lock: AsyncMutex<()>,
    max_inline_retry_wait: Duration,
}

impl std::fmt::Debug for JmapClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JmapClient")
            .field("session_url", &self.session_url)
            .field("endpoint_key", &self.endpoint_key)
            .field("auth", &self.auth)
            .field("account_override", &self.account_override)
            .field("allowed_endpoint_hosts", &self.allowed_endpoint_hosts)
            .finish_non_exhaustive()
    }
}

impl JmapClient {
    /// Creates a new [`JmapClient`] using the SSRF-enforced [`RuntimeNetTransport`].
    pub fn new(
        raw_session_url: &str,
        auth: JmapAuth,
        account_override: Option<String>,
    ) -> DriverResult<Self> {
        Self::with_transport(
            raw_session_url,
            auth,
            account_override,
            Arc::new(RuntimeNetTransport),
        )
    }

    /// Creates a [`JmapClient`] with a custom [`JmapHttpTransport`].
    pub fn with_transport(
        raw_session_url: &str,
        auth: JmapAuth,
        account_override: Option<String>,
        transport: Arc<dyn JmapHttpTransport>,
    ) -> DriverResult<Self> {
        let session_url = resolve_session_url(raw_session_url)?;
        let endpoint_key = format!(
            "jmap:{}",
            session_url.host_str().unwrap_or(session_url.as_str())
        );
        Ok(Self {
            session_url,
            endpoint_key,
            auth,
            account_override,
            allowed_endpoint_hosts: Vec::new(),
            transport,
            session_cache: StdRwLock::new(None),
            session_lock: AsyncMutex::new(()),
            max_inline_retry_wait: DEFAULT_MAX_INLINE_RETRY_WAIT,
        })
    }

    /// Configures maximum inline sleep duration for short server-named `429 Retry-After` responses.
    #[must_use]
    pub const fn with_max_inline_retry_wait(mut self, wait: Duration) -> Self {
        self.max_inline_retry_wait = wait;
        self
    }

    /// Configures additional trusted endpoint host patterns (exact host or `*.domain`) permitted
    /// for discovered `apiUrl`/`uploadUrl`/`downloadUrl`/`eventSourceUrl` endpoints.
    #[must_use]
    pub fn with_allowed_endpoint_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_endpoint_hosts = hosts;
        self
    }

    /// Returns the resolved JMAP session discovery URL.
    #[must_use]
    pub const fn session_url(&self) -> &Url {
        &self.session_url
    }

    /// Returns the configured JMAP account ID override, if any.
    #[must_use]
    pub fn account_override(&self) -> Option<&str> {
        self.account_override.as_deref()
    }

    /// Returns a snapshot of the cached [`JmapSession`], if already discovered.
    #[must_use]
    pub fn cached_session(&self) -> Option<JmapSession> {
        self.session_cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the cached [`JmapSession`] or discovers it via `GET /.well-known/jmap`
    /// using single-flight locking.
    pub async fn session(&self, ctx: &DriverCtx) -> DriverResult<JmapSession> {
        if let Some(cached) = self.cached_session() {
            return Ok(cached);
        }
        let _guard = self.session_lock.lock().await;
        if let Some(cached) = self.cached_session() {
            return Ok(cached);
        }
        let discovered = self.fetch_session_uncached(ctx).await?;
        let mut write = self
            .session_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *write = Some(discovered.clone());
        Ok(discovered)
    }

    /// Forces a fresh `GET` of the JMAP session resource and updates the cache.
    pub async fn refresh_session(&self, ctx: &DriverCtx) -> DriverResult<JmapSession> {
        let _guard = self.session_lock.lock().await;
        let discovered = self.fetch_session_uncached(ctx).await?;
        let mut write = self
            .session_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *write = Some(discovered.clone());
        Ok(discovered)
    }

    /// Resolves `(session, mail_account_id)`.
    pub async fn mail_session_and_account(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<(JmapSession, String)> {
        let session = self.session(ctx).await?;
        let account_id = session.resolve_mail_account_id(self.account_override.as_deref())?;
        Ok((session, account_id))
    }

    /// Resolves `(session, submission_account_id)`.
    pub async fn submission_session_and_account(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<(JmapSession, String)> {
        let session = self.session(ctx).await?;
        let account_id = session.resolve_submission_account_id(self.account_override.as_deref())?;
        Ok((session, account_id))
    }

    /// Dispatches a standard batched RFC 8620 JMAP method call request.
    pub async fn call_batch(
        &self,
        ctx: &DriverCtx,
        using: Vec<String>,
        method_calls: Vec<Invocation>,
    ) -> DriverResult<JmapResponse> {
        self.call_batch_inner(ctx, using, method_calls, DispatchSemantics::Standard)
            .await
    }

    /// Dispatches an outbound `EmailSubmission/set` batch with zero retries and crash-safe
    /// [`DriverError::AmbiguousSend`] semantics if any post-dispatch transport/timeout/5xx/parse
    /// failure occurs.
    pub async fn call_batch_submission(
        &self,
        ctx: &DriverCtx,
        using: Vec<String>,
        method_calls: Vec<Invocation>,
    ) -> DriverResult<JmapResponse> {
        self.call_batch_inner(ctx, using, method_calls, DispatchSemantics::SubmissionOnce)
            .await
    }

    /// Uploads a binary blob via RFC 8620 Section 6.1 `uploadUrl`.
    pub async fn upload_blob(
        &self,
        ctx: &DriverCtx,
        account_id: &str,
        content_type: &str,
        body: Bytes,
    ) -> DriverResult<BlobUploadResponse> {
        let session = self.session(ctx).await?;
        let max_upload = session.core_capabilities().max_size_upload;
        if max_upload > 0 && (body.len() as u64) > max_upload {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "blob size {} bytes exceeds server maxSizeUpload ({max_upload} bytes)",
                    body.len()
                ),
            });
        }
        let upload_url = session.expand_upload_url(account_id)?;
        self.verify_target_url(ctx, &upload_url, "uploadUrl")?;
        let resp_bytes = self
            .execute_bytes(
                ctx,
                Method::POST,
                &upload_url,
                RequestPayload::Post { content_type, body },
                DispatchSemantics::Standard,
            )
            .await?;
        serde_json::from_slice(&resp_bytes).map_err(|err| DriverError::Transient {
            detail: format!("failed to parse JMAP blob upload response: {err}"),
        })
    }

    /// Downloads a blob completely into memory via RFC 8620 `downloadUrl`.
    pub async fn download_blob_bytes(
        &self,
        ctx: &DriverCtx,
        account_id: &str,
        blob_id: &str,
        name: &str,
        content_type: &str,
    ) -> DriverResult<Bytes> {
        let session = self.session(ctx).await?;
        let url = session.expand_download_url(account_id, blob_id, name, content_type)?;
        self.verify_target_url(ctx, &url, "downloadUrl")?;
        self.execute_bytes(
            ctx,
            Method::GET,
            &url,
            RequestPayload::Get,
            DispatchSemantics::Standard,
        )
        .await
    }

    /// Downloads a blob as a streaming [`BoxAsyncRead`] via RFC 8620 `downloadUrl`.
    pub async fn download_blob_stream(
        &self,
        ctx: &DriverCtx,
        account_id: &str,
        blob_id: &str,
        name: &str,
        content_type: &str,
    ) -> DriverResult<BoxAsyncRead> {
        let session = self.session(ctx).await?;
        let url = session.expand_download_url(account_id, blob_id, name, content_type)?;
        self.verify_target_url(ctx, &url, "downloadUrl")?;
        let resp = self
            .execute_response(
                ctx,
                Method::GET,
                &url,
                RequestPayload::Get,
                DispatchSemantics::Standard,
            )
            .await?;
        let byte_stream = resp.bytes_stream().map_err(|err| {
            io::Error::other(format!("JMAP blob stream error: {}", err.without_url()))
        });
        let reader = StreamReader::new(byte_stream);
        Ok(Box::pin(reader))
    }

    /// Opens a long-lived authenticated `text/event-stream` HTTP response for RFC 8620 EventSource.
    pub async fn open_sse_response(
        &self,
        ctx: &DriverCtx,
        url: &Url,
        last_event_id: Option<&str>,
    ) -> DriverResult<reqwest::Response> {
        self.verify_target_url(ctx, url, "eventSourceUrl")?;
        self.execute_response(
            ctx,
            Method::GET,
            url,
            RequestPayload::EventStream { last_event_id },
            DispatchSemantics::Standard,
        )
        .await
    }

    fn verify_target_url(&self, ctx: &DriverCtx, url: &Url, label: &str) -> DriverResult<()> {
        validate_endpoint_url(&self.session_url, url, label, &self.allowed_endpoint_hosts)?;
        self.transport.validate_url(ctx, url)
    }

    async fn fetch_session_uncached(&self, ctx: &DriverCtx) -> DriverResult<JmapSession> {
        self.transport.validate_url(ctx, &self.session_url)?;
        let bytes = self
            .execute_bytes(
                ctx,
                Method::GET,
                &self.session_url,
                RequestPayload::Get,
                DispatchSemantics::Standard,
            )
            .await?;
        let session: JmapSession =
            serde_json::from_slice(&bytes).map_err(|err| DriverError::Transient {
                detail: format!("failed to parse JMAP session JSON: {err}"),
            })?;
        // Validate ALL discovered endpoints (scheme, HTTPS downgrade, userinfo, trusted host,
        // and EndpointRuntime SSRF policy) before caching or transmitting credentials to them.
        let discovered_urls =
            session.validate_endpoints(&self.session_url, &self.allowed_endpoint_hosts)?;
        for endpoint_url in &discovered_urls {
            self.transport.validate_url(ctx, endpoint_url)?;
        }
        Ok(session)
    }

    async fn call_batch_inner(
        &self,
        ctx: &DriverCtx,
        using: Vec<String>,
        method_calls: Vec<Invocation>,
        semantics: DispatchSemantics,
    ) -> DriverResult<JmapResponse> {
        let session = self.session(ctx).await?;
        let max_calls = session.max_calls_in_request();
        if method_calls.len() > max_calls {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "JMAP batch has {} calls which exceeds server maxCallsInRequest ({max_calls})",
                    method_calls.len()
                ),
            });
        }
        let api_url = session.parsed_api_url()?;
        self.verify_target_url(ctx, &api_url, "apiUrl")?;
        let payload = JmapRequest {
            using,
            method_calls,
            created_ids: None,
        };
        let body_bytes = serde_json::to_vec(&payload).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize JMAP request: {err}"),
        })?;
        let resp_bytes = self
            .execute_bytes(
                ctx,
                Method::POST,
                &api_url,
                RequestPayload::Post {
                    content_type: "application/json",
                    body: Bytes::from(body_bytes),
                },
                semantics,
            )
            .await?;
        let parsed: JmapResponse = serde_json::from_slice(&resp_bytes).map_err(|err| {
            if semantics == DispatchSemantics::SubmissionOnce {
                DriverError::AmbiguousSend {
                    reason: format!(
                        "failed to parse JMAP EmailSubmission/set response JSON after wire dispatch: {err}"
                    ),
                }
            } else {
                DriverError::Transient {
                    detail: format!("failed to parse JMAP response JSON: {err}"),
                }
            }
        })?;

        if !parsed.session_state.is_empty() && parsed.session_state != session.state {
            let mut guard = self
                .session_cache
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if guard
                .as_ref()
                .is_some_and(|s| s.state != parsed.session_state)
            {
                *guard = None;
            }
        }

        Ok(parsed)
    }

    async fn execute_bytes(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        payload: RequestPayload<'_>,
        semantics: DispatchSemantics,
    ) -> DriverResult<Bytes> {
        let resp = self
            .execute_response(ctx, method, url, payload, semantics)
            .await?;
        let bytes_res = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => {
                return Err(if semantics == DispatchSemantics::SubmissionOnce {
                    DriverError::AmbiguousSend {
                        reason: "operation cancelled while reading EmailSubmission/set response"
                            .to_owned(),
                    }
                } else {
                    DriverError::Transient {
                        detail: "JMAP request cancelled".to_owned(),
                    }
                });
            }
            res = read_bounded_bytes(resp, MAX_JMAP_RESPONSE_BYTES) => res,
        };
        bytes_res.map(Bytes::from).map_err(|err| {
            ctx.runtime
                .circuit_breaker(&self.endpoint_key)
                .record_failure();
            if semantics == DispatchSemantics::SubmissionOnce {
                DriverError::AmbiguousSend {
                    reason: format!(
                        "transport failed while reading EmailSubmission/set response: {err}"
                    ),
                }
            } else {
                match err {
                    HttpUtilError::ResponseTooLarge { limit } => DriverError::Transport {
                        detail: format!(
                            "JMAP HTTP response body exceeded maximum size of {limit} bytes"
                        ),
                    },
                    other => DriverError::Transport {
                        detail: format!("failed reading JMAP HTTP response body: {other}"),
                    },
                }
            }
        })
    }

    async fn execute_response(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        payload: RequestPayload<'_>,
        semantics: DispatchSemantics,
    ) -> DriverResult<reqwest::Response> {
        let validated_last_event_id = match &payload {
            RequestPayload::EventStream {
                last_event_id: Some(eid),
            } if !eid.is_empty() => Some(validate_last_event_id_header(eid)?),
            _ => None,
        };

        let validated_content_type = match &payload {
            RequestPayload::Post { content_type, .. } => {
                runtime_net::http_util::validate_header_value("content-type", content_type)
                    .map_err(|e| DriverError::InvalidInput {
                        detail: e.to_string(),
                    })?;
                let hdr = reqwest::header::HeaderValue::from_str(content_type).map_err(|e| {
                    DriverError::InvalidInput {
                        detail: format!("invalid JMAP Content-Type header: {e}"),
                    }
                })?;
                Some(hdr)
            }
            _ => None,
        };

        let mut auth_refreshed = false;
        let mut rate_limit_attempt = 0u32;

        loop {
            if ctx.cancel.is_cancelled() {
                return Err(DriverError::Transient {
                    detail: "JMAP request cancelled before dispatch".to_owned(),
                });
            }

            let breaker = ctx.runtime.circuit_breaker(&self.endpoint_key);
            breaker.check_allowed().map_err(DriverError::from)?;

            if let Some(bucket) = ctx.runtime.quota_bucket(&self.endpoint_key) {
                bucket
                    .acquire(1.0, false)
                    .await
                    .map_err(DriverError::from)?;
            }

            let (auth_header, raw_oauth_token) = self.auth.build_header().await?;
            let mut req = self.transport.build_request(ctx, method.clone(), url)?;
            req = req.header(AUTHORIZATION, auth_header);

            match &payload {
                RequestPayload::Get => {}
                RequestPayload::Post { body, .. } => {
                    if let Some(ref ct) = validated_content_type {
                        req = req.header(CONTENT_TYPE, ct.clone());
                    }
                    req = req.body(body.clone());
                }
                RequestPayload::EventStream { .. } => {
                    req = req.header(ACCEPT, "text/event-stream");
                    if let Some(ref eid) = validated_last_event_id {
                        req = req.header("Last-Event-ID", eid.clone());
                    }
                }
            }

            let send_res = tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => {
                    if semantics == DispatchSemantics::SubmissionOnce {
                        return Err(DriverError::AmbiguousSend {
                            reason: "request cancelled after EmailSubmission/set was dispatched on wire".to_owned(),
                        });
                    }
                    return Err(DriverError::Transient {
                        detail: "JMAP request cancelled in flight".to_owned(),
                    });
                }
                res = req.send() => res,
            };

            let resp = match send_res {
                Ok(r) => r,
                Err(err) => {
                    let is_builder = err.is_builder();
                    let err = err.without_url();
                    if is_builder {
                        return Err(DriverError::InvalidInput {
                            detail: format!("invalid JMAP HTTP request: {err}"),
                        });
                    }
                    breaker.record_failure();
                    if semantics == DispatchSemantics::SubmissionOnce {
                        return Err(DriverError::AmbiguousSend {
                            reason: format!(
                                "transport/timeout error after EmailSubmission/set dispatch: {err}"
                            ),
                        });
                    }
                    return Err(DriverError::Transport {
                        detail: format!("JMAP HTTP transport error: {err}"),
                    });
                }
            };

            let status = resp.status();
            if status.is_success() {
                breaker.record_success();
                return Ok(resp);
            }

            // For non-idempotent outbound submission: ANY 5xx (including 500, 502, 503, 504)
            // after wire dispatch MUST map strictly to AmbiguousSend with ZERO retries.
            if semantics == DispatchSemantics::SubmissionOnce && status.is_server_error() {
                breaker.record_failure();
                let err_body = read_truncated_bytes(resp, MAX_JMAP_ERROR_BODY_BYTES).await;
                let snippet: String = String::from_utf8_lossy(&err_body)
                    .chars()
                    .take(160)
                    .collect();
                let reason = if snippet.is_empty() {
                    format!(
                        "server returned HTTP {} after EmailSubmission/set dispatch",
                        status.as_u16()
                    )
                } else {
                    format!(
                        "server returned HTTP {} after EmailSubmission/set dispatch: {snippet}",
                        status.as_u16()
                    )
                };
                return Err(DriverError::AmbiguousSend { reason });
            }

            if status == StatusCode::UNAUTHORIZED {
                if semantics == DispatchSemantics::Standard
                    && !auth_refreshed
                    && let (
                        JmapAuth::OAuth {
                            broker,
                            account_key,
                            audience_key,
                        },
                        Some(rejected),
                    ) = (&self.auth, raw_oauth_token.as_deref())
                {
                    let _ = broker
                        .refresh_after_rejection(account_key, audience_key, rejected)
                        .await
                        .map_err(|err| {
                            let _ = breaker.record_auth_refusal();
                            DriverError::from(err)
                        })?;
                    auth_refreshed = true;
                    continue;
                }
                breaker.record_auth_refusal();
                let safe_url = format!("{}{}", url.origin().ascii_serialization(), url.path());
                return Err(DriverError::AuthRequired {
                    detail: format!("JMAP server returned HTTP 401 Unauthorized for {safe_url}"),
                });
            }

            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                let retry_after = resp
                    .headers()
                    .get(RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let decision = compute_rate_limit_backoff(
                    retry_after.as_deref(),
                    rate_limit_attempt,
                    Utc::now(),
                );
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    breaker.record_failure();
                }

                if semantics == DispatchSemantics::Standard
                    && rate_limit_attempt == 0
                    && decision.delay_with_jitter <= self.max_inline_retry_wait
                {
                    rate_limit_attempt = rate_limit_attempt.saturating_add(1);
                    tokio::select! {
                        biased;
                        () = ctx.cancel.cancelled() => {
                            return Err(DriverError::Transient {
                                detail: "JMAP retry wait cancelled".to_owned(),
                            });
                        }
                        () = tokio::time::sleep(decision.delay_with_jitter) => {}
                    }
                    continue;
                }

                return Err(DriverError::RateLimited {
                    detail: format!(
                        "JMAP server throttled request with HTTP {}",
                        status.as_u16()
                    ),
                    retry_after_secs: Some(decision.delay_with_jitter.as_secs().max(1)),
                });
            }

            let err_body = read_truncated_bytes(resp, MAX_JMAP_ERROR_BODY_BYTES).await;
            if status.is_server_error() {
                breaker.record_failure();
            }
            return Err(map_http_error(status, &err_body));
        }
    }
}
