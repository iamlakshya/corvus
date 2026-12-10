//! RFC 8620 JMAP HTTP client built on `runtime-net`'s [`EndpointRuntime`]:
//! SSRF-validated transport, Bearer / Basic / OAuth `TokenBroker` auth with single-flight
//! 401 refresh, circuit-breaker & quota pacing, RFC 9110 `Retry-After` handling,
//! blob upload/streaming download, and crash-safe `AmbiguousSend` protection for
//! outbound `EmailSubmission/set`.

use std::io;
use std::sync::{Arc, PoisonError, RwLock as StdRwLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use chrono::Utc;
use engine::{BoxAsyncRead, DriverCtx, DriverError, DriverResult};
use futures_util::TryStreamExt as _;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use runtime_net::{NetError, TokenBroker, TokenRefreshBackend, compute_rate_limit_backoff};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::io::StreamReader;
use url::Url;

pub use crate::protocol::{
    BlobUploadResponse, Invocation, JmapBatchBuilder, JmapMethodError, JmapRequest, JmapResponse,
    ResultReference, SetError, escape_json_pointer_segment, map_http_error, map_method_error,
    map_net_error, map_set_error,
};
use crate::session::{JmapSession, resolve_session_url};

/// Maximum inline wait duration for automatic `429` retry before surfacing `DriverError::RateLimited`.
const DEFAULT_MAX_INLINE_RETRY_WAIT: Duration = Duration::from_secs(2);

/// Object-safe bridge to [`runtime_net::TokenBroker`] for single-flight OAuth token refresh.
#[async_trait]
pub trait JmapTokenProvider: Send + Sync {
    /// Returns a fresh OAuth access token for `(account_key, audience_key)`.
    async fn get_access_token(
        &self,
        account_key: &str,
        audience_key: &str,
    ) -> Result<String, NetError>;

    /// Invalidates `rejected_token` (if still cached) and mints a replacement token.
    async fn refresh_after_rejection(
        &self,
        account_key: &str,
        audience_key: &str,
        rejected_token: &str,
    ) -> Result<String, NetError>;
}

#[async_trait]
impl<B: TokenRefreshBackend + 'static> JmapTokenProvider for TokenBroker<B> {
    async fn get_access_token(
        &self,
        account_key: &str,
        audience_key: &str,
    ) -> Result<String, NetError> {
        let grant = self.get_token(account_key, audience_key).await?;
        Ok(grant.access_token)
    }

    async fn refresh_after_rejection(
        &self,
        account_key: &str,
        audience_key: &str,
        rejected_token: &str,
    ) -> Result<String, NetError> {
        let grant =
            TokenBroker::refresh_after_rejection(self, account_key, audience_key, rejected_token)
                .await?;
        Ok(grant.access_token)
    }
}

/// Authentication strategy for JMAP HTTP and EventSource requests.
#[derive(Clone)]
pub enum JmapAuth {
    /// Static OAuth / Fastmail API Bearer token.
    Bearer(String),
    /// HTTP Basic credentials (RFC 7617), common on Cyrus and Stalwart deployments.
    Basic { username: String, password: String },
    /// Managed OAuth 2.0 credentials backed by `runtime-net` [`TokenBroker`].
    OAuth {
        broker: Arc<dyn JmapTokenProvider>,
        account_key: String,
        audience_key: String,
    },
}

impl std::fmt::Debug for JmapAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("JmapAuth::Bearer(<redacted>)"),
            Self::Basic { username, .. } => f
                .debug_struct("JmapAuth::Basic")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::OAuth {
                account_key,
                audience_key,
                ..
            } => f
                .debug_struct("JmapAuth::OAuth")
                .field("account_key", account_key)
                .field("audience_key", audience_key)
                .finish(),
        }
    }
}

/// Pluggable HTTP request builder abstraction enabling SSRF-enforced [`RuntimeNetTransport`]
/// in production and explicit loopback clients in local mock-server integration tests.
pub trait JmapHttpTransport: Send + Sync {
    /// Builds an authenticated-ready `reqwest::RequestBuilder` for `(method, url)`.
    fn build_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder>;
}

/// Default production transport delegating strictly to `ctx.runtime.http_client()`
/// (full SSRF URL/IP validation, connect-time DNS validation, redirect disabled, rustls).
#[derive(Debug, Default, Clone, Copy)]
pub struct RuntimeNetTransport;

impl JmapHttpTransport for RuntimeNetTransport {
    fn build_request(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder> {
        ctx.runtime
            .http_client()
            .request(method, url)
            .map_err(map_net_error)
    }
}

/// Explicit `reqwest::Client` transport for controlled loopback/mock testing environments.
#[derive(Debug, Clone)]
pub struct DirectReqwestTransport {
    client: reqwest::Client,
}

impl DirectReqwestTransport {
    /// Wraps a caller-supplied `reqwest::Client`.
    #[must_use]
    pub const fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl JmapHttpTransport for DirectReqwestTransport {
    fn build_request(
        &self,
        _ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder> {
        Ok(self.client.request(method, url.clone()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchSemantics {
    Standard,
    SubmissionOnce,
}

/// Shared RFC 8620 JMAP HTTP client with session caching, auth brokering, pacing, and SSRF defense.
pub struct JmapClient {
    session_url: Url,
    endpoint_key: String,
    auth: JmapAuth,
    account_override: Option<String>,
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

    /// Dispatches an outbound `EmailSubmission/set` batch with crash-safe [`DriverError::AmbiguousSend`]
    /// semantics if the transport fails after wire dispatch.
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
        let resp_bytes = self
            .execute_bytes(
                ctx,
                Method::POST,
                &upload_url,
                Some((content_type, body)),
                None,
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
        self.execute_bytes(
            ctx,
            Method::GET,
            &url,
            None,
            None,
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
        let resp = self
            .execute_response(
                ctx,
                Method::GET,
                &url,
                None,
                None,
                DispatchSemantics::Standard,
            )
            .await?;
        let byte_stream = resp
            .bytes_stream()
            .map_err(|err| io::Error::other(format!("JMAP blob stream error: {err}")));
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
        self.execute_response(
            ctx,
            Method::GET,
            url,
            None,
            last_event_id,
            DispatchSemantics::Standard,
        )
        .await
    }

    async fn fetch_session_uncached(&self, ctx: &DriverCtx) -> DriverResult<JmapSession> {
        let bytes = self
            .execute_bytes(
                ctx,
                Method::GET,
                &self.session_url,
                None,
                None,
                DispatchSemantics::Standard,
            )
            .await?;
        serde_json::from_slice(&bytes).map_err(|err| DriverError::Transient {
            detail: format!("failed to parse JMAP session JSON: {err}"),
        })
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
                Some(("application/json", Bytes::from(body_bytes))),
                None,
                semantics,
            )
            .await?;
        let parsed: JmapResponse =
            serde_json::from_slice(&resp_bytes).map_err(|err| DriverError::Transient {
                detail: format!("failed to parse JMAP response JSON: {err}"),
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
        body: Option<(&str, Bytes)>,
        last_event_id: Option<&str>,
        semantics: DispatchSemantics,
    ) -> DriverResult<Bytes> {
        let resp = self
            .execute_response(ctx, method, url, body, last_event_id, semantics)
            .await?;
        tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => {
                if semantics == DispatchSemantics::SubmissionOnce {
                    Err(DriverError::AmbiguousSend {
                        reason: "operation cancelled while reading EmailSubmission/set response".to_owned(),
                    })
                } else {
                    Err(DriverError::Transient {
                        detail: "JMAP request cancelled".to_owned(),
                    })
                }
            }
            bytes_res = resp.bytes() => {
                match bytes_res {
                    Ok(b) => Ok(b),
                    Err(err) => {
                        let breaker = ctx.runtime.circuit_breaker(&self.endpoint_key);
                        breaker.record_failure();
                        if semantics == DispatchSemantics::SubmissionOnce {
                            Err(DriverError::AmbiguousSend {
                                reason: format!("transport failed while reading EmailSubmission/set response: {err}"),
                            })
                        } else {
                            Err(DriverError::Transport {
                                detail: format!("failed reading JMAP HTTP response body: {err}"),
                            })
                        }
                    }
                }
            }
        }
    }

    async fn execute_response(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<(&str, Bytes)>,
        last_event_id: Option<&str>,
        semantics: DispatchSemantics,
    ) -> DriverResult<reqwest::Response> {
        let mut auth_refreshed = false;
        let mut rate_limit_attempt = 0u32;

        loop {
            if ctx.cancel.is_cancelled() {
                return Err(DriverError::Transient {
                    detail: "JMAP request cancelled before dispatch".to_owned(),
                });
            }

            let breaker = ctx.runtime.circuit_breaker(&self.endpoint_key);
            breaker.check_allowed().map_err(map_net_error)?;

            if let Some(bucket) = ctx.runtime.quota_bucket(&self.endpoint_key) {
                bucket.acquire(1.0, false).await.map_err(map_net_error)?;
            }

            let (auth_header, raw_oauth_token) = self.build_auth_header().await?;
            let mut req = self.transport.build_request(ctx, method.clone(), url)?;
            req = req.header(AUTHORIZATION, auth_header);

            if last_event_id.is_some() {
                req = req.header(ACCEPT, "text/event-stream");
            }
            if let Some(eid) = last_event_id
                && !eid.is_empty()
            {
                req = req.header("Last-Event-ID", eid);
            }
            if let Some((ct, ref data)) = body {
                req = req.header(CONTENT_TYPE, ct).body(data.clone());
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
                    breaker.record_failure();
                    if semantics == DispatchSemantics::SubmissionOnce && !err.is_connect() {
                        return Err(DriverError::AmbiguousSend {
                            reason: format!(
                                "transport error after EmailSubmission/set dispatch: {err}"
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

            if status == StatusCode::UNAUTHORIZED {
                if !auth_refreshed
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
                        .map_err(map_net_error)?;
                    auth_refreshed = true;
                    continue;
                }
                breaker.record_auth_refusal();
                return Err(DriverError::AuthRequired {
                    detail: format!("JMAP server returned HTTP 401 Unauthorized for {url}"),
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

            let err_body = resp.bytes().await.unwrap_or_default();
            if status.is_server_error() {
                breaker.record_failure();
            }
            return Err(map_http_error(status, &err_body));
        }
    }

    async fn build_auth_header(&self) -> DriverResult<(HeaderValue, Option<String>)> {
        let (header_str, oauth_token) = match &self.auth {
            JmapAuth::Bearer(token) => (format!("Bearer {token}"), None),
            JmapAuth::Basic { username, password } => {
                let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
                (format!("Basic {encoded}"), None)
            }
            JmapAuth::OAuth {
                broker,
                account_key,
                audience_key,
            } => {
                let token = broker
                    .get_access_token(account_key, audience_key)
                    .await
                    .map_err(map_net_error)?;
                (format!("Bearer {token}"), Some(token))
            }
        };
        let value =
            HeaderValue::from_str(&header_str).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid JMAP Authorization header value: {err}"),
            })?;
        Ok((value, oauth_token))
    }
}
