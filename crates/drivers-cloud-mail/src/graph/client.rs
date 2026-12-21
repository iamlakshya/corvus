//! Microsoft Graph Mail HTTP client enforcing mandatory `Prefer: IdType="ImmutableId"`
//! on every single request, Entra ID `TokenBroker` auth, `429`/`503` `Retry-After`
//! throttling compliance, `410 Gone` / `syncStateNotFound` detection, and safe
//! post-dispatch send semantics.

use std::sync::Arc;

use bytes::Bytes;
use engine::{DriverCtx, DriverError, DriverResult};
use reqwest::{Method, StatusCode};
use runtime_net::{TokenBroker, TokenRefreshBackend};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::Url;

use crate::common::{
    HttpTransport, build_scoped_url, parse_api_base_url, require_non_empty_segment,
    truncate_body_snippet, validate_same_origin,
};
use crate::graph::{GRAPH_IMMUTABLE_ID_HEADER, GraphConfig, GraphMailboxTarget};
use crate::http_core::{
    CloudAuthClient, IdempotentOutcome, IdempotentRequest, NonSuccessDisposition,
};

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

/// Typed specification for an idempotent Microsoft Graph API request.
#[derive(Debug, Clone)]
pub struct GraphRequest<'a> {
    pub method: Method,
    pub url: &'a Url,
    pub body: Option<Bytes>,
    pub options: GraphRequestOptions<'a>,
    pub resource_kind: &'static str,
    pub resource_id: &'a str,
}

impl<'a> GraphRequest<'a> {
    /// Creates an idempotent Microsoft Graph request specification without a body.
    #[must_use]
    pub fn new(
        method: Method,
        url: &'a Url,
        resource_kind: &'static str,
        resource_id: &'a str,
    ) -> Self {
        Self {
            method,
            url,
            body: None,
            options: GraphRequestOptions::default(),
            resource_kind,
            resource_id,
        }
    }

    /// Attaches a raw request body with an explicit `Content-Type`.
    #[must_use]
    pub fn with_body(mut self, body: Bytes, content_type: &'a str) -> Self {
        self.body = Some(body);
        self.options.content_type = Some(content_type);
        self
    }

    /// Attaches a JSON request body (`Content-Type: application/json`).
    #[must_use]
    pub fn with_json_body(self, body: Bytes) -> Self {
        self.with_body(body, "application/json")
    }

    /// Sets an explicit `Content-Range` header for chunked upload sessions.
    #[must_use]
    pub const fn with_content_range(mut self, range: &'a str) -> Self {
        self.options.content_range = Some(range);
        self
    }

    /// Overrides the per-request [`GraphRequestOptions`].
    #[must_use]
    pub const fn with_options(mut self, options: GraphRequestOptions<'a>) -> Self {
        self.options = options;
        self
    }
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
    http: CloudAuthClient<B>,
}

impl<B: TokenRefreshBackend> GraphClient<B> {
    /// Construct a new [`GraphClient`] after validating `config.base_url` and mailbox target.
    pub fn new(
        config: GraphConfig,
        token_broker: Arc<TokenBroker<B>>,
        transport: HttpTransport,
    ) -> DriverResult<Self> {
        let base_url = parse_api_base_url("Microsoft Graph", &config.base_url)?;
        if let GraphMailboxTarget::SharedMailbox(ref mailbox) = config.mailbox {
            require_non_empty_segment("Microsoft Graph shared mailbox", mailbox)?;
        }
        let endpoint_key = format!("graph:{}", base_url.host_str().unwrap_or("graph"));

        let http = CloudAuthClient {
            provider_name: "Microsoft Graph",
            base_url,
            endpoint_key,
            account_key: config.account_key.clone(),
            audience_key: config.audience_key.clone(),
            retry_policy: config.retry_policy,
            token_broker,
            transport,
        };

        Ok(Self { config, http })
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
        let prefix = self.config.mailbox.path_prefix();
        let rel = relative_path.trim_start_matches('/');
        let scoped_path = if rel.is_empty() {
            prefix
        } else {
            format!("{prefix}/{rel}")
        };
        build_scoped_url(
            "Microsoft Graph",
            &self.http.base_url,
            &scoped_path,
            query_pairs,
        )
    }

    /// Parses and origin-validates a server-supplied `@odata.nextLink`, `@odata.deltaLink`,
    /// or `uploadUrl` against the configured Graph API origin to prevent Bearer exfiltration.
    pub fn parse_odata_link(&self, raw_link: &str) -> DriverResult<Url> {
        let candidate = Url::parse(raw_link).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid Graph upstream URL '{raw_link}': {err}"),
        })?;
        validate_same_origin(&self.http.base_url, &candidate)?;
        Ok(candidate)
    }

    /// Executes an idempotent Graph request returning a JSON-deserialized body.
    pub async fn request_json<T: DeserializeOwned>(
        &self,
        ctx: &DriverCtx,
        request: GraphRequest<'_>,
    ) -> DriverResult<T> {
        let resource_kind = request.resource_kind;
        let raw = self.execute_raw(ctx, request).await?;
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
        let request = GraphRequest::new(Method::GET, url, "delta", folder_id).with_options(
            GraphRequestOptions {
                max_page_size: Some(self.config.delta_page_size),
                ..GraphRequestOptions::default()
            },
        );
        match self.execute_raw_checked(ctx, request, true).await? {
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
    pub async fn request_bytes(
        &self,
        ctx: &DriverCtx,
        request: GraphRequest<'_>,
    ) -> DriverResult<Bytes> {
        self.execute_raw(ctx, request).await
    }

    /// Executes an idempotent Graph request expecting `202`/`204` or an ignored response body.
    pub async fn request_empty(
        &self,
        ctx: &DriverCtx,
        request: GraphRequest<'_>,
    ) -> DriverResult<()> {
        self.execute_raw(ctx, request).await?;
        Ok(())
    }

    /// Executes a non-idempotent outbound mail send (`POST /sendMail` or `POST /messages/{id}/send`).
    ///
    /// Always attaches `Prefer: IdType="ImmutableId"` and NEVER auto-retries after
    /// transmitting request bytes; post-dispatch transport/timeout/`5xx` failures return
    /// [`DriverError::AmbiguousSend`].
    pub async fn execute_send(
        &self,
        ctx: &DriverCtx,
        url: &Url,
        body: Option<Bytes>,
        content_type: Option<&str>,
    ) -> DriverResult<()> {
        let mut headers = vec![("Prefer", GRAPH_IMMUTABLE_ID_HEADER)];
        if let Some(ct) = content_type {
            headers.push(("Content-Type", ct));
        }

        self.http
            .execute_send(
                ctx,
                url,
                body,
                &headers,
                || async { Ok(()) },
                |status, resp_body| classify_graph_error(status, resp_body, false),
            )
            .await?;
        Ok(())
    }

    async fn execute_raw(&self, ctx: &DriverCtx, request: GraphRequest<'_>) -> DriverResult<Bytes> {
        match self.execute_raw_checked(ctx, request, false).await? {
            GraphRequestOutcome::Ok(bytes) => Ok(bytes),
            GraphRequestOutcome::DeltaSyncExpired { detail } => {
                Err(DriverError::CursorExpired { detail })
            }
        }
    }

    async fn execute_raw_checked(
        &self,
        ctx: &DriverCtx,
        request: GraphRequest<'_>,
        detect_delta_expiry: bool,
    ) -> DriverResult<GraphRequestOutcome<Bytes>> {
        let prefer_value = build_prefer_header(request.options.max_page_size);
        let mut headers: Vec<(&str, &str)> = vec![("Prefer", prefer_value.as_str())];
        if let Some(ct) = request.options.content_type {
            headers.push(("Content-Type", ct));
        }
        if request.options.eventual_consistency {
            headers.push(("ConsistencyLevel", "eventual"));
        }
        if let Some(range) = request.options.content_range {
            headers.push(("Content-Range", range));
        }

        match self
            .http
            .execute_idempotent(
                ctx,
                IdempotentRequest {
                    method: request.method,
                    url: request.url,
                    body: request.body,
                    headers: &headers,
                    resource_kind: request.resource_kind,
                    resource_id: request.resource_id,
                },
                || async { Ok(()) },
                |status, resp_body| classify_graph_error(status, resp_body, detect_delta_expiry),
            )
            .await?
        {
            IdempotentOutcome::Ok(bytes) => Ok(GraphRequestOutcome::Ok(bytes)),
            IdempotentOutcome::DeltaSyncExpired { detail } => {
                Ok(GraphRequestOutcome::DeltaSyncExpired { detail })
            }
        }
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

fn is_delta_expired_code(code: Option<&str>) -> bool {
    matches!(
        code.map(str::to_ascii_lowercase).as_deref(),
        Some("syncstatenotfound" | "syncstateinvalid" | "resyncrequired" | "errorinvalidwatermark")
    )
}

fn is_graph_policy_rejection(status: StatusCode, code: Option<&str>) -> bool {
    if status != StatusCode::FORBIDDEN {
        return false;
    }
    matches!(
        code.map(str::to_ascii_lowercase).as_deref(),
        Some(
            "errorsendasdenied"
                | "errormessagesizeexceeded"
                | "errorblockedsender"
                | "errorsubmissionquotaexceeded"
                | "errormailrecipientnotfound"
                | "errorinvalidrecipients"
                | "errorrecipientnotfound"
                | "errorquotaexceeded"
        )
    )
}

fn classify_graph_error(
    status: StatusCode,
    body: &[u8],
    detect_delta_expiry: bool,
) -> NonSuccessDisposition {
    let (code, msg) = extract_graph_error(body);
    let detail = match (code.as_deref(), msg) {
        (Some(c), Some(m)) => format!("{c}: {m}"),
        (Some(c), None) => format!("Microsoft Graph error '{c}' (HTTP {status})"),
        (None, Some(m)) => m,
        (None, None) => format!("Microsoft Graph API returned HTTP {status}"),
    };

    if detect_delta_expiry && (status == StatusCode::GONE || is_delta_expired_code(code.as_deref()))
    {
        return NonSuccessDisposition::DeltaSyncExpired { detail };
    }

    if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE {
        return NonSuccessDisposition::RateLimited { detail };
    }

    if is_graph_policy_rejection(status, code.as_deref()) {
        return NonSuccessDisposition::Rejected { detail };
    }

    NonSuccessDisposition::Error { detail }
}

fn extract_graph_error(body: &[u8]) -> (Option<String>, Option<String>) {
    if let Ok(env) = serde_json::from_slice::<GraphErrorEnvelope>(body)
        && let Some(err) = env.error
    {
        return (err.code, err.message);
    }
    (None, truncate_body_snippet(body))
}
