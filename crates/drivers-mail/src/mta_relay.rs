//! Standalone outbound MTA relay drivers implementing [`engine::MtaRelayDriver`]:
//! - [`SmtpMtaRelay`]: Direct SMTP/SMTPS/STARTTLS relay using [`crate::smtp::SmtpClient`]
//! - [`HttpMtaRelay`]: Transactional HTTP API relay supporting Resend, Postmark, Mailgun,
//!   and Amazon SES-compatible endpoints via [`runtime_net::EndpointRuntime`]'s SSRF-safe
//!   HTTP client.
//!
//! Both drivers strictly require an unforgeable [`engine::VerifiedOutbound<RawMimePayload>`]
//! witness minted by `engine::GuardrailGate`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use engine::{
    DriverCtx, DriverError, DriverResult, MtaRelayDriver, RawMimePayload, SendResult,
    VerifiedOutbound,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::smtp::{SmtpClient, SmtpConfig, apply_auto_submitted_if_required};
use crate::transport::MailConnector;

/// Maximum HTTP MTA relay response body bytes read into memory (1 MiB).
const MAX_HTTP_RELAY_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum non-2xx HTTP MTA relay error response body bytes read for diagnostics (64 KiB).
const MAX_HTTP_RELAY_ERROR_BYTES: usize = 64 * 1024;

/// Maximum error response body excerpt included in `DriverError` diagnostics.
const MAX_ERROR_BODY_EXCERPT_BYTES: usize = 512;

/// Standalone SMTP [`MtaRelayDriver`] wrapping [`SmtpClient`].
#[derive(Clone)]
pub struct SmtpMtaRelay {
    client: SmtpClient,
}

impl SmtpMtaRelay {
    /// Creates an [`SmtpMtaRelay`] routed through `EndpointRuntime`.
    #[must_use]
    pub fn new(config: SmtpConfig) -> Self {
        Self {
            client: SmtpClient::new(config),
        }
    }

    /// Creates an [`SmtpMtaRelay`] with an injectable [`MailConnector`].
    #[must_use]
    pub fn with_connector(config: SmtpConfig, connector: Arc<dyn MailConnector>) -> Self {
        Self {
            client: SmtpClient::with_connector(config, connector),
        }
    }
}

#[async_trait]
impl MtaRelayDriver for SmtpMtaRelay {
    async fn send_raw(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        let stamp_auto_submitted = outbound.stamp_auto_submitted();
        let mut payload = outbound.into_payload();
        apply_auto_submitted_if_required(&mut payload, stamp_auto_submitted);
        self.client.submit_payload(ctx, &payload).await
    }

    async fn test_connection(&self, ctx: &DriverCtx) -> DriverResult<()> {
        let _ = self.client.test_connection(ctx).await?;
        Ok(())
    }
}

/// Supported transactional HTTP MTA relay wire formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpMtaProvider {
    /// Resend-compatible JSON API (`POST /emails`, `Authorization: Bearer <api_key>`).
    Resend,
    /// Postmark-compatible JSON API (`POST /email`, `X-Postmark-Server-Token: <api_key>`).
    Postmark,
    /// Mailgun-compatible MIME API (`POST /v3/<domain>/messages.mime`, HTTP Basic `api:<api_key>`).
    Mailgun,
    /// Amazon SES v2-compatible raw MIME JSON API (`POST /v2/email/outbound-emails`).
    SesCompatible,
}

/// Configuration for [`HttpMtaRelay`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpMtaConfig {
    pub provider: HttpMtaProvider,
    /// Base URL of the transactional relay API (e.g. `https://api.resend.com`).
    pub base_url: String,
    /// Provider API token / server token / bearer credential.
    pub api_key: String,
    /// Optional sending domain (used by Mailgun `/v3/<domain>/messages.mime`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

impl std::fmt::Debug for HttpMtaConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpMtaConfig")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .field("domain", &self.domain)
            .finish()
    }
}

/// Outbound HTTP request built by [`HttpMtaRelay`] for transport execution.
#[derive(Clone)]
pub struct HttpRelayRequest {
    pub method: reqwest::Method,
    pub url: Url,
    pub headers: BTreeMap<String, String>,
    pub content_type: String,
    pub body: Vec<u8>,
}

fn is_sensitive_relay_header(name: &str) -> bool {
    [
        "authorization",
        "x-postmark-server-token",
        "x-api-key",
        "api-key",
        "proxy-authorization",
    ]
    .iter()
    .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
}

struct RedactedRelayHeaders<'a>(&'a BTreeMap<String, String>);

impl std::fmt::Debug for RedactedRelayHeaders<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut map = f.debug_map();
        for (name, val) in self.0 {
            if is_sensitive_relay_header(name) {
                map.entry(name, &"[REDACTED]");
            } else {
                map.entry(name, val);
            }
        }
        map.finish()
    }
}

impl std::fmt::Debug for HttpRelayRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRelayRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &RedactedRelayHeaders(&self.headers))
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Raw HTTP response returned by an [`HttpRelayTransport`].
#[derive(Debug, Clone)]
pub struct HttpRelayResponse {
    pub status: u16,
    pub retry_after_secs: Option<u64>,
    pub body: String,
}

/// Injectable HTTP transport seam allowing [`HttpMtaRelay`] to use `EndpointRuntime`'s
/// SSRF-safe `SsrfSafeHttpClient` in production and loopback servers in tests.
#[async_trait]
pub trait HttpRelayTransport: Send + Sync {
    async fn execute(
        &self,
        ctx: &DriverCtx,
        request: HttpRelayRequest,
    ) -> DriverResult<HttpRelayResponse>;
}

/// Production [`HttpRelayTransport`] delegating strictly to `ctx.runtime.http_client()`
/// (closing all 4 `reqwest` SSRF vectors).
#[derive(Debug, Default, Clone, Copy)]
pub struct RuntimeNetHttpTransport;

#[async_trait]
impl HttpRelayTransport for RuntimeNetHttpTransport {
    async fn execute(
        &self,
        ctx: &DriverCtx,
        request: HttpRelayRequest,
    ) -> DriverResult<HttpRelayResponse> {
        let method = request.method.clone();
        let builder = ctx
            .runtime
            .http_client()
            .request(request.method, &request.url)
            .map_err(DriverError::from)?;
        execute_reqwest(
            builder,
            &method,
            &request.content_type,
            request.headers,
            request.body,
        )
        .await
    }
}

/// Direct `reqwest::Client` transport for loopback integration tests.
#[derive(Debug, Clone)]
pub struct DirectHttpTransport {
    client: reqwest::Client,
}

impl Default for DirectHttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectHttpTransport {
    #[must_use]
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_secs(30))
    }

    /// Creates a direct HTTP transport with an explicit request timeout.
    #[must_use]
    pub fn with_timeout(timeout: Duration) -> Self {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }
}

#[async_trait]
impl HttpRelayTransport for DirectHttpTransport {
    async fn execute(
        &self,
        _ctx: &DriverCtx,
        request: HttpRelayRequest,
    ) -> DriverResult<HttpRelayResponse> {
        let method = request.method.clone();
        let builder = self.client.request(request.method, request.url);
        execute_reqwest(
            builder,
            &method,
            &request.content_type,
            request.headers,
            request.body,
        )
        .await
    }
}

async fn execute_reqwest(
    builder: reqwest::RequestBuilder,
    method: &reqwest::Method,
    content_type: &str,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
) -> DriverResult<HttpRelayResponse> {
    let mut header_map = reqwest::header::HeaderMap::new();
    let ct_val = reqwest::header::HeaderValue::from_str(content_type).map_err(|err| {
        DriverError::InvalidInput {
            detail: format!("invalid HTTP MTA relay Content-Type header: {err}"),
        }
    })?;
    header_map.insert(reqwest::header::CONTENT_TYPE, ct_val);
    for (name, val) in headers {
        let header_name =
            reqwest::header::HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
                DriverError::InvalidInput {
                    detail: format!("invalid HTTP MTA relay header name '{name}': {err}"),
                }
            })?;
        let mut header_val = reqwest::header::HeaderValue::from_str(&val).map_err(|err| {
            DriverError::InvalidInput {
                detail: format!("invalid HTTP MTA relay header '{name}': {err}"),
            }
        })?;
        if is_sensitive_relay_header(&name) {
            header_val.set_sensitive(true);
        }
        header_map.insert(header_name, header_val);
    }

    let resp = match builder.headers(header_map).body(body).send().await {
        Ok(resp) => resp,
        Err(err) => {
            if err.is_builder() {
                let err = err.without_url();
                return Err(DriverError::InvalidInput {
                    detail: format!("HTTP MTA relay request build failed: {err}"),
                });
            }
            let is_connect = err.is_connect();
            let is_timeout = err.is_timeout();
            let err = err.without_url();
            if *method == reqwest::Method::POST && !is_connect {
                return Err(DriverError::AmbiguousSend {
                    reason: format!(
                        "HTTP MTA relay failed after request dispatch (timeout/drop): {err}"
                    ),
                });
            }
            if is_timeout {
                return Err(DriverError::Transient {
                    detail: format!("HTTP MTA relay request timed out: {err}"),
                });
            }
            return Err(DriverError::Transport {
                detail: format!("HTTP MTA relay request failed: {err}"),
            });
        }
    };

    let status = resp.status().as_u16();
    let retry_after_secs = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let raw_body = if (200..300).contains(&status) {
        runtime_net::http_util::read_bounded_bytes(resp, MAX_HTTP_RELAY_RESPONSE_BYTES)
            .await
            .map_err(|err| {
                if *method == reqwest::Method::POST {
                    DriverError::AmbiguousSend {
                        reason: format!(
                            "HTTP MTA relay response read failed after status {status}: {err}"
                        ),
                    }
                } else {
                    DriverError::Transport {
                        detail: format!("HTTP MTA relay response read failed: {err}"),
                    }
                }
            })?
    } else {
        runtime_net::http_util::read_truncated_bytes(resp, MAX_HTTP_RELAY_ERROR_BYTES).await
    };
    let body = String::from_utf8_lossy(&raw_body).into_owned();
    Ok(HttpRelayResponse {
        status,
        retry_after_secs,
        body,
    })
}

/// Standalone transactional HTTP [`MtaRelayDriver`] supporting Resend, Postmark, Mailgun,
/// and Amazon SES-compatible HTTP APIs.
#[derive(Clone)]
pub struct HttpMtaRelay {
    config: HttpMtaConfig,
    transport: Arc<dyn HttpRelayTransport>,
}

impl HttpMtaRelay {
    /// Creates an [`HttpMtaRelay`] backed by `EndpointRuntime`'s SSRF-safe HTTP client.
    #[must_use]
    pub fn new(config: HttpMtaConfig) -> Self {
        Self {
            config,
            transport: Arc::new(RuntimeNetHttpTransport),
        }
    }

    /// Creates an [`HttpMtaRelay`] with an injected [`HttpRelayTransport`].
    #[must_use]
    pub fn with_transport(config: HttpMtaConfig, transport: Arc<dyn HttpRelayTransport>) -> Self {
        Self { config, transport }
    }

    fn insert_auth_header(&self, headers: &mut BTreeMap<String, String>) -> DriverResult<()> {
        match self.config.provider {
            HttpMtaProvider::Resend | HttpMtaProvider::SesCompatible => {
                let auth = runtime_net::http_util::build_bearer_auth_header(&self.config.api_key)
                    .map_err(|err| DriverError::AuthRequired {
                    detail: format!("invalid HTTP MTA relay API key: {err}"),
                })?;
                headers.insert("Authorization".to_owned(), auth);
            }
            HttpMtaProvider::Postmark => {
                headers.insert(
                    "X-Postmark-Server-Token".to_owned(),
                    self.config.api_key.clone(),
                );
            }
            HttpMtaProvider::Mailgun => {
                let auth =
                    runtime_net::http_util::build_basic_auth_header("api", &self.config.api_key)
                        .map_err(|err| DriverError::AuthRequired {
                            detail: format!("invalid HTTP MTA relay API key: {err}"),
                        })?;
                headers.insert("Authorization".to_owned(), auth);
            }
        }
        Ok(())
    }

    fn build_send_request(
        &self,
        payload: &RawMimePayload,
        stamp_auto_submitted: bool,
    ) -> DriverResult<HttpRelayRequest> {
        validate_http_api_key(&self.config.api_key)?;
        if payload.envelope_recipients.is_empty() {
            return Err(DriverError::InvalidInput {
                detail: "HTTP MTA relay requires at least one envelope recipient".to_owned(),
            });
        }
        validate_header_value(&payload.from.address, "from address")?;
        validate_header_value(&payload.message_id, "Message-ID")?;
        for rcpt in &payload.envelope_recipients {
            validate_header_value(rcpt, "recipient address")?;
        }

        let base = self.config.base_url.trim_end_matches('/');
        let mut headers = BTreeMap::new();
        self.insert_auth_header(&mut headers)?;
        let include_auto_submitted =
            stamp_auto_submitted || mime_context::has_auto_submitted_header(&payload.raw_mime);

        let (endpoint, content_type, body) = match self.config.provider {
            HttpMtaProvider::Resend => {
                let parsed = mime_context::inbound::parse_raw_mime(&payload.raw_mime).ok();
                let text_body = parsed
                    .as_ref()
                    .and_then(|p| p.text_body.clone())
                    .unwrap_or_default();
                let html_body = parsed.and_then(|p| p.html_body);
                let mut custom_headers = serde_json::Map::new();
                custom_headers.insert(
                    "Message-ID".to_owned(),
                    serde_json::Value::String(payload.message_id.clone()),
                );
                if include_auto_submitted {
                    custom_headers.insert(
                        "Auto-Submitted".to_owned(),
                        serde_json::Value::String("auto-generated".to_owned()),
                    );
                }
                let mut json_obj = serde_json::json!({
                    "from": format_from_header(&payload.from),
                    "to": payload.envelope_recipients,
                    "subject": payload.subject,
                    "text": text_body,
                    "headers": custom_headers,
                });
                if let Some(html) = html_body {
                    json_obj["html"] = serde_json::Value::String(html);
                }
                let encoded =
                    serde_json::to_vec(&json_obj).map_err(|err| DriverError::InvalidInput {
                        detail: format!("failed to serialize Resend payload: {err}"),
                    })?;
                (
                    format!("{base}/emails"),
                    "application/json".to_owned(),
                    encoded,
                )
            }
            HttpMtaProvider::Postmark => {
                headers.insert("Accept".to_owned(), "application/json".to_owned());
                let parsed = mime_context::inbound::parse_raw_mime(&payload.raw_mime).ok();
                let text_body = parsed
                    .as_ref()
                    .and_then(|p| p.text_body.clone())
                    .unwrap_or_default();
                let html_body = parsed.and_then(|p| p.html_body);
                let mut pm_headers =
                    vec![serde_json::json!({ "Name": "Message-ID", "Value": payload.message_id })];
                if include_auto_submitted {
                    pm_headers.push(
                        serde_json::json!({ "Name": "Auto-Submitted", "Value": "auto-generated" }),
                    );
                }
                let mut json_obj = serde_json::json!({
                    "From": format_from_header(&payload.from),
                    "To": payload.envelope_recipients.join(", "),
                    "Subject": payload.subject,
                    "TextBody": text_body,
                    "Headers": pm_headers,
                });
                if let Some(html) = html_body {
                    json_obj["HtmlBody"] = serde_json::Value::String(html);
                }
                let encoded =
                    serde_json::to_vec(&json_obj).map_err(|err| DriverError::InvalidInput {
                        detail: format!("failed to serialize Postmark payload: {err}"),
                    })?;
                (
                    format!("{base}/email"),
                    "application/json".to_owned(),
                    encoded,
                )
            }
            HttpMtaProvider::Mailgun => {
                let domain =
                    self.config
                        .domain
                        .as_deref()
                        .ok_or_else(|| DriverError::InvalidInput {
                            detail: "Mailgun HTTP MTA relay requires a configured domain"
                                .to_owned(),
                        })?;
                let domain = validate_mailgun_domain(domain)?;
                let raw_b64 = BASE64_STANDARD.encode(&payload.raw_mime);
                let json_obj = serde_json::json!({
                    "to": payload.envelope_recipients,
                    "message_id": payload.message_id,
                    "raw_mime_base64": raw_b64,
                });
                let encoded =
                    serde_json::to_vec(&json_obj).map_err(|err| DriverError::InvalidInput {
                        detail: format!("failed to serialize Mailgun payload: {err}"),
                    })?;
                (
                    format!("{base}/v3/{domain}/messages.mime"),
                    "application/json".to_owned(),
                    encoded,
                )
            }
            HttpMtaProvider::SesCompatible => {
                let raw_b64 = BASE64_STANDARD.encode(&payload.raw_mime);
                let json_obj = serde_json::json!({
                    "FromEmailAddress": payload.from.address,
                    "Destination": {
                        "ToAddresses": payload.envelope_recipients,
                    },
                    "Content": {
                        "Raw": {
                            "Data": raw_b64,
                        }
                    }
                });
                let encoded =
                    serde_json::to_vec(&json_obj).map_err(|err| DriverError::InvalidInput {
                        detail: format!("failed to serialize SES payload: {err}"),
                    })?;
                (
                    format!("{base}/v2/email/outbound-emails"),
                    "application/json".to_owned(),
                    encoded,
                )
            }
        };

        let url = Url::parse(&endpoint).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid HTTP MTA relay endpoint '{endpoint}': {err}"),
        })?;

        Ok(HttpRelayRequest {
            method: reqwest::Method::POST,
            url,
            headers,
            content_type,
            body,
        })
    }

    fn build_health_request(&self) -> DriverResult<HttpRelayRequest> {
        validate_http_api_key(&self.config.api_key)?;
        let base = self.config.base_url.trim_end_matches('/');
        let mut headers = BTreeMap::new();
        self.insert_auth_header(&mut headers)?;
        let endpoint = match self.config.provider {
            HttpMtaProvider::Resend => format!("{base}/domains"),
            HttpMtaProvider::Postmark => format!("{base}/server"),
            HttpMtaProvider::Mailgun => format!("{base}/v3/domains"),
            HttpMtaProvider::SesCompatible => format!("{base}/v2/email/account"),
        };
        let url = Url::parse(&endpoint).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid HTTP MTA health URL '{endpoint}': {err}"),
        })?;
        Ok(HttpRelayRequest {
            method: reqwest::Method::GET,
            url,
            headers,
            content_type: "application/json".to_owned(),
            body: Vec::new(),
        })
    }
}

#[async_trait]
impl MtaRelayDriver for HttpMtaRelay {
    async fn send_raw(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        let stamp_auto_submitted = outbound.stamp_auto_submitted();
        let mut payload = outbound.into_payload();
        apply_auto_submitted_if_required(&mut payload, stamp_auto_submitted);
        let req = self.build_send_request(&payload, stamp_auto_submitted)?;
        let resp = self
            .transport
            .execute(ctx, req)
            .await
            .map_err(|err| redact_driver_error(err, &self.config.api_key))?;

        if (200..300).contains(&resp.status) {
            let remote_id = extract_http_submission_id(&resp.body);
            return Ok(SendResult {
                remote_message_id: Some(payload.message_id),
                remote_submission_id: remote_id,
                held_until: None,
                sent_copy_filed: false,
            });
        }

        Err(map_http_status_error(resp, &self.config.api_key, true))
    }

    async fn test_connection(&self, ctx: &DriverCtx) -> DriverResult<()> {
        let req = self.build_health_request()?;
        let resp = self
            .transport
            .execute(ctx, req)
            .await
            .map_err(|err| redact_driver_error(err, &self.config.api_key))?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(map_http_status_error(resp, &self.config.api_key, false))
        }
    }
}

fn format_from_header(from: &core_model::EmailAddress) -> String {
    match &from.name {
        Some(name) if !name.trim().is_empty() => format!("{name} <{}>", from.address),
        _ => from.address.clone(),
    }
}

fn extract_http_submission_id(body: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(body).ok()?;
    for key in ["id", "MessageID", "MessageId", "message_id"] {
        if let Some(s) = val.get(key).and_then(serde_json::Value::as_str)
            && !s.is_empty()
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn map_http_status_error(
    resp: HttpRelayResponse,
    api_key: &str,
    is_submission: bool,
) -> DriverError {
    let safe_body = redact_secret(&truncate_excerpt(&resp.body), api_key);
    match resp.status {
        401 | 403 => DriverError::AuthRequired {
            detail: format!(
                "HTTP MTA relay rejected credentials ({}): {safe_body}",
                resp.status
            ),
        },
        429 => DriverError::RateLimited {
            detail: format!("HTTP MTA relay rate limited (429): {safe_body}"),
            retry_after_secs: resp.retry_after_secs,
        },
        400 | 404 | 422 => DriverError::InvalidInput {
            detail: format!(
                "HTTP MTA relay rejected request ({}): {safe_body}",
                resp.status
            ),
        },
        500..=599 if is_submission => DriverError::AmbiguousSend {
            reason: format!(
                "HTTP MTA relay server error ({}) after POST dispatch: {safe_body}",
                resp.status
            ),
        },
        500..=599 => DriverError::Transient {
            detail: format!("HTTP MTA relay server error ({}): {safe_body}", resp.status),
        },
        other => DriverError::Transient {
            detail: format!("HTTP MTA relay unexpected status ({other}): {safe_body}"),
        },
    }
}

fn validate_http_api_key(api_key: &str) -> DriverResult<()> {
    runtime_net::http_util::validate_auth_token("HTTP MTA relay API key", api_key).map_err(|err| {
        DriverError::AuthRequired {
            detail: format!("invalid HTTP MTA relay API key: {err}"),
        }
    })
}

fn validate_header_value(value: &str, label: &'static str) -> DriverResult<()> {
    runtime_net::http_util::validate_header_value(label, value).map_err(|err| {
        DriverError::InvalidInput {
            detail: format!("HTTP MTA relay {err}"),
        }
    })
}

fn validate_mailgun_domain(domain: &str) -> DriverResult<&str> {
    if domain.is_empty()
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid Mailgun sending domain '{domain}'"),
        });
    }
    Ok(domain)
}

fn truncate_excerpt(body: &str) -> String {
    if body.len() <= MAX_ERROR_BODY_EXCERPT_BYTES {
        return body.to_owned();
    }
    let mut end = MAX_ERROR_BODY_EXCERPT_BYTES;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...(truncated)", &body[..end])
}

fn redact_secret(text: &str, api_key: &str) -> String {
    if api_key.is_empty() {
        return text.to_owned();
    }
    let basic_token = BASE64_STANDARD.encode(format!("api:{api_key}"));
    text.replace(api_key, "[REDACTED]")
        .replace(&basic_token, "[REDACTED]")
}

fn redact_driver_error(err: DriverError, api_key: &str) -> DriverError {
    match err {
        DriverError::Transport { detail } => DriverError::Transport {
            detail: redact_secret(&detail, api_key),
        },
        DriverError::Transient { detail } => DriverError::Transient {
            detail: redact_secret(&detail, api_key),
        },
        DriverError::AmbiguousSend { reason } => DriverError::AmbiguousSend {
            reason: redact_secret(&reason, api_key),
        },
        DriverError::AuthRequired { detail } => DriverError::AuthRequired {
            detail: redact_secret(&detail, api_key),
        },
        DriverError::InvalidInput { detail } => DriverError::InvalidInput {
            detail: redact_secret(&detail, api_key),
        },
        other => other,
    }
}

#[cfg(test)]
mod debug_tests {
    use super::{HttpMtaConfig, HttpMtaProvider};

    #[test]
    fn http_mta_config_debug_redacts_api_key() {
        let cfg = HttpMtaConfig {
            provider: HttpMtaProvider::Resend,
            base_url: "https://api.resend.com".to_owned(),
            api_key: "re_live_super_secret".to_owned(),
            domain: None,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("re_live_super_secret"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
