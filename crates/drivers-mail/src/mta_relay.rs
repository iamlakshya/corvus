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

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use engine::{
    DriverCtx, DriverError, DriverResult, MtaRelayDriver, RawMimePayload, SendResult,
    VerifiedOutbound,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::smtp::{SmtpClient, SmtpConfig};
use crate::transport::{MailConnector, map_net_error};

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
        let payload = outbound.into_payload();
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Outbound HTTP request built by [`HttpMtaRelay`] for transport execution.
#[derive(Debug, Clone)]
pub struct HttpRelayRequest {
    pub method: reqwest::Method,
    pub url: Url,
    pub headers: BTreeMap<String, String>,
    pub content_type: String,
    pub body: Vec<u8>,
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
        let mut builder = ctx
            .runtime
            .http_client()
            .request(request.method, &request.url)
            .map_err(map_net_error)?;

        builder = builder.header(reqwest::header::CONTENT_TYPE, request.content_type);
        for (name, val) in request.headers {
            builder = builder.header(name, val);
        }

        let resp =
            builder
                .body(request.body)
                .send()
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("HTTP MTA relay request failed: {err}"),
                })?;

        let status = resp.status().as_u16();
        let retry_after_secs = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let body = resp.text().await.unwrap_or_default();
        Ok(HttpRelayResponse {
            status,
            retry_after_secs,
            body,
        })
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
        Self {
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl HttpRelayTransport for DirectHttpTransport {
    async fn execute(
        &self,
        _ctx: &DriverCtx,
        request: HttpRelayRequest,
    ) -> DriverResult<HttpRelayResponse> {
        let mut builder = self
            .client
            .request(request.method, request.url)
            .header(reqwest::header::CONTENT_TYPE, request.content_type);
        for (name, val) in request.headers {
            builder = builder.header(name, val);
        }
        let resp =
            builder
                .body(request.body)
                .send()
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("HTTP MTA relay request failed: {err}"),
                })?;
        let status = resp.status().as_u16();
        let retry_after_secs = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let body = resp.text().await.unwrap_or_default();
        Ok(HttpRelayResponse {
            status,
            retry_after_secs,
            body,
        })
    }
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

    fn build_send_request(&self, payload: &RawMimePayload) -> DriverResult<HttpRelayRequest> {
        if payload.envelope_recipients.is_empty() {
            return Err(DriverError::InvalidInput {
                detail: "HTTP MTA relay requires at least one envelope recipient".to_owned(),
            });
        }
        let base = self.config.base_url.trim_end_matches('/');
        let mut headers = BTreeMap::new();
        let raw_b64 = BASE64_STANDARD.encode(&payload.raw_mime);
        let parsed = mime_context::inbound::parse_raw_mime(&payload.raw_mime).ok();
        let text_body = parsed
            .as_ref()
            .and_then(|p| p.text_body.clone())
            .unwrap_or_default();
        let html_body = parsed.as_ref().and_then(|p| p.html_body.clone());

        let (endpoint, content_type, body) = match self.config.provider {
            HttpMtaProvider::Resend => {
                headers.insert(
                    "Authorization".to_owned(),
                    format!("Bearer {}", self.config.api_key),
                );
                let mut json_obj = serde_json::json!({
                    "from": format_from_header(&payload.from),
                    "to": payload.envelope_recipients,
                    "subject": payload.subject,
                    "text": text_body,
                    "headers": { "Message-ID": payload.message_id },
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
                headers.insert(
                    "X-Postmark-Server-Token".to_owned(),
                    self.config.api_key.clone(),
                );
                headers.insert("Accept".to_owned(), "application/json".to_owned());
                let mut json_obj = serde_json::json!({
                    "From": format_from_header(&payload.from),
                    "To": payload.envelope_recipients.join(", "),
                    "Subject": payload.subject,
                    "TextBody": text_body,
                    "Headers": [{ "Name": "Message-ID", "Value": payload.message_id }],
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
                let domain = self
                    .config
                    .domain
                    .as_deref()
                    .filter(|d| !d.trim().is_empty())
                    .ok_or_else(|| DriverError::InvalidInput {
                        detail: "Mailgun HTTP MTA relay requires a configured domain".to_owned(),
                    })?;
                let basic = BASE64_STANDARD.encode(format!("api:{}", self.config.api_key));
                headers.insert("Authorization".to_owned(), format!("Basic {basic}"));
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
                headers.insert(
                    "Authorization".to_owned(),
                    format!("Bearer {}", self.config.api_key),
                );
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
        let base = self.config.base_url.trim_end_matches('/');
        let mut headers = BTreeMap::new();
        let endpoint = match self.config.provider {
            HttpMtaProvider::Resend => {
                headers.insert(
                    "Authorization".to_owned(),
                    format!("Bearer {}", self.config.api_key),
                );
                format!("{base}/domains")
            }
            HttpMtaProvider::Postmark => {
                headers.insert(
                    "X-Postmark-Server-Token".to_owned(),
                    self.config.api_key.clone(),
                );
                format!("{base}/server")
            }
            HttpMtaProvider::Mailgun => {
                let basic = BASE64_STANDARD.encode(format!("api:{}", self.config.api_key));
                headers.insert("Authorization".to_owned(), format!("Basic {basic}"));
                format!("{base}/v3/domains")
            }
            HttpMtaProvider::SesCompatible => {
                headers.insert(
                    "Authorization".to_owned(),
                    format!("Bearer {}", self.config.api_key),
                );
                format!("{base}/v2/email/account")
            }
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
        let payload = outbound.into_payload();
        let req = self.build_send_request(&payload)?;
        let resp = self.transport.execute(ctx, req).await?;

        if (200..300).contains(&resp.status) {
            let remote_id = extract_http_submission_id(&resp.body);
            return Ok(SendResult {
                remote_message_id: Some(payload.message_id),
                remote_submission_id: remote_id,
                held_until: None,
                sent_copy_filed: false,
            });
        }

        Err(map_http_status_error(resp))
    }

    async fn test_connection(&self, ctx: &DriverCtx) -> DriverResult<()> {
        let req = self.build_health_request()?;
        let resp = self.transport.execute(ctx, req).await?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(map_http_status_error(resp))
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

fn map_http_status_error(resp: HttpRelayResponse) -> DriverError {
    match resp.status {
        401 | 403 => DriverError::AuthRequired {
            detail: format!(
                "HTTP MTA relay rejected credentials ({}): {}",
                resp.status, resp.body
            ),
        },
        429 => DriverError::RateLimited {
            detail: format!("HTTP MTA relay rate limited (429): {}", resp.body),
            retry_after_secs: resp.retry_after_secs,
        },
        400 | 404 | 422 => DriverError::InvalidInput {
            detail: format!(
                "HTTP MTA relay rejected request ({}): {}",
                resp.status, resp.body
            ),
        },
        500..=599 => DriverError::Transient {
            detail: format!(
                "HTTP MTA relay server error ({}): {}",
                resp.status, resp.body
            ),
        },
        other => DriverError::Transient {
            detail: format!("HTTP MTA relay unexpected status ({other}): {}", resp.body),
        },
    }
}
