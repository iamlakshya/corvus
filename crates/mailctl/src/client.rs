//! Thin async HTTP & SSE client for `mailctl` mapping RFC 9457 `ProblemDetails`
//! into deterministic CLI exit codes (`0` success, `1` server/transport, `2` usage/validation,
//! `3` auth/policy, `4` not found, `5` conflict/rate-limit, `6` gone).

use std::borrow::Cow;
use std::io::Write;
use std::time::Duration;

use futures::StreamExt;
use reqwest::Method;
use runtime_net::http_util::{read_bounded_bytes, read_truncated_bytes};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

use crate::spotlight::{SpotlightTarget, spotlight_agent_json_output};

/// Maximum JSON API response body size read by `mailctl` (64 MiB).
const MAX_JSON_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum non-2xx HTTP error response body size read for diagnostics (64 KiB).
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Maximum buffered SSE line length accepted without a newline delimiter (4 MiB).
const MAX_SSE_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Deterministic CLI exit codes.
pub const EXIT_OK: u8 = 0;
pub const EXIT_SERVER_OR_TRANSPORT: u8 = 1;
pub const EXIT_USAGE_OR_VALIDATION: u8 = 2;
pub const EXIT_AUTH_OR_POLICY: u8 = 3;
pub const EXIT_NOT_FOUND: u8 = 4;
pub const EXIT_CONFLICT_OR_RATE_LIMIT: u8 = 5;
pub const EXIT_GONE: u8 = 6;

/// Minimal RFC 9457 Problem Details envelope decoded from non-2xx API responses.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteProblem {
    pub title: String,
    pub status: u16,
    pub detail: String,
    #[serde(default)]
    pub error_code: String,
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Client error returned by `mailctl` API operations.
#[derive(Debug, Error)]
pub enum ApiClientError {
    #[error("invalid client input: {0}")]
    InvalidInput(String),
    #[error("HTTP transport error: {0}")]
    Transport(String),
    #[error("API error {status} ({error_code}): {detail}")]
    Problem {
        status: u16,
        error_code: String,
        detail: String,
        request_id: Option<String>,
    },
    #[error("JSON decode error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ApiClientError {
    /// Maps this error to a deterministic POSIX exit code.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Problem { status, .. } => match *status {
                400 | 422 => EXIT_USAGE_OR_VALIDATION,
                401 | 403 => EXIT_AUTH_OR_POLICY,
                404 => EXIT_NOT_FOUND,
                409 | 429 => EXIT_CONFLICT_OR_RATE_LIMIT,
                410 => EXIT_GONE,
                _ => EXIT_SERVER_OR_TRANSPORT,
            },
            Self::InvalidInput(_) => EXIT_USAGE_OR_VALIDATION,
            Self::Transport(_) | Self::Json(_) | Self::Io(_) => EXIT_SERVER_OR_TRANSPORT,
        }
    }
}

fn map_reqwest_err(err: reqwest::Error) -> ApiClientError {
    ApiClientError::Transport(err.without_url().to_string())
}

fn map_send_err(err: reqwest::Error) -> ApiClientError {
    if err.is_builder() {
        ApiClientError::InvalidInput(err.without_url().to_string())
    } else {
        ApiClientError::Transport(err.without_url().to_string())
    }
}

/// Async REST & SSE client targeting a running `corvusd` instance.
#[derive(Clone)]
pub struct CorvusClient {
    base_url: String,
    auth_header: Option<reqwest::header::HeaderValue>,
    http: reqwest::Client,
}

impl CorvusClient {
    /// Creates a new client targeting `base_url` with an optional Bearer token.
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self, ApiClientError> {
        Self::with_timeout(base_url, token, Duration::from_secs(30))
    }

    /// Creates a new client targeting `base_url` with an optional Bearer token and custom request timeout.
    pub fn with_timeout(
        base_url: impl Into<String>,
        token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, ApiClientError> {
        let raw_base = base_url.into();
        let parsed = runtime_net::http_util::parse_http_base_url(raw_base.trim())
            .map_err(|e| ApiClientError::InvalidInput(e.to_string()))?;
        let auth_header = token
            .as_deref()
            .map(|tok| {
                runtime_net::http_util::build_bearer_auth_header_value(tok)
                    .map_err(|e| ApiClientError::InvalidInput(e.to_string()))
            })
            .transpose()?;
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(map_reqwest_err)?;
        let base = parsed.as_str().trim_end_matches('/').to_owned();
        Ok(Self {
            base_url: base,
            auth_header,
            http,
        })
    }

    /// Returns the normalized base URL configured on this client.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Sends an HTTP request with optional JSON body and optional `Idempotency-Key` header.
    pub async fn request_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, ApiClientError> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self.http.request(method, &url);
        if let Some(auth_val) = &self.auth_header {
            req = req.header(reqwest::header::AUTHORIZATION, auth_val.clone());
        }
        if let Some(key) = idempotency_key {
            let key_val = runtime_net::http_util::build_header_value("Idempotency-Key", key)
                .map_err(|e| ApiClientError::InvalidInput(e.to_string()))?;
            req = req.header("Idempotency-Key", key_val);
        }
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = req.send().await.map_err(map_send_err)?;
        let status = resp.status();

        if !status.is_success() {
            let err_bytes = read_truncated_bytes(resp, MAX_ERROR_BODY_BYTES).await;
            let text = String::from_utf8_lossy(&err_bytes).into_owned();
            if let Ok(problem) = serde_json::from_str::<RemoteProblem>(&text) {
                return Err(ApiClientError::Problem {
                    status: problem.status,
                    error_code: problem.error_code,
                    detail: problem.detail,
                    request_id: problem.request_id,
                });
            }
            return Err(ApiClientError::Problem {
                status: status.as_u16(),
                error_code: "http.error".to_owned(),
                detail: if text.trim().is_empty() {
                    status.to_string()
                } else {
                    text
                },
                request_id: None,
            });
        }

        let bytes = read_bounded_bytes(resp, MAX_JSON_RESPONSE_BYTES)
            .await
            .map_err(|err| ApiClientError::Transport(err.to_string()))?;
        let text = String::from_utf8(bytes)
            .map_err(|err| ApiClientError::Transport(format!("invalid UTF-8 response: {err}")))?;

        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Streams SSE frames from `GET /v1/events/stream`, writing each JSON data line to `out`
    /// until `max_events` (if specified) have been received or the stream closes.
    pub async fn watch_events(
        &self,
        after_seq: Option<u64>,
        account_id: Option<&str>,
        event_types: Option<&str>,
        max_events: Option<usize>,
        out: &mut dyn Write,
    ) -> Result<usize, ApiClientError> {
        let mut query_pairs: Vec<(&str, String)> = Vec::new();
        if let Some(seq) = after_seq {
            query_pairs.push(("after_seq", seq.to_string()));
        }
        if let Some(acc) = account_id {
            query_pairs.push(("account_id", acc.to_owned()));
        }
        if let Some(et) = event_types {
            query_pairs.push(("event_types", et.to_owned()));
        }
        self.stream_sse(
            "/v1/events/stream",
            &query_pairs,
            after_seq,
            max_events,
            None,
            out,
        )
        .await
    }

    /// Streams Agent Mail SSE frames from `GET /v1/agent-mail/events/stream`, writing each JSON
    /// data line to `out` until `max_events` (if specified) have been received or the stream closes.
    pub async fn watch_agent_events(
        &self,
        mailbox_id: Option<&str>,
        swarm_id: Option<&str>,
        after_seq: Option<u64>,
        max_events: Option<usize>,
        out: &mut dyn Write,
    ) -> Result<usize, ApiClientError> {
        self.watch_agent_events_with_spotlight(
            mailbox_id, swarm_id, after_seq, max_events, None, out,
        )
        .await
    }

    /// Streams Agent Mail SSE frames from `GET /v1/agent-mail/events/stream`, optionally wrapping
    /// each emitted JSON event frame with CSPRNG spotlighting (`spotlight_target`) before writing
    /// it to `out`.
    pub async fn watch_agent_events_with_spotlight(
        &self,
        mailbox_id: Option<&str>,
        swarm_id: Option<&str>,
        after_seq: Option<u64>,
        max_events: Option<usize>,
        spotlight_target: Option<SpotlightTarget>,
        out: &mut dyn Write,
    ) -> Result<usize, ApiClientError> {
        let mut query_pairs: Vec<(&str, String)> = Vec::new();
        if let Some(mbx) = mailbox_id {
            query_pairs.push(("mailbox_id", mbx.to_owned()));
        }
        if let Some(swarm) = swarm_id {
            query_pairs.push(("swarm_id", swarm.to_owned()));
        }
        if let Some(seq) = after_seq {
            query_pairs.push(("after_seq", seq.to_string()));
        }
        self.stream_sse(
            "/v1/agent-mail/events/stream",
            &query_pairs,
            after_seq,
            max_events,
            spotlight_target,
            out,
        )
        .await
    }

    async fn stream_sse(
        &self,
        path: &str,
        query_pairs: &[(&str, String)],
        after_seq: Option<u64>,
        max_events: Option<usize>,
        spotlight_target: Option<SpotlightTarget>,
        out: &mut dyn Write,
    ) -> Result<usize, ApiClientError> {
        let url = format!("{}{path}", self.base_url);

        let stream_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(map_reqwest_err)?;
        let mut req = stream_client
            .get(&url)
            .query(query_pairs)
            .header("Accept", "text/event-stream");
        if let Some(auth_val) = &self.auth_header {
            req = req.header(reqwest::header::AUTHORIZATION, auth_val.clone());
        }
        if let Some(seq) = after_seq {
            req = req.header("Last-Event-ID", seq.to_string());
        }

        let resp = req.send().await.map_err(map_send_err)?;
        let status = resp.status();
        if !status.is_success() {
            let err_bytes = read_truncated_bytes(resp, MAX_ERROR_BODY_BYTES).await;
            let text = String::from_utf8_lossy(&err_bytes).into_owned();
            if let Ok(problem) = serde_json::from_str::<RemoteProblem>(&text) {
                return Err(ApiClientError::Problem {
                    status: problem.status,
                    error_code: problem.error_code,
                    detail: problem.detail,
                    request_id: problem.request_id,
                });
            }
            return Err(ApiClientError::Problem {
                status: status.as_u16(),
                error_code: "events.stream_failed".to_owned(),
                detail: if text.trim().is_empty() {
                    status.to_string()
                } else {
                    text
                },
                request_id: None,
            });
        }

        let mut stream = resp.bytes_stream();
        let mut buffer: Vec<u8> = Vec::new();
        let mut received = 0usize;

        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(map_reqwest_err)?;
            let mut slice = chunk.as_ref();

            while let Some(nl) = slice.iter().position(|&b| b == b'\n') {
                let piece = &slice[..nl];
                if buffer.len().saturating_add(piece.len()) > MAX_SSE_LINE_BYTES {
                    return Err(ApiClientError::Transport(format!(
                        "SSE line exceeded maximum length of {MAX_SSE_LINE_BYTES} bytes"
                    )));
                }
                buffer.extend_from_slice(piece);
                slice = &slice[nl + 1..];

                let line_bytes = buffer.strip_suffix(b"\r").unwrap_or(&buffer);
                let line = String::from_utf8_lossy(line_bytes);
                if let Some(data) = line.strip_prefix("data:") {
                    let payload = data.trim();
                    if !payload.is_empty() {
                        let rendered: Cow<'_, str> = match spotlight_target {
                            Some(target) => {
                                let parsed = serde_json::from_str::<Value>(payload)
                                    .unwrap_or_else(|_| Value::String(payload.to_owned()));
                                let wrapped = spotlight_agent_json_output(parsed, target);
                                Cow::Owned(serde_json::to_string(&wrapped)?)
                            }
                            None => Cow::Borrowed(payload),
                        };
                        if let Err(err) = writeln!(out, "{rendered}").and_then(|()| out.flush()) {
                            if err.kind() == std::io::ErrorKind::BrokenPipe {
                                return Ok(received);
                            }
                            return Err(ApiClientError::Io(err));
                        }
                        received += 1;
                        if max_events.is_some_and(|cap| received >= cap) {
                            return Ok(received);
                        }
                    }
                }
                buffer.clear();
            }

            if !slice.is_empty() {
                if buffer.len().saturating_add(slice.len()) > MAX_SSE_LINE_BYTES {
                    return Err(ApiClientError::Transport(format!(
                        "SSE line exceeded maximum length of {MAX_SSE_LINE_BYTES} bytes"
                    )));
                }
                buffer.extend_from_slice(slice);
            }
        }

        Ok(received)
    }
}
