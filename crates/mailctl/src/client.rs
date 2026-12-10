//! Thin async HTTP & SSE client for `mailctl` mapping RFC 9457 `ProblemDetails`
//! into deterministic CLI exit codes (`0` success, `1` server/transport, `2` usage/validation,
//! `3` auth/policy, `4` not found, `5` conflict/rate-limit).

use std::io::Write;
use std::time::Duration;

use futures::StreamExt;
use reqwest::Method;
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

/// Deterministic CLI exit codes per SPEC.md §6.2.
pub const EXIT_OK: u8 = 0;
pub const EXIT_SERVER_OR_TRANSPORT: u8 = 1;
pub const EXIT_USAGE_OR_VALIDATION: u8 = 2;
pub const EXIT_AUTH_OR_POLICY: u8 = 3;
pub const EXIT_NOT_FOUND: u8 = 4;
pub const EXIT_CONFLICT_OR_RATE_LIMIT: u8 = 5;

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
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("API error {status} ({error_code}): {detail}")]
    Problem {
        status: u16,
        error_code: String,
        detail: String,
        request_id: Option<String>,
    },
    #[error("JSON decode error: {0}")]
    Json(#[from] serde_json::Error),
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
                _ => EXIT_SERVER_OR_TRANSPORT,
            },
            Self::Transport(_) | Self::Json(_) => EXIT_SERVER_OR_TRANSPORT,
        }
    }
}

/// Async REST & SSE client targeting a running `corvusd` instance.
#[derive(Clone)]
pub struct CorvusClient {
    base_url: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl CorvusClient {
    /// Creates a new client targeting `base_url` with an optional Bearer token.
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self, ApiClientError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        let base = base_url.into().trim_end_matches('/').to_owned();
        Ok(Self {
            base_url: base,
            token,
            http,
        })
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
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        if let Some(key) = idempotency_key {
            req = req.header("Idempotency-Key", key);
        }
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;

        if !status.is_success() {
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
        let mut query_parts = Vec::new();
        if let Some(seq) = after_seq {
            query_parts.push(format!("after_seq={seq}"));
        }
        if let Some(acc) = account_id {
            query_parts.push(format!("account_id={acc}"));
        }
        if let Some(et) = event_types {
            query_parts.push(format!("event_types={et}"));
        }
        let path = if query_parts.is_empty() {
            "/v1/events/stream".to_owned()
        } else {
            format!("/v1/events/stream?{}", query_parts.join("&"))
        };
        let url = format!("{}{path}", self.base_url);

        let stream_client = reqwest::Client::builder().build()?;
        let mut req = stream_client
            .get(&url)
            .header("Accept", "text/event-stream");
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        if let Some(seq) = after_seq {
            req = req.header("Last-Event-ID", seq.to_string());
        }

        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ApiClientError::Problem {
                status: status.as_u16(),
                error_code: "events.stream_failed".to_owned(),
                detail: text,
                request_id: None,
            });
        }

        let mut stream = resp.bytes_stream();
        let mut buffer = String::new();
        let mut received = 0usize;

        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res?;
            buffer.push_str(&String::from_utf8_lossy(&chunk));

            while let Some(pos) = buffer.find('\n') {
                let line = buffer[..pos].trim_end_matches('\r').to_owned();
                buffer.drain(..=pos);
                if let Some(data) = line.strip_prefix("data:") {
                    let payload = data.trim();
                    if !payload.is_empty() {
                        let _ = writeln!(out, "{payload}");
                        let _ = out.flush();
                        received += 1;
                        if max_events.is_some_and(|cap| received >= cap) {
                            return Ok(received);
                        }
                    }
                }
            }
        }

        Ok(received)
    }
}
