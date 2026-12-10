//! Streaming OpenAI-compatible `/v1/chat/completions` client over `runtime-net`
//! with API-key Debug/error redaction, incremental SSE delta decoding, and
//! bounded token & byte response caps.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use futures::{Stream, StreamExt};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use runtime_net::EndpointRuntime;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::AiTranslateError;
use crate::translate::providers::{join_openai_chat_url, truncate_error_body, validate_base_url};

/// Default hard cap on streamed SSE response bytes read from an LLM endpoint (2 MiB).
pub const MAX_AI_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Hard cap on any single SSE line buffered before a newline (256 KiB).
pub const MAX_SSE_LINE_BYTES: usize = 256 * 1024;

/// Hard cap on total SSE events accepted in a single completion stream.
pub const MAX_SSE_EVENTS: usize = 100_000;

/// Maximum upstream error response body bytes read before truncating.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Default maximum completion tokens requested per call.
pub const DEFAULT_MAX_COMPLETION_TOKENS: u32 = 1_024;

/// Hard upper bound on `max_tokens` enforced locally by [`AiClientConfig`].
pub const HARD_MAX_COMPLETION_TOKENS: u32 = 8_192;

/// Chat message role for OpenAI-compatible `/v1/chat/completions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChatRole {
    System,
    User,
    Assistant,
}

/// Single chat turn sent to `/v1/chat/completions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
}

impl ChatMessage {
    #[must_use]
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::System,
            content: content.into(),
        }
    }

    #[must_use]
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::User,
            content: content.into(),
        }
    }
}

/// Configuration for [`OpenAiChatClient`] (with mandatory API-key Debug redaction).
#[derive(Clone, Serialize, Deserialize)]
pub struct AiClientConfig {
    pub base_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    pub model: String,
    pub max_tokens: u32,
    pub max_response_bytes: usize,
    pub temperature: f32,
}

impl fmt::Debug for AiClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiClientConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("model", &self.model)
            .field("max_tokens", &self.max_tokens)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("temperature", &self.temperature)
            .finish()
    }
}

impl AiClientConfig {
    #[must_use]
    pub fn new(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: None,
            model: model.into(),
            max_tokens: DEFAULT_MAX_COMPLETION_TOKENS,
            max_response_bytes: MAX_AI_RESPONSE_BYTES,
            temperature: 0.2,
        }
    }
}

/// Request payload passed into [`OpenAiChatClient`].
#[derive(Debug, Clone)]
pub struct ChatCompletionRequest {
    pub messages: Vec<ChatMessage>,
    pub max_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub json_mode: bool,
}

/// Incremental chunk emitted by [`OpenAiChatClient::stream_completion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatStreamChunk {
    pub delta: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finish_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// Boxed byte stream returned by [`ChatHttpTransport::post_sse_stream`].
pub type ByteStream =
    Pin<Box<dyn Stream<Item = Result<Vec<u8>, AiTranslateError>> + Send + 'static>>;

/// Transport seam backing [`OpenAiChatClient`].
#[async_trait]
pub trait ChatHttpTransport: Send + Sync {
    async fn post_sse_stream(
        &self,
        url: &Url,
        bearer_token: Option<&str>,
        payload: &serde_json::Value,
    ) -> Result<ByteStream, AiTranslateError>;
}

/// Production SSRF-safe streaming HTTP transport backed by [`EndpointRuntime`].
pub struct RuntimeNetChatTransport {
    runtime: Arc<EndpointRuntime>,
}

impl RuntimeNetChatTransport {
    #[must_use]
    pub const fn new(runtime: Arc<EndpointRuntime>) -> Self {
        Self { runtime }
    }
}

#[async_trait]
impl ChatHttpTransport for RuntimeNetChatTransport {
    async fn post_sse_stream(
        &self,
        url: &Url,
        bearer_token: Option<&str>,
        payload: &serde_json::Value,
    ) -> Result<ByteStream, AiTranslateError> {
        let req = self
            .runtime
            .http_client()
            .post(url)
            .map_err(|err| AiTranslateError::NetworkBlocked(err.to_string()))?;

        let mut hdrs = HeaderMap::new();
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        hdrs.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));

        if let Some(token) = bearer_token
            && !token.is_empty()
        {
            let mut val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
                AiTranslateError::InvalidInput(
                    "AI API key contains invalid HTTP header characters".to_owned(),
                )
            })?;
            val.set_sensitive(true);
            hdrs.insert(AUTHORIZATION, val);
        }

        let body_bytes = serde_json::to_vec(payload)
            .map_err(|err| AiTranslateError::InvalidInput(format!("JSON encode failed: {err}")))?;

        let mut resp = req
            .headers(hdrs)
            .body(body_bytes)
            .send()
            .await
            .map_err(|err| AiTranslateError::Transport(err.without_url().to_string()))?;

        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let mut err_buf = Vec::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(err_buf.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                err_buf.extend_from_slice(&chunk[..take]);
            }
            let err_body = String::from_utf8_lossy(&err_buf);
            let secret = bearer_token.unwrap_or("");
            return Err(AiTranslateError::UpstreamStatus {
                status,
                detail: truncate_error_body(&err_body, secret),
            });
        }

        let stream = resp.bytes_stream().map(|item| {
            item.map(|b| b.to_vec())
                .map_err(|err| AiTranslateError::Transport(err.without_url().to_string()))
        });
        Ok(Box::pin(stream))
    }
}

/// Streaming OpenAI-compatible `/v1/chat/completions` client.
pub struct OpenAiChatClient {
    config: AiClientConfig,
    transport: Arc<dyn ChatHttpTransport>,
}

impl fmt::Debug for OpenAiChatClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiChatClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl OpenAiChatClient {
    pub fn with_runtime(
        config: AiClientConfig,
        runtime: Arc<EndpointRuntime>,
    ) -> Result<Self, AiTranslateError> {
        Self::with_transport(config, Arc::new(RuntimeNetChatTransport::new(runtime)))
    }

    pub fn with_transport(
        config: AiClientConfig,
        transport: Arc<dyn ChatHttpTransport>,
    ) -> Result<Self, AiTranslateError> {
        validate_base_url(&config.base_url)?;
        if config.model.trim().is_empty() {
            return Err(AiTranslateError::InvalidInput(
                "AI model must not be empty".to_owned(),
            ));
        }
        Ok(Self { config, transport })
    }

    #[must_use]
    pub const fn config(&self) -> &AiClientConfig {
        &self.config
    }

    /// Streams SSE `/v1/chat/completions` chunks and returns all parsed chunks
    /// alongside the assembled response text while enforcing `max_response_bytes`.
    pub async fn stream_completion(
        &self,
        req: &ChatCompletionRequest,
    ) -> Result<(String, Vec<ChatStreamChunk>), AiTranslateError> {
        let url = join_openai_chat_url(&self.config.base_url)?;
        let capped_tokens = req
            .max_tokens
            .unwrap_or(self.config.max_tokens)
            .clamp(1, HARD_MAX_COMPLETION_TOKENS);
        let temp = req.temperature.unwrap_or(self.config.temperature);

        let mut payload = serde_json::json!({
            "model": self.config.model,
            "messages": req.messages,
            "max_tokens": capped_tokens,
            "temperature": temp,
            "stream": true,
        });
        if req.json_mode
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "response_format".to_owned(),
                serde_json::json!({ "type": "json_object" }),
            );
        }

        let mut raw_stream = self
            .transport
            .post_sse_stream(&url, self.config.api_key.as_deref(), &payload)
            .await?;

        let max_bytes = self.config.max_response_bytes.max(1);
        let max_line_bytes = MAX_SSE_LINE_BYTES.min(max_bytes);
        let mut total_bytes = 0usize;
        let mut events_seen = 0usize;
        let mut raw_line_buf: Vec<u8> = Vec::new();
        let mut assembled = String::new();
        let mut chunks = Vec::new();
        let mut finished = false;

        while let Some(next) = raw_stream.next().await {
            let bytes = next?;
            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > max_bytes {
                return Err(AiTranslateError::ResponseLimitExceeded { limit: max_bytes });
            }

            // Split on raw `\n` bytes BEFORE UTF-8 decoding so multi-byte UTF-8
            // characters split across TCP/HTTP chunk boundaries decode cleanly.
            let mut slice = bytes.as_slice();
            while let Some(nl) = slice.iter().position(|&b| b == b'\n') {
                let piece = &slice[..nl];
                if raw_line_buf.len().saturating_add(piece.len()) > max_line_bytes {
                    return Err(AiTranslateError::ResponseLimitExceeded {
                        limit: max_line_bytes,
                    });
                }
                raw_line_buf.extend_from_slice(piece);
                slice = &slice[nl + 1..];

                if raw_line_buf.last() == Some(&b'\r') {
                    raw_line_buf.pop();
                }
                let raw_line = std::str::from_utf8(&raw_line_buf).map_err(|_| {
                    AiTranslateError::InvalidResponse("SSE line was not valid UTF-8".to_owned())
                })?;

                if let Some(chunk) = parse_sse_data_line(raw_line, &mut finished)? {
                    events_seen += 1;
                    if events_seen > MAX_SSE_EVENTS {
                        return Err(AiTranslateError::ResponseLimitExceeded {
                            limit: MAX_SSE_EVENTS,
                        });
                    }
                    if !chunk.delta.is_empty() {
                        if assembled.len().saturating_add(chunk.delta.len()) > max_bytes {
                            return Err(AiTranslateError::ResponseLimitExceeded {
                                limit: max_bytes,
                            });
                        }
                        assembled.push_str(&chunk.delta);
                    }
                    chunks.push(chunk);
                }
                raw_line_buf.clear();

                if finished {
                    break;
                }
            }

            if finished {
                break;
            }
            if !slice.is_empty() {
                if raw_line_buf.len().saturating_add(slice.len()) > max_line_bytes {
                    return Err(AiTranslateError::ResponseLimitExceeded {
                        limit: max_line_bytes,
                    });
                }
                raw_line_buf.extend_from_slice(slice);
            }
        }

        // Flush any trailing line without a terminating newline.
        if !finished && !raw_line_buf.is_empty() {
            if raw_line_buf.last() == Some(&b'\r') {
                raw_line_buf.pop();
            }
            let trailing = std::str::from_utf8(&raw_line_buf)
                .map_err(|_| {
                    AiTranslateError::InvalidResponse("SSE line was not valid UTF-8".to_owned())
                })?
                .trim();
            if !trailing.is_empty()
                && let Some(chunk) = parse_sse_data_line(trailing, &mut finished)?
            {
                if !chunk.delta.is_empty() {
                    if assembled.len().saturating_add(chunk.delta.len()) > max_bytes {
                        return Err(AiTranslateError::ResponseLimitExceeded { limit: max_bytes });
                    }
                    assembled.push_str(&chunk.delta);
                }
                chunks.push(chunk);
            }
        }

        Ok((assembled, chunks))
    }
}

#[derive(Debug, Deserialize)]
struct SseCompletionFrame {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<SseChoice>,
}

#[derive(Debug, Deserialize)]
struct SseChoice {
    #[serde(default)]
    delta: SseDelta,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct SseDelta {
    #[serde(default)]
    content: Option<String>,
}

fn parse_sse_data_line(
    line: &str,
    finished: &mut bool,
) -> Result<Option<ChatStreamChunk>, AiTranslateError> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        return Ok(None);
    }
    let Some(data) = trimmed.strip_prefix("data:") else {
        return Ok(None);
    };
    let payload = data.trim();
    if payload == "[DONE]" {
        *finished = true;
        return Ok(None);
    }
    if payload.is_empty() {
        return Ok(None);
    }

    let frame: SseCompletionFrame = serde_json::from_str(payload).map_err(|err| {
        AiTranslateError::InvalidResponse(format!("malformed OpenAI SSE frame: {err}"))
    })?;
    let Some(choice) = frame.choices.first() else {
        return Ok(None);
    };
    let delta = choice.delta.content.clone().unwrap_or_default();
    let finish_reason = choice.finish_reason.clone();
    if delta.is_empty() && finish_reason.is_none() {
        return Ok(None);
    }
    Ok(Some(ChatStreamChunk {
        delta,
        finish_reason,
        model: frame.model,
    }))
}
