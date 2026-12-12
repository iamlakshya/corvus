//! Authenticated stdio-to-Streamable-HTTP MCP bridge (`mailctl mcp`).
//!
//! Reads newline-delimited JSON-RPC 2.0 messages from stdin and forwards each
//! message via `POST <server_url>/mcp` with Bearer authentication resolved from
//! `mailctl`'s standard credential chain (`--url`/`CORVUS_URL`/`credentials.json`
//! and `--token`/`--token-file`/`CORVUS_TOKEN`/`credentials.json`). Automatically
//! captures `Mcp-Session-Id` from the server's `initialize` response and replays
//! it on all subsequent requests, keeping zero plaintext tokens inside plugin files.

use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use runtime_net::http_util::{
    build_bearer_auth_header_value, build_header_value, read_bounded_bytes, read_truncated_bytes,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::CliError;
use crate::agent_cli::AgentRuntimeArg;
use crate::client::ApiClientError;
use crate::connection::normalize_http_base_url;
use crate::sse::{SseLineError, SseLineReader};

/// Maximum inbound JSON-RPC line length accepted on stdin (16 MiB).
const MAX_MCP_STDIN_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum `application/json` response body read from `/mcp` (64 MiB).
const MAX_MCP_JSON_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum non-2xx HTTP error body bytes included in JSON-RPC error diagnostics (64 KiB).
const MAX_MCP_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Maximum single SSE line length accepted from a `text/event-stream` `/mcp` response (16 MiB).
const MAX_MCP_SSE_LINE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum cumulative multi-line SSE event `data:` payload size buffered from `/mcp` (16 MiB).
const MAX_MCP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// TCP/TLS connect timeout when reaching a remote VPS `/mcp` endpoint.
const MCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

const JSONRPC_PARSE_ERROR: i64 = -32_700;
const JSONRPC_SERVER_ERROR: i64 = -32_000;

const HEADER_MCP_SESSION_ID: &str = "Mcp-Session-Id";
const HEADER_MCP_PROTOCOL_VERSION: &str = "MCP-Protocol-Version";

enum BridgeFlow {
    Continue,
    Stop,
}

enum BridgeRpcError {
    Rpc {
        id: Option<Value>,
        code: i64,
        message: String,
    },
    Fatal(CliError),
}

impl BridgeRpcError {
    fn parse(message: String) -> Self {
        Self::Rpc {
            id: Some(Value::Null),
            code: JSONRPC_PARSE_ERROR,
            message,
        }
    }

    fn server(id: Option<Value>, message: String) -> Self {
        Self::Rpc {
            id,
            code: JSONRPC_SERVER_ERROR,
            message,
        }
    }
}

/// Runs the authenticated stdio-to-Streamable-HTTP MCP bridge on process `stdin` and `stdout`.
pub async fn run_mcp_stdio_bridge(
    server_url: &str,
    token: Option<&str>,
    runtime: Option<AgentRuntimeArg>,
) -> Result<(), CliError> {
    let reader = BufReader::new(tokio::io::stdin());
    let writer = tokio::io::stdout();
    run_mcp_stdio_bridge_on_io(server_url, token, runtime, reader, writer).await
}

/// Runs the authenticated stdio-to-Streamable-HTTP MCP bridge over arbitrary async `reader` and
/// `writer` streams (enabling deterministic end-to-end tests against mock HTTP servers).
pub async fn run_mcp_stdio_bridge_on_io<R, W>(
    server_url: &str,
    token: Option<&str>,
    runtime: Option<AgentRuntimeArg>,
    mut reader: R,
    writer: W,
) -> Result<(), CliError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut bridge = McpBridge::new(server_url, token, runtime, writer)?;
    let mut line_buf: Vec<u8> = Vec::new();

    loop {
        line_buf.clear();
        let outcome = match read_bounded_line(&mut reader, &mut line_buf, MAX_MCP_STDIN_LINE_BYTES)
            .await?
        {
            LineRead::Eof => break,
            LineRead::TooLong => Err(BridgeRpcError::parse(format!(
                "JSON-RPC input line exceeded maximum length of {MAX_MCP_STDIN_LINE_BYTES} bytes"
            ))),
            LineRead::Line => bridge.handle_line(&line_buf).await,
        };

        match outcome {
            Ok(BridgeFlow::Continue) => {}
            Ok(BridgeFlow::Stop) => break,
            Err(BridgeRpcError::Fatal(err)) => return Err(err),
            Err(BridgeRpcError::Rpc {
                id: Some(id),
                code,
                message,
            }) => {
                if matches!(
                    write_jsonrpc_error(&mut bridge.writer, id, code, &message).await?,
                    BridgeFlow::Stop
                ) {
                    break;
                }
            }
            Err(BridgeRpcError::Rpc { id: None, .. }) => {}
        }
    }

    Ok(())
}

struct McpBridge<W> {
    endpoint: String,
    http: reqwest::Client,
    auth_header: Option<HeaderValue>,
    session_id: Option<HeaderValue>,
    protocol_version: Option<HeaderValue>,
    writer: W,
}

impl<W: AsyncWrite + Unpin> McpBridge<W> {
    fn new(
        server_url: &str,
        token: Option<&str>,
        runtime: Option<AgentRuntimeArg>,
        writer: W,
    ) -> Result<Self, CliError> {
        let endpoint = resolve_mcp_endpoint(server_url)?;
        let auth_header = token
            .map(|tok| {
                build_bearer_auth_header_value(tok)
                    .map_err(|err| ApiClientError::InvalidInput(err.to_string()))
            })
            .transpose()?;

        let user_agent = match runtime {
            Some(rt) => format!(
                "mailctl/{} (mcp-bridge; runtime={})",
                env!("CARGO_PKG_VERSION"),
                rt.as_str()
            ),
            None => format!("mailctl/{} (mcp-bridge)", env!("CARGO_PKG_VERSION")),
        };
        let http = reqwest::Client::builder()
            .connect_timeout(MCP_CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(user_agent)
            .build()
            .map_err(|err| ApiClientError::Transport(err.without_url().to_string()))?;

        Ok(Self {
            endpoint,
            http,
            auth_header,
            session_id: None,
            protocol_version: None,
            writer,
        })
    }

    async fn handle_line(&mut self, line_buf: &[u8]) -> Result<BridgeFlow, BridgeRpcError> {
        let raw_line = std::str::from_utf8(line_buf)
            .map_err(|err| BridgeRpcError::parse(format!("invalid UTF-8 JSON-RPC input: {err}")))?;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return Ok(BridgeFlow::Continue);
        }

        let parsed: Value = serde_json::from_str(trimmed)
            .map_err(|err| BridgeRpcError::parse(format!("invalid JSON-RPC payload: {err}")))?;

        let request_id = parsed
            .as_object()
            .and_then(|obj| obj.get("id"))
            .filter(|id| !id.is_null())
            .cloned();
        let is_initialize = parsed
            .as_object()
            .and_then(|obj| obj.get("method"))
            .and_then(Value::as_str)
            == Some("initialize");

        let mut req = self
            .http
            .post(&self.endpoint)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream");
        if let Some(auth_val) = &self.auth_header {
            req = req.header(AUTHORIZATION, auth_val.clone());
        }
        if let Some(sid) = &self.session_id {
            req = req.header(HEADER_MCP_SESSION_ID, sid.clone());
        }
        if !is_initialize && let Some(ver) = &self.protocol_version {
            req = req.header(HEADER_MCP_PROTOCOL_VERSION, ver.clone());
        }

        let rpc_err = |msg: String| BridgeRpcError::server(request_id.clone(), msg);
        let resp = req
            .body(trimmed.as_bytes().to_vec())
            .send()
            .await
            .map_err(|err| rpc_err(format!("MCP transport error: {}", err.without_url())))?;

        store_optional_header(
            resp.headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok()),
            HEADER_MCP_SESSION_ID,
            &mut self.session_id,
        );
        let status = resp.status();
        if status == StatusCode::ACCEPTED || status == StatusCode::NO_CONTENT {
            return Ok(BridgeFlow::Continue);
        }
        if !status.is_success() {
            let err_bytes = read_truncated_bytes(resp, MAX_MCP_ERROR_BODY_BYTES).await;
            let detail = String::from_utf8_lossy(&err_bytes).trim().to_owned();
            let message = if detail.is_empty() {
                format!("MCP server returned HTTP {status}")
            } else {
                format!("MCP server returned HTTP {}: {detail}", status.as_u16())
            };
            return Err(rpc_err(message));
        }

        if is_event_stream(resp.headers()) {
            return SseForwarder {
                writer: &mut self.writer,
                protocol_version: &mut self.protocol_version,
                request_id,
                is_initialize,
                event_data: String::new(),
                answered_request: false,
            }
            .forward(resp)
            .await;
        }

        let body_bytes = read_bounded_bytes(resp, MAX_MCP_JSON_RESPONSE_BYTES)
            .await
            .map_err(|err| rpc_err(format!("failed reading MCP response body: {err}")))?;
        let body_text = std::str::from_utf8(&body_bytes)
            .map_err(|err| rpc_err(format!("invalid UTF-8 in MCP response: {err}")))?
            .trim();
        if body_text.is_empty() {
            return Ok(BridgeFlow::Continue);
        }

        let resp_val: Value = serde_json::from_str(body_text)
            .map_err(|err| rpc_err(format!("invalid JSON in MCP response: {err}")))?;
        if is_initialize {
            capture_protocol_version(&resp_val, &mut self.protocol_version);
        }
        write_json_line(&mut self.writer, &resp_val)
            .await
            .map_err(BridgeRpcError::Fatal)
    }
}

struct SseForwarder<'a, W> {
    writer: &'a mut W,
    protocol_version: &'a mut Option<HeaderValue>,
    request_id: Option<Value>,
    is_initialize: bool,
    event_data: String,
    answered_request: bool,
}

impl<W: AsyncWrite + Unpin> SseForwarder<'_, W> {
    fn unanswered_id(&mut self) -> Option<Value> {
        if self.answered_request {
            None
        } else {
            self.request_id.take()
        }
    }

    async fn forward(mut self, resp: reqwest::Response) -> Result<BridgeFlow, BridgeRpcError> {
        let mut reader = SseLineReader::new(resp, MAX_MCP_SSE_LINE_BYTES);
        while let Some(line) = reader.next_line().await.map_err(|err| {
            let msg = match err {
                SseLineError::Transport(m) => format!("MCP SSE stream error: {m}"),
                SseLineError::LineTooLong { max_bytes } => {
                    format!("MCP SSE line exceeded maximum length of {max_bytes} bytes")
                }
            };
            BridgeRpcError::server(self.unanswered_id(), msg)
        })? {
            if matches!(self.process_line(&line).await?, BridgeFlow::Stop) {
                return Ok(BridgeFlow::Stop);
            }
        }

        if matches!(self.flush_event().await?, BridgeFlow::Stop) {
            return Ok(BridgeFlow::Stop);
        }
        if let Some(id) = self.unanswered_id() {
            return Err(BridgeRpcError::server(
                Some(id),
                "MCP SSE stream closed without sending a JSON-RPC response".to_owned(),
            ));
        }
        Ok(BridgeFlow::Continue)
    }

    async fn process_line(&mut self, line: &str) -> Result<BridgeFlow, BridgeRpcError> {
        if line.is_empty() {
            return self.flush_event().await;
        }
        let Some(rest) = (!line.starts_with(':'))
            .then(|| line.strip_prefix("data:"))
            .flatten()
        else {
            return Ok(BridgeFlow::Continue);
        };
        let payload = rest.strip_prefix(' ').unwrap_or(rest);
        let trimmed_payload = payload.trim_start();
        // Handle back-to-back JSON `data:` lines that omit the separating blank line.
        if !self.event_data.is_empty()
            && matches!(trimmed_payload.as_bytes().first(), Some(b'{' | b'['))
            && serde_json::from_str::<Value>(self.event_data.trim()).is_ok()
            && matches!(self.flush_event().await?, BridgeFlow::Stop)
        {
            return Ok(BridgeFlow::Stop);
        }
        let next_len = self
            .event_data
            .len()
            .saturating_add(usize::from(!self.event_data.is_empty()))
            .saturating_add(payload.len());
        if next_len > MAX_MCP_RESPONSE_BYTES {
            self.event_data.clear();
            return Err(BridgeRpcError::server(
                self.unanswered_id(),
                format!(
                    "MCP SSE event payload exceeded maximum length of {MAX_MCP_RESPONSE_BYTES} bytes"
                ),
            ));
        }
        if !self.event_data.is_empty() {
            self.event_data.push('\n');
        }
        self.event_data.push_str(payload);
        Ok(BridgeFlow::Continue)
    }

    async fn flush_event(&mut self) -> Result<BridgeFlow, BridgeRpcError> {
        let trimmed = self.event_data.trim();
        if trimmed.is_empty() {
            self.event_data.clear();
            return Ok(BridgeFlow::Continue);
        }
        let parsed = serde_json::from_str::<Value>(trimmed);
        self.event_data.clear();

        if let Ok(val) = parsed {
            if self.is_initialize {
                capture_protocol_version(&val, self.protocol_version);
            }
            if self
                .request_id
                .as_ref()
                .is_some_and(|expected| val.get("id") == Some(expected))
            {
                self.answered_request = true;
            }
            return write_json_line(self.writer, &val)
                .await
                .map_err(BridgeRpcError::Fatal);
        }
        Ok(BridgeFlow::Continue)
    }
}

fn resolve_mcp_endpoint(server_url: &str) -> Result<String, CliError> {
    let base = normalize_http_base_url(server_url)?;
    Ok(if base.ends_with("/mcp") {
        base
    } else {
        format!("{base}/mcp")
    })
}

fn capture_protocol_version(response: &Value, slot: &mut Option<HeaderValue>) {
    let raw = response
        .get("result")
        .and_then(|r| r.get("protocolVersion"))
        .and_then(Value::as_str);
    store_optional_header(raw, HEADER_MCP_PROTOCOL_VERSION, slot);
}

fn store_optional_header(raw: Option<&str>, name: &'static str, slot: &mut Option<HeaderValue>) {
    if let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(val) = build_header_value(name, trimmed)
    {
        *slot = Some(val);
    }
}

fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"))
        })
}

enum LineRead {
    Eof,
    Line,
    TooLong,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<LineRead, CliError> {
    let mut exceeded = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(match (exceeded, buf.is_empty()) {
                (true, _) => LineRead::TooLong,
                (false, true) => LineRead::Eof,
                (false, false) => LineRead::Line,
            });
        }

        let (take, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(nl) => (nl + 1, true),
            None => (available.len(), false),
        };
        if !exceeded {
            if buf.len().saturating_add(take) > max_bytes {
                exceeded = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&available[..take]);
            }
        }
        reader.consume(take);
        if found_newline {
            return Ok(if exceeded {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
    }
}

async fn write_jsonrpc_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    id: Value,
    code: i64,
    message: &str,
) -> Result<BridgeFlow, CliError> {
    write_json_line(
        writer,
        &json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    )
    .await
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> Result<BridgeFlow, CliError> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    let res = match writer.write_all(line.as_bytes()).await {
        Ok(()) => writer.flush().await,
        err => err,
    };
    match res {
        Ok(()) => Ok(BridgeFlow::Continue),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(BridgeFlow::Stop),
        Err(err) => Err(CliError::Io(err)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn process_sse_line_rejects_multiline_event_data_exceeding_16_mib() {
        let mut protocol_version = None;
        let mut writer: Vec<u8> = Vec::new();
        let mut forwarder = SseForwarder {
            writer: &mut writer,
            protocol_version: &mut protocol_version,
            request_id: Some(json!(42)),
            is_initialize: false,
            event_data: String::new(),
            answered_request: false,
        };

        // 16 lines of 1 MiB each + 15 newlines = 16 MiB + 15 bytes > MAX_MCP_RESPONSE_BYTES.
        let one_mib_line = format!("data: {}", "a".repeat(1024 * 1024));
        let mut hit_err = None;
        for _ in 0..17 {
            match forwarder.process_line(&one_mib_line).await {
                Ok(BridgeFlow::Continue) => {}
                Ok(BridgeFlow::Stop) => panic!("unexpected broken pipe"),
                Err(BridgeRpcError::Rpc { message, .. }) => {
                    hit_err = Some(message);
                    break;
                }
                Err(BridgeRpcError::Fatal(err)) => panic!("unexpected fatal error: {err}"),
            }
        }

        let err = hit_err.expect("cumulative >16 MiB multi-line SSE event must return Rpc error");
        assert!(
            err.contains("exceeded maximum length"),
            "unexpected error message: {err}"
        );
        assert!(
            forwarder.event_data.is_empty(),
            "event_data buffer must be cleared when cap is exceeded"
        );
    }
}
