//! Authenticated stdio-to-Streamable-HTTP MCP bridge (`mailctl mcp`).
//!
//! Reads newline-delimited JSON-RPC 2.0 messages from stdin and forwards each
//! message via `POST <server_url>/mcp` with Bearer authentication resolved from
//! `mailctl`'s standard credential chain (`--url`/`CORVUS_URL`/`credentials.json`
//! and `--token`/`--token-file`/`CORVUS_TOKEN`/`credentials.json`). Automatically
//! captures `Mcp-Session-Id` from the server's `initialize` response and replays
//! it on all subsequent requests, keeping zero plaintext tokens inside plugin files.

use std::time::Duration;

use futures::StreamExt;
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use runtime_net::http_util::{
    build_bearer_auth_header_value, build_header_value, parse_http_base_url, read_bounded_bytes,
    read_truncated_bytes,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::CliError;
use crate::agent_cli::AgentRuntimeArg;
use crate::client::ApiClientError;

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
    mut writer: W,
) -> Result<(), CliError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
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

    let mut session_id: Option<HeaderValue> = None;
    let mut protocol_version: Option<HeaderValue> = None;
    let mut line_buf: Vec<u8> = Vec::new();

    loop {
        line_buf.clear();
        let read_outcome =
            read_bounded_line(&mut reader, &mut line_buf, MAX_MCP_STDIN_LINE_BYTES).await?;
        match read_outcome {
            LineRead::Eof => break,
            LineRead::TooLong => {
                if !write_jsonrpc_error(
                    &mut writer,
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    &format!(
                        "JSON-RPC input line exceeded maximum length of {MAX_MCP_STDIN_LINE_BYTES} bytes"
                    ),
                )
                .await?
                {
                    break;
                }
                continue;
            }
            LineRead::Line => {}
        }

        let raw_line = match std::str::from_utf8(&line_buf) {
            Ok(s) => s,
            Err(err) => {
                if !write_jsonrpc_error(
                    &mut writer,
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    &format!("invalid UTF-8 JSON-RPC input: {err}"),
                )
                .await?
                {
                    break;
                }
                continue;
            }
        };

        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(val) => val,
            Err(err) => {
                if !write_jsonrpc_error(
                    &mut writer,
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    &format!("invalid JSON-RPC payload: {err}"),
                )
                .await?
                {
                    break;
                }
                continue;
            }
        };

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

        let mut req = http
            .post(&endpoint)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream");
        if let Some(auth_val) = &auth_header {
            req = req.header(AUTHORIZATION, auth_val.clone());
        }
        if let Some(sid) = &session_id {
            req = req.header(HEADER_MCP_SESSION_ID, sid.clone());
        }
        if !is_initialize && let Some(ver) = &protocol_version {
            req = req.header(HEADER_MCP_PROTOCOL_VERSION, ver.clone());
        }

        let resp = match req.body(trimmed.as_bytes().to_vec()).send().await {
            Ok(resp) => resp,
            Err(err) => {
                if let Some(id) = request_id
                    && !write_jsonrpc_error(
                        &mut writer,
                        id,
                        JSONRPC_SERVER_ERROR,
                        &format!("MCP transport error: {}", err.without_url()),
                    )
                    .await?
                {
                    break;
                }
                continue;
            }
        };

        capture_session_id(resp.headers(), &mut session_id);
        let status = resp.status();

        if status == StatusCode::ACCEPTED || status == StatusCode::NO_CONTENT {
            continue;
        }

        if !status.is_success() {
            let err_bytes = read_truncated_bytes(resp, MAX_MCP_ERROR_BODY_BYTES).await;
            let detail = String::from_utf8_lossy(&err_bytes).trim().to_owned();
            let message = if detail.is_empty() {
                format!("MCP server returned HTTP {status}")
            } else {
                format!("MCP server returned HTTP {}: {detail}", status.as_u16())
            };
            if let Some(id) = request_id
                && !write_jsonrpc_error(&mut writer, id, JSONRPC_SERVER_ERROR, &message).await?
            {
                break;
            }
            continue;
        }

        if is_event_stream(resp.headers()) {
            let keep_going = forward_sse_response(
                resp,
                request_id,
                is_initialize,
                &mut protocol_version,
                &mut writer,
            )
            .await?;
            if !keep_going {
                break;
            }
            continue;
        }

        let body_bytes = match read_bounded_bytes(resp, MAX_MCP_JSON_RESPONSE_BYTES).await {
            Ok(bytes) => bytes,
            Err(err) => {
                if let Some(id) = request_id
                    && !write_jsonrpc_error(
                        &mut writer,
                        id,
                        JSONRPC_SERVER_ERROR,
                        &format!("failed reading MCP response body: {err}"),
                    )
                    .await?
                {
                    break;
                }
                continue;
            }
        };

        let body_text = match std::str::from_utf8(&body_bytes) {
            Ok(text) => text.trim(),
            Err(err) => {
                if let Some(id) = request_id
                    && !write_jsonrpc_error(
                        &mut writer,
                        id,
                        JSONRPC_SERVER_ERROR,
                        &format!("invalid UTF-8 in MCP response: {err}"),
                    )
                    .await?
                {
                    break;
                }
                continue;
            }
        };

        if body_text.is_empty() {
            continue;
        }

        match serde_json::from_str::<Value>(body_text) {
            Ok(resp_val) => {
                if is_initialize {
                    capture_protocol_version(&resp_val, &mut protocol_version);
                }
                if !write_json_line(&mut writer, &resp_val).await? {
                    break;
                }
            }
            Err(err) => {
                if let Some(id) = request_id
                    && !write_jsonrpc_error(
                        &mut writer,
                        id,
                        JSONRPC_SERVER_ERROR,
                        &format!("invalid JSON in MCP response: {err}"),
                    )
                    .await?
                {
                    break;
                }
            }
        }
    }

    Ok(())
}

fn resolve_mcp_endpoint(server_url: &str) -> Result<String, CliError> {
    let parsed = parse_http_base_url(server_url.trim())
        .map_err(|err| ApiClientError::InvalidInput(err.to_string()))?;
    let base = parsed.as_str().trim_end_matches('/');
    if base.ends_with("/mcp") {
        Ok(base.to_owned())
    } else {
        Ok(format!("{base}/mcp"))
    }
}

fn capture_session_id(headers: &HeaderMap, session_id: &mut Option<HeaderValue>) {
    let Some(raw) = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    if let Ok(val) = build_header_value(HEADER_MCP_SESSION_ID, raw) {
        *session_id = Some(val);
    }
}

fn capture_protocol_version(response: &Value, protocol_version: &mut Option<HeaderValue>) {
    let Some(raw) = response
        .get("result")
        .and_then(|r| r.get("protocolVersion"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    if let Ok(val) = build_header_value(HEADER_MCP_PROTOCOL_VERSION, raw) {
        *protocol_version = Some(val);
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

async fn forward_sse_response<W: AsyncWrite + Unpin>(
    resp: reqwest::Response,
    request_id: Option<Value>,
    is_initialize: bool,
    protocol_version: &mut Option<HeaderValue>,
    writer: &mut W,
) -> Result<bool, CliError> {
    let mut stream = resp.bytes_stream();
    let mut line_buf: Vec<u8> = Vec::new();
    let mut event_data = String::new();
    let mut answered_request = false;

    while let Some(chunk_res) = stream.next().await {
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(err) => {
                if !answered_request && let Some(id) = request_id {
                    return write_jsonrpc_error(
                        writer,
                        id,
                        JSONRPC_SERVER_ERROR,
                        &format!("MCP SSE stream error: {}", err.without_url()),
                    )
                    .await;
                }
                return Ok(true);
            }
        };

        let mut slice = chunk.as_ref();
        while let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            let piece = &slice[..nl];
            if line_buf.len().saturating_add(piece.len()) > MAX_MCP_SSE_LINE_BYTES {
                if !answered_request && let Some(id) = request_id {
                    return write_jsonrpc_error(
                        writer,
                        id,
                        JSONRPC_SERVER_ERROR,
                        &format!(
                            "MCP SSE line exceeded maximum length of {MAX_MCP_SSE_LINE_BYTES} bytes"
                        ),
                    )
                    .await;
                }
                return Ok(true);
            }
            line_buf.extend_from_slice(piece);
            slice = &slice[nl + 1..];

            let line_bytes = line_buf.strip_suffix(b"\r").unwrap_or(&line_buf);
            let line = String::from_utf8_lossy(line_bytes);
            match process_sse_line(
                &line,
                &mut event_data,
                request_id.as_ref(),
                is_initialize,
                protocol_version,
                &mut answered_request,
                writer,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => return Ok(false),
                Err(CliError::Client(ApiClientError::Transport(msg))) => {
                    if !answered_request && let Some(id) = request_id {
                        return write_jsonrpc_error(writer, id, JSONRPC_SERVER_ERROR, &msg).await;
                    }
                    return Ok(true);
                }
                Err(err) => return Err(err),
            }
            line_buf.clear();
        }

        if !slice.is_empty() {
            if line_buf.len().saturating_add(slice.len()) > MAX_MCP_SSE_LINE_BYTES {
                if !answered_request && let Some(id) = request_id {
                    return write_jsonrpc_error(
                        writer,
                        id,
                        JSONRPC_SERVER_ERROR,
                        &format!(
                            "MCP SSE line exceeded maximum length of {MAX_MCP_SSE_LINE_BYTES} bytes"
                        ),
                    )
                    .await;
                }
                return Ok(true);
            }
            line_buf.extend_from_slice(slice);
        }
    }

    if !line_buf.is_empty() {
        let line_bytes = line_buf.strip_suffix(b"\r").unwrap_or(&line_buf);
        let line = String::from_utf8_lossy(line_bytes);
        match process_sse_line(
            &line,
            &mut event_data,
            request_id.as_ref(),
            is_initialize,
            protocol_version,
            &mut answered_request,
            writer,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(CliError::Client(ApiClientError::Transport(msg))) => {
                if !answered_request && let Some(id) = request_id {
                    return write_jsonrpc_error(writer, id, JSONRPC_SERVER_ERROR, &msg).await;
                }
                return Ok(true);
            }
            Err(err) => return Err(err),
        }
    }

    let keep_going = flush_sse_event_data(
        &mut event_data,
        request_id.as_ref(),
        is_initialize,
        protocol_version,
        &mut answered_request,
        writer,
    )
    .await?;
    if !keep_going {
        return Ok(false);
    }
    if !answered_request && let Some(id) = request_id {
        return write_jsonrpc_error(
            writer,
            id,
            JSONRPC_SERVER_ERROR,
            "MCP SSE stream closed without sending a JSON-RPC response",
        )
        .await;
    }
    Ok(true)
}

async fn process_sse_line<W: AsyncWrite + Unpin>(
    line: &str,
    event_data: &mut String,
    request_id: Option<&Value>,
    is_initialize: bool,
    protocol_version: &mut Option<HeaderValue>,
    answered_request: &mut bool,
    writer: &mut W,
) -> Result<bool, CliError> {
    if line.is_empty() {
        return flush_sse_event_data(
            event_data,
            request_id,
            is_initialize,
            protocol_version,
            answered_request,
            writer,
        )
        .await;
    }
    if line.starts_with(':') {
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("data:") {
        let payload = rest.strip_prefix(' ').unwrap_or(rest);
        let trimmed_payload = payload.trim_start();
        // Handle back-to-back JSON `data:` lines that omit the separating blank line.
        if !event_data.is_empty()
            && (trimmed_payload.starts_with('{') || trimmed_payload.starts_with('['))
            && serde_json::from_str::<Value>(event_data.trim()).is_ok()
            && !flush_sse_event_data(
                event_data,
                request_id,
                is_initialize,
                protocol_version,
                answered_request,
                writer,
            )
            .await?
        {
            return Ok(false);
        }
        let sep_len = usize::from(!event_data.is_empty());
        if event_data
            .len()
            .saturating_add(sep_len)
            .saturating_add(payload.len())
            > MAX_MCP_RESPONSE_BYTES
        {
            event_data.clear();
            return Err(CliError::Client(ApiClientError::Transport(format!(
                "MCP SSE event payload exceeded maximum length of {MAX_MCP_RESPONSE_BYTES} bytes"
            ))));
        }
        if !event_data.is_empty() {
            event_data.push('\n');
        }
        event_data.push_str(payload);
    }
    Ok(true)
}

async fn flush_sse_event_data<W: AsyncWrite + Unpin>(
    event_data: &mut String,
    request_id: Option<&Value>,
    is_initialize: bool,
    protocol_version: &mut Option<HeaderValue>,
    answered_request: &mut bool,
    writer: &mut W,
) -> Result<bool, CliError> {
    let trimmed = event_data.trim();
    if trimmed.is_empty() {
        event_data.clear();
        return Ok(true);
    }
    let parsed = serde_json::from_str::<Value>(trimmed);
    event_data.clear();

    if let Ok(val) = parsed {
        if is_initialize {
            capture_protocol_version(&val, protocol_version);
        }
        if let Some(expected_id) = request_id
            && val.get("id") == Some(expected_id)
        {
            *answered_request = true;
        }
        return write_json_line(writer, &val).await;
    }
    Ok(true)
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
            return Ok(if buf.is_empty() && !exceeded {
                LineRead::Eof
            } else if exceeded {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }

        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if !exceeded {
                if buf.len().saturating_add(take) > max_bytes {
                    exceeded = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&available[..take]);
                }
            }
            reader.consume(take);
            return Ok(if exceeded {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }

        let len = available.len();
        if !exceeded {
            if buf.len().saturating_add(len) > max_bytes {
                exceeded = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
}

async fn write_jsonrpc_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    id: Value,
    code: i64,
    message: &str,
) -> Result<bool, CliError> {
    let frame = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    });
    write_json_line(writer, &frame).await
}

/// Writes a compact single-line JSON value followed by `\n` and flushes.
/// Returns `Ok(false)` on `BrokenPipe` so the bridge terminates cleanly on closed stdout.
async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> Result<bool, CliError> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    match writer.write_all(line.as_bytes()).await {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    }
    match writer.flush().await {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(CliError::Io(err)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn process_sse_line_rejects_multiline_event_data_exceeding_16_mib() {
        let mut event_data = String::new();
        let mut protocol_version = None;
        let mut answered = false;
        let mut writer: Vec<u8> = Vec::new();
        let req_id = json!(42);

        // 16 lines of 1 MiB each + 15 newlines = 16 MiB + 15 bytes > MAX_MCP_RESPONSE_BYTES.
        let one_mib_line = format!("data: {}", "a".repeat(1024 * 1024));
        let mut hit_err = None;
        for _ in 0..17 {
            match process_sse_line(
                &one_mib_line,
                &mut event_data,
                Some(&req_id),
                false,
                &mut protocol_version,
                &mut answered,
                &mut writer,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => panic!("unexpected broken pipe"),
                Err(err) => {
                    hit_err = Some(err);
                    break;
                }
            }
        }

        let err = hit_err.expect("cumulative >16 MiB multi-line SSE event must return Err");
        assert!(
            err.to_string().contains("exceeded maximum length"),
            "unexpected error message: {err}"
        );
        assert!(
            event_data.is_empty(),
            "event_data buffer must be cleared when cap is exceeded"
        );
    }
}
