//! Integration tests for `mailctl mcp` stdio-to-Streamable-HTTP bridge,
//! `mailctl agent watch` live Agent Mail SSE feed, and `mailctl agent a2a` CLI commands.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::convert::Infallible;
use std::io::Cursor;
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use core_model::spotlighting::{
    ANTI_INJECTION_BOUNDARY_NOTICE, SPOTLIGHT_CLOSE_PREFIX, SPOTLIGHT_OPEN_PREFIX,
};
use mailctl::{
    AgentA2aCommand, AgentCommand, AgentRuntimeArg, ApiClientError, Cli, Command, CorvusClient,
    EXIT_OK, EXIT_USAGE_OR_VALIDATION, run_cli, run_mcp_stdio_bridge_on_io,
};
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Clone, Default)]
struct MockBridgeState {
    mcp_calls: Arc<Mutex<Vec<RecordedMcpCall>>>,
    watch_calls: Arc<Mutex<Vec<RecordedWatchCall>>>,
    a2a_calls: Arc<Mutex<Vec<(String, Value)>>>,
}

#[derive(Debug, Clone)]
struct RecordedWatchCall {
    params: Value,
    authorization: Option<String>,
    last_event_id: Option<String>,
}

#[derive(Debug, Clone)]
struct RecordedMcpCall {
    method: String,
    authorization: Option<String>,
    session_id: Option<String>,
    protocol_version: Option<String>,
    accept: Option<String>,
    content_type: Option<String>,
}

async fn start_mock_bridge_server() -> (String, MockBridgeState) {
    let state = MockBridgeState::default();

    let app = Router::new()
        .route("/mcp", post(handle_mock_mcp))
        .route("/v1/agent-mail/events/stream", get(handle_mock_agent_watch))
        .route(
            "/v1/agent-mail/a2a/discover",
            post(handle_mock_a2a_discover),
        )
        .route("/v1/agent-mail/a2a/send", post(handle_mock_a2a_send))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

async fn handle_mock_mcp(
    State(st): State<MockBridgeState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let get_hdr = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
    };
    st.mcp_calls.lock().await.push(RecordedMcpCall {
        method: method.clone(),
        authorization: get_hdr("authorization"),
        session_id: get_hdr("mcp-session-id"),
        protocol_version: get_hdr("mcp-protocol-version"),
        accept: get_hdr("accept"),
        content_type: get_hdr("content-type"),
    });

    if get_hdr("authorization").as_deref() != Some("Bearer cvk_bridge_secret") {
        return (StatusCode::UNAUTHORIZED, "unauthorized bearer token").into_response();
    }

    match method.as_str() {
        "initialize" => {
            let mut resp = Json(json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": { "name": "corvus-mcp", "version": "0.1.0" },
                    "capabilities": { "tools": {} }
                }
            }))
            .into_response();
            resp.headers_mut()
                .insert("mcp-session-id", HeaderValue::from_static("sess_test_42"));
            resp
        }
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/list" => {
            if get_hdr("mcp-session-id").as_deref() != Some("sess_test_42") {
                return (StatusCode::BAD_REQUEST, "missing mcp-session-id").into_response();
            }
            Json(json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "tools": [
                        { "name": "agent_mailbox_enable" },
                        { "name": "agent_mail_send" }
                    ]
                }
            }))
            .into_response()
        }
        "tools/call" => {
            let tool_name = body["params"]["name"].as_str().unwrap_or("");
            if tool_name == "sse_tool" {
                let id = body["id"].clone();
                let sse_body = format!(
                    ": keepalive\n\nevent: message\ndata: {}\n\nevent: message\ndata: {}\n\n",
                    json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": { "progress": 50 }
                    }),
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "sse-ok" }]
                        }
                    })
                );
                (
                    StatusCode::OK,
                    [("content-type", "text/event-stream; charset=utf-8")],
                    sse_body,
                )
                    .into_response()
            } else if tool_name == "sse_eof_no_response" {
                let sse_body = format!(
                    ": keepalive\n\nevent: message\ndata: {}\n\n",
                    json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": { "progress": 25 }
                    })
                );
                (
                    StatusCode::OK,
                    [("content-type", "text/event-stream; charset=utf-8")],
                    sse_body,
                )
                    .into_response()
            } else if tool_name == "sse_oversized_multiline" {
                let stream = futures::stream::iter((0..18).map(|_| {
                    let mut chunk = String::with_capacity(1024 * 1024 + 8);
                    chunk.push_str("data: ");
                    chunk.push_str(&"x".repeat(1024 * 1024));
                    chunk.push('\n');
                    Ok::<String, Infallible>(chunk)
                }));
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream; charset=utf-8")
                    .body(Body::from_stream(stream))
                    .unwrap()
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, "upstream boom").into_response()
            }
        }
        "notifications/sse_eof_only" => (
            StatusCode::OK,
            [("content-type", "text/event-stream; charset=utf-8")],
            ": keepalive\n\n",
        )
            .into_response(),
        "notifications/fail_500" => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "ignored notification error",
        )
            .into_response(),
        _ => (StatusCode::NOT_FOUND, "unknown method").into_response(),
    }
}

async fn handle_mock_agent_watch(
    State(st): State<MockBridgeState>,
    headers: HeaderMap,
    Query(params): Query<Value>,
) -> Sse<impl futures::Stream<Item = Result<SseEvent, Infallible>>> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let last_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    st.watch_calls.lock().await.push(RecordedWatchCall {
        params,
        authorization: auth,
        last_event_id: last_id,
    });

    let events = vec![
        Ok::<SseEvent, Infallible>(
            SseEvent::default()
                .id("11")
                .event("agent_mail.message.sent")
                .data(r#"{"seq":11,"event_type":"agent_mail.message.sent","mailbox_id":"amx_1"}"#),
        ),
        Ok::<SseEvent, Infallible>(
            SseEvent::default()
                .id("12")
                .event("agent_mail.delivery.acked")
                .data(
                    r#"{"seq":12,"event_type":"agent_mail.delivery.acked","mailbox_id":"amx_1"}"#,
                ),
        ),
        Ok::<SseEvent, Infallible>(
            SseEvent::default()
                .id("13")
                .event("agent_mail.mailbox.resumed")
                .data(
                    r#"{"seq":13,"event_type":"agent_mail.mailbox.resumed","mailbox_id":"amx_1"}"#,
                ),
        ),
    ];
    Sse::new(futures::stream::iter(events))
}

async fn handle_mock_a2a_discover(
    State(st): State<MockBridgeState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    st.a2a_calls
        .lock()
        .await
        .push(("/v1/agent-mail/a2a/discover".to_owned(), body.clone()));
    Json(json!({
        "name": "Remote Peer Agent",
        "version": "1.0.0",
        "agent_url": body["agent_url"],
        "supportedInterfaces": [
            { "url": body["agent_url"], "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0" }
        ]
    }))
}

async fn handle_mock_a2a_send(
    State(st): State<MockBridgeState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    st.a2a_calls
        .lock()
        .await
        .push(("/v1/agent-mail/a2a/send".to_owned(), body.clone()));
    Json(json!({
        "id": body.get("task_id").cloned().unwrap_or_else(|| json!("atk_remote_1")),
        "contextId": body.get("context_id").cloned().unwrap_or_else(|| json!("ctx_remote_1")),
        "status": { "state": "TASK_STATE_SUBMITTED" }
    }))
}

#[tokio::test]
async fn mcp_bridge_initialize_session_id_bearer_auth_202_sse_and_http_error_roundtrip() {
    let (base_url, state) = start_mock_bridge_server().await;

    let stdin_lines = [
        "",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1.0"}}}"#,
        "   ",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sse_tool","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fail_500","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/fail_500"}"#,
    ]
    .join("\n")
        + "\n";

    let reader = BufReader::new(Cursor::new(stdin_lines.into_bytes()));
    let mut writer: Vec<u8> = Vec::new();

    run_mcp_stdio_bridge_on_io(
        &base_url,
        Some("cvk_bridge_secret"),
        Some(AgentRuntimeArg::Agy),
        reader,
        &mut writer,
    )
    .await
    .unwrap();

    let output_text = String::from_utf8(writer).unwrap();
    let frames: Vec<Value> = output_text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();

    // 1 (init) + 0 (202 notif) + 1 (tools/list) + 2 (SSE progress + result) + 1 (HTTP 500 wrapped) + 0 (failed notif)
    assert_eq!(frames.len(), 5, "unexpected stdout frames: {frames:?}");
    assert_eq!(frames[0]["id"], 1);
    assert_eq!(frames[0]["result"]["serverInfo"]["name"], "corvus-mcp");

    assert_eq!(frames[1]["id"], 2);
    assert_eq!(
        frames[1]["result"]["tools"][0]["name"],
        "agent_mailbox_enable"
    );

    assert_eq!(frames[2]["method"], "notifications/progress");
    assert_eq!(frames[2]["params"]["progress"], 50);

    assert_eq!(frames[3]["id"], 3);
    assert_eq!(frames[3]["result"]["content"][0]["text"], "sse-ok");

    assert_eq!(frames[4]["jsonrpc"], "2.0");
    assert_eq!(frames[4]["id"], 4);
    assert_eq!(frames[4]["error"]["code"], -32_000);
    let err_msg = frames[4]["error"]["message"].as_str().unwrap();
    assert!(err_msg.contains("500") && err_msg.contains("upstream boom"));

    let calls = state.mcp_calls.lock().await;
    assert_eq!(calls.len(), 6);
    for call in calls.iter() {
        assert_eq!(
            call.authorization.as_deref(),
            Some("Bearer cvk_bridge_secret")
        );
        assert_eq!(call.content_type.as_deref(), Some("application/json"));
        let accept = call.accept.as_deref().unwrap_or("");
        assert!(accept.contains("application/json") && accept.contains("text/event-stream"));
    }
    assert_eq!(calls[0].method, "initialize");
    assert!(calls[0].session_id.is_none());
    for call in calls.iter().skip(1) {
        assert_eq!(call.session_id.as_deref(), Some("sess_test_42"));
        assert_eq!(call.protocol_version.as_deref(), Some("2025-03-26"));
    }
}

#[tokio::test]
async fn mcp_bridge_wraps_transport_errors_and_invalid_json_without_hanging() {
    // Keep the ephemeral port exclusively reserved while immediately closing accepted connections
    // so the bridge observes a deterministic transport error with zero port-reuse races.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = listener.local_addr().unwrap();
    let drop_server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    let dead_url = format!("http://{dead_addr}");

    let stdin_lines = [
        "{not-valid-json",
        r#"{"jsonrpc":"2.0","id":"req-99","method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled"}"#,
    ]
    .join("\n")
        + "\n";

    let reader = BufReader::new(Cursor::new(stdin_lines.into_bytes()));
    let mut writer: Vec<u8> = Vec::new();

    run_mcp_stdio_bridge_on_io(&dead_url, None, None, reader, &mut writer)
        .await
        .unwrap();
    drop_server.abort();

    let output_text = String::from_utf8(writer).unwrap();
    let frames: Vec<Value> = output_text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();

    assert_eq!(
        frames.len(),
        2,
        "expected parse error + transport error only: {frames:?}"
    );
    assert_eq!(frames[0]["id"], Value::Null);
    assert_eq!(frames[0]["error"]["code"], -32_700);
    assert_eq!(frames[1]["id"], "req-99");
    assert_eq!(frames[1]["error"]["code"], -32_000);
    assert!(
        frames[1]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("transport error")
    );
}

#[tokio::test]
async fn mailctl_mcp_watch_and_a2a_cli_parsing_and_roundtrips() {
    let (base_url, state) = start_mock_bridge_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let creds = tmp.path().join("creds.json");
    let remote_tok_file = tmp.path().join("remote-a2a.tok");
    std::fs::write(&remote_tok_file, "a2a_remote_secret_token\n").unwrap();

    // 1. Parse `mailctl mcp --runtime agy|claude|codex`.
    let parsed_mcp = Cli::try_parse_from(["mailctl", "mcp", "--runtime", "codex"]).unwrap();
    assert!(matches!(
        parsed_mcp.command,
        Command::Mcp {
            runtime: Some(AgentRuntimeArg::Codex)
        }
    ));

    // 2. Parse & run `mailctl agent watch`.
    let watch_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_watch_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "agent",
        "watch",
        "--mailbox-id",
        "amx_1",
        "--swarm-id",
        "swarm-9",
        "--after-seq",
        "10",
        "--max-events",
        "2",
    ])
    .unwrap();
    assert!(matches!(
        watch_cli.command,
        Command::Agent {
            action: AgentCommand::Watch {
                after_seq: Some(10),
                max_events: Some(2),
                ..
            }
        }
    ));
    let mut watch_out = Vec::new();
    assert_eq!(run_cli(watch_cli, &mut watch_out).await.unwrap(), EXIT_OK);
    let watch_lines: Vec<Value> = String::from_utf8(watch_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(watch_lines.len(), 2);
    assert_eq!(watch_lines[0]["seq"], 11);
    assert_eq!(watch_lines[1]["seq"], 12);

    let watch_calls = state.watch_calls.lock().await;
    assert_eq!(watch_calls.len(), 1);
    assert_eq!(watch_calls[0].params["mailbox_id"], "amx_1");
    assert_eq!(watch_calls[0].params["swarm_id"], "swarm-9");
    assert_eq!(watch_calls[0].params["after_seq"], "10");
    assert_eq!(
        watch_calls[0].authorization.as_deref(),
        Some("Bearer cvk_watch_tok")
    );
    assert_eq!(watch_calls[0].last_event_id.as_deref(), Some("10"));
    drop(watch_calls);

    // 3. Parse & run `mailctl agent a2a discover`.
    let discover_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_a2a_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "agent",
        "a2a",
        "discover",
        "https://peer.example.com/a2a/agents/reviewer",
    ])
    .unwrap();
    assert!(matches!(
        discover_cli.command,
        Command::Agent {
            action: AgentCommand::A2a {
                action: AgentA2aCommand::Discover { .. }
            }
        }
    ));
    let mut discover_out = Vec::new();
    assert_eq!(
        run_cli(discover_cli, &mut discover_out).await.unwrap(),
        EXIT_OK
    );
    let card: Value = serde_json::from_slice(&discover_out).unwrap();
    assert_eq!(card["name"], "Remote Peer Agent");

    // 4. Parse & run `mailctl agent a2a send`.
    let send_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_a2a_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "agent",
        "a2a",
        "send",
        "https://peer.example.com/a2a/agents/reviewer",
        "--sender-mailbox-id",
        "amx_sender_1",
        "--text",
        "Please verify deployment",
        "--data-json",
        "{\"sha\":\"deadbeef\"}",
        "--context-id",
        "ctx_42",
        "--task-id",
        "atk_42",
        "--bearer-token-file",
        remote_tok_file.to_str().unwrap(),
    ])
    .unwrap();
    let mut send_out = Vec::new();
    assert_eq!(run_cli(send_cli, &mut send_out).await.unwrap(), EXIT_OK);
    let task: Value = serde_json::from_slice(&send_out).unwrap();
    assert_eq!(task["id"], "atk_42");
    assert_eq!(task["contextId"], "ctx_42");

    let a2a_calls = state.a2a_calls.lock().await;
    assert_eq!(a2a_calls.len(), 2);
    assert_eq!(a2a_calls[0].0, "/v1/agent-mail/a2a/discover");
    assert_eq!(
        a2a_calls[0].1,
        json!({ "agent_url": "https://peer.example.com/a2a/agents/reviewer" })
    );
    assert_eq!(a2a_calls[1].0, "/v1/agent-mail/a2a/send");
    assert_eq!(
        a2a_calls[1].1,
        json!({
            "agent_url": "https://peer.example.com/a2a/agents/reviewer",
            "sender_mailbox_id": "amx_sender_1",
            "text": "Please verify deployment",
            "data": { "sha": "deadbeef" },
            "context_id": "ctx_42",
            "task_id": "atk_42",
            "bearer_token": "a2a_remote_secret_token"
        })
    );

    // 5. Validation errors return EXIT_USAGE_OR_VALIDATION.
    let missing_content_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_a2a_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "agent",
        "a2a",
        "send",
        "https://peer.example.com",
    ])
    .unwrap();
    let mut err_out = Vec::new();
    let err = run_cli(missing_content_cli, &mut err_out)
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), EXIT_USAGE_OR_VALIDATION);

    let bad_scheme_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_a2a_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "agent",
        "a2a",
        "discover",
        "file:///etc/passwd",
    ])
    .unwrap();
    let err = run_cli(bad_scheme_cli, &mut err_out).await.unwrap_err();
    assert_eq!(err.exit_code(), EXIT_USAGE_OR_VALIDATION);
}

#[tokio::test]
async fn mcp_bridge_rejects_oversized_multiline_sse_and_emits_error_on_premature_eof() {
    let (base_url, _state) = start_mock_bridge_server().await;

    let stdin_lines = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1.0"}}}"#,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"sse_oversized_multiline","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"sse_eof_no_response","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/sse_eof_only"}"#,
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/list","params":{}}"#,
    ]
    .join("\n")
        + "\n";

    let reader = BufReader::new(Cursor::new(stdin_lines.into_bytes()));
    let mut writer: Vec<u8> = Vec::new();

    run_mcp_stdio_bridge_on_io(
        &base_url,
        Some("cvk_bridge_secret"),
        Some(AgentRuntimeArg::Claude),
        reader,
        &mut writer,
    )
    .await
    .unwrap();

    let output_text = String::from_utf8(writer).unwrap();
    let frames: Vec<Value> = output_text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();

    // 1 (init) + 1 (-32000 for >16 MiB SSE) + 2 (progress notif + -32000 for premature EOF) + 0 (notification EOF) + 1 (tools/list still works!)
    assert_eq!(frames.len(), 5, "unexpected stdout frames: {frames:?}");
    assert_eq!(frames[0]["id"], 1);

    assert_eq!(frames[1]["jsonrpc"], "2.0");
    assert_eq!(frames[1]["id"], 10);
    assert_eq!(frames[1]["error"]["code"], -32_000);
    assert!(
        frames[1]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("exceeded maximum length")
    );

    assert_eq!(frames[2]["method"], "notifications/progress");
    assert_eq!(frames[3]["jsonrpc"], "2.0");
    assert_eq!(frames[3]["id"], 11);
    assert_eq!(frames[3]["error"]["code"], -32_000);
    assert!(
        frames[3]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("without sending a JSON-RPC response")
    );

    // Bridge stays healthy and answers the subsequent request cleanly.
    assert_eq!(frames[4]["id"], 12);
    assert!(frames[4]["result"]["tools"].is_array());
}

#[tokio::test]
async fn mcp_bridge_and_corvus_client_do_not_follow_http_redirects() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_router = target_hits.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(|| async { (StatusCode::FOUND, [("location", "/leak")], "redirect") }),
        )
        .route(
            "/v1/capabilities",
            get(|| async { (StatusCode::FOUND, [("location", "/leak")], "redirect") }),
        )
        .route(
            "/v1/agent-mail/events/stream",
            get(|| async {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [("location", "/leak")],
                    "redirect",
                )
            }),
        )
        .route(
            "/leak",
            get({
                let hits = target_hits_router.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "leaked": true }))
                    }
                }
            })
            .post({
                let hits = target_hits_router;
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "leaked": true }))
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base_url = format!("http://{addr}");

    // 1. `CorvusClient::request_json` does not follow 302.
    let client = CorvusClient::new(&base_url, Some("cvk_secret".to_owned())).unwrap();
    let req_err = client
        .request_json(reqwest::Method::GET, "/v1/capabilities", None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(req_err, ApiClientError::Problem { status: 302, .. }),
        "expected 302 Problem error, got {req_err:?}"
    );

    // 2. `CorvusClient::watch_agent_events` (SSE stream client) does not follow 307.
    let mut sse_out = Vec::new();
    let sse_err = client
        .watch_agent_events(None, None, None, Some(1), &mut sse_out)
        .await
        .unwrap_err();
    assert!(
        matches!(sse_err, ApiClientError::Problem { status: 307, .. }),
        "expected 307 Problem error, got {sse_err:?}"
    );

    // 3. `mcp_bridge` does not follow 302 and emits JSON-RPC -32000 error.
    let stdin = format!(
        "{}\n",
        json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {} })
    );
    let mut bridge_out = Vec::new();
    run_mcp_stdio_bridge_on_io(
        &base_url,
        Some("cvk_secret"),
        None,
        BufReader::new(Cursor::new(stdin.into_bytes())),
        &mut bridge_out,
    )
    .await
    .unwrap();
    let frame: Value = serde_json::from_slice(&bridge_out).unwrap();
    assert_eq!(frame["id"], 7);
    assert_eq!(frame["error"]["code"], -32_000);
    assert!(frame["error"]["message"].as_str().unwrap().contains("302"));

    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must NEVER be contacted by client or mcp_bridge"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a2a_discover_send_and_agent_watch_spotlight_via_flag_and_env() {
    let (base_url, _state) = start_mock_bridge_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let creds = tmp.path().join("creds.json");
    let bin = env!("CARGO_BIN_EXE_mailctl");

    // 1. `mailctl agent a2a discover --spotlight` wraps card recursively under `data` + `spotlighting`.
    let discover_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_a2a_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "--spotlight",
        "agent",
        "a2a",
        "discover",
        "https://peer.example.com/a2a/agents/reviewer",
    ])
    .unwrap();
    let mut discover_out = Vec::new();
    assert_eq!(
        run_cli(discover_cli, &mut discover_out).await.unwrap(),
        EXIT_OK
    );
    let discover_json: Value = serde_json::from_slice(&discover_out).unwrap();
    let d_open = discover_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    let d_close = discover_json["spotlighting"]["close_delimiter"]
        .as_str()
        .unwrap();
    assert!(d_open.starts_with(SPOTLIGHT_OPEN_PREFIX));
    assert!(d_close.starts_with(SPOTLIGHT_CLOSE_PREFIX));
    assert_eq!(
        discover_json["spotlighting"]["boundary_notice"],
        ANTI_INJECTION_BOUNDARY_NOTICE
    );
    let d_map = discover_json["data"].as_object().unwrap();
    assert!(
        d_map
            .keys()
            .all(|k| k.starts_with(d_open) && k.ends_with(d_close)),
        "all external A2A card keys must be spotlighted"
    );
    let name_val = d_map
        .iter()
        .find_map(|(k, v)| k.contains("\nname\n").then_some(v))
        .unwrap()
        .as_str()
        .unwrap();
    assert!(name_val.starts_with(d_open) && name_val.contains("Remote Peer Agent"));

    // 2. `mailctl agent a2a send --spotlight` wraps remote task response recursively.
    let send_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_a2a_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "--spotlight",
        "agent",
        "a2a",
        "send",
        "https://peer.example.com/a2a/agents/reviewer",
        "--text",
        "Verify build",
    ])
    .unwrap();
    let mut send_out = Vec::new();
    assert_eq!(run_cli(send_cli, &mut send_out).await.unwrap(), EXIT_OK);
    let send_json: Value = serde_json::from_slice(&send_out).unwrap();
    let s_open = send_json["spotlighting"]["open_delimiter"]
        .as_str()
        .unwrap();
    let s_map = send_json["data"].as_object().unwrap();
    assert!(s_map.keys().all(|k| k.starts_with(s_open)));
    assert!(
        s_map
            .values()
            .any(|v| v.as_str().is_some_and(|s| s.contains("atk_remote_1")))
    );

    // 3. `mailctl agent watch --spotlight` wraps EVERY SSE event frame via ExternalJson with fresh nonces.
    let watch_cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_watch_tok",
        "--credentials-file",
        creds.to_str().unwrap(),
        "--spotlight",
        "agent",
        "watch",
        "--mailbox-id",
        "amx_1",
        "--max-events",
        "2",
    ])
    .unwrap();
    let mut watch_out = Vec::new();
    assert_eq!(run_cli(watch_cli, &mut watch_out).await.unwrap(), EXIT_OK);
    let watch_frames: Vec<Value> = String::from_utf8(watch_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(watch_frames.len(), 2);
    let n0 = watch_frames[0]["spotlighting"]["nonce"].as_str().unwrap();
    let n1 = watch_frames[1]["spotlighting"]["nonce"].as_str().unwrap();
    assert_ne!(n0, n1, "each SSE watch frame must receive a fresh nonce");
    for frame in &watch_frames {
        let open = frame["spotlighting"]["open_delimiter"].as_str().unwrap();
        let data_map = frame["data"].as_object().unwrap();
        assert!(data_map.keys().all(|k| k.starts_with(open)));
    }

    // 4. `CORVUS_AGENT_SPOTLIGHT=1` activates spotlighting for a2a discover|send and agent watch.
    let env_watch = StdCommand::new(bin)
        .args([
            "--url",
            &base_url,
            "--token",
            "cvk_watch_tok",
            "--credentials-file",
            creds.to_str().unwrap(),
            "agent",
            "watch",
            "--mailbox-id",
            "amx_1",
            "--max-events",
            "1",
        ])
        .env("CORVUS_AGENT_SPOTLIGHT", "1")
        .output()
        .unwrap();
    assert!(env_watch.status.success());
    let env_watch_frame: Value =
        serde_json::from_str(String::from_utf8(env_watch.stdout).unwrap().trim()).unwrap();
    assert!(env_watch_frame.get("spotlighting").is_some());
    assert!(env_watch_frame["data"].is_object());

    let env_discover = StdCommand::new(bin)
        .args([
            "--url",
            &base_url,
            "--token",
            "cvk_a2a_tok",
            "--credentials-file",
            creds.to_str().unwrap(),
            "agent",
            "a2a",
            "discover",
            "https://peer.example.com/a2a/agents/reviewer",
        ])
        .env("CORVUS_AGENT_SPOTLIGHT", "1")
        .output()
        .unwrap();
    assert!(env_discover.status.success());
    let env_discover_json: Value = serde_json::from_slice(&env_discover.stdout).unwrap();
    assert!(env_discover_json.get("spotlighting").is_some());
    assert!(env_discover_json["data"].is_object());
}
