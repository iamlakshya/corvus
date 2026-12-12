//! Integration tests for the `mailctl mcp` stdio-to-Streamable-HTTP bridge
//! and redirect-blocking security invariants on both `mcp_bridge` and `CorvusClient`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::convert::Infallible;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use mailctl::{
    AgentRuntimeArg, ApiClientError, Cli, Command, CorvusClient, run_mcp_stdio_bridge_on_io,
};
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Clone, Default)]
struct MockMcpState {
    mcp_calls: Arc<Mutex<Vec<RecordedMcpCall>>>,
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

async fn start_mock_mcp_server() -> (String, MockMcpState) {
    let state = MockMcpState::default();
    let app = Router::new()
        .route("/mcp", post(handle_mock_mcp))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

async fn handle_mock_mcp(
    State(st): State<MockMcpState>,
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
        "tools/call" => match body["params"]["name"].as_str().unwrap_or("") {
            "sse_tool" => {
                let sse_body = format!(
                    ": keepalive\n\nevent: message\ndata: {}\n\nevent: message\ndata: {}\n\n",
                    json!({ "jsonrpc": "2.0", "method": "notifications/progress", "params": { "progress": 50 } }),
                    json!({ "jsonrpc": "2.0", "id": body["id"], "result": { "content": [{ "type": "text", "text": "sse-ok" }] } })
                );
                (
                    StatusCode::OK,
                    [("content-type", "text/event-stream; charset=utf-8")],
                    sse_body,
                )
                    .into_response()
            }
            "sse_eof_no_response" => {
                let sse_body = format!(
                    ": keepalive\n\nevent: message\ndata: {}\n\n",
                    json!({ "jsonrpc": "2.0", "method": "notifications/progress", "params": { "progress": 25 } })
                );
                (
                    StatusCode::OK,
                    [("content-type", "text/event-stream; charset=utf-8")],
                    sse_body,
                )
                    .into_response()
            }
            "sse_oversized_multiline" => {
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
            }
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "upstream boom").into_response(),
        },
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

async fn run_bridge_lines(
    base_url: &str,
    token: Option<&str>,
    runtime: Option<AgentRuntimeArg>,
    lines: &[&str],
) -> Vec<Value> {
    let stdin = format!("{}\n", lines.join("\n"));
    let mut writer: Vec<u8> = Vec::new();
    run_mcp_stdio_bridge_on_io(
        base_url,
        token,
        runtime,
        BufReader::new(Cursor::new(stdin.into_bytes())),
        &mut writer,
    )
    .await
    .unwrap();
    String::from_utf8(writer)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect()
}

#[tokio::test]
async fn mcp_bridge_initialize_session_id_bearer_auth_202_sse_and_http_error_roundtrip() {
    let parsed_mcp = Cli::try_parse_from(["mailctl", "mcp", "--runtime", "codex"]).unwrap();
    assert!(matches!(
        parsed_mcp.command,
        Command::Mcp {
            runtime: Some(AgentRuntimeArg::Codex)
        }
    ));

    let (base_url, state) = start_mock_mcp_server().await;
    let frames = run_bridge_lines(
        &base_url,
        Some("cvk_bridge_secret"),
        Some(AgentRuntimeArg::Agy),
        &[
            "",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1.0"}}}"#,
            "   ",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sse_tool","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fail_500","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/fail_500"}"#,
        ],
    )
    .await;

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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = listener.local_addr().unwrap();
    let drop_server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    let frames = run_bridge_lines(
        &format!("http://{dead_addr}"),
        None,
        None,
        &[
            "{not-valid-json",
            r#"{"jsonrpc":"2.0","id":"req-99","method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled"}"#,
        ],
    )
    .await;
    drop_server.abort();

    assert_eq!(
        frames.len(),
        2,
        "expected parse + transport errors: {frames:?}"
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
async fn mcp_bridge_rejects_oversized_multiline_sse_and_emits_error_on_premature_eof() {
    let (base_url, _state) = start_mock_mcp_server().await;
    let frames = run_bridge_lines(
        &base_url,
        Some("cvk_bridge_secret"),
        Some(AgentRuntimeArg::Claude),
        &[
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1.0"}}}"#,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"sse_oversized_multiline","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"sse_eof_no_response","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/sse_eof_only"}"#,
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/list","params":{}}"#,
        ],
    )
    .await;

    assert_eq!(frames.len(), 5, "unexpected stdout frames: {frames:?}");
    assert_eq!(frames[0]["id"], 1);
    assert_eq!(frames[1]["id"], 10);
    assert_eq!(frames[1]["error"]["code"], -32_000);
    assert!(
        frames[1]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("exceeded maximum length")
    );
    assert_eq!(frames[2]["method"], "notifications/progress");
    assert_eq!(frames[3]["id"], 11);
    assert_eq!(frames[3]["error"]["code"], -32_000);
    assert!(
        frames[3]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("without sending a JSON-RPC response")
    );
    assert_eq!(frames[4]["id"], 12);
    assert!(frames[4]["result"]["tools"].is_array());
}

#[tokio::test]
async fn mcp_bridge_and_corvus_client_do_not_follow_http_redirects() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let leak_handler = |hits: Arc<AtomicUsize>| {
        move || {
            let hits = hits.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(json!({ "leaked": true }))
            }
        }
    };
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
            get(leak_handler(target_hits.clone())).post(leak_handler(target_hits.clone())),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base_url = format!("http://{addr}");

    let client = CorvusClient::new(&base_url, Some("cvk_secret".to_owned())).unwrap();
    let req_err = client
        .request_json(reqwest::Method::GET, "/v1/capabilities", None, None)
        .await
        .unwrap_err();
    assert!(matches!(
        req_err,
        ApiClientError::Problem { status: 302, .. }
    ));

    let mut sse_out = Vec::new();
    let sse_err = client
        .watch_agent_events(None, None, None, Some(1), &mut sse_out)
        .await
        .unwrap_err();
    assert!(matches!(
        sse_err,
        ApiClientError::Problem { status: 307, .. }
    ));

    let frames = run_bridge_lines(
        &base_url,
        Some("cvk_secret"),
        None,
        &[r#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}"#],
    )
    .await;
    assert_eq!(frames[0]["id"], 7);
    assert_eq!(frames[0]["error"]["code"], -32_000);
    assert!(
        frames[0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("302")
    );
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);
}
