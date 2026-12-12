#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use api_mcp::{
    DEFAULT_MAX_BODY_BYTES, McpHttpConfig, mcp_http_router_with_config, run_stdio_server_on_io,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use core_model::{ActorKind, PermissionPreset, PolicyLayer, SendMode};
use serde_json::json;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tower::ServiceExt as _;

use common::{McpTestFixture, init_stdio_session, send_stdio_rpc};

#[tokio::test]
async fn mcp_http_enforces_body_size_limit_with_413_and_allows_above_2mib() {
    let fx = McpTestFixture::new().await;
    let tok = "cvk_http_body_limit_test";
    fx.create_principal(
        "body-limit-agent",
        ActorKind::AiAgent,
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        SendMode::Disabled,
        tok,
    )
    .await;

    assert_eq!(DEFAULT_MAX_BODY_BYTES, 16 * 1024 * 1024);
    let router = mcp_http_router_with_config(fx.engine.clone(), McpHttpConfig::default());

    // Payload exceeding DEFAULT_MAX_BODY_BYTES -> 413 Payload Too Large.
    let oversized = vec![b'a'; DEFAULT_MAX_BODY_BYTES + 1024];
    let req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {tok}"))
        .body(Body::from(oversized))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Valid JSON-RPC payload larger than Axum's 2 MiB default (e.g. 3 MiB) is NOT clipped
    // when under the configured 16 MiB limit.
    let padding = "x".repeat(3 * 1024 * 1024);
    let large_valid = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": { "_meta": { "pad": padding } }
    }))
    .unwrap();
    let req_ok = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-03-26")
        .header("authorization", format!("Bearer {tok}"))
        .body(Body::from(large_valid))
        .unwrap();
    let resp_ok = router.oneshot(req_ok).await.unwrap();
    assert_ne!(
        resp_ok.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "3 MiB payload must not be rejected under 16 MiB body limit"
    );
}

#[tokio::test]
async fn revoked_static_stdio_principal_is_rejected_immediately() {
    let fx = McpTestFixture::new().await;
    let mut principal = fx
        .create_principal(
            "stdio-revocable",
            ActorKind::AiAgent,
            PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
            SendMode::Disabled,
            "cvk_stdio_revocable",
        )
        .await;

    let (mut tx, server_in) = tokio::io::duplex(64 * 1024);
    let (server_out, client_out) = tokio::io::duplex(64 * 1024);
    let mut rx = BufReader::new(client_out);

    let engine_clone = fx.engine.clone();
    let startup_snapshot = principal.clone();
    let server_task = tokio::spawn(async move {
        let _ = run_stdio_server_on_io(engine_clone, startup_snapshot, server_in, server_out).await;
    });

    init_stdio_session(&mut tx, &mut rx).await;

    let list_ok = send_stdio_rpc(
        &mut tx,
        &mut rx,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert!(list_ok.get("result").is_some());

    // Revoke principal in storage while the stdio session remains open.
    principal.revoked = true;
    principal.updated_at = Utc::now();
    fx.upsert_principal(&principal).await;

    let list_revoked = send_stdio_rpc(
        &mut tx,
        &mut rx,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {} }),
    )
    .await;
    assert!(
        list_revoked.get("error").is_some(),
        "expected revoked stdio principal to be rejected, got {list_revoked:?}"
    );

    drop(tx);
    drop(rx);
    server_task.await.unwrap();
}

#[tokio::test]
async fn unauthenticated_mcp_chunked_post_rejected_401_before_body_buffering() {
    let fx = McpTestFixture::new().await;
    let tok = "cvk_chunked_post_valid";
    fx.create_principal(
        "chunked-agent",
        ActorKind::AiAgent,
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        SendMode::Disabled,
        tok,
    )
    .await;

    let cfg = McpHttpConfig {
        max_body_bytes: 4096,
        ..McpHttpConfig::default()
    };
    let router = mcp_http_router_with_config(fx.engine.clone(), cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // 1. Unauthenticated chunked POST with no terminator returns 401 immediately without stalling.
    let mut unauth_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    unauth_stream
        .write_all(
            b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .unwrap();
    unauth_stream.flush().await.unwrap();

    let mut unauth_reader = BufReader::new(unauth_stream);
    let mut status_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        unauth_reader.read_line(&mut status_line),
    )
    .await
    .expect("unauthenticated chunked POST must not stall waiting to buffer body")
    .unwrap();
    assert!(
        status_line.starts_with("HTTP/1.1 401 "),
        "expected 401 Unauthorized before body buffering, got: {status_line:?}"
    );

    // 2. Authenticated chunked POST exceeding `max_body_bytes` (4096) returns 413 Payload Too Large.
    let mut auth_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let chunk_data = vec![b'x'; 5000];
    let headers = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        chunk_data.len()
    );
    auth_stream.write_all(headers.as_bytes()).await.unwrap();
    auth_stream.write_all(&chunk_data).await.unwrap();
    auth_stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
    auth_stream.flush().await.unwrap();

    let mut auth_reader = BufReader::new(auth_stream);
    let mut auth_status_line = String::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        auth_reader.read_line(&mut auth_status_line),
    )
    .await
    .expect("authenticated oversized chunked POST timed out")
    .unwrap();
    assert!(
        auth_status_line.starts_with("HTTP/1.1 413 "),
        "expected 413 Payload Too Large for oversized authenticated chunked POST, got: {auth_status_line:?}"
    );

    server.abort();
}
