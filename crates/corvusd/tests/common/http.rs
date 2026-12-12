//! HTTP, SSE, and MCP client helpers shared across `crates/corvusd/tests/`.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use futures::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};

pub async fn post_json(
    http: &reqwest::Client,
    url: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Value) {
    let resp = http
        .post(url)
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let val: Value = resp.json().await.unwrap();
    (status, val)
}

pub async fn get_json(http: &reqwest::Client, url: &str, token: &str) -> (StatusCode, Value) {
    let resp = http.get(url).bearer_auth(token).send().await.unwrap();
    let status = resp.status();
    let val: Value = resp.json().await.unwrap();
    (status, val)
}

pub async fn delete_json(http: &reqwest::Client, url: &str, token: &str) -> (StatusCode, Value) {
    let resp = http.delete(url).bearer_auth(token).send().await.unwrap();
    let status = resp.status();
    let val: Value = resp.json().await.unwrap();
    (status, val)
}

/// Creates an isolated `agent_mail_only` principal via `POST /v1/principals` and returns its token.
pub async fn create_agent_principal(
    http: &reqwest::Client,
    base_url: &str,
    admin_token: &str,
    name: &str,
) -> String {
    let (status, body) = post_json(
        http,
        &format!("{base_url}/v1/principals"),
        admin_token,
        json!({
            "name": name,
            "actor_kind": "ai_agent",
            "policy": { "preset": "agent_mail_only" },
            "scope": { "allowed_accounts": [] },
            "send_mode": "disabled"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    body["bearer_token"].as_str().unwrap().to_owned()
}

/// Enables an agent mailbox via `POST /v1/agent-mail/mailboxes` and returns its ID.
pub async fn enable_mailbox_http(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    handle: &str,
    display_name: &str,
    swarm_id: &str,
    capabilities: &[&str],
) -> String {
    let (status, body) = post_json(
        http,
        &format!("{base_url}/v1/agent-mail/mailboxes"),
        token,
        json!({
            "handle": handle,
            "display_name": display_name,
            "runtime": "codex",
            "session_id": format!("sess-{handle}"),
            "swarm_id": swarm_id,
            "capabilities": capabilities
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    body["id"].as_str().unwrap().to_owned()
}

/// Reads the next JSON payload from a `data:` SSE line, returning `None` on clean stream EOF.
pub async fn next_sse_json<S>(stream: &mut S, buf: &mut String) -> Option<Value>
where
    S: futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Unpin,
{
    loop {
        while let Some(pos) = buf.find('\n') {
            let line = buf[..pos].trim_end_matches('\r').to_owned();
            buf.drain(..=pos);
            if let Some(data) = line.strip_prefix("data:")
                && let Ok(val) = serde_json::from_str::<Value>(data.trim())
            {
                return Some(val);
            }
        }
        match stream.next().await {
            Some(Ok(chunk)) => buf.push_str(&String::from_utf8_lossy(&chunk)),
            Some(Err(err)) => panic!("SSE stream error: {err}"),
            None => return None,
        }
    }
}

/// Sends a Streamable HTTP JSON-RPC request to `/mcp` with optional Bearer token and session ID.
pub async fn post_mcp(
    client: &reqwest::Client,
    base_url: &str,
    token: Option<&str>,
    session_id: Option<&str>,
    body: Value,
) -> (StatusCode, Option<String>, Value) {
    let mut req = client
        .post(format!("{base_url}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-03-26")
        .json(&body);
    if let Some(tok) = token {
        req = req.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(sid) = session_id {
        req = req.header("mcp-session-id", sid);
    }

    let resp = req.send().await.expect("send /mcp request");
    let status = resp.status();
    let returned_session = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let bytes = resp.bytes().await.expect("read /mcp response body");
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, returned_session, parsed)
}
