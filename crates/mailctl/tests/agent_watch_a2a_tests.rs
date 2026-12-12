//! Integration tests for `mailctl agent watch` live Agent Mail SSE feed
//! and `mailctl agent a2a` discovery, outbound messaging, and CSPRNG spotlighting.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::convert::Infallible;
use std::process::Command as StdCommand;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event as SseEvent, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use core_model::spotlighting::{
    ANTI_INJECTION_BOUNDARY_NOTICE, SPOTLIGHT_CLOSE_PREFIX, SPOTLIGHT_OPEN_PREFIX,
};
use mailctl::{AgentA2aCommand, AgentCommand, Cli, Command, EXIT_USAGE_OR_VALIDATION};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use common::TestEnv;

#[derive(Clone, Default)]
struct MockStreamA2aState {
    watch_calls: Arc<Mutex<Vec<RecordedWatchCall>>>,
    a2a_calls: Arc<Mutex<Vec<(String, Value)>>>,
}

#[derive(Debug, Clone)]
struct RecordedWatchCall {
    params: Value,
    authorization: Option<String>,
    last_event_id: Option<String>,
}

async fn start_mock_stream_a2a_server() -> (String, MockStreamA2aState) {
    let state = MockStreamA2aState::default();
    let app = Router::new()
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

async fn handle_mock_agent_watch(
    State(st): State<MockStreamA2aState>,
    headers: HeaderMap,
    Query(params): Query<Value>,
) -> Sse<impl futures::Stream<Item = Result<SseEvent, Infallible>>> {
    let hdr = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
    };
    st.watch_calls.lock().await.push(RecordedWatchCall {
        params,
        authorization: hdr("authorization"),
        last_event_id: hdr("last-event-id"),
    });

    let events = [
        (
            "11",
            "agent_mail.message.sent",
            r#"{"seq":11,"event_type":"agent_mail.message.sent","mailbox_id":"amx_1"}"#,
        ),
        (
            "12",
            "agent_mail.delivery.acked",
            r#"{"seq":12,"event_type":"agent_mail.delivery.acked","mailbox_id":"amx_1"}"#,
        ),
        (
            "13",
            "agent_mail.mailbox.resumed",
            r#"{"seq":13,"event_type":"agent_mail.mailbox.resumed","mailbox_id":"amx_1"}"#,
        ),
    ]
    .into_iter()
    .map(|(id, event, data)| {
        Ok::<SseEvent, Infallible>(SseEvent::default().id(id).event(event).data(data))
    })
    .collect::<Vec<_>>();
    Sse::new(futures::stream::iter(events))
}

async fn handle_mock_a2a_discover(
    State(st): State<MockStreamA2aState>,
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
    State(st): State<MockStreamA2aState>,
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
async fn mailctl_agent_watch_cli_parsing_and_roundtrip() {
    let (base_url, state) = start_mock_stream_a2a_server().await;
    let env = TestEnv::new(base_url, Some("cvk_watch_tok"));

    let watch_args = [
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
    ];
    let parsed_watch =
        Cli::try_parse_from(std::iter::once("mailctl").chain(watch_args.iter().copied())).unwrap();
    assert!(matches!(
        parsed_watch.command,
        Command::Agent {
            action: AgentCommand::Watch {
                after_seq: Some(10),
                max_events: Some(2),
                ..
            }
        }
    ));

    let watch_bytes = env.run_cli_bytes(&watch_args).await.unwrap();
    let watch_lines: Vec<Value> = String::from_utf8(watch_bytes)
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
}

#[tokio::test]
async fn mailctl_agent_a2a_discover_send_and_validation_roundtrip() {
    let (base_url, state) = start_mock_stream_a2a_server().await;
    let env = TestEnv::new(base_url, Some("cvk_a2a_tok"));
    let remote_tok_file = env.tmp.path().join("remote-a2a.tok");
    std::fs::write(&remote_tok_file, "a2a_remote_secret_token\n").unwrap();

    let discover_args = [
        "agent",
        "a2a",
        "discover",
        "https://peer.example.com/a2a/agents/reviewer",
    ];
    let parsed_disc =
        Cli::try_parse_from(std::iter::once("mailctl").chain(discover_args.iter().copied()))
            .unwrap();
    assert!(matches!(
        parsed_disc.command,
        Command::Agent {
            action: AgentCommand::A2a {
                action: AgentA2aCommand::Discover { .. }
            }
        }
    ));
    let card = env.run_cli_json(&discover_args).await;
    assert_eq!(card["name"], "Remote Peer Agent");

    let task = env
        .run_cli_json(&[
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
        .await;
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
    drop(a2a_calls);

    let err = env
        .run_cli_err(&["agent", "a2a", "send", "https://peer.example.com"])
        .await;
    assert_eq!(err.exit_code(), EXIT_USAGE_OR_VALIDATION);

    let bad_scheme = env
        .run_cli_err(&["agent", "a2a", "discover", "file:///etc/passwd"])
        .await;
    assert_eq!(bad_scheme.exit_code(), EXIT_USAGE_OR_VALIDATION);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a2a_discover_and_send_spotlight_via_flag_and_env() {
    let (base_url, _state) = start_mock_stream_a2a_server().await;
    let env = TestEnv::new(&base_url, Some("cvk_a2a_tok"));
    let bin = env!("CARGO_BIN_EXE_mailctl");

    let discover_json = env
        .run_cli_json(&[
            "--spotlight",
            "agent",
            "a2a",
            "discover",
            "https://peer.example.com/a2a/agents/reviewer",
        ])
        .await;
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
            .all(|k| k.starts_with(d_open) && k.ends_with(d_close))
    );
    let name_val = d_map
        .iter()
        .find_map(|(k, v)| k.contains("\nname\n").then_some(v))
        .unwrap()
        .as_str()
        .unwrap();
    assert!(name_val.starts_with(d_open) && name_val.contains("Remote Peer Agent"));

    let send_json = env
        .run_cli_json(&[
            "--spotlight",
            "agent",
            "a2a",
            "send",
            "https://peer.example.com/a2a/agents/reviewer",
            "--text",
            "Verify build",
        ])
        .await;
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

    let env_discover = StdCommand::new(bin)
        .args([
            "--url",
            &base_url,
            "--token",
            "cvk_a2a_tok",
            "--credentials-file",
            env.creds.to_str().unwrap(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_watch_spotlights_each_sse_frame_via_flag_and_env() {
    let (base_url, _state) = start_mock_stream_a2a_server().await;
    let env = TestEnv::new(&base_url, Some("cvk_watch_tok"));
    let bin = env!("CARGO_BIN_EXE_mailctl");

    let watch_bytes = env
        .run_cli_bytes(&[
            "--spotlight",
            "agent",
            "watch",
            "--mailbox-id",
            "amx_1",
            "--max-events",
            "2",
        ])
        .await
        .unwrap();
    let watch_frames: Vec<Value> = String::from_utf8(watch_bytes)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(watch_frames.len(), 2);
    assert_ne!(
        watch_frames[0]["spotlighting"]["nonce"], watch_frames[1]["spotlighting"]["nonce"],
        "each SSE watch frame must receive a fresh nonce"
    );
    for frame in &watch_frames {
        let open = frame["spotlighting"]["open_delimiter"].as_str().unwrap();
        let data_map = frame["data"].as_object().unwrap();
        assert!(data_map.keys().all(|k| k.starts_with(open)));
    }

    let env_watch = StdCommand::new(bin)
        .args([
            "--url",
            &base_url,
            "--token",
            "cvk_watch_tok",
            "--credentials-file",
            env.creds.to_str().unwrap(),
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
}
