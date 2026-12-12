//! Shared mock HTTP server for Agent Mail CLI, hook, and reconciler integration tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Clone, Default)]
pub struct MockAgentState {
    pub request_count: Arc<AtomicUsize>,
    pub calls: Arc<Mutex<Vec<(String, String, Value)>>>,
    pub resume_unread: Arc<AtomicUsize>,
    pub resume_pending_ack: Arc<AtomicUsize>,
}

impl MockAgentState {
    async fn record(&self, method: &str, path: &str, body: Value) {
        self.request_count.fetch_add(1, Ordering::SeqCst);
        self.calls
            .lock()
            .await
            .push((method.to_owned(), path.to_owned(), body));
    }
}

pub async fn start_agent_mock_server() -> (String, MockAgentState) {
    let state = MockAgentState::default();
    state.resume_unread.store(2, Ordering::SeqCst);
    state.resume_pending_ack.store(1, Ordering::SeqCst);

    let app = Router::new()
        .route(
            "/v1/agent-mail/mailboxes",
            post(
                |State(st): State<MockAgentState>, Json(body): Json<Value>| async move {
                    st.record("POST", "/v1/agent-mail/mailboxes", body.clone())
                        .await;
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "amx_01test",
                            "handle": body["handle"],
                            "runtime": body["runtime"],
                            "session_id": body["session_id"],
                            "workspace_root": body["workspace_root"],
                            "transcript_path": body["transcript_path"],
                            "status": "active",
                            "liveness": "online"
                        })),
                    )
                },
            )
            .get(
                |State(st): State<MockAgentState>, Query(params): Query<Value>| async move {
                    st.record("GET", "/v1/agent-mail/mailboxes", params).await;
                    Json(json!([
                        { "id": "amx_01test", "handle": "builder", "runtime": "agy", "status": "active" }
                    ]))
                },
            ),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}",
            get(
                |State(st): State<MockAgentState>, AxumPath(id): AxumPath<String>| async move {
                    st.record("GET", &format!("/v1/agent-mail/mailboxes/{id}"), Value::Null)
                        .await;
                    Json(json!({ "id": id, "handle": "builder", "status": "active" }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/resume",
            post(
                |State(st): State<MockAgentState>, AxumPath(id): AxumPath<String>| async move {
                    st.record(
                        "POST",
                        &format!("/v1/agent-mail/mailboxes/{id}/resume"),
                        Value::Null,
                    )
                    .await;
                    let unread = st.resume_unread.load(Ordering::SeqCst);
                    let pending_ack = st.resume_pending_ack.load(Ordering::SeqCst);
                    Json(json!({
                        "mailbox": { "id": id, "handle": "builder", "status": "active" },
                        "unread_count": unread,
                        "pending_ack_count": pending_ack,
                        "overdue_ack_count": 0,
                        "interrupt_count": 1,
                        "recent_unread": [
                            {
                                "delivery": { "id": "adl_01", "state": "delivered" },
                                "message": {
                                    "id": "ams_01",
                                    "thread_id": "ath_01",
                                    "sender_handle": "reviewer",
                                    "priority": "high",
                                    "subject": "Please review patch"
                                }
                            }
                        ]
                    }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/deactivate",
            post(
                |State(st): State<MockAgentState>, AxumPath(id): AxumPath<String>| async move {
                    st.record(
                        "POST",
                        &format!("/v1/agent-mail/mailboxes/{id}/deactivate"),
                        Value::Null,
                    )
                    .await;
                    Json(json!({ "id": id, "status": "dormant" }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/archive",
            post(
                |State(st): State<MockAgentState>, AxumPath(id): AxumPath<String>| async move {
                    st.record(
                        "POST",
                        &format!("/v1/agent-mail/mailboxes/{id}/archive"),
                        Value::Null,
                    )
                    .await;
                    Json(json!({ "id": id, "status": "archived" }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/heartbeat",
            post(
                |State(st): State<MockAgentState>,
                 AxumPath(id): AxumPath<String>,
                 Json(body): Json<Value>| async move {
                    st.record(
                        "POST",
                        &format!("/v1/agent-mail/mailboxes/{id}/heartbeat"),
                        body,
                    )
                    .await;
                    Json(json!({
                        "mailbox": { "id": id, "status": "active" },
                        "unread_count": 0,
                        "pending_ack_count": 0,
                        "overdue_ack_count": 0,
                        "interrupt_count": 0
                    }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/messages",
            post(
                |State(st): State<MockAgentState>, Json(body): Json<Value>| async move {
                    st.record("POST", "/v1/agent-mail/messages", body.clone())
                        .await;
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "message": { "id": "ams_01", "thread_id": "ath_01", "subject": body["subject"] },
                            "deliveries": [{ "id": "adl_01", "state": "queued" }],
                            "idempotent_replay": false
                        })),
                    )
                },
            ),
        )
        .route(
            "/v1/agent-mail/mailboxes/{id}/inbox",
            get(
                |State(st): State<MockAgentState>,
                 AxumPath(id): AxumPath<String>,
                 Query(params): Query<Value>| async move {
                    st.record(
                        "GET",
                        &format!("/v1/agent-mail/mailboxes/{id}/inbox"),
                        params,
                    )
                    .await;
                    Json(json!([{ "delivery": { "id": "adl_01" }, "message": { "id": "ams_01" } }]))
                },
            ),
        )
        .route(
            "/v1/agent-mail/threads/{id}",
            get(
                |State(st): State<MockAgentState>,
                 AxumPath(id): AxumPath<String>,
                 Query(params): Query<Value>| async move {
                    st.record("GET", &format!("/v1/agent-mail/threads/{id}"), params)
                        .await;
                    Json(json!({ "thread_id": id, "messages": [], "deliveries": [] }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/deliveries/{id}/ack",
            post(
                |State(st): State<MockAgentState>, AxumPath(id): AxumPath<String>| async move {
                    st.record(
                        "POST",
                        &format!("/v1/agent-mail/deliveries/{id}/ack"),
                        Value::Null,
                    )
                    .await;
                    Json(json!({ "id": id, "state": "acked" }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/deliveries/{id}/nack",
            post(
                |State(st): State<MockAgentState>,
                 AxumPath(id): AxumPath<String>,
                 Json(body): Json<Value>| async move {
                    st.record(
                        "POST",
                        &format!("/v1/agent-mail/deliveries/{id}/nack"),
                        body,
                    )
                    .await;
                    Json(json!({ "id": id, "state": "nacked" }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/deliveries/{id}/read",
            post(
                |State(st): State<MockAgentState>, AxumPath(id): AxumPath<String>| async move {
                    st.record(
                        "POST",
                        &format!("/v1/agent-mail/deliveries/{id}/read"),
                        Value::Null,
                    )
                    .await;
                    Json(json!({ "id": id, "state": "read" }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/channels",
            post(
                |State(st): State<MockAgentState>, Json(body): Json<Value>| async move {
                    st.record("POST", "/v1/agent-mail/channels", body.clone())
                        .await;
                    (
                        StatusCode::CREATED,
                        Json(json!({ "id": "ach_01", "slug": body["slug"] })),
                    )
                },
            )
            .get(
                |State(st): State<MockAgentState>, Query(params): Query<Value>| async move {
                    st.record("GET", "/v1/agent-mail/channels", params).await;
                    Json(json!([{ "id": "ach_01", "slug": "build" }]))
                },
            ),
        )
        .route(
            "/v1/agent-mail/channels/{id}/members",
            post(
                |State(st): State<MockAgentState>,
                 AxumPath(id): AxumPath<String>,
                 Json(body): Json<Value>| async move {
                    st.record(
                        "POST",
                        &format!("/v1/agent-mail/channels/{id}/members"),
                        body,
                    )
                    .await;
                    Json(json!({ "id": id, "member_mailbox_ids": ["amx_01test"] }))
                },
            ),
        )
        .route(
            "/v1/agent-mail/channels/{id}/members/{mbx}",
            delete(
                |State(st): State<MockAgentState>,
                 AxumPath((id, mbx)): AxumPath<(String, String)>| async move {
                    st.record(
                        "DELETE",
                        &format!("/v1/agent-mail/channels/{id}/members/{mbx}"),
                        Value::Null,
                    )
                    .await;
                    Json(json!({ "id": id, "member_mailbox_ids": [] }))
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}
