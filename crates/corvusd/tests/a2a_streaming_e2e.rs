//! End-to-end integration tests for Google A2A v1.0 streaming & discovery endpoints
//! and the dedicated real-time Agent Mail SSE stream:
//!
//! 1. `POST /a2a/agents/{handle}/message:stream` (initial `{"task": ...}` SSE frame, CAS blob
//!    ingestion for `raw` parts, `410 Gone` for archived targets, and live `{"statusUpdate": ...}`
//!    transitions to `final: true` on concurrent recipient ack)
//! 2. `POST /a2a/agents/{handle}/tasks/{task_id}:subscribe` alongside `:cancel` and
//!    `GET /a2a/agents/{handle}/tasks` (`ListTasks` with `status`, `context_id`, `page_size`)
//! 3. `GET /v1/agent-mail/events/stream` (`Last-Event-ID`/`after_seq`, `mailbox_id`, `swarm_id`,
//!    `event_types`, ownership enforcement, and strict zero-leakage of human mail events)
//! 4. `POST /v1/agent-mail/a2a/discover` + `POST /v1/agent-mail/a2a/send` across two real local
//!    Corvus daemons (Corvus-to-Corvus cross-machine A2A roundtrip + SSRF enforcement check)

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use api_http::dto::A2A_MAILBOX_EXTENSION_URI;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use core_model::AccountId;
use corvusd::CorvusRole;
use reqwest::StatusCode;
use serde_json::{Value, json};

use common::{
    LiveTestServer, RunningDaemon, create_agent_principal, enable_mailbox_http, get_json,
    next_sse_json, post_json, seed_outbox_event,
};

#[tokio::test]
async fn a2a_message_stream_rejects_archived_target_and_streams_to_completed() {
    let server = LiveTestServer::spawn_disk("cvk_a2a_stream_admin", None).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;
    let token = create_agent_principal(&http, base, &server.admin_token, "a2a-stream-swarm").await;

    let sender_id = enable_mailbox_http(
        &http,
        base,
        &token,
        "coord-a",
        "Coordinator A",
        "swarm-stream",
        &["planning"],
    )
    .await;
    let worker_id = enable_mailbox_http(
        &http,
        base,
        &token,
        "worker-b",
        "Worker B",
        "swarm-stream",
        &["rust-review"],
    )
    .await;
    let archived_id = enable_mailbox_http(
        &http,
        base,
        &token,
        "retired-c",
        "Retired C",
        "swarm-stream",
        &[],
    )
    .await;

    let (arch_status, _) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes/{archived_id}/archive"),
        &token,
        json!({}),
    )
    .await;
    assert_eq!(arch_status, StatusCode::OK);

    // 1. Streaming to an archived target must return 410 Gone before opening SSE.
    let (gone_status, gone_problem) = post_json(
        &http,
        &format!("{base}/a2a/agents/retired-c/message:stream"),
        &token,
        json!({
            "message": { "role": "ROLE_USER", "parts": [{ "text": "Should fail with 410" }] },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": &sender_id } }
        }),
    )
    .await;
    assert_eq!(gone_status, StatusCode::GONE);
    assert_eq!(gone_problem["error_code"], "agent_mailbox.archived");

    // 2. POST /a2a/agents/worker-b/message:stream with text + base64 raw part -> initial
    //    {"task": ...} frame and live {"statusUpdate": ..., "final": true} on concurrent ack.
    let raw_b64 = BASE64_STANDARD.encode(b"fn main() { println!(\"hello a2a stream\"); }\n");
    let stream_resp = http
        .post(format!("{base}/a2a/agents/worker-b/message:stream"))
        .bearer_auth(&token)
        .json(&json!({
            "message": {
                "messageId": "stream-msg-1",
                "role": "ROLE_USER",
                "parts": [
                    { "text": "Review streamed file", "mediaType": "text/plain" },
                    { "raw": raw_b64, "filename": "main.rs", "mediaType": "text/x-rust" }
                ]
            },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": &sender_id } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stream_resp.status(), StatusCode::OK);
    assert!(
        stream_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("text/event-stream"))
    );

    let mut sse_stream = stream_resp.bytes_stream();
    let mut sse_buf = String::new();
    let first_frame = tokio::time::timeout(
        Duration::from_secs(5),
        next_sse_json(&mut sse_stream, &mut sse_buf),
    )
    .await
    .expect("initial A2A task frame timeout")
    .expect("initial A2A task frame");

    let task1 = first_frame["task"].as_object().expect("initial task");
    let task1_id = task1["id"].as_str().unwrap().to_owned();
    let task1_ctx = task1["contextId"].as_str().unwrap().to_owned();
    assert!(task1_id.starts_with("atk_"));
    assert_eq!(task1["status"]["state"], "TASK_STATE_SUBMITTED");

    let ack_handle = spawn_worker_read_and_ack(
        http.clone(),
        base.clone(),
        token.clone(),
        worker_id,
        task1_id.clone(),
    );

    let mut status_updates = Vec::<Value>::new();
    let stream_res = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = next_sse_json(&mut sse_stream, &mut sse_buf).await {
            if let Some(update) = frame.get("statusUpdate") {
                status_updates.push(update.clone());
            }
        }
    })
    .await;
    assert!(
        stream_res.is_ok(),
        "stream close timeout: {status_updates:?}"
    );
    ack_handle.await.unwrap();

    let final_update = status_updates.last().expect("statusUpdate frame");
    assert_eq!(final_update["taskId"], task1_id);
    assert_eq!(final_update["contextId"], task1_ctx);
    assert_eq!(final_update["status"]["state"], "TASK_STATE_COMPLETED");
    assert_eq!(final_update["final"], true);
}

fn spawn_worker_read_and_ack(
    http: reqwest::Client,
    base: String,
    token: String,
    worker_id: String,
    task_id: String,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (st, items) = get_json(
            &http,
            &format!("{base}/v1/agent-mail/mailboxes/{worker_id}/inbox?unread_only=true&mark_delivered=false"),
            &token,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let item = items
            .as_array()
            .unwrap()
            .iter()
            .find(|it| it["message"]["task_id"].as_str() == Some(task_id.as_str()))
            .expect("streamed A2A task in worker inbox");
        assert!(
            item["message"]["parts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["type"] == "blob_ref" && p["filename"] == "main.rs")
        );
        let did = item["delivery"]["id"].as_str().unwrap();

        let (rs, _) = post_json(
            &http,
            &format!("{base}/v1/agent-mail/deliveries/{did}/read"),
            &token,
            json!({}),
        )
        .await;
        assert_eq!(rs, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let (as_, _) = post_json(
            &http,
            &format!("{base}/v1/agent-mail/deliveries/{did}/ack"),
            &token,
            json!({}),
        )
        .await;
        assert_eq!(as_, StatusCode::OK);
    })
}

#[tokio::test]
async fn a2a_subscribe_cancel_and_list_tasks_filters_e2e() {
    let server = LiveTestServer::spawn_disk("cvk_a2a_list_admin", None).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;
    let token = create_agent_principal(&http, base, &server.admin_token, "a2a-list-swarm").await;

    let sender_id = enable_mailbox_http(
        &http,
        base,
        &token,
        "coord-l",
        "Coordinator L",
        "swarm-list",
        &[],
    )
    .await;
    let worker_id = enable_mailbox_http(
        &http,
        base,
        &token,
        "worker-l",
        "Worker L",
        "swarm-list",
        &[],
    )
    .await;

    // 1. Create task1 and ack it so it reaches TASK_STATE_COMPLETED.
    let (s1, task1) = post_json(
        &http,
        &format!("{base}/a2a/agents/worker-l/message:send"),
        &token,
        json!({
            "message": { "role": "ROLE_USER", "parts": [{ "text": "Task to complete" }] },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": &sender_id } }
        }),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    let task1_id = task1["id"].as_str().unwrap().to_owned();
    let (_, inbox) = get_json(
        &http,
        &format!("{base}/v1/agent-mail/mailboxes/{worker_id}/inbox?unread_only=true"),
        &token,
    )
    .await;
    let did1 = inbox.as_array().unwrap()[0]["delivery"]["id"]
        .as_str()
        .unwrap();
    let (ack_st, _) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/deliveries/{did1}/ack"),
        &token,
        json!({}),
    )
    .await;
    assert_eq!(ack_st, StatusCode::OK);

    // 2. Create task2 with custom contextId, subscribe via :subscribe, and cancel concurrently via :cancel.
    let (s2, task2) = post_json(
        &http,
        &format!("{base}/a2a/agents/worker-l/message:send"),
        &token,
        json!({
            "message": {
                "messageId": "sub-msg-2",
                "role": "ROLE_USER",
                "contextId": "custom-ctx-2",
                "parts": [{ "text": "Long running task to be canceled" }]
            },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": &sender_id } }
        }),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    let task2_id = task2["id"].as_str().unwrap().to_owned();

    let sub_resp = http
        .post(format!(
            "{base}/a2a/agents/worker-l/tasks/{task2_id}:subscribe"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(sub_resp.status(), StatusCode::OK);

    let mut sub_stream = sub_resp.bytes_stream();
    let mut sub_buf = String::new();
    let sub_initial = tokio::time::timeout(
        Duration::from_secs(5),
        next_sse_json(&mut sub_stream, &mut sub_buf),
    )
    .await
    .expect(":subscribe initial frame timeout")
    .expect(":subscribe initial frame");
    assert_eq!(sub_initial["task"]["id"], task2_id);
    assert_eq!(
        sub_initial["task"]["status"]["state"],
        "TASK_STATE_SUBMITTED"
    );

    let (cancel_http, cancel_url, cancel_token) = (
        http.clone(),
        format!("{base}/a2a/agents/worker-l/tasks/{task2_id}:cancel"),
        token.clone(),
    );
    let cancel_handle = tokio::spawn(async move {
        let (st, body) = post_json(&cancel_http, &cancel_url, &cancel_token, json!({})).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["status"]["state"], "TASK_STATE_CANCELED");
    });

    let mut sub_updates = Vec::<Value>::new();
    let sub_res = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = next_sse_json(&mut sub_stream, &mut sub_buf).await {
            if let Some(update) = frame.get("statusUpdate") {
                sub_updates.push(update.clone());
            }
        }
    })
    .await;
    assert!(sub_res.is_ok(), ":subscribe close timeout: {sub_updates:?}");
    cancel_handle.await.unwrap();

    let sub_final = sub_updates.last().expect(":subscribe terminal update");
    assert_eq!(sub_final["taskId"], task2_id);
    assert_eq!(sub_final["status"]["state"], "TASK_STATE_CANCELED");
    assert_eq!(sub_final["final"], true);

    // 3. Create task3 (SUBMITTED) and verify ListTasks filters (all, status, context_id, page_size).
    let (s3, task3) = post_json(
        &http,
        &format!("{base}/a2a/agents/worker-l/message:send"),
        &token,
        json!({
            "message": { "role": "ROLE_USER", "parts": [{ "text": "Pending submitted task" }] },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": &sender_id } }
        }),
    )
    .await;
    assert_eq!(s3, StatusCode::OK);
    let task3_id = task3["id"].as_str().unwrap().to_owned();

    let (st_all, list_all) =
        get_json(&http, &format!("{base}/a2a/agents/worker-l/tasks"), &token).await;
    assert_eq!(st_all, StatusCode::OK);
    assert_eq!(list_all["totalSize"], 3);
    let listed_ids: BTreeSet<&str> = list_all["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["id"].as_str())
        .collect();
    assert!(listed_ids.contains(task1_id.as_str()));
    assert!(listed_ids.contains(task2_id.as_str()));
    assert!(listed_ids.contains(task3_id.as_str()));

    let (_, list_completed) = get_json(
        &http,
        &format!("{base}/a2a/agents/worker-l/tasks?status=TASK_STATE_COMPLETED"),
        &token,
    )
    .await;
    assert_eq!(list_completed["totalSize"], 1);
    assert_eq!(list_completed["tasks"][0]["id"], task1_id);

    let (_, list_ctx) = get_json(
        &http,
        &format!("{base}/a2a/agents/worker-l/tasks?context_id=custom-ctx-2"),
        &token,
    )
    .await;
    assert_eq!(list_ctx["totalSize"], 1);
    assert_eq!(list_ctx["tasks"][0]["id"], task2_id);

    let (_, list_paged) = get_json(
        &http,
        &format!("{base}/a2a/agents/worker-l/tasks?page_size=2"),
        &token,
    )
    .await;
    assert_eq!(list_paged["totalSize"], 3);
    assert_eq!(list_paged["tasks"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn dedicated_agent_mail_sse_stream_delivers_live_events_and_never_leaks_human_mail() {
    let server = LiveTestServer::spawn_disk("cvk_am_stream_admin", None).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    // Seed a human account and pre-existing human-plane outbox event.
    let (acc_st, human_acc) = post_json(
        &http,
        &format!("{base}/v1/accounts"),
        &server.admin_token,
        json!({
            "display_name": "Human Inbox",
            "primary_email": "human@example.com",
            "provider_hint": "imap"
        }),
    )
    .await;
    assert_eq!(acc_st, StatusCode::CREATED);
    let human_acc_id: AccountId = human_acc["id"].as_str().unwrap().parse().unwrap();
    seed_outbox_event(
        &server.engine,
        &server.broadcaster,
        "message.received",
        Some(human_acc_id),
        "message",
        "msg_human_secret_pre",
        json!({ "subject": "Top secret payroll" }),
    )
    .await;

    let token_a = create_agent_principal(&http, base, &server.admin_token, "agent-a").await;
    let token_b = create_agent_principal(&http, base, &server.admin_token, "agent-b").await;

    let alpha_1 =
        enable_mailbox_http(&http, base, &token_a, "alpha-1", "A1", "swarm-alpha", &[]).await;
    let alpha_2 =
        enable_mailbox_http(&http, base, &token_a, "alpha-2", "A2", "swarm-alpha", &[]).await;
    let beta_1 =
        enable_mailbox_http(&http, base, &token_a, "beta-1", "B1", "swarm-beta", &[]).await;
    let beta_2 =
        enable_mailbox_http(&http, base, &token_a, "beta-2", "B2", "swarm-beta", &[]).await;
    let gamma_1 =
        enable_mailbox_http(&http, base, &token_b, "gamma-1", "G1", "swarm-gamma", &[]).await;
    let gamma_2 =
        enable_mailbox_http(&http, base, &token_b, "gamma-2", "G2", "swarm-gamma", &[]).await;

    // Ownership enforcement: principal A cannot subscribe to principal B's mailbox_id -> 403.
    let (forbid_st, _) = get_json(
        &http,
        &format!("{base}/v1/agent-mail/events/stream?mailbox_id={gamma_1}"),
        &token_a,
    )
    .await;
    assert_eq!(forbid_st, StatusCode::FORBIDDEN);

    let sse_resp = http
        .get(format!(
            "{base}/v1/agent-mail/events/stream?swarm_id=swarm-alpha&event_types=agent_mail.message.sent"
        ))
        .bearer_auth(&token_a)
        .header("Last-Event-ID", "0")
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // Even admin (holding full human + agent capabilities) must never receive human events here.
    let admin_sse_resp = http
        .get(format!("{base}/v1/agent-mail/events/stream?after_seq=0"))
        .bearer_auth(&server.admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_sse_resp.status(), StatusCode::OK);

    let mut stream_a = sse_resp.bytes_stream();
    let mut buf_a = String::new();
    let mut stream_admin = admin_sse_resp.bytes_stream();
    let mut buf_admin = String::new();

    let (emit_http, emit_base, emit_engine, emit_broadcaster) = (
        http.clone(),
        base.clone(),
        server.engine.clone(),
        Arc::clone(&server.broadcaster),
    );
    let (emit_a1, emit_a2) = (alpha_1.clone(), alpha_2.clone());
    let expected_msg_handle = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        seed_outbox_event(
            &emit_engine,
            &emit_broadcaster,
            "message.sent",
            Some(human_acc_id),
            "message",
            "msg_human_secret_live",
            json!({ "subject": "Confidential board memo" }),
        )
        .await;
        let _ = post_json(
            &emit_http,
            &format!("{emit_base}/v1/agent-mail/messages"),
            &token_b,
            json!({ "sender_mailbox_id": gamma_1, "to": [gamma_2], "parts": [{ "type": "text", "text": "B" }] }),
        )
        .await;
        let _ = post_json(
            &emit_http,
            &format!("{emit_base}/v1/agent-mail/messages"),
            &token_a,
            json!({ "sender_mailbox_id": beta_1, "to": [beta_2], "parts": [{ "type": "text", "text": "Beta" }] }),
        )
        .await;
        let (st, body) = post_json(
            &emit_http,
            &format!("{emit_base}/v1/agent-mail/messages"),
            &token_a,
            json!({ "sender_mailbox_id": emit_a1, "to": [emit_a2], "parts": [{ "type": "text", "text": "Alpha!" }] }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        body["message"]["id"].as_str().unwrap().to_owned()
    });

    let received_a = tokio::time::timeout(
        Duration::from_secs(5),
        next_sse_json(&mut stream_a, &mut buf_a),
    )
    .await
    .expect("principal A live event timeout")
    .expect("principal A live event");
    let expected_alpha_msg_id = expected_msg_handle.await.unwrap();

    assert_eq!(received_a["event_type"], "agent_mail.message.sent");
    assert_eq!(received_a["resource_id"], expected_alpha_msg_id);
    assert_eq!(received_a["payload"]["sender_mailbox_id"], alpha_1);
    assert_eq!(received_a["payload"]["recipient_mailbox_ids"][0], alpha_2);

    let mut admin_events = Vec::<Value>::new();
    let admin_res = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = next_sse_json(&mut stream_admin, &mut buf_admin).await {
            let done = ev["resource_id"].as_str() == Some(expected_alpha_msg_id.as_str());
            admin_events.push(ev);
            if done {
                break;
            }
        }
    })
    .await;
    assert!(admin_res.is_ok(), "admin stream timeout: {admin_events:?}");
    assert!(!admin_events.is_empty());
    assert!(
        admin_events.iter().all(|ev| {
            ev["event_type"]
                .as_str()
                .is_some_and(|et| et.starts_with("agent_mail."))
        }),
        "dedicated agent-mail SSE must never leak human events: {admin_events:?}"
    );
}

#[tokio::test]
async fn corvus_to_corvus_outbound_a2a_discover_and_send_roundtrip_and_ssrf_guard() {
    let admin_b_token = "cvk_daemon_b_admin";
    let daemon_b = RunningDaemon::spawn(CorvusRole::All, admin_b_token, "daemon-b-worker").await;
    let base_b = daemon_b.base_url.clone();

    let server_a =
        LiveTestServer::spawn_disk("cvk_daemon_a_admin", Some(reqwest::Client::new())).await;
    let server_c = LiveTestServer::spawn_disk("cvk_daemon_c_admin", None).await;
    let http = reqwest::Client::new();

    let token_a =
        create_agent_principal(&http, &server_a.base_url, &server_a.admin_token, "origin-a").await;
    let alpha_id = enable_mailbox_http(
        &http,
        &server_a.base_url,
        &token_a,
        "alpha-coord",
        "Alpha Coordinator",
        "swarm-cross",
        &["orchestration"],
    )
    .await;

    let token_b = create_agent_principal(&http, &base_b, admin_b_token, "remote-b").await;
    let beta_id = enable_mailbox_http(
        &http,
        &base_b,
        &token_b,
        "beta-worker",
        "Beta Remote Worker",
        "swarm-remote",
        &["rust-audit", "a2a-bridge"],
    )
    .await;
    let token_c =
        create_agent_principal(&http, &server_c.base_url, &server_c.admin_token, "ssrf-c").await;

    // 1. Outbound A2A discovery: Daemon A -> Daemon B Hub Card, per-agent card, and exact .json URL.
    let (hub_st, hub_card) = post_json(
        &http,
        &format!("{}/v1/agent-mail/a2a/discover", server_a.base_url),
        &token_a,
        json!({ "agent_url": &base_b }),
    )
    .await;
    assert_eq!(hub_st, StatusCode::OK);
    assert_eq!(hub_card["name"], "Corvus Agent Mail Hub");
    assert!(
        hub_card["capabilities"]["extensions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ext| ext["uri"] == A2A_MAILBOX_EXTENSION_URI)
    );

    let (agent_st, beta_card) = post_json(
        &http,
        &format!("{}/v1/agent-mail/a2a/discover", server_a.base_url),
        &token_a,
        json!({
            "agent_url": format!("{base_b}/a2a/agents/beta-worker"),
            "bearer_token": &token_b
        }),
    )
    .await;
    assert_eq!(agent_st, StatusCode::OK);
    assert_eq!(beta_card["name"], "Beta Remote Worker");
    let beta_skills: BTreeSet<&str> = beta_card["skills"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["id"].as_str())
        .collect();
    assert!(beta_skills.contains("rust-audit"));
    assert!(beta_skills.contains("a2a-bridge"));

    let (exact_st, _) = post_json(
        &http,
        &format!("{}/v1/agent-mail/a2a/discover", server_a.base_url),
        &token_a,
        json!({ "agent_url": format!("{base_b}/.well-known/agent-card.json") }),
    )
    .await;
    assert_eq!(exact_st, StatusCode::OK);

    // 2. Outbound A2A send: Daemon A (@alpha-coord) -> Daemon B (@beta-worker).
    let (send_st, remote_task) = post_json(
        &http,
        &format!("{}/v1/agent-mail/a2a/send", server_a.base_url),
        &token_a,
        json!({
            "agent_url": format!("{base_b}/a2a/agents/beta-worker"),
            "sender_mailbox_id": &alpha_id,
            "text": "Cross-machine security audit request from Daemon A",
            "data": { "repo": "corvus/mail-client", "pr": 42 },
            "bearer_token": &token_b,
            "return_immediately": true
        }),
    )
    .await;
    assert_eq!(send_st, StatusCode::OK);
    let remote_task_id = remote_task["id"].as_str().unwrap().to_owned();
    assert!(remote_task_id.starts_with("atk_"));
    assert_eq!(remote_task["status"]["state"], "TASK_STATE_SUBMITTED");

    // 3. Verify Daemon B delivered the message and auto-provisioned @alpha-coord, then ack.
    let (inbox_st, beta_inbox) = get_json(
        &http,
        &format!("{base_b}/v1/agent-mail/mailboxes/{beta_id}/inbox?unread_only=true"),
        &token_b,
    )
    .await;
    assert_eq!(inbox_st, StatusCode::OK);
    let delivered_item = beta_inbox
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["message"]["task_id"].as_str() == Some(remote_task_id.as_str()))
        .expect("cross-daemon A2A message in Daemon B inbox");
    assert_eq!(delivered_item["message"]["sender_handle"], "alpha-coord");
    assert_eq!(
        delivered_item["message"]["sender_context"]["runtime"],
        "a2a_remote"
    );
    let parts = delivered_item["message"]["parts"].as_array().unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[1]["data"]["pr"], 42);

    let remote_did = delivered_item["delivery"]["id"].as_str().unwrap();
    let (ack_st, _) = post_json(
        &http,
        &format!("{base_b}/v1/agent-mail/deliveries/{remote_did}/ack"),
        &token_b,
        json!({}),
    )
    .await;
    assert_eq!(ack_st, StatusCode::OK);

    let (task_st, remote_task_after) = get_json(
        &http,
        &format!("{base_b}/a2a/agents/beta-worker/tasks/{remote_task_id}"),
        &token_b,
    )
    .await;
    assert_eq!(task_st, StatusCode::OK);
    assert_eq!(remote_task_after["status"]["state"], "TASK_STATE_COMPLETED");

    // 4. Default production SSRF policy on Daemon C blocks loopback & IMDS.
    let (ssrf_d_st, ssrf_d_body) = post_json(
        &http,
        &format!("{}/v1/agent-mail/a2a/discover", server_c.base_url),
        &token_c,
        json!({ "agent_url": &base_b }),
    )
    .await;
    assert_eq!(ssrf_d_st, StatusCode::BAD_REQUEST);
    assert_eq!(ssrf_d_body["error_code"], "a2a.ssrf_blocked");

    let (ssrf_s_st, ssrf_s_body) = post_json(
        &http,
        &format!("{}/v1/agent-mail/a2a/send", server_c.base_url),
        &token_c,
        json!({
            "agent_url": "http://169.254.169.254/latest/meta-data",
            "text": "SSRF probe"
        }),
    )
    .await;
    assert_eq!(ssrf_s_st, StatusCode::BAD_REQUEST);
    assert_eq!(ssrf_s_body["error_code"], "a2a.ssrf_blocked");

    daemon_b.shutdown().await;
}
