//! End-to-end security & reliability regressions for A2A projection, outbound gateway,
//! A2A SSE streaming, and the dedicated Agent Mail SSE event stream:
//! - Shared cumulative 4 MiB inline budget across `GET /a2a/agents/{handle}/tasks`,
//!   pre-blob `MAX_MESSAGE_PARTS` and `thread_id` participation enforcement
//! - Outbound A2A blocks plaintext `http://` bearer token leakage (`400 a2a.https_required`)
//!   unless `allow_http_scheme` is `true` and the host is explicitly allowlisted
//! - A2A `message:stream` omits `status.message` (`nack_reason`) and `delivery_ids` for
//!   send-only callers and never emits `artifactUpdate` frames
//! - `GET /v1/agent-mail/events/stream` drains multi-page replay (> 256 events) without loss
//!   and immediately terminates live delivery when a principal is revoked

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use api_http::dto::A2A_MAILBOX_EXTENSION_URI;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use core_model::{AccountId, AgentTaskId, PermissionPreset, PermissionSet, PolicyLayer};
use engine::agent_mail::MAX_MESSAGE_PARTS;
use engine::hash_bearer_token;
use reqwest::StatusCode;
use runtime_net::IpPolicy;
use serde_json::json;

use common::{
    LiveTestServer, get_json, insert_agent_principal, insert_mailbox, next_sse_json, post_json,
    seed_outbox_event,
};

#[tokio::test]
async fn a2a_list_tasks_enforces_shared_inline_blob_budget() {
    let server = LiveTestServer::spawn_with_ip_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let alice_tok = "cvk_budget_alice";
    let alice = insert_agent_principal(
        &server.engine,
        "alice",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        alice_tok,
    )
    .await;
    let alice_id = insert_mailbox(&server.engine, alice.id, "alice-budget").await;
    let _ = insert_mailbox(&server.engine, alice.id, "bob-budget").await;

    // 6 tasks each referencing a 900 KiB agent blob (5.4 MiB total across tasks).
    let chunk_900k = vec![0x7Bu8; 900 * 1024];
    let blob = server
        .engine
        .scope(&alice)
        .agent_mail()
        .put_agent_blob(&chunk_900k, "application/octet-stream")
        .await
        .unwrap();

    for i in 0..6 {
        let task_id = AgentTaskId::new_v7();
        let (st, _) = post_json(
            &http,
            &format!("{base}/v1/agent-mail/messages"),
            alice_tok,
            json!({
                "sender_mailbox_id": alice_id.to_string(),
                "to": ["@bob-budget"],
                "kind": "a2a_task",
                "task_id": task_id.to_string(),
                "parts": [{
                    "type": "blob_ref",
                    "blob_sha256": blob.blob_sha256,
                    "filename": format!("task-{i}.bin"),
                    "media_type": "application/octet-stream",
                    "size_bytes": 0
                }]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    let (st, listed) = get_json(
        &http,
        &format!("{base}/a2a/agents/bob-budget/tasks?page_size=10"),
        alice_tok,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(listed["totalSize"], 6);
    let tasks = listed["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 6);

    let total_inlined = tasks
        .iter()
        .flat_map(|t| t["history"].as_array().unwrap().iter())
        .flat_map(|m| m["parts"].as_array().unwrap().iter())
        .filter(|p| p.get("raw").is_some())
        .count();
    let total_meta_only = tasks
        .iter()
        .flat_map(|t| t["history"].as_array().unwrap().iter())
        .flat_map(|m| m["parts"].as_array().unwrap().iter())
        .filter(|p| p.get("raw").is_none() && p.get("data").is_some())
        .count();
    // Single shared 4 MiB budget across the entire response -> 4 * 900 KiB = 3.6 MiB <= 4 MiB.
    assert_eq!(total_inlined, 4);
    assert_eq!(total_meta_only, 2);
}

#[tokio::test]
async fn a2a_message_send_validates_part_limit_and_thread_participation_before_blob_write() {
    let server = LiveTestServer::spawn_with_ip_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let alice_tok = "cvk_precheck_alice";
    let charlie_tok = "cvk_precheck_charlie";
    let send_only_tok = "cvk_precheck_send_only";

    let alice = insert_agent_principal(
        &server.engine,
        "alice",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        alice_tok,
    )
    .await;
    let charlie = insert_agent_principal(
        &server.engine,
        "charlie",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        charlie_tok,
    )
    .await;
    let send_only = insert_agent_principal(
        &server.engine,
        "send-only",
        PolicyLayer {
            preset: PermissionPreset::Custom,
            allow_extra: PermissionSet::AGENT_MAIL_SEND,
            forbid: PermissionSet::empty(),
        },
        send_only_tok,
    )
    .await;

    let alice_id = insert_mailbox(&server.engine, alice.id, "alice-a2a").await;
    let _ = insert_mailbox(&server.engine, alice.id, "bob-a2a").await;
    let charlie_id = insert_mailbox(&server.engine, charlie.id, "charlie-a2a").await;
    let send_only_id = insert_mailbox(&server.engine, send_only.id, "send-only-a2a").await;

    // 1. `parts.len() > MAX_MESSAGE_PARTS` rejects before writing any blob to CAS.
    let orphan_parts_payload = "ORPHAN_TOO_MANY_PARTS_MUST_NOT_WRITE_CAS";
    let orphan_parts_sha = hash_bearer_token(orphan_parts_payload)
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    let mut over_parts = vec![json!({
        "raw": BASE64_STANDARD.encode(orphan_parts_payload.as_bytes()),
        "filename": "should-not-write.bin",
        "mediaType": "application/octet-stream"
    })];
    for i in 0..MAX_MESSAGE_PARTS {
        over_parts.push(json!({ "text": format!("part-{i}") }));
    }
    let (st, err) = post_json(
        &http,
        &format!("{base}/a2a/agents/bob-a2a/message:send"),
        alice_tok,
        json!({
            "message": { "role": "ROLE_USER", "parts": over_parts },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": alice_id.to_string() } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error_code"], "agent_message.too_many_parts");
    assert!(
        server
            .engine
            .storage()
            .blobs
            .get_bytes(&orphan_parts_sha)
            .await
            .unwrap()
            .is_none(),
        "parts > MAX_MESSAGE_PARTS must not persist orphaned blobs"
    );

    // 2. Unauthorized existing `thread_id` (`contextId`) rejects before persisting blobs.
    let (st, initial_task) = post_json(
        &http,
        &format!("{base}/a2a/agents/bob-a2a/message:send"),
        send_only_tok,
        json!({
            "message": { "role": "ROLE_USER", "parts": [{ "text": "private thread" }] },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": send_only_id.to_string() } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let existing_thread_id = initial_task["contextId"].as_str().unwrap().to_owned();

    let orphan_thread_payload = "ORPHAN_UNAUTH_THREAD_MUST_NOT_WRITE_CAS";
    let orphan_thread_sha = hash_bearer_token(orphan_thread_payload)
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    let (st, err) = post_json(
        &http,
        &format!("{base}/a2a/agents/bob-a2a/message:send"),
        charlie_tok,
        json!({
            "message": {
                "role": "ROLE_USER",
                "contextId": existing_thread_id,
                "parts": [{
                    "raw": BASE64_STANDARD.encode(orphan_thread_payload.as_bytes()),
                    "filename": "hijack.bin",
                    "mediaType": "application/octet-stream"
                }]
            },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": charlie_id.to_string() } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["error_code"], "policy.agent_thread_not_participant");
    assert!(
        server
            .engine
            .storage()
            .blobs
            .get_bytes(&orphan_thread_sha)
            .await
            .unwrap()
            .is_none(),
        "unauthorized thread_id must not persist orphaned blobs"
    );

    // Send-only participant can still post a follow-up to its own thread.
    let (st, followup) = post_json(
        &http,
        &format!("{base}/a2a/agents/bob-a2a/message:send"),
        send_only_tok,
        json!({
            "message": {
                "role": "ROLE_USER",
                "contextId": existing_thread_id,
                "parts": [{ "text": "authorized send-only follow-up" }]
            },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": send_only_id.to_string() } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(followup["contextId"], existing_thread_id);
}

#[tokio::test]
async fn outbound_a2a_blocks_plaintext_http_unless_explicitly_allowlisted() {
    let server = LiveTestServer::spawn_with_ip_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let tok = "cvk_outbound_http_agent";
    let _p = insert_agent_principal(
        &server.engine,
        "outbound-agent",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        tok,
    )
    .await;

    let (d_st, d_err) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/a2a/discover"),
        tok,
        json!({
            "agent_url": "http://peer.example.com/a2a/agents/worker",
            "bearer_token": "cvk_do_not_leak_over_http"
        }),
    )
    .await;
    assert_eq!(d_st, StatusCode::BAD_REQUEST);
    assert_eq!(d_err["error_code"], "a2a.https_required");

    let (s_st, s_err) = post_json(
        &http,
        &format!("{base}/v1/agent-mail/a2a/send"),
        tok,
        json!({
            "agent_url": "http://peer.example.com/a2a/agents/worker",
            "text": "hello",
            "bearer_token": "cvk_do_not_leak_over_http"
        }),
    )
    .await;
    assert_eq!(s_st, StatusCode::BAD_REQUEST);
    assert_eq!(s_err["error_code"], "a2a.https_required");

    // Even when host is in `allowed_hosts`, `allow_http_scheme = false` still rejects plaintext HTTP.
    let https_only_server = LiveTestServer::spawn_with_ip_policy(
        IpPolicy::strict()
            .https_only()
            .with_allowed_host("peer.example.com"),
    )
    .await;
    let tok2 = "cvk_outbound_https_only";
    let _p2 = insert_agent_principal(
        &https_only_server.engine,
        "https-only-agent",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        tok2,
    )
    .await;
    let (ho_st, ho_err) = post_json(
        &http,
        &format!("{}/v1/agent-mail/a2a/discover", https_only_server.base_url),
        tok2,
        json!({
            "agent_url": "http://peer.example.com/a2a/agents/worker",
            "bearer_token": "cvk_still_protected"
        }),
    )
    .await;
    assert_eq!(ho_st, StatusCode::BAD_REQUEST);
    assert_eq!(ho_err["error_code"], "a2a.https_required");
}

#[tokio::test]
async fn send_only_a2a_stream_omits_nack_reason_and_delivery_ids() {
    let server = LiveTestServer::spawn_with_ip_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let send_only_tok = "cvk_stream_send_only";
    let worker_tok = "cvk_stream_worker";
    let send_only = insert_agent_principal(
        &server.engine,
        "stream-send-only",
        PolicyLayer {
            preset: PermissionPreset::Custom,
            allow_extra: PermissionSet::AGENT_MAIL_SEND,
            forbid: PermissionSet::empty(),
        },
        send_only_tok,
    )
    .await;
    let worker = insert_agent_principal(
        &server.engine,
        "stream-worker",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        worker_tok,
    )
    .await;

    let sender_id = insert_mailbox(&server.engine, send_only.id, "stream-sender").await;
    let worker_id = insert_mailbox(&server.engine, worker.id, "stream-worker").await;

    // 1. Send-only caller opens POST /a2a/agents/stream-worker/message:stream.
    let stream_resp = http
        .post(format!("{base}/a2a/agents/stream-worker/message:stream"))
        .bearer_auth(send_only_tok)
        .json(&json!({
            "message": { "role": "ROLE_USER", "parts": [{ "text": "check secret" }] },
            "metadata": { A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": sender_id.to_string() } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stream_resp.status(), StatusCode::OK);

    let mut sse_stream = stream_resp.bytes_stream();
    let mut sse_buf = String::new();
    let initial = tokio::time::timeout(
        Duration::from_secs(5),
        next_sse_json(&mut sse_stream, &mut sse_buf),
    )
    .await
    .expect("initial SSE frame timeout")
    .expect("initial SSE frame");

    let task = &initial["task"];
    let task_id = task["id"].as_str().unwrap().to_owned();
    assert_eq!(task["status"]["state"], "TASK_STATE_SUBMITTED");
    assert!(task["status"].get("message").is_none());
    assert!(task["history"].as_array().unwrap().is_empty());
    assert!(task.get("artifacts").is_none());
    assert!(
        task["metadata"][A2A_MAILBOX_EXTENSION_URI]
            .get("delivery_ids")
            .is_none(),
        "send-only initial task must omit delivery_ids: {task:?}"
    );

    // 2. Worker concurrently marks read then NACKs with a confidential nack_reason.
    let secret_reason = "CONFIDENTIAL_INTERNAL_NACK_REASON_42";
    let worker_task = spawn_worker_read_and_nack(
        http.clone(),
        base.clone(),
        worker_tok.to_owned(),
        worker_id.to_string(),
        task_id.clone(),
        secret_reason,
    );

    let mut frames = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = next_sse_json(&mut sse_stream, &mut sse_buf).await {
            frames.push(frame);
        }
    })
    .await;
    assert!(res.is_ok(), "SSE stream did not close cleanly: {frames:?}");
    worker_task.await.unwrap();

    assert!(frames.iter().all(|f| f.get("artifactUpdate").is_none()));
    let final_update = frames
        .iter()
        .filter_map(|f| f.get("statusUpdate"))
        .next_back()
        .expect("expected final statusUpdate frame");
    assert_eq!(final_update["status"]["state"], "TASK_STATE_FAILED");
    assert_eq!(final_update["final"], true);
    assert!(final_update["status"].get("message").is_none());
    assert!(
        !serde_json::to_string(&frames)
            .unwrap()
            .contains(secret_reason)
    );

    // 3. Send-only caller cannot subscribe via :subscribe (requires AGENT_MAIL_READ -> 403).
    let (sub_st, _) = post_json(
        &http,
        &format!("{base}/a2a/agents/stream-worker/tasks/{task_id}:subscribe"),
        send_only_tok,
        json!({}),
    )
    .await;
    assert_eq!(sub_st, StatusCode::FORBIDDEN);

    // 4. Authorized reader (worker) sees status.message (nack_reason) and delivery_ids.
    let (get_st, full_task) = get_json(
        &http,
        &format!("{base}/a2a/agents/stream-worker/tasks/{task_id}"),
        worker_tok,
    )
    .await;
    assert_eq!(get_st, StatusCode::OK);
    assert_eq!(full_task["status"]["state"], "TASK_STATE_FAILED");
    assert_eq!(
        full_task["status"]["message"]["parts"][0]["text"],
        secret_reason
    );
    assert!(
        full_task["metadata"][A2A_MAILBOX_EXTENSION_URI]["delivery_ids"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );
}

fn spawn_worker_read_and_nack(
    http: reqwest::Client,
    base: String,
    token: String,
    worker_mbx: String,
    task_id: String,
    reason: &'static str,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (st, items) = get_json(
            &http,
            &format!("{base}/v1/agent-mail/mailboxes/{worker_mbx}/inbox?unread_only=true&mark_delivered=false"),
            &token,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let did = items
            .as_array()
            .unwrap()
            .iter()
            .find(|it| it["message"]["task_id"].as_str() == Some(task_id.as_str()))
            .unwrap()["delivery"]["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let (rs, _) = post_json(
            &http,
            &format!("{base}/v1/agent-mail/deliveries/{did}/read"),
            &token,
            json!({}),
        )
        .await;
        assert_eq!(rs, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let (ns, _) = post_json(
            &http,
            &format!("{base}/v1/agent-mail/deliveries/{did}/nack"),
            &token,
            json!({ "reason": reason }),
        )
        .await;
        assert_eq!(ns, StatusCode::OK);
    })
}

#[tokio::test]
async fn agent_mail_sse_drains_multi_page_replay_without_loss() {
    let server = LiveTestServer::spawn_with_ip_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let tok_a = "cvk_replay_agent";
    let principal_a = insert_agent_principal(
        &server.engine,
        "replay-agent",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        tok_a,
    )
    .await;
    let mbx_a = insert_mailbox(&server.engine, principal_a.id, "replay-mbx-a").await;

    // Seed 270 human noise events (> 256 page size) followed by 40 agent_mail events on page 2.
    let dummy_account = AccountId::new_v7();
    for i in 0..270 {
        seed_outbox_event(
            &server.engine,
            &server.broadcaster,
            "message.received",
            Some(dummy_account),
            "message",
            &format!("msg_noise_{i}"),
            json!({ "idx": i }),
        )
        .await;
    }

    let mut expected_seqs = Vec::with_capacity(41);
    for i in 0..40 {
        let ev = seed_outbox_event(
            &server.engine,
            &server.broadcaster,
            "agent_mail.message.sent",
            None,
            "agent_message",
            &format!("ams_page2_{i}"),
            json!({
                "sender_mailbox_id": mbx_a,
                "recipient_mailbox_ids": [mbx_a],
                "idx": i
            }),
        )
        .await;
        expected_seqs.push(ev.seq);
    }

    let sse_resp = http
        .get(format!("{base}/v1/agent-mail/events/stream?after_seq=0"))
        .bearer_auth(tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // Concurrently publish a live tail event so we prove page 2 is never skipped.
    let live_tail = seed_outbox_event(
        &server.engine,
        &server.broadcaster,
        "agent_mail.message.sent",
        None,
        "agent_message",
        "ams_live_tail",
        json!({
            "sender_mailbox_id": mbx_a,
            "recipient_mailbox_ids": [mbx_a],
            "idx": 999
        }),
    )
    .await;
    expected_seqs.push(live_tail.seq);

    let mut stream_a = sse_resp.bytes_stream();
    let mut buf_a = String::new();
    let mut received_seqs = Vec::with_capacity(expected_seqs.len());
    let replay_res = tokio::time::timeout(Duration::from_secs(5), async {
        while received_seqs.len() < expected_seqs.len() {
            let ev = next_sse_json(&mut stream_a, &mut buf_a)
                .await
                .expect("unexpected EOF before receiving all replayed pages");
            received_seqs.push(ev["seq"].as_u64().unwrap());
        }
    })
    .await;
    assert!(
        replay_res.is_ok(),
        "timed out waiting for multi-page replay: received {}/{}",
        received_seqs.len(),
        expected_seqs.len()
    );
    assert_eq!(received_seqs, expected_seqs);
}

#[tokio::test]
async fn agent_mail_sse_stops_immediately_on_principal_revocation() {
    let server = LiveTestServer::spawn_with_ip_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let tok_b = "cvk_revocable_agent";
    let mut principal_b = insert_agent_principal(
        &server.engine,
        "revocable-agent",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        tok_b,
    )
    .await;
    let mbx_b = insert_mailbox(&server.engine, principal_b.id, "revocable-mbx-b").await;

    let rev_resp = http
        .get(format!("{base}/v1/agent-mail/events/stream?after_seq=0"))
        .bearer_auth(tok_b)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);
    let mut stream_b = rev_resp.bytes_stream();
    let mut buf_b = String::new();

    // Deliver one event while active.
    seed_outbox_event(
        &server.engine,
        &server.broadcaster,
        "agent_mail.message.sent",
        None,
        "agent_message",
        "ams_before_revoke",
        json!({
            "sender_mailbox_id": mbx_b,
            "recipient_mailbox_ids": [mbx_b],
        }),
    )
    .await;
    let first_b = tokio::time::timeout(
        Duration::from_secs(5),
        next_sse_json(&mut stream_b, &mut buf_b),
    )
    .await
    .expect("pre-revoke live event timeout")
    .expect("pre-revoke live event");
    assert_eq!(first_b["resource_id"], "ams_before_revoke");

    // Revoke principal_b in storage, then publish a post-revocation live event.
    principal_b.revoked = true;
    principal_b.updated_at = Utc::now();
    server
        .engine
        .storage()
        .accounts
        .upsert_principal(&principal_b)
        .await
        .unwrap();

    seed_outbox_event(
        &server.engine,
        &server.broadcaster,
        "agent_mail.message.sent",
        None,
        "agent_message",
        "ams_after_revoke_MUST_NOT_DELIVER",
        json!({
            "sender_mailbox_id": mbx_b,
            "recipient_mailbox_ids": [mbx_b],
        }),
    )
    .await;

    let after_revoke = tokio::time::timeout(
        Duration::from_secs(5),
        next_sse_json(&mut stream_b, &mut buf_b),
    )
    .await
    .expect("revoked SSE stream must close promptly");
    assert!(
        after_revoke.is_none(),
        "revoked principal must not receive post-revocation live events, got: {after_revoke:?}"
    );
}
