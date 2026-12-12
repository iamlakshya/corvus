//! End-to-end security & reliability regressions for A2A projection/outbound/streaming
//! and the dedicated Agent Mail SSE event stream:
//! - P0 #3: Shared cumulative 4 MiB inline budget across `GET /a2a/agents/{handle}/tasks`
//!   (two-pass filter/sort/truncate before blob reads), pre-count `MAX_MESSAGE_PARTS` check,
//!   and pre-blob `thread_id` participation check (including send-only participant support)
//! - P0 #4: Outbound A2A blocks plaintext `http://` bearer token leakage (`400 a2a.https_required`)
//!   unless `allow_http_scheme` is `true` AND the host is explicitly allowlisted
//! - P1 #5: A2A `message:stream` & `!include_history_and_artifacts` omit `status.message`
//!   (`nack_reason`) and `delivery_ids` for send-only callers, emit zero `artifactUpdate` frames,
//!   and gate fallback task polling behind the outbox cursor
//! - P1 #6: `GET /v1/agent-mail/events/stream` drains ALL missed replay pages (> 256 events)
//!   without permanent loss and immediately terminates live delivery when a principal is revoked

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use api_http::dto::A2A_MAILBOX_EXTENSION_URI;
use api_http::{ApiConfig, AppState, EventBroadcaster, build_router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use blob_cas::{KeyringVault, LocalPosixCas};
use chrono::Utc;
use core_model::{
    AccountId, ActorKind, AgentMailbox, AgentMailboxId, AgentMailboxStatus, AgentRuntimeKind,
    AgentTaskId, ContentFraming, E2eePolicy, EventSeqId, GuardrailConfig, PermissionPreset,
    PermissionSet, PolicyLayer, Principal, PrincipalId, ResourceScope, SendMode,
};
use engine::agent_mail::MAX_MESSAGE_PARTS;
use engine::{CorvusEngine, DriverRegistry, hash_bearer_token};
use futures::StreamExt;
use reqwest::StatusCode;
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig, IpPolicy};
use serde_json::{Value, json};
use storage_core::NewOutboxEvent;
use storage_sqlite::SqliteStorage;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct LiveServer {
    _tmp: TempDir,
    base_url: String,
    engine: CorvusEngine,
    broadcaster: Arc<EventBroadcaster>,
    cancel: CancellationToken,
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn spawn_server_with_policy(ip_policy: IpPolicy) -> LiveServer {
    let tmp = TempDir::new().unwrap();
    let sqlite = SqliteStorage::open_handle("sqlite::memory:").await.unwrap();
    let cas = Arc::new(LocalPosixCas::open(tmp.path().join("blobs")).await.unwrap());
    let vault = Arc::new(KeyringVault::from_raw_keys("k1", [0x51u8; 32], HashMap::new()).unwrap());
    let bundle = sqlite.into_bundle(vault, cas);

    let runtime_cfg = EndpointRuntimeConfig {
        ip_policy,
        ..EndpointRuntimeConfig::default()
    };
    let runtime = Arc::new(EndpointRuntime::new(runtime_cfg).unwrap());
    let engine = CorvusEngine::with_instance_policy(
        bundle,
        Arc::new(DriverRegistry::new()),
        runtime,
        PolicyLayer::from_preset(PermissionPreset::Full),
    );
    let broadcaster = Arc::new(EventBroadcaster::default());
    let api_cfg = ApiConfig {
        stream_poll_interval: Duration::from_millis(50),
        sse_keepalive_interval: Duration::from_secs(15),
        ws_heartbeat_interval: Duration::from_secs(30),
        ..ApiConfig::default()
    };
    let state = AppState::with_config(engine.clone(), Arc::clone(&broadcaster), api_cfg);
    let router = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                server_cancel.cancelled().await;
            })
            .await;
    });

    LiveServer {
        _tmp: tmp,
        base_url: format!("http://{addr}"),
        engine,
        broadcaster,
        cancel,
    }
}

async fn insert_principal(
    engine: &CorvusEngine,
    name: &str,
    policy: PolicyLayer,
    raw_token: &str,
) -> Principal {
    let now = Utc::now();
    let principal = Principal {
        id: PrincipalId::new_v7(),
        name: name.to_owned(),
        actor_kind: ActorKind::AiAgent,
        policy,
        scope: ResourceScope::default(),
        send_mode: SendMode::Disabled,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::UntrustedSpotlighting,
        guardrails: GuardrailConfig::default(),
        token_hash: hash_bearer_token(raw_token),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    engine
        .storage()
        .accounts
        .upsert_principal(&principal)
        .await
        .unwrap();
    principal
}

async fn insert_mailbox(engine: &CorvusEngine, owner: PrincipalId, handle: &str) -> AgentMailboxId {
    let now = Utc::now();
    let id = AgentMailboxId::new_v7();
    engine
        .storage()
        .agent_mail
        .upsert_mailbox(&AgentMailbox {
            id,
            handle: handle.to_owned(),
            display_name: handle.to_owned(),
            owner_principal_id: owner,
            runtime: AgentRuntimeKind::Codex,
            session_id: format!("sess-{handle}"),
            machine_id: None,
            workspace_root: None,
            git_repo: None,
            git_branch: None,
            swarm_id: Some("swarm-hardening".to_owned()),
            parent_mailbox_id: None,
            role: None,
            capabilities: Vec::new(),
            tags: Vec::new(),
            status: AgentMailboxStatus::Active,
            lease_generation: 1,
            last_heartbeat_at: now,
            heartbeat_ttl_secs: 300,
            transcript_path: None,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            archived_at: None,
        })
        .await
        .unwrap();
    id
}

async fn post_json(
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

async fn get_json(http: &reqwest::Client, url: &str, token: &str) -> (StatusCode, Value) {
    let resp = http.get(url).bearer_auth(token).send().await.unwrap();
    let status = resp.status();
    let val: Value = resp.json().await.unwrap();
    (status, val)
}

async fn next_sse_json<S>(stream: &mut S, buf: &mut String) -> Option<Value>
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn p0_3_list_tasks_shared_inline_budget_and_pre_blob_checks() {
    let server = spawn_server_with_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let alice_tok = "cvk_p0_3_alice";
    let charlie_tok = "cvk_p0_3_charlie";
    let send_only_tok = "cvk_p0_3_send_only";

    let alice = insert_principal(
        &server.engine,
        "alice",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        alice_tok,
    )
    .await;
    let charlie = insert_principal(
        &server.engine,
        "charlie",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        charlie_tok,
    )
    .await;
    let send_only = insert_principal(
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
    let bob_id = insert_mailbox(&server.engine, alice.id, "bob-a2a").await;
    let charlie_id = insert_mailbox(&server.engine, charlie.id, "charlie-a2a").await;
    let send_only_id = insert_mailbox(&server.engine, send_only.id, "send-only-a2a").await;
    let _ = bob_id;

    // 1. Shared 4 MiB cumulative inline budget across `GET /a2a/agents/bob-a2a/tasks`:
    //    Create 6 tasks each referencing a 900 KiB agent blob (5.4 MiB total across tasks).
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
                "to": ["@bob-a2a"],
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
        &format!("{base}/a2a/agents/bob-a2a/tasks?page_size=10"),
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
    // Single shared 4 MiB budget across the entire response -> 4 * 900 KiB = 3.6 MiB <= 4 MiB!
    assert_eq!(total_inlined, 4);
    assert_eq!(total_meta_only, 2);

    // 2. `parts.len() > MAX_MESSAGE_PARTS` MUST reject BEFORE writing any blob to CAS!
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

    // 3. Unauthorized existing `thread_id` (`contextId`) MUST reject BEFORE persisting blobs!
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

    // Send-only participant CAN still post a follow-up to its own thread cleanly!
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
async fn p0_4_outbound_a2a_blocks_plaintext_http_unless_explicitly_allowlisted() {
    let server = spawn_server_with_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let tok = "cvk_p0_4_outbound_http";
    let _p = insert_principal(
        &server.engine,
        "outbound-agent",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        tok,
    )
    .await;

    // Plaintext http:// public peer MUST be rejected with 400 a2a.https_required before sending bearer_token.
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

    // Even when host is in `allowed_hosts`, `allow_http_scheme = false` MUST still reject with a2a.https_required.
    let https_only_server = spawn_server_with_policy(
        IpPolicy::strict()
            .https_only()
            .with_allowed_host("peer.example.com"),
    )
    .await;
    let tok2 = "cvk_p0_4_https_only";
    let _p2 = insert_principal(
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
#[allow(clippy::too_many_lines)]
async fn p1_5_send_only_a2a_stream_omits_nack_reason_and_delivery_ids() {
    let server = spawn_server_with_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let send_only_tok = "cvk_p1_5_send_only";
    let worker_tok = "cvk_p1_5_worker";
    let send_only = insert_principal(
        &server.engine,
        "p1-5-send-only",
        PolicyLayer {
            preset: PermissionPreset::Custom,
            allow_extra: PermissionSet::AGENT_MAIL_SEND,
            forbid: PermissionSet::empty(),
        },
        send_only_tok,
    )
    .await;
    let worker = insert_principal(
        &server.engine,
        "p1-5-worker",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        worker_tok,
    )
    .await;

    let sender_id = insert_mailbox(&server.engine, send_only.id, "p1-5-sender").await;
    let worker_id = insert_mailbox(&server.engine, worker.id, "p1-5-worker").await;

    // 1. Send-only caller opens POST /a2a/agents/p1-5-worker/message:stream.
    let stream_resp = http
        .post(format!("{base}/a2a/agents/p1-5-worker/message:stream"))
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

    // 2. Worker concurrently marks read then NACKs with a confidential nack_reason!
    let secret_reason = "CONFIDENTIAL_INTERNAL_NACK_REASON_42";
    let (w_http, w_base, w_tok, w_mbx, w_task_id) = (
        http.clone(),
        base.clone(),
        worker_tok.to_owned(),
        worker_id.to_string(),
        task_id.clone(),
    );
    let worker_task = tokio::spawn(async move {
        let (st, items) = get_json(
            &w_http,
            &format!("{w_base}/v1/agent-mail/mailboxes/{w_mbx}/inbox?unread_only=true&mark_delivered=false"),
            &w_tok,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let did = items
            .as_array()
            .unwrap()
            .iter()
            .find(|it| it["message"]["task_id"].as_str() == Some(w_task_id.as_str()))
            .unwrap()["delivery"]["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let (rs, _) = post_json(
            &w_http,
            &format!("{w_base}/v1/agent-mail/deliveries/{did}/read"),
            &w_tok,
            json!({}),
        )
        .await;
        assert_eq!(rs, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let (ns, _) = post_json(
            &w_http,
            &format!("{w_base}/v1/agent-mail/deliveries/{did}/nack"),
            &w_tok,
            json!({ "reason": secret_reason }),
        )
        .await;
        assert_eq!(ns, StatusCode::OK);
    });

    let mut frames = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = next_sse_json(&mut sse_stream, &mut sse_buf).await {
            frames.push(frame);
        }
    })
    .await;
    assert!(res.is_ok(), "SSE stream did not close cleanly: {frames:?}");
    worker_task.await.unwrap();

    assert!(
        frames.iter().all(|f| f.get("artifactUpdate").is_none()),
        "send-only stream must never emit artifactUpdate frames"
    );
    let final_update = frames
        .iter()
        .filter_map(|f| f.get("statusUpdate"))
        .next_back()
        .expect("expected final statusUpdate frame");
    assert_eq!(final_update["status"]["state"], "TASK_STATE_FAILED");
    assert_eq!(final_update["final"], true);
    assert!(
        final_update["status"].get("message").is_none(),
        "send-only stream MUST omit nack_reason status.message: {final_update:?}"
    );
    let serialized_frames = serde_json::to_string(&frames).unwrap();
    assert!(!serialized_frames.contains(secret_reason));

    // 3. Send-only caller CANNOT subscribe via :subscribe (requires AGENT_MAIL_READ -> 403).
    let (sub_st, _) = post_json(
        &http,
        &format!("{base}/a2a/agents/p1-5-worker/tasks/{task_id}:subscribe"),
        send_only_tok,
        json!({}),
    )
    .await;
    assert_eq!(sub_st, StatusCode::FORBIDDEN);

    // 4. Authorized reader (worker) DOES see status.message (nack_reason) and delivery_ids!
    let (get_st, full_task) = get_json(
        &http,
        &format!("{base}/a2a/agents/p1-5-worker/tasks/{task_id}"),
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn p1_6_agent_mail_sse_drains_multi_page_replay_and_stops_on_revocation() {
    let server = spawn_server_with_policy(IpPolicy::strict()).await;
    let http = reqwest::Client::new();
    let base = &server.base_url;

    let tok_a = "cvk_p1_6_replay_agent";
    let tok_b = "cvk_p1_6_revocable_agent";
    let principal_a = insert_principal(
        &server.engine,
        "p1-6-replay",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        tok_a,
    )
    .await;
    let mut principal_b = insert_principal(
        &server.engine,
        "p1-6-revocable",
        PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
        tok_b,
    )
    .await;

    let mbx_a = insert_mailbox(&server.engine, principal_a.id, "p1-6-mbx-a").await;
    let mbx_b = insert_mailbox(&server.engine, principal_b.id, "p1-6-mbx-b").await;

    // 1. Seed 270 human noise events (> AGENT_MAIL_REPLAY_PAGE_SIZE = 256) followed by
    //    40 agent_mail.message.sent events for mbx_a (all residing on page 2!).
    let dummy_account = AccountId::new_v7();
    for i in 0..270 {
        let ev = server
            .engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "message.received".to_owned(),
                schema_version: "v1".to_owned(),
                account_id: Some(dummy_account),
                resource_kind: "message".to_owned(),
                resource_id: format!("msg_noise_{i}"),
                payload_json: json!({ "idx": i }),
                occurred_at: Utc::now(),
            })
            .await
            .unwrap();
        server.broadcaster.publish(ev);
    }

    let mut expected_seqs = Vec::with_capacity(40);
    for i in 0..40 {
        let ev = server
            .engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "agent_mail.message.sent".to_owned(),
                schema_version: "v1".to_owned(),
                account_id: None,
                resource_kind: "agent_message".to_owned(),
                resource_id: format!("ams_page2_{i}"),
                payload_json: json!({
                    "sender_mailbox_id": mbx_a,
                    "recipient_mailbox_ids": [mbx_a],
                    "idx": i
                }),
                occurred_at: Utc::now(),
            })
            .await
            .unwrap();
        expected_seqs.push(ev.seq);
        server.broadcaster.publish(ev);
    }

    // Open SSE stream at after_seq=0 and concurrently publish a live event at the tail
    // to prove page 2 (40 events) is NEVER skipped by a live event advancing last_sent_seq!
    let sse_resp = http
        .get(format!("{base}/v1/agent-mail/events/stream?after_seq=0"))
        .bearer_auth(tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);

    let live_tail = server
        .engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "agent_mail.message.sent".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: None,
            resource_kind: "agent_message".to_owned(),
            resource_id: "ams_live_tail".to_owned(),
            payload_json: json!({
                "sender_mailbox_id": mbx_a,
                "recipient_mailbox_ids": [mbx_a],
                "idx": 999
            }),
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();
    expected_seqs.push(live_tail.seq);
    server.broadcaster.publish(live_tail);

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

    // 2. Active SSE stream for principal_b MUST terminate and deliver ZERO events after revocation!
    let tail_seq = server.broadcaster.high_water_seq();
    let rev_resp = http
        .get(format!(
            "{base}/v1/agent-mail/events/stream?after_seq={tail_seq}"
        ))
        .bearer_auth(tok_b)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);
    let mut stream_b = rev_resp.bytes_stream();
    let mut buf_b = String::new();

    // Deliver one event while active.
    let pre_ev = server
        .engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "agent_mail.message.sent".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: None,
            resource_kind: "agent_message".to_owned(),
            resource_id: "ams_before_revoke".to_owned(),
            payload_json: json!({
                "sender_mailbox_id": mbx_b,
                "recipient_mailbox_ids": [mbx_b],
            }),
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();
    server.broadcaster.publish(pre_ev);
    let first_b = tokio::time::timeout(
        Duration::from_secs(5),
        next_sse_json(&mut stream_b, &mut buf_b),
    )
    .await
    .expect("pre-revoke live event timeout")
    .expect("pre-revoke live event");
    assert_eq!(first_b["resource_id"], "ams_before_revoke");

    // Revoke principal_b in storage, then publish a post-revocation live event!
    principal_b.revoked = true;
    principal_b.updated_at = Utc::now();
    server
        .engine
        .storage()
        .accounts
        .upsert_principal(&principal_b)
        .await
        .unwrap();

    let post_ev = server
        .engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "agent_mail.message.sent".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: None,
            resource_kind: "agent_message".to_owned(),
            resource_id: "ams_after_revoke_MUST_NOT_DELIVER".to_owned(),
            payload_json: json!({
                "sender_mailbox_id": mbx_b,
                "recipient_mailbox_ids": [mbx_b],
            }),
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();
    server.broadcaster.publish(post_ev);

    let after_revoke = tokio::time::timeout(
        Duration::from_secs(5),
        next_sse_json(&mut stream_b, &mut buf_b),
    )
    .await
    .expect("revoked SSE stream must close promptly");
    assert!(
        after_revoke.is_none(),
        "revoked principal MUST NOT receive post-revocation live events, got: {after_revoke:?}"
    );
}
