//! End-to-end integration tests for real-time SSE (`Last-Event-ID` replay + scope filtering),
//! authenticated bidirectional WebSocket streaming, Standard Webhooks v1 dual-secret HMAC
//! delivery + SSRF defense, and `corvusd` composition-root configuration dispatch.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use api_http::{
    ApiConfig, AppState, EventBroadcaster, HEADER_WEBHOOK_ID, HEADER_WEBHOOK_SIGNATURE,
    HEADER_WEBHOOK_TIMESTAMP, WebhookDispatcher, WebhookDispatcherConfig, build_router,
    hash_bearer_token, verify_standard_webhook,
};
use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, ContentFraming, E2eePolicy, EventSeqId,
    GuardrailConfig, PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId,
    ResourceScope, SendMode,
};
use corvusd::{
    CasBackendConfig, CorvusConfig, CorvusRole, DatabaseKind, McpTransport, WorkerLoop,
    ensure_bootstrap_admin, open_storage,
};
use engine::{CorvusEngine, DriverRegistry};
use futures::{SinkExt, StreamExt};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use serde_json::{Value, json};
use storage_core::NewOutboxEvent;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as TungsteniteMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

#[derive(Debug, Clone)]
struct CapturedWebhook {
    id: String,
    timestamp: i64,
    signature: String,
    body: Vec<u8>,
}

async fn spawn_test_server() -> (
    tempfile::TempDir,
    String,
    CorvusEngine,
    Arc<EventBroadcaster>,
    String,
) {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = CorvusConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        database_url: "sqlite::memory:".to_owned(),
        data_dir: tmp.path().to_path_buf(),
        role: CorvusRole::All,
        cas: CasBackendConfig::Local {
            root: tmp.path().join("blobs"),
        },
        vault_key_id: "k1".to_owned(),
        vault_key_hex: None,
        vault_key_base64: None,
        vault_key_file: None,
        initial_policy: PolicyLayer::from_preset(PermissionPreset::Full),
        bootstrap_token: Some("cvk_realtime_admin".to_owned()),
        bootstrap_token_file: None,
        print_bootstrap_token: false,
        worker_interval: Duration::from_secs(60),
        mail_sync_interval: Duration::from_secs(60),
        worker_id: "rt-worker".to_owned(),
        cors_allowed_origins: Vec::new(),
        mcp_transport: McpTransport::Http,
        mcp_token: None,
        mcp_token_file: None,
    };

    let opened = open_storage(&cfg).await.unwrap();
    let admin = ensure_bootstrap_admin(&opened.bundle, cfg.bootstrap_token.as_deref())
        .await
        .unwrap()
        .unwrap();
    let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
    let engine = CorvusEngine::with_instance_policy(
        opened.bundle,
        Arc::new(DriverRegistry::new()),
        runtime,
        cfg.initial_policy,
    );
    let broadcaster = Arc::new(EventBroadcaster::default());
    let api_cfg = ApiConfig {
        stream_poll_interval: Duration::from_millis(50),
        ws_heartbeat_interval: Duration::from_secs(30),
        sse_keepalive_interval: Duration::from_secs(30),
        ..ApiConfig::default()
    };
    let state = AppState::with_config(engine.clone(), Arc::clone(&broadcaster), api_cfg);
    let router = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (
        tmp,
        format!("http://{addr}"),
        engine,
        broadcaster,
        admin.raw_token,
    )
}

#[tokio::test]
async fn sse_replays_from_last_event_id_and_enforces_resource_scope() {
    let (_tmp, base_url, engine, broadcaster, _admin_token) = spawn_test_server().await;
    let now = Utc::now();
    let acc_visible = AccountId::new_v7();
    let acc_hidden = AccountId::new_v7();

    for (id, email) in [
        (acc_visible, "vis@example.com"),
        (acc_hidden, "hid@example.com"),
    ] {
        engine
            .storage()
            .accounts
            .upsert_account(&ConnectedAccount {
                id,
                display_name: email.to_owned(),
                primary_email: email.to_owned(),
                provider_hint: None,
                status: AccountStatus::Active,
                policy: PolicyLayer::default(),
                grant_ceiling: PermissionSet::all(),
                profile_ids: Vec::new(),
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
    }

    // Create a scoped principal allowed ONLY to view `acc_visible`.
    let scoped_token = "cvk_scoped_sse_reader";
    engine
        .storage()
        .accounts
        .upsert_principal(&Principal {
            id: PrincipalId::new_v7(),
            name: "scoped-reader".to_owned(),
            actor_kind: ActorKind::Automation,
            policy: PolicyLayer::from_preset(PermissionPreset::ReadOnly),
            scope: ResourceScope {
                allowed_accounts: Some(BTreeSet::from([acc_visible])),
                ..ResourceScope::default()
            },
            send_mode: SendMode::Disabled,
            e2ee_policy: E2eePolicy::default(),
            content_framing: ContentFraming::default(),
            guardrails: GuardrailConfig::default(),
            token_hash: hash_bearer_token(scoped_token),
            revoked: false,
            expires_at: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    // Persist 3 outbox events: seq 1 (visible), seq 2 (hidden!), seq 3 (visible).
    let ev1 = engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "message.received".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: Some(acc_visible),
            resource_kind: "message".to_owned(),
            resource_id: "msg_1".to_owned(),
            payload_json: json!({ "n": 1 }),
            occurred_at: now,
        })
        .await
        .unwrap();
    let _ev2_hidden = engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "message.received".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: Some(acc_hidden),
            resource_kind: "message".to_owned(),
            resource_id: "msg_secret".to_owned(),
            payload_json: json!({ "n": 2 }),
            occurred_at: now,
        })
        .await
        .unwrap();
    let ev3 = engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "message.updated".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: Some(acc_visible),
            resource_kind: "message".to_owned(),
            resource_id: "msg_3".to_owned(),
            payload_json: json!({ "n": 3 }),
            occurred_at: now,
        })
        .await
        .unwrap();

    // Connect with `Last-Event-ID: <ev1.seq>` -> MUST replay ev3, NEVER leak ev2_hidden, AND receive live ev4!
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{base_url}/v1/events/stream"))
        .bearer_auth(scoped_token)
        .header("Last-Event-ID", ev1.seq.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut stream = resp.bytes_stream();
    let mut collected = Vec::<Value>::new();
    let mut buf = String::new();

    // Emit live event ev4 shortly after connecting.
    let engine_live = engine.clone();
    let broadcaster_live = Arc::clone(&broadcaster);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let ev4 = engine_live
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "message.sent".to_owned(),
                schema_version: "v1".to_owned(),
                account_id: Some(acc_visible),
                resource_kind: "message".to_owned(),
                resource_id: "msg_4".to_owned(),
                payload_json: json!({ "n": 4 }),
                occurred_at: Utc::now(),
            })
            .await
            .unwrap();
        broadcaster_live.publish(ev4);
    });

    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(chunk)) = stream.next().await {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim_end_matches('\r').to_owned();
                buf.drain(..=pos);
                if let Some(data) = line.strip_prefix("data:")
                    && let Ok(val) = serde_json::from_str::<Value>(data.trim())
                {
                    collected.push(val);
                    if collected.len() >= 2 {
                        return;
                    }
                }
            }
        }
    })
    .await;
    assert!(
        read_res.is_ok(),
        "timed out waiting for SSE replay + live event"
    );

    assert_eq!(collected.len(), 2);
    assert_eq!(collected[0]["seq"], ev3.seq);
    assert_eq!(collected[0]["resource_id"], "msg_3");
    assert_eq!(collected[1]["resource_id"], "msg_4");
    assert!(collected.iter().all(|v| v["resource_id"] != "msg_secret"));
}

#[tokio::test]
async fn websocket_stream_supports_ping_subscribe_replay_and_live_push() {
    let (_tmp, base_url, engine, broadcaster, admin_token) = spawn_test_server().await;
    let now = Utc::now();

    let ev1 = engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "approval.requested".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: None,
            resource_kind: "approval".to_owned(),
            resource_id: "apr_1".to_owned(),
            payload_json: json!({ "subject": "Check WS" }),
            occurred_at: now,
        })
        .await
        .unwrap();

    let ws_url = format!("{}/v1/ws", base_url.replacen("http://", "ws://", 1));
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {admin_token}").parse().unwrap(),
    );

    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // 1. Ping -> Pong.
    ws.send(TungsteniteMsg::Text(r#"{"type":"ping"}"#.into()))
        .await
        .unwrap();
    let pong_msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let pong: Value = serde_json::from_str(pong_msg.to_text().unwrap()).unwrap();
    assert_eq!(pong["type"], "pong");

    // 2. Subscribe with `after_seq: 0` -> Subscribed ack + replayed ev1 + live ev2.
    ws.send(TungsteniteMsg::Text(
        r#"{"type":"subscribe","after_seq":0,"event_types":["approval.requested"]}"#.into(),
    ))
    .await
    .unwrap();

    let ack_msg = ws.next().await.unwrap().unwrap();
    let ack: Value = serde_json::from_str(ack_msg.to_text().unwrap()).unwrap();
    assert_eq!(ack["type"], "subscribed");

    let replay_msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let replay: Value = serde_json::from_str(replay_msg.to_text().unwrap()).unwrap();
    assert_eq!(replay["type"], "event");
    assert_eq!(replay["event"]["seq"], ev1.seq);

    // Emit live event ev2.
    let ev2 = engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "approval.requested".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: None,
            resource_kind: "approval".to_owned(),
            resource_id: "apr_2".to_owned(),
            payload_json: json!({ "subject": "Live WS" }),
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();
    broadcaster.publish(ev2.clone());

    let live_msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let live: Value = serde_json::from_str(live_msg.to_text().unwrap()).unwrap();
    assert_eq!(live["type"], "event");
    assert_eq!(live["event"]["seq"], ev2.seq);
    assert_eq!(live["event"]["resource_id"], "apr_2");
}

#[tokio::test]
async fn standard_webhooks_v1_dual_secret_rotation_delivery_and_ssrf_defense() {
    let (_tmp, base_url, engine, broadcaster, admin_token) = spawn_test_server().await;

    // Spin up a local webhook receiver capturing raw headers & body.
    let captured: Arc<Mutex<Vec<CapturedWebhook>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);
    let receiver_app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| {
            let store = Arc::clone(&captured_ref);
            async move {
                let id = headers
                    .get(HEADER_WEBHOOK_ID)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                let ts = headers
                    .get(HEADER_WEBHOOK_TIMESTAMP)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                let sig = headers
                    .get(HEADER_WEBHOOK_SIGNATURE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                store.lock().await.push(CapturedWebhook {
                    id,
                    timestamp: ts,
                    signature: sig,
                    body: body.to_vec(),
                });
                StatusCode::OK
            }
        }),
    );
    let rx_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rx_addr = rx_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(rx_listener, receiver_app).await;
    });

    let client = reqwest::Client::new();

    // 1a. Verify REST webhook creation rejects loopback / plaintext SSRF targets upfront!
    let ssrf_create = client
        .post(format!("{base_url}/v1/webhooks"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "url": format!("http://{rx_addr}/hook"),
            "event_types": ["message.sent"],
            "payload_mode": "thin",
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ssrf_create.status(), StatusCode::BAD_REQUEST);

    // 1b. Create valid HTTPS webhook via REST API -> captures initial secret `sec_v1`.
    let create_resp: Value = client
        .post(format!("{base_url}/v1/webhooks"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "url": "https://hooks.example.com/corvus",
            "event_types": ["message.sent"],
            "payload_mode": "thin",
            "enabled": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let wh_id = create_resp["webhook"]["id"].as_str().unwrap().to_owned();
    let sec_v1 = create_resp["signing_secret"].as_str().unwrap().to_owned();
    assert!(sec_v1.starts_with("whsec_"));

    // 2. Rotate secret via REST API -> mints `sec_v2` while retaining `sec_v1` as previous secret!
    let rot_resp: Value = client
        .post(format!("{base_url}/v1/webhooks/{wh_id}/rotate-secret"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sec_v2 = rot_resp["signing_secret"].as_str().unwrap().to_owned();
    assert_eq!(rot_resp["webhook"]["has_previous_secret"], true);
    assert_ne!(sec_v1, sec_v2);

    // Point stored subscription URL to local test receiver to exercise BOTH egress SSRF defense
    // (defense-in-depth against DNS rebinding/legacy rows) AND dual-secret HMAC delivery.
    let parsed_wh_id: core_model::WebhookId = wh_id.parse().unwrap();
    let mut stored_sub = engine
        .storage()
        .outbox
        .get_webhook(parsed_wh_id)
        .await
        .unwrap()
        .unwrap();
    stored_sub.url = format!("http://{rx_addr}/hook");
    engine
        .storage()
        .outbox
        .upsert_webhook(&stored_sub)
        .await
        .unwrap();

    // 3. Emit matching outbox event.
    let _ev = engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "message.sent".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: None,
            resource_kind: "message".to_owned(),
            resource_id: "msg_webhook_test".to_owned(),
            payload_json: json!({ "ok": true }),
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();

    // 4. First verify production SSRF-safe dispatcher blocks loopback `127.0.0.1`!
    let ssrf_dispatcher = WebhookDispatcher::new(
        engine.clone(),
        WebhookDispatcherConfig {
            max_attempts: 2,
            base_backoff_secs: 0,
            ..WebhookDispatcherConfig::default()
        },
    );
    let ssrf_worker = WorkerLoop::new(
        engine.clone(),
        Arc::clone(&broadcaster),
        "ssrf-check",
        Duration::from_secs(60),
    )
    .with_webhook_dispatcher(ssrf_dispatcher);
    let ssrf_report = ssrf_worker.tick_once().await;
    assert_eq!(ssrf_report.webhook_deliveries_enqueued, 1);
    assert_eq!(ssrf_report.webhook_deliveries_succeeded, 0);
    assert_eq!(ssrf_report.webhook_deliveries_retried, 1);
    assert!(captured.lock().await.is_empty());

    // 5. Now dispatch the retried delivery using an explicit test HTTP client -> succeeds & verifies BOTH secrets!
    let test_dispatcher = WebhookDispatcher::with_http_client(
        engine.clone(),
        WebhookDispatcherConfig::default(),
        reqwest::Client::new(),
    );
    let report = test_dispatcher
        .process_due_deliveries("test-deliverer", 10)
        .await
        .unwrap();
    assert_eq!(report.succeeded, 1);

    let hooks = captured.lock().await;
    assert_eq!(hooks.len(), 1);
    let delivered = &hooks[0];
    assert!(verify_standard_webhook(
        &sec_v2,
        &delivered.id,
        delivered.timestamp,
        &delivered.body,
        &delivered.signature
    ));
    assert!(verify_standard_webhook(
        &sec_v1,
        &delivered.id,
        delivered.timestamp,
        &delivered.body,
        &delivered.signature
    ));
    let payload: Value = serde_json::from_slice(&delivered.body).unwrap();
    assert_eq!(payload["type"], "message.sent");
    assert_eq!(payload["resource_id"], "msg_webhook_test");
}

#[test]
fn corvusd_database_url_and_role_selection() {
    assert_eq!(
        DatabaseKind::from_database_url("sqlite:///var/lib/corvus/corvus.db"),
        DatabaseKind::Sqlite
    );
    assert_eq!(
        DatabaseKind::from_database_url(":memory:"),
        DatabaseKind::Sqlite
    );
    assert_eq!(
        DatabaseKind::from_database_url("postgres://user:pass@db.neon.tech/corvus"),
        DatabaseKind::Postgres
    );
    assert_eq!(
        DatabaseKind::from_database_url("postgresql://localhost:5432/corvus"),
        DatabaseKind::Postgres
    );

    assert_eq!(CorvusRole::parse("all").unwrap(), CorvusRole::All);
    assert_eq!(CorvusRole::parse("server").unwrap(), CorvusRole::Server);
    assert_eq!(CorvusRole::parse("worker").unwrap(), CorvusRole::Worker);
    assert_eq!(CorvusRole::parse("mcp").unwrap(), CorvusRole::Mcp);
    assert!(CorvusRole::parse("invalid").is_err());
}
