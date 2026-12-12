//! End-to-end integration test for Google OAuth 2.0 + Gmail REST API v1 wired into `corvusd`:
//!
//! 1. `POST /v1/providers/google/oauth/start` (PKCE S256 + `access_type=offline` + `prompt=consent`)
//! 2. `POST /v1/accounts/{acc}/gmail/connect` (authorization code exchange -> sealed vault binding ->
//!    profile verification -> initial label + raw RFC 5322 message sync into SQLite + CAS)
//! 3. `GET /v1/accounts/{acc}/{containers,threads,messages}` returns persisted Gmail data
//! 4. `POST /v1/accounts/{acc}/messages/send` dispatches verified MIME to Gmail `messages/send`
//! 5. Full daemon restart restores Gmail driver from persisted `EndpointBinding` + `vault.key`,
//!    refreshes token via `grant_type=refresh_token` (with refresh-token rotation), and runs
//!    incremental `history.list` sync via `POST /v1/accounts/{acc}/sync`
//! 6. `POST /v1/accounts/{acc}/gmail/watch` + `POST /v1/accounts/{acc}/gmail/pubsub` wakeup
//! 7. `DELETE /v1/accounts/{acc}/gmail/disconnect` cleans up binding and unregisters driver

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use api_http::{ApiConfig, AppState, build_router};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use core_model::{PermissionPreset, PolicyLayer};
use corvusd::{CasBackendConfig, CorvusConfig, CorvusDaemon, CorvusRole, McpTransport};
use drivers_cloud_mail::HttpTransport;
use serde_json::{Value, json};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockGoogleState {
    auth_code_exchanges: usize,
    refresh_calls: usize,
    sent_raw_payloads: Vec<String>,
    watch_topics: Vec<String>,
    incremental_phase: bool,
    last_refresh_token_seen: Option<String>,
}

async fn mock_oauth_token(
    State(state): State<Arc<Mutex<MockGoogleState>>>,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    let mut guard = state.lock().unwrap();
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            assert_eq!(
                form.get("code").map(String::as_str),
                Some("google_auth_code_123")
            );
            assert!(form.contains_key("code_verifier"));
            assert_eq!(
                form.get("client_id").map(String::as_str),
                Some("test-client-id.apps.googleusercontent.com")
            );
            guard.auth_code_exchanges += 1;
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": "ya29.initial_access_token",
                    "expires_in": 3600,
                    "refresh_token": "1//initial_refresh_token",
                    "scope": "https://www.googleapis.com/auth/gmail.modify",
                    "token_type": "Bearer"
                })),
            )
        }
        Some("refresh_token") => {
            guard.refresh_calls += 1;
            guard.last_refresh_token_seen = form.get("refresh_token").cloned();
            (
                StatusCode::OK,
                Json(json!({
                    "access_token": "ya29.refreshed_access_token",
                    "expires_in": 3600,
                    "refresh_token": "1//rotated_refresh_token",
                    "scope": "https://www.googleapis.com/auth/gmail.modify",
                    "token_type": "Bearer"
                })),
            )
        }
        other => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported_grant_type", "got": other })),
        ),
    }
}

fn check_bearer(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("Bearer ya29."))
}

async fn mock_gmail_profile(headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !check_bearer(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": 401 } })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "emailAddress": "alice@gmail.com",
            "messagesTotal": 2,
            "threadsTotal": 2,
            "historyId": "1000"
        })),
    )
}

async fn mock_gmail_labels(headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !check_bearer(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": 401 } })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "labels": [
                { "id": "INBOX", "name": "INBOX", "type": "system", "messagesTotal": 1, "messagesUnread": 1 },
                { "id": "SENT", "name": "SENT", "type": "system", "messagesTotal": 0, "messagesUnread": 0 },
                { "id": "Label_Work", "name": "Work", "type": "user", "messagesTotal": 1, "messagesUnread": 1 }
            ]
        })),
    )
}

async fn mock_gmail_list_messages(headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !check_bearer(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": 401 } })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "messages": [{ "id": "gm_msg_1", "threadId": "gm_thr_1" }]
        })),
    )
}

async fn mock_gmail_get_message(
    headers: HeaderMap,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    if !check_bearer(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": 401 } })),
        );
    }
    match id.as_str() {
        "gm_msg_1" => {
            let raw = concat!(
                "From: Bob <bob@example.com>\r\n",
                "To: Alice <alice@gmail.com>\r\n",
                "Subject: Welcome to Corvus Gmail\r\n",
                "Message-ID: <msg1@example.com>\r\n",
                "Date: Fri, 11 Dec 2026 10:00:00 +0000\r\n",
                "Content-Type: text/plain; charset=utf-8\r\n",
                "\r\n",
                "Hello Alice from Gmail REST API!\r\n"
            );
            (
                StatusCode::OK,
                Json(json!({
                    "id": "gm_msg_1",
                    "threadId": "gm_thr_1",
                    "labelIds": ["INBOX", "UNREAD", "Label_Work"],
                    "snippet": "Hello Alice from Gmail REST API!",
                    "internalDate": "1797069600000",
                    "sizeEstimate": raw.len(),
                    "raw": URL_SAFE_NO_PAD.encode(raw.as_bytes())
                })),
            )
        }
        "gm_msg_2" => {
            let raw = concat!(
                "From: Carol <carol@example.com>\r\n",
                "To: Alice <alice@gmail.com>\r\n",
                "Subject: Incremental History Sync\r\n",
                "Message-ID: <msg2@example.com>\r\n",
                "Date: Fri, 11 Dec 2026 12:00:00 +0000\r\n",
                "Content-Type: text/plain; charset=utf-8\r\n",
                "\r\n",
                "Arrived after daemon restart!\r\n"
            );
            (
                StatusCode::OK,
                Json(json!({
                    "id": "gm_msg_2",
                    "threadId": "gm_thr_2",
                    "labelIds": ["INBOX", "STARRED"],
                    "snippet": "Arrived after daemon restart!",
                    "internalDate": "1797076800000",
                    "sizeEstimate": raw.len(),
                    "raw": URL_SAFE_NO_PAD.encode(raw.as_bytes())
                })),
            )
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": 404 } })),
        ),
    }
}

async fn mock_gmail_history(
    State(state): State<Arc<Mutex<MockGoogleState>>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    if !check_bearer(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": 401 } })),
        );
    }
    assert_eq!(
        query.get("startHistoryId").map(String::as_str),
        Some("1000")
    );
    let guard = state.lock().unwrap();
    if guard.incremental_phase {
        (
            StatusCode::OK,
            Json(json!({
                "historyId": "1050",
                "history": [{
                    "id": "1050",
                    "messagesAdded": [{
                        "message": { "id": "gm_msg_2", "threadId": "gm_thr_2" }
                    }]
                }]
            })),
        )
    } else {
        (StatusCode::OK, Json(json!({ "historyId": "1000" })))
    }
}

async fn mock_gmail_send(
    State(state): State<Arc<Mutex<MockGoogleState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !check_bearer(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": 401 } })),
        );
    }
    let raw = body
        .get("raw")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    state.lock().unwrap().sent_raw_payloads.push(raw);
    (
        StatusCode::OK,
        Json(json!({ "id": "gm_sent_99", "threadId": "gm_thr_99" })),
    )
}

async fn mock_gmail_watch(
    State(state): State<Arc<Mutex<MockGoogleState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !check_bearer(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": 401 } })),
        );
    }
    let topic = body
        .get("topicName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    state.lock().unwrap().watch_topics.push(topic);
    let exp_ms = (chrono::Utc::now() + chrono::Duration::days(6)).timestamp_millis();
    (
        StatusCode::OK,
        Json(json!({
            "historyId": "1050",
            "expiration": exp_ms.to_string()
        })),
    )
}

async fn spawn_mock_google_server(state: Arc<Mutex<MockGoogleState>>) -> String {
    let app = Router::new()
        .route("/oauth2/token", post(mock_oauth_token))
        .route("/gmail/v1/users/me/profile", get(mock_gmail_profile))
        .route("/gmail/v1/users/me/labels", get(mock_gmail_labels))
        .route("/gmail/v1/users/me/messages", get(mock_gmail_list_messages))
        .route("/gmail/v1/users/me/messages/send", post(mock_gmail_send))
        .route(
            "/gmail/v1/users/me/messages/{id}",
            get(mock_gmail_get_message),
        )
        .route("/gmail/v1/users/me/history", get(mock_gmail_history))
        .route("/gmail/v1/users/me/watch", post(mock_gmail_watch))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn make_config(dir: &std::path::Path) -> CorvusConfig {
    let db_path = dir.join("corvus.db");
    CorvusConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        database_url: format!("sqlite://{}?mode=rwc", db_path.display()),
        data_dir: dir.to_path_buf(),
        role: CorvusRole::All,
        cas: CasBackendConfig::Local {
            root: dir.join("blobs"),
        },
        vault_key_id: "k1".to_owned(),
        vault_key_hex: None,
        vault_key_base64: None,
        vault_key_file: None,
        initial_policy: PolicyLayer::from_preset(PermissionPreset::Full),
        bootstrap_token: Some("cvk_test_gmail_admin_token".to_owned()),
        bootstrap_token_file: None,
        print_bootstrap_token: false,
        worker_interval: Duration::from_secs(60),
        worker_id: "test-worker".to_owned(),
        cors_allowed_origins: Vec::new(),
        mcp_transport: McpTransport::Http,
        mcp_token: None,
        mcp_token_file: None,
    }
}

async fn spawn_corvus_http(daemon: &CorvusDaemon) -> String {
    let state = AppState::with_config(
        daemon.engine.clone(),
        Arc::clone(&daemon.broadcaster),
        ApiConfig::default(),
    )
    .with_gmail_http_transport(HttpTransport::Custom(reqwest::Client::new()));
    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn gmail_oauth_connect_sync_send_restart_refresh_watch_pubsub_and_disconnect() {
    let mock_state = Arc::new(Mutex::new(MockGoogleState::default()));
    let google_base = spawn_mock_google_server(Arc::clone(&mock_state)).await;
    let tmp = tempfile::tempdir().unwrap();
    let http = reqwest::Client::new();
    let auth_header = "Bearer cvk_test_gmail_admin_token";

    // Boot #1
    let daemon1 = CorvusDaemon::init_with_gmail_transport(
        make_config(tmp.path()),
        HttpTransport::Custom(reqwest::Client::new()),
    )
    .await
    .unwrap();
    let corvus_base = spawn_corvus_http(&daemon1).await;

    // 1. Start Google OAuth 2.0 PKCE S256 flow
    let oauth_start: Value = http
        .post(format!("{corvus_base}/v1/providers/google/oauth/start"))
        .header("Authorization", auth_header)
        .json(&json!({
            "client_id": "test-client-id.apps.googleusercontent.com",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "login_hint": "alice@gmail.com"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let auth_url = oauth_start["authorization_url"].as_str().unwrap();
    assert!(auth_url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
    assert!(auth_url.contains("access_type=offline"));
    assert!(auth_url.contains("prompt=consent"));
    assert!(auth_url.contains("code_challenge_method=S256"));
    assert!(auth_url.contains("gmail.modify"));
    let verifier = oauth_start["code_verifier"].as_str().unwrap().to_owned();

    // 2. Create account & connect Gmail via authorization code exchange
    let account: Value = http
        .post(format!("{corvus_base}/v1/accounts"))
        .header("Authorization", auth_header)
        .json(&json!({
            "display_name": "Alice Gmail",
            "primary_email": "alice@gmail.com",
            "provider_hint": "gmail"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let acc_id = account["id"].as_str().unwrap().to_owned();

    let connect_resp = http
        .post(format!("{corvus_base}/v1/accounts/{acc_id}/gmail/connect"))
        .header("Authorization", auth_header)
        .json(&json!({
            "client_id": "test-client-id.apps.googleusercontent.com",
            "client_secret": "test-client-secret",
            "auth_code": "google_auth_code_123",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_verifier": verifier,
            "api_base_url": format!("{google_base}/gmail/v1"),
            "token_endpoint": format!("{google_base}/oauth2/token"),
            "verify": true,
            "sync_now": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(connect_resp.status(), StatusCode::OK);
    let connect_json: Value = connect_resp.json().await.unwrap();
    assert_eq!(connect_json["connected"], true);
    assert_eq!(connect_json["verified"], true);
    assert_eq!(connect_json["email_address"], "alice@gmail.com");
    assert_eq!(connect_json["history_id"], "1000");
    assert_eq!(connect_json["initial_sync"]["synced"], true);

    // 3. Verify persisted Gmail labels, threads, and parsed messages via REST API
    let containers: Vec<Value> = http
        .get(format!("{corvus_base}/v1/accounts/{acc_id}/containers"))
        .header("Authorization", auth_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(containers.len(), 3);

    let messages_page: Value = http
        .get(format!("{corvus_base}/v1/accounts/{acc_id}/messages"))
        .header("Authorization", auth_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = messages_page["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["subject"], "Welcome to Corvus Gmail");
    assert_eq!(items[0]["from"][0]["address"], "bob@example.com");

    // Verify gmail.modify scope narrowed grant_ceiling (mail:purge excluded)
    let acc_after: Value = http
        .get(format!("{corvus_base}/v1/accounts/{acc_id}"))
        .header("Authorization", auth_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ceiling = acc_after["grant_ceiling"].as_array().unwrap();
    assert!(ceiling.iter().any(|v| v == "mail:send"));
    assert!(!ceiling.iter().any(|v| v == "mail:purge"));

    // 4. Send outbound mail via REST API -> mock Gmail messages/send
    let send_resp = http
        .post(format!("{corvus_base}/v1/accounts/{acc_id}/messages/send"))
        .header("Authorization", auth_header)
        .json(&json!({
            "to": [{ "address": "bob@example.com" }],
            "subject": "Re: Welcome to Corvus Gmail",
            "body_markdown": "Thanks Bob, sent via Corvus REST API!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(send_resp.status(), StatusCode::OK);
    assert_eq!(mock_state.lock().unwrap().sent_raw_payloads.len(), 1);

    // 5. Simulate full daemon restart: new CorvusDaemon against same data_dir + vault.key
    drop(daemon1);
    mock_state.lock().unwrap().incremental_phase = true;

    let daemon2 = CorvusDaemon::init_with_gmail_transport(
        make_config(tmp.path()),
        HttpTransport::Custom(reqwest::Client::new()),
    )
    .await
    .unwrap();
    assert!(
        daemon2
            .engine
            .drivers()
            .mail_driver(acc_id.parse().unwrap())
            .is_some(),
        "GmailRest driver must be automatically restored on daemon restart"
    );
    let corvus_base2 = spawn_corvus_http(&daemon2).await;

    // Trigger incremental sync via POST /v1/accounts/{acc}/sync -> must refresh token & fetch gm_msg_2
    let sync_resp = http
        .post(format!("{corvus_base2}/v1/accounts/{acc_id}/sync"))
        .header("Authorization", auth_header)
        .send()
        .await
        .unwrap();
    assert_eq!(sync_resp.status(), StatusCode::OK);
    assert_eq!(mock_state.lock().unwrap().refresh_calls, 1);
    assert_eq!(
        mock_state
            .lock()
            .unwrap()
            .last_refresh_token_seen
            .as_deref(),
        Some("1//initial_refresh_token")
    );

    let messages_after_restart: Value = http
        .get(format!("{corvus_base2}/v1/accounts/{acc_id}/messages"))
        .header("Authorization", auth_header)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items2 = messages_after_restart["items"].as_array().unwrap();
    assert_eq!(items2.len(), 2);

    // 6. Register Gmail Pub/Sub watch + deliver Pub/Sub push wakeup
    let watch_resp = http
        .post(format!("{corvus_base2}/v1/accounts/{acc_id}/gmail/watch"))
        .header("Authorization", auth_header)
        .json(&json!({
            "topic_name": "projects/corvus-demo/topics/gmail-events",
            "label_ids": ["INBOX"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(watch_resp.status(), StatusCode::OK);
    assert_eq!(
        mock_state.lock().unwrap().watch_topics,
        vec!["projects/corvus-demo/topics/gmail-events".to_owned()]
    );

    let pubsub_payload = BASE64_STANDARD.encode(
        serde_json::to_vec(&json!({
            "emailAddress": "alice@gmail.com",
            "historyId": "1055"
        }))
        .unwrap(),
    );
    let pubsub_resp = http
        .post(format!("{corvus_base2}/v1/accounts/{acc_id}/gmail/pubsub"))
        .header("Authorization", auth_header)
        .json(&json!({
            "message": { "data": pubsub_payload, "messageId": "pubsub-msg-1" },
            "subscription": "projects/corvus-demo/subscriptions/gmail-push"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pubsub_resp.status(), StatusCode::OK);
    let pubsub_json: Value = pubsub_resp.json().await.unwrap();
    assert_eq!(pubsub_json["accepted"], true);
    assert_eq!(pubsub_json["history_id"], "1055");
    assert!(pubsub_json["wakeup_seq"].as_u64().unwrap() >= 1);

    // 7. Disconnect Gmail cleanly
    let disc_resp = http
        .delete(format!(
            "{corvus_base2}/v1/accounts/{acc_id}/gmail/disconnect"
        ))
        .header("Authorization", auth_header)
        .send()
        .await
        .unwrap();
    assert_eq!(disc_resp.status(), StatusCode::OK);
    let disc_json: Value = disc_resp.json().await.unwrap();
    assert_eq!(disc_json["disconnected"], true);
    assert!(
        daemon2
            .engine
            .drivers()
            .mail_driver(acc_id.parse().unwrap())
            .is_none()
    );
}
