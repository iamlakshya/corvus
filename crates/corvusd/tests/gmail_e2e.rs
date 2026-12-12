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

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use corvusd::{CorvusDaemon, CorvusRole};
use drivers_cloud_mail::HttpTransport;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use common::{base_config, delete_json, get_json, post_json, spawn_router_for_daemon};

const GMAIL_ADMIN_TOKEN: &str = "cvk_test_gmail_admin_token";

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

fn gmail_test_config(dir: &std::path::Path) -> corvusd::CorvusConfig {
    base_config(
        dir,
        CorvusRole::All,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        GMAIL_ADMIN_TOKEN,
        "gmail-test-worker",
    )
}

#[tokio::test]
async fn gmail_oauth_connect_sync_send_restart_refresh_watch_pubsub_and_disconnect() {
    let mock_state = Arc::new(Mutex::new(MockGoogleState::default()));
    let google_base = spawn_mock_google_server(Arc::clone(&mock_state)).await;
    let tmp = tempfile::tempdir().unwrap();
    let http = reqwest::Client::new();

    // Boot #1
    let daemon1 = CorvusDaemon::init_with_gmail_transport(
        gmail_test_config(tmp.path()),
        HttpTransport::Custom(reqwest::Client::new()),
    )
    .await
    .unwrap();
    let corvus_base =
        spawn_router_for_daemon(&daemon1, HttpTransport::Custom(reqwest::Client::new())).await;

    // 1. Start Google OAuth 2.0 PKCE S256 flow
    let (st, oauth_start) = post_json(
        &http,
        &format!("{corvus_base}/v1/providers/google/oauth/start"),
        GMAIL_ADMIN_TOKEN,
        json!({
            "client_id": "test-client-id.apps.googleusercontent.com",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "login_hint": "alice@gmail.com"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let auth_url = oauth_start["authorization_url"].as_str().unwrap();
    assert!(auth_url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
    assert!(auth_url.contains("access_type=offline"));
    assert!(auth_url.contains("prompt=consent"));
    assert!(auth_url.contains("code_challenge_method=S256"));
    assert!(auth_url.contains("gmail.modify"));
    let verifier = oauth_start["code_verifier"].as_str().unwrap().to_owned();

    // 2. Create account & connect Gmail via authorization code exchange
    let (st, account) = post_json(
        &http,
        &format!("{corvus_base}/v1/accounts"),
        GMAIL_ADMIN_TOKEN,
        json!({
            "display_name": "Alice Gmail",
            "primary_email": "alice@gmail.com",
            "provider_hint": "gmail"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let acc_id = account["id"].as_str().unwrap().to_owned();

    let (st, connect_json) = post_json(
        &http,
        &format!("{corvus_base}/v1/accounts/{acc_id}/gmail/connect"),
        GMAIL_ADMIN_TOKEN,
        json!({
            "client_id": "test-client-id.apps.googleusercontent.com",
            "client_secret": "test-client-secret",
            "auth_code": "google_auth_code_123",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_verifier": verifier,
            "api_base_url": format!("{google_base}/gmail/v1"),
            "token_endpoint": format!("{google_base}/oauth2/token"),
            "verify": true,
            "sync_now": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(connect_json["connected"], true);
    assert_eq!(connect_json["verified"], true);
    assert_eq!(connect_json["email_address"], "alice@gmail.com");
    assert_eq!(connect_json["history_id"], "1000");
    assert_eq!(connect_json["initial_sync"]["synced"], true);

    // 3. Verify persisted Gmail labels, threads, and parsed messages via REST API
    let (_, containers) = get_json(
        &http,
        &format!("{corvus_base}/v1/accounts/{acc_id}/containers"),
        GMAIL_ADMIN_TOKEN,
    )
    .await;
    assert_eq!(containers.as_array().unwrap().len(), 3);

    let (_, messages_page) = get_json(
        &http,
        &format!("{corvus_base}/v1/accounts/{acc_id}/messages"),
        GMAIL_ADMIN_TOKEN,
    )
    .await;
    let items = messages_page["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["subject"], "Welcome to Corvus Gmail");
    assert_eq!(items[0]["from"][0]["address"], "bob@example.com");

    // Verify gmail.modify scope narrowed grant_ceiling (mail:purge excluded)
    let (_, acc_after) = get_json(
        &http,
        &format!("{corvus_base}/v1/accounts/{acc_id}"),
        GMAIL_ADMIN_TOKEN,
    )
    .await;
    let ceiling = acc_after["grant_ceiling"].as_array().unwrap();
    assert!(ceiling.iter().any(|v| v == "mail:send"));
    assert!(!ceiling.iter().any(|v| v == "mail:purge"));

    // 4. Send outbound mail via REST API -> mock Gmail messages/send
    let (send_st, _) = post_json(
        &http,
        &format!("{corvus_base}/v1/accounts/{acc_id}/messages/send"),
        GMAIL_ADMIN_TOKEN,
        json!({
            "to": [{ "address": "bob@example.com" }],
            "subject": "Re: Welcome to Corvus Gmail",
            "body_markdown": "Thanks Bob, sent via Corvus REST API!"
        }),
    )
    .await;
    assert_eq!(send_st, StatusCode::OK);
    assert_eq!(mock_state.lock().unwrap().sent_raw_payloads.len(), 1);

    // 5. Simulate full daemon restart: new CorvusDaemon against same data_dir + vault.key
    drop(daemon1);
    mock_state.lock().unwrap().incremental_phase = true;

    let daemon2 = CorvusDaemon::init_with_gmail_transport(
        gmail_test_config(tmp.path()),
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
    let corvus_base2 =
        spawn_router_for_daemon(&daemon2, HttpTransport::Custom(reqwest::Client::new())).await;

    // Trigger incremental sync via POST /v1/accounts/{acc}/sync -> refreshes token & fetches gm_msg_2
    let (sync_st, _) = post_json(
        &http,
        &format!("{corvus_base2}/v1/accounts/{acc_id}/sync"),
        GMAIL_ADMIN_TOKEN,
        json!({}),
    )
    .await;
    assert_eq!(sync_st, StatusCode::OK);
    assert_eq!(mock_state.lock().unwrap().refresh_calls, 1);
    assert_eq!(
        mock_state
            .lock()
            .unwrap()
            .last_refresh_token_seen
            .as_deref(),
        Some("1//initial_refresh_token")
    );

    let (_, messages_after_restart) = get_json(
        &http,
        &format!("{corvus_base2}/v1/accounts/{acc_id}/messages"),
        GMAIL_ADMIN_TOKEN,
    )
    .await;
    assert_eq!(messages_after_restart["items"].as_array().unwrap().len(), 2);

    // 6. Register Gmail Pub/Sub watch + deliver Pub/Sub push wakeup
    let (watch_st, _) = post_json(
        &http,
        &format!("{corvus_base2}/v1/accounts/{acc_id}/gmail/watch"),
        GMAIL_ADMIN_TOKEN,
        json!({
            "topic_name": "projects/corvus-demo/topics/gmail-events",
            "label_ids": ["INBOX"]
        }),
    )
    .await;
    assert_eq!(watch_st, StatusCode::OK);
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
    let (pubsub_st, pubsub_json) = post_json(
        &http,
        &format!("{corvus_base2}/v1/accounts/{acc_id}/gmail/pubsub"),
        GMAIL_ADMIN_TOKEN,
        json!({
            "message": { "data": pubsub_payload, "messageId": "pubsub-msg-1" },
            "subscription": "projects/corvus-demo/subscriptions/gmail-push"
        }),
    )
    .await;
    assert_eq!(pubsub_st, StatusCode::OK);
    assert_eq!(pubsub_json["accepted"], true);
    assert_eq!(pubsub_json["history_id"], "1055");
    assert!(pubsub_json["wakeup_seq"].as_u64().unwrap() >= 1);

    // 7. Disconnect Gmail cleanly
    let (disc_st, disc_json) = delete_json(
        &http,
        &format!("{corvus_base2}/v1/accounts/{acc_id}/gmail/disconnect"),
        GMAIL_ADMIN_TOKEN,
    )
    .await;
    assert_eq!(disc_st, StatusCode::OK);
    assert_eq!(disc_json["disconnected"], true);
    assert!(
        daemon2
            .engine
            .drivers()
            .mail_driver(acc_id.parse().unwrap())
            .is_none()
    );
}
