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

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use core_model::{AccountId, ResourceDomain};
use corvusd::{CorvusDaemon, CorvusRole};
use drivers_cloud_mail::HttpTransport;
use engine::MAX_DRAFT_ATTACHMENT_BYTES;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use common::{base_config, delete_json, get_json, post_json, spawn_router_for_daemon};

const GMAIL_ADMIN_TOKEN: &str = "cvk_test_gmail_admin_token";

#[derive(Default)]
struct MockGoogleState {
    auth_code_exchanges: usize,
    refresh_calls: usize,
    sent_raw_payloads: Vec<String>,
    drafts: BTreeSet<String>,
    watch_topics: Vec<String>,
    incremental_phase: bool,
    /// Gmail message IDs that `history.list` reports as deleted.
    deleted_messages: Vec<String>,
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
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/mixed; boundary=mix\r\n",
                "\r\n",
                "--mix\r\n",
                "Content-Type: text/html; charset=utf-8\r\n",
                "\r\n",
                "<p style=\"color:#0a0\">Your turbine invoice</p>",
                "<script>alert(1)</script><img src=\"cid:logo@example.com\">\r\n",
                "--mix\r\n",
                "Content-Type: application/pdf; name=\"invoice.pdf\"\r\n",
                "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n",
                "\r\n",
                "%PDF-1.7 turbine\r\n",
                "--mix\r\n",
                "Content-Type: image/png; name=\"logo.png\"\r\n",
                "Content-Disposition: inline; filename=\"logo.png\"\r\n",
                "Content-ID: <logo@example.com>\r\n",
                "Content-Transfer-Encoding: base64\r\n",
                "\r\n",
                "iVBORw0KGgo=\r\n",
                "--mix--\r\n"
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
    if !guard.deleted_messages.is_empty() {
        let deleted = guard.deleted_messages.iter();
        let deleted: Vec<Value> = deleted
            .map(|id| json!({ "message": { "id": id } }))
            .collect();
        let history = json!([{ "id": "1060", "messagesDeleted": deleted }]);
        (
            StatusCode::OK,
            Json(json!({ "historyId": "1060", "history": history })),
        )
    } else if guard.incremental_phase {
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

async fn mock_gmail_create_draft(State(state): State<Arc<Mutex<MockGoogleState>>>) -> Json<Value> {
    let drafts = &mut state.lock().unwrap().drafts;
    let id = format!("gm_draft_{}", drafts.len());
    drafts.insert(id.clone());
    Json(json!({ "id": id, "message": { "id": "gm_draft_msg" } }))
}

async fn mock_gmail_delete_draft(
    State(state): State<Arc<Mutex<MockGoogleState>>>,
    Path(id): Path<String>,
) -> StatusCode {
    state.lock().unwrap().drafts.remove(&id);
    StatusCode::NO_CONTENT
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
        .route("/gmail/v1/users/me/drafts", post(mock_gmail_create_draft))
        .route(
            "/gmail/v1/users/me/drafts/{id}",
            delete(mock_gmail_delete_draft),
        )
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

struct ConnectedMailbox {
    _dir: tempfile::TempDir,
    daemon: CorvusDaemon,
    google: Arc<Mutex<MockGoogleState>>,
    http: reqwest::Client,
    account_url: String,
    account_id: AccountId,
}

impl ConnectedMailbox {
    /// Boots Corvus with one Gmail account connected and its mail imported.
    async fn start() -> Self {
        let google = Arc::new(Mutex::new(MockGoogleState::default()));
        let google_base = spawn_mock_google_server(Arc::clone(&google)).await;
        let dir = tempfile::tempdir().unwrap();
        let transport = HttpTransport::Custom(reqwest::Client::new());
        let daemon = CorvusDaemon::init_with_gmail_transport(
            gmail_test_config(dir.path()),
            transport.clone(),
        )
        .await
        .unwrap();
        let base = spawn_router_for_daemon(&daemon, transport).await;
        let http = reqwest::Client::new();

        let (_, account) = post_json(
            &http,
            &format!("{base}/v1/accounts"),
            GMAIL_ADMIN_TOKEN,
            json!({ "display_name": "Alice", "primary_email": "alice@gmail.com" }),
        )
        .await;
        let id = account["id"].as_str().unwrap();
        let account_url = format!("{base}/v1/accounts/{id}");
        let (status, _) = post_json(
            &http,
            &format!("{account_url}/gmail/connect"),
            GMAIL_ADMIN_TOKEN,
            json!({
                "client_id": "test-client-id.apps.googleusercontent.com",
                "refresh_token": "1//initial_refresh_token",
                "api_base_url": format!("{google_base}/gmail/v1"),
                "token_endpoint": format!("{google_base}/oauth2/token"),
                "sync_now": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        Self {
            _dir: dir,
            daemon,
            google,
            http,
            account_id: id.parse().unwrap(),
            account_url,
        }
    }

    async fn get(&self, path: &str) -> Value {
        let url = format!("{}{path}", self.account_url);
        let (status, body) = get_json(&self.http, &url, GMAIL_ADMIN_TOKEN).await;
        assert_eq!(status, StatusCode::OK, "GET {path}: {body}");
        body
    }

    async fn search(&self, query: &str) -> Value {
        let base = self.account_url.split("/v1/").next().unwrap();
        let url = reqwest::Url::parse_with_params(&format!("{base}/v1/search"), [("q", query)]);
        let (status, body) = get_json(&self.http, url.unwrap().as_str(), GMAIL_ADMIN_TOKEN).await;
        assert_eq!(status, StatusCode::OK, "search {query}: {body}");
        body
    }

    async fn sync(&self) {
        let url = format!("{}/sync", self.account_url);
        let (status, body) = post_json(&self.http, &url, GMAIL_ADMIN_TOKEN, json!({})).await;
        assert_eq!(status, StatusCode::OK, "sync: {body}");
    }

    async fn attach(&self, draft_id: &str, filename: &str, data: Vec<u8>) -> reqwest::Response {
        self.http
            .post(format!(
                "{}/drafts/{draft_id}/attachments",
                self.account_url
            ))
            .query(&[("filename", filename)])
            .bearer_auth(GMAIL_ADMIN_TOKEN)
            .header("content-type", "text/csv; charset=utf-8")
            .body(data)
            .send()
            .await
            .unwrap()
    }

    /// The first imported message, found the way a mail app would.
    async fn invoice_id(&self) -> String {
        let found = self.search("turbine").await;
        found["items"][0]["message_id"].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn imported_mail_can_be_searched_displayed_and_downloaded() {
    let mailbox = ConnectedMailbox::start().await;

    let found = mailbox.search("turbine from:bob has:attachment").await;
    assert_eq!(found["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["items"][0]["subject"], "Welcome to Corvus Gmail");
    assert_eq!(found["has_more"], false);
    assert_eq!(mailbox.search("zeppelin").await["items"], json!([]));

    let id = mailbox.invoice_id().await;
    let content = mailbox.get(&format!("/messages/{id}/content")).await;
    let html = content["html"].as_str().unwrap();
    assert!(html.contains("color:#0a0"), "{html}");
    assert!(html.contains("cid:logo@example.com"), "{html}");
    assert!(!html.contains("script"), "{html}");
    assert!(content["text"].as_str().unwrap().contains("turbine"));

    let files = content["attachments"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0]["filename"], "invoice.pdf");
    assert_eq!(files[0]["inline"], false);
    assert_eq!(files[1]["inline"], true);
    assert_eq!(files[1]["content_id"], "logo@example.com");

    let pdf = mailbox
        .http
        .get(format!(
            "{}/attachments/{}",
            mailbox.account_url,
            files[0]["id"].as_str().unwrap()
        ))
        .bearer_auth(GMAIL_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(pdf.status(), StatusCode::OK);
    assert_eq!(pdf.headers()["content-type"], "application/pdf");
    assert_eq!(
        pdf.headers()["content-disposition"],
        "attachment; filename*=UTF-8''invoice%2Epdf"
    );
    assert_eq!(pdf.headers()["x-content-type-options"], "nosniff");
    assert!(pdf.bytes().await.unwrap().starts_with(b"%PDF-1.7 turbine"));
}

#[tokio::test]
async fn mail_deleted_in_gmail_disappears() {
    let mailbox = ConnectedMailbox::start().await;
    let id = mailbox.invoice_id().await;
    let deleted = vec!["gm_msg_1".to_owned()];
    mailbox.google.lock().unwrap().deleted_messages = deleted;

    mailbox.sync().await;

    assert_eq!(mailbox.get("/messages").await["items"], json!([]));
    assert_eq!(mailbox.search("turbine").await["items"], json!([]));
    let url = format!("{}/messages/{id}/content", mailbox.account_url);
    let (status, _) = get_json(&mailbox.http, &url, GMAIL_ADMIN_TOKEN).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn interrupted_import_recovers_missing_attachments() {
    let mailbox = ConnectedMailbox::start().await;
    let id = mailbox.invoice_id().await;
    let path = format!("/messages/{id}/content");
    let complete = mailbox.get(&path).await["attachments"].clone();

    // Leave the message as if the import had stopped before its last file.
    let storage = mailbox.daemon.engine.storage();
    let last = complete[1]["id"].as_str().unwrap().parse().unwrap();
    assert!(storage.mail.delete_attachment_meta(last).await.unwrap());
    storage
        .workflows
        .delete_sync_checkpoint(mailbox.account_id, ResourceDomain::Mail, "delta")
        .await
        .unwrap();
    mailbox.sync().await;

    let messages = mailbox.get("/messages").await;
    assert_eq!(messages["items"].as_array().unwrap().len(), 1, "duplicated");
    let recovered = mailbox.get(&path).await["attachments"].clone();
    assert_eq!(recovered.as_array().unwrap().len(), 2);
    assert_eq!(recovered[0], complete[0]);
    assert_eq!(recovered[1]["filename"], complete[1]["filename"]);
}

#[tokio::test]
async fn reply_goes_out_with_the_files_left_on_its_draft() {
    let mailbox = ConnectedMailbox::start().await;
    let (_, draft) = post_json(
        &mailbox.http,
        &format!("{}/drafts", mailbox.account_url),
        GMAIL_ADMIN_TOKEN,
        json!({
            "in_reply_to_message_id": mailbox.invoice_id().await,
            "to": [{ "address": "bob@example.com" }],
            "subject": "Re: invoice",
            "body_markdown": "Figures attached."
        }),
    )
    .await;
    let draft_id = draft["id"].as_str().unwrap();

    let kept = mailbox
        .attach(draft_id, "figures.csv", b"kept,1".to_vec())
        .await;
    assert_eq!(kept.status(), StatusCode::CREATED);
    let kept: Value = kept.json().await.unwrap();
    assert_eq!(kept["mime_type"], "text/csv");
    let dropped = mailbox
        .attach(draft_id, "old.csv", b"dropped,2".to_vec())
        .await;
    let dropped: Value = dropped.json().await.unwrap();
    let removed = mailbox
        .http
        .delete(format!(
            "{}/drafts/{draft_id}/attachments/{}",
            mailbox.account_url,
            dropped["id"].as_str().unwrap()
        ))
        .bearer_auth(GMAIL_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
    let listed = mailbox
        .get(&format!("/drafts/{draft_id}/attachments"))
        .await;
    assert_eq!(listed, json!([kept]));

    let (status, _) = post_json(
        &mailbox.http,
        &format!("{}/drafts/{draft_id}/send", mailbox.account_url),
        GMAIL_ADMIN_TOKEN,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let raw = mailbox.google.lock().unwrap().sent_raw_payloads[0].clone();
    let sent = String::from_utf8(URL_SAFE_NO_PAD.decode(raw.trim_end_matches('=')).unwrap());
    let sent = sent.unwrap();
    assert!(sent.contains("figures.csv"), "{sent}");
    assert!(sent.contains("kept,1") || sent.contains(&BASE64_STANDARD.encode("kept,1")));
    assert!(!sent.contains("old.csv"));
    let leftover = mailbox.google.lock().unwrap().drafts.clone();
    assert!(leftover.is_empty(), "Gmail still holds {leftover:?}");
}

#[tokio::test]
async fn draft_attachments_stop_at_the_size_limit() {
    let mailbox = ConnectedMailbox::start().await;
    let (_, draft) = post_json(
        &mailbox.http,
        &format!("{}/drafts", mailbox.account_url),
        GMAIL_ADMIN_TOKEN,
        json!({ "subject": "Big files" }),
    )
    .await;
    let draft_id = draft["id"].as_str().unwrap();

    let largest = mailbox
        .attach(draft_id, "max.csv", vec![b'x'; MAX_DRAFT_ATTACHMENT_BYTES])
        .await;
    assert_eq!(largest.status(), StatusCode::CREATED);
    let over_total = mailbox.attach(draft_id, "more.csv", b"x".to_vec()).await;
    assert_eq!(over_total.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let problem: Value = over_total.json().await.unwrap();
    assert_eq!(problem["error_code"], "attachment.too_large");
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
