//! A stand-in for Google's login and Gmail API, and a Corvus with one mailbox connected to it.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use core_model::AccountId;
use corvusd::{CorvusDaemon, CorvusRole};
use drivers_cloud_mail::HttpTransport;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::{base_config, get_json, post_json, spawn_router_for_daemon};

pub const GMAIL_ADMIN_TOKEN: &str = "cvk_test_gmail_admin_token";

#[derive(Default)]
pub struct MockGoogleState {
    pub auth_code_exchanges: usize,
    pub refresh_calls: usize,
    pub sent_raw_payloads: Vec<String>,
    pub drafts: BTreeSet<String>,
    pub watch_topics: Vec<String>,
    pub incremental_phase: bool,
    /// Gmail message IDs that `history.list` reports as deleted.
    pub deleted_messages: Vec<String>,
    /// Google has ended the login, as when the owner removes the app's access.
    pub login_ended: bool,
    /// Label changes requested for messages.
    pub modifications: Vec<Value>,
    pub last_refresh_token_seen: Option<String>,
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
        Some("refresh_token") if guard.login_ended => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant" })),
        ),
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

async fn mock_gmail_modify(
    State(state): State<Arc<Mutex<MockGoogleState>>>,
    Json(body): Json<Value>,
) -> Json<Value> {
    state.lock().unwrap().modifications.push(body);
    Json(json!({}))
}

async fn mock_gmail_labels(
    State(state): State<Arc<Mutex<MockGoogleState>>>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !check_bearer(&headers) || state.lock().unwrap().login_ended {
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
                { "id": "TRASH", "name": "TRASH", "type": "system" },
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
                "List-Unsubscribe: <https://news.example/off>\r\n",
                "Authentication-Results: mx.google.com; dmarc=pass header.from=example.com\r\n",
                "Message-ID: <msg1@example.com>\r\n",
                "Date: Fri, 11 Dec 2026 10:00:00 +0000\r\n",
                "MIME-Version: 1.0\r\n",
                "Content-Type: multipart/mixed; boundary=mix\r\n",
                "\r\n",
                "--mix\r\n",
                "Content-Type: text/html; charset=utf-8\r\n",
                "\r\n",
                "<p style=\"color:#0a0\">Your turbine invoice</p>",
                "<p>Your verification code is 482913</p>",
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

pub async fn spawn_mock_google_server(state: Arc<Mutex<MockGoogleState>>) -> String {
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
        .route(
            "/gmail/v1/users/me/messages/{id}/modify",
            post(mock_gmail_modify),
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

pub fn gmail_test_config(dir: &std::path::Path) -> corvusd::CorvusConfig {
    base_config(
        dir,
        CorvusRole::All,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        GMAIL_ADMIN_TOKEN,
        "gmail-test-worker",
    )
}

pub struct ConnectedMailbox {
    pub _dir: tempfile::TempDir,
    pub daemon: CorvusDaemon,
    pub google: Arc<Mutex<MockGoogleState>>,
    pub google_base: String,
    pub http: reqwest::Client,
    pub account_url: String,
    pub account_id: AccountId,
}

impl ConnectedMailbox {
    /// Boots Corvus with one Gmail account connected and its mail imported.
    pub async fn start() -> Self {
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

        let account_url = create_account(&http, &base).await;
        let account_id = account_url.rsplit('/').next().unwrap().parse().unwrap();
        let mailbox = Self {
            _dir: dir,
            daemon,
            google,
            google_base,
            http,
            account_id,
            account_url,
        };
        mailbox.connect().await;
        mailbox
    }

    /// Connects another account to the same Corvus, and returns a mailbox for it.
    pub async fn with_second_account(mut self) -> Self {
        let base = self.account_url.split("/v1/").next().unwrap().to_owned();
        self.account_url = create_account(&self.http, &base).await;
        self.connect().await;
        self
    }

    pub async fn connect(&self) {
        let google_base = &self.google_base;
        let (status, body) = post_json(
            &self.http,
            &format!("{}/gmail/connect", self.account_url),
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
        assert_eq!(status, StatusCode::OK, "connect: {body}");
    }

    pub async fn get(&self, path: &str) -> Value {
        let url = format!("{}{path}", self.account_url);
        let (status, body) = get_json(&self.http, &url, GMAIL_ADMIN_TOKEN).await;
        assert_eq!(status, StatusCode::OK, "GET {path}: {body}");
        body
    }

    pub async fn search(&self, query: &str) -> Value {
        let base = self.account_url.split("/v1/").next().unwrap();
        let url = reqwest::Url::parse_with_params(&format!("{base}/v1/search"), [("q", query)]);
        let (status, body) = get_json(&self.http, url.unwrap().as_str(), GMAIL_ADMIN_TOKEN).await;
        assert_eq!(status, StatusCode::OK, "search {query}: {body}");
        body
    }

    pub async fn sync(&self) {
        let url = format!("{}/sync", self.account_url);
        let (status, body) = post_json(&self.http, &url, GMAIL_ADMIN_TOKEN, json!({})).await;
        assert_eq!(status, StatusCode::OK, "sync: {body}");
    }

    pub async fn attach(&self, draft_id: &str, filename: &str, data: Vec<u8>) -> reqwest::Response {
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
    pub async fn invoice_id(&self) -> String {
        let found = self.search("turbine").await;
        found["items"][0]["message_id"].as_str().unwrap().to_owned()
    }
}

/// Creates an account without a login, and returns its URL.
async fn create_account(http: &reqwest::Client, base: &str) -> String {
    let (_, account) = post_json(
        http,
        &format!("{base}/v1/accounts"),
        GMAIL_ADMIN_TOKEN,
        json!({ "display_name": "Alice", "primary_email": "alice@gmail.com" }),
    )
    .await;
    format!("{base}/v1/accounts/{}", account["id"].as_str().unwrap())
}
