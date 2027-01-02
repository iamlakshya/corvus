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

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use core_model::ResourceDomain;
use corvusd::CorvusDaemon;
use drivers_cloud_mail::HttpTransport;
use engine::MAX_DRAFT_ATTACHMENT_BYTES;
use serde_json::{Value, json};

use common::google::{
    ConnectedMailbox, GMAIL_ADMIN_TOKEN, MockGoogleState, gmail_test_config,
    spawn_mock_google_server,
};
use common::{delete_json, get_json, post_json, spawn_router_for_daemon};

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
    assert_eq!(
        content["unsubscribe"],
        json!({ "url": "https://news.example/off" })
    );
    assert_eq!(content["sender_check"], "passed");
    assert_eq!(content["verification_code"], "482913");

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
async fn sync_status_tells_when_google_ended_the_login() {
    let mailbox = ConnectedMailbox::start().await;
    let status = mailbox.get("/sync").await;
    assert_eq!(status["phase"], "up_to_date", "{status}");
    assert_eq!(status["stored_messages"], 1);
    assert!(status["last_success_at"].is_string());

    let sync_url = format!("{}/sync", mailbox.account_url);
    let sync = async || post_json(&mailbox.http, &sync_url, GMAIL_ADMIN_TOKEN, json!({})).await;
    mailbox.google.lock().unwrap().login_ended = true;
    let (code, body) = sync().await;
    assert_eq!(code, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error_code"], "account.reauthorization_required");
    let ended = mailbox.get("/sync").await;
    assert_eq!(ended["phase"], "reauthorization_required");
    assert_eq!(ended["last_success_at"], status["last_success_at"]);
    assert!(ended["last_error"].is_string());

    // Connecting again works right away, although Corvus had stopped trying the old login.
    mailbox.google.lock().unwrap().login_ended = false;
    mailbox.connect().await;
    mailbox.sync().await;
    let restored = mailbox.get("/sync").await;
    assert_eq!(restored["phase"], "up_to_date");
    assert!(restored.get("last_error").is_none(), "{restored}");

    let outbox = &mailbox.daemon.engine.storage().outbox;
    let events = outbox.list_events_after(0, 1_000).await.unwrap();
    let login_events: Vec<&str> = events
        .iter()
        .map(|event| event.event_type.as_str())
        .filter(|kind| kind.starts_with("account."))
        .collect();
    assert_eq!(
        login_events,
        ["account.reauthorization_required", "account.reauthorized"]
    );
}

#[tokio::test]
async fn an_ended_login_does_not_stop_other_accounts() {
    let first = ConnectedMailbox::start().await;
    let first_url = first.account_url.clone();
    let second = first.with_second_account().await;

    second.google.lock().unwrap().login_ended = true;
    let url = format!("{first_url}/sync");
    let (code, _) = post_json(&second.http, &url, GMAIL_ADMIN_TOKEN, json!({})).await;
    assert_eq!(code, StatusCode::CONFLICT);

    second.google.lock().unwrap().login_ended = false;
    second.sync().await;
}

#[tokio::test]
async fn the_original_message_can_be_downloaded() {
    let mailbox = ConnectedMailbox::start().await;
    let id = mailbox.invoice_id().await;
    let response = mailbox
        .http
        .get(format!("{}/messages/{id}/source", mailbox.account_url))
        .bearer_auth(GMAIL_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "message/rfc822");
    let source = response.text().await.unwrap();
    assert!(
        source.contains("Message-ID: <msg1@example.com>"),
        "{source}"
    );
}

#[tokio::test]
async fn trashing_sent_mail_leaves_labels_alone_that_gmail_manages() {
    let mailbox = ConnectedMailbox::start().await;
    let id = mailbox.invoice_id().await;
    let containers = mailbox.get("/containers").await;
    let sent = containers
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["role"] == "sent")
        .unwrap();
    let mail_store = &mailbox.daemon.engine.storage().mail;
    let mut message = mail_store
        .get_message(id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    message.container_ids = vec![sent["id"].as_str().unwrap().parse().unwrap()];
    mail_store.upsert_message(&message).await.unwrap();

    let url = format!("{}/messages/{id}/trash", mailbox.account_url);
    let (status, body) = post_json(&mailbox.http, &url, GMAIL_ADMIN_TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        mailbox.google.lock().unwrap().modifications,
        [json!({ "addLabelIds": ["TRASH"], "removeLabelIds": [] })]
    );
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
    assert_eq!(containers.as_array().unwrap().len(), 4);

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
