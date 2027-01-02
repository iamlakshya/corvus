//! Walks through the HTTP API the way a mail app uses it: sidebar, shared inbox, conversation,
//! bulk actions with undo, compose, undo-send, and what happens when new mail arrives.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration as StdDuration;

use api_http::EventBroadcaster;
use axum::http::{Method, StatusCode};
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, ActorKind, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta,
    ConnectedAccount, Container, ContainerId, ContainerKind, EmailAddress, EventSeqId, Keyword,
    Message, MessageBody, MessageId, MessageSignals, PermissionPreset, PolicyLayer, ResourceScope,
    StandardContainerRole, ThreadId,
};
use corvusd::worker::WorkerLoop;
use drivers_cloud_mail::HttpTransport;
use engine::{refresh_thread, store_message_body};
use serde_json::{Value, json};
use storage_core::NewOutboxEvent;

use common::InProcessHarness;

const OWNER: &str = "alice@gmail.com";

/// An account with the usual folders, and an app talking to it.
struct MailApp {
    http: InProcessHarness,
    account: AccountId,
    inbox: ContainerId,
    archive: ContainerId,
    trash: ContainerId,
    sent: ContainerId,
}

/// A message to store. Defaults to unread mail from Bob in the inbox, received just now.
struct Mail<'a> {
    from: &'a str,
    to: &'a [&'a str],
    subject: &'a str,
    html: Option<&'a str>,
    thread: ThreadId,
    folder: ContainerId,
    keywords: Vec<Keyword>,
    received_at: DateTime<Utc>,
}

impl MailApp {
    async fn start() -> Self {
        let http = InProcessHarness::new(HttpTransport::RuntimeSsrf, false).await;
        let account = http.human_account_id;
        let [inbox, archive, trash, sent] = [
            ("Inbox", StandardContainerRole::Inbox),
            ("Archive", StandardContainerRole::Archive),
            ("Trash", StandardContainerRole::Trash),
            ("Sent", StandardContainerRole::Sent),
        ]
        .map(|(name, role)| folder(account, name, role));
        for container in [&inbox, &archive, &trash, &sent] {
            http.engine
                .storage()
                .mail
                .upsert_container(container)
                .await
                .unwrap();
        }
        Self {
            account,
            inbox: inbox.id,
            archive: archive.id,
            trash: trash.id,
            sent: sent.id,
            http,
        }
    }

    fn mail(&self) -> Mail<'static> {
        Mail {
            from: "bob@example.com",
            to: &[OWNER],
            subject: "Budget",
            html: None,
            thread: ThreadId::new_v7(),
            folder: self.inbox,
            keywords: Vec::new(),
            received_at: Utc::now(),
        }
    }

    /// Stores a message and announces it, as a sync does.
    async fn deliver(&self, mail: Mail<'_>) -> MessageId {
        let storage = self.http.engine.storage();
        let addresses = |list: &[&str]| list.iter().map(|a| EmailAddress::new(*a)).collect();
        let message = Message {
            id: MessageId::new_v7(),
            account_id: self.account,
            thread_id: mail.thread,
            version: 1,
            container_ids: vec![mail.folder],
            keywords: mail.keywords,
            rfc_message_id: Some(format!("<{}@example.com>", MessageId::new_v7())),
            in_reply_to: Vec::new(),
            references: Vec::new(),
            subject: Some(mail.subject.to_owned()),
            normalized_subject: mail.subject.to_lowercase(),
            from: addresses(&[mail.from]),
            sender: None,
            to: addresses(mail.to),
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            sent_at: Some(mail.received_at),
            received_at: mail.received_at,
            size_bytes: 100,
            snippet: Some("Numbers attached".to_owned()),
            has_attachments: false,
            signals: MessageSignals::default(),
        };
        storage.mail.upsert_message(&message).await.unwrap();
        let body = MessageBody {
            message_id: message.id,
            latest_markdown: "Numbers attached".to_owned(),
            latest_text: "Numbers attached".to_owned(),
            segments: Vec::new(),
            sanitized_html: mail.html.map(ToOwned::to_owned),
            raw_text: Some("Numbers attached".to_owned()),
            clean_fallback_used: false,
            projection_version: 1,
        };
        store_message_body(storage, &message, &body).await.unwrap();
        refresh_thread(storage.mail.as_ref(), self.account, mail.thread)
            .await
            .unwrap();
        storage
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "message.received".to_owned(),
                schema_version: "1".to_owned(),
                account_id: Some(self.account),
                resource_kind: "message".to_owned(),
                resource_id: message.id.to_string(),
                payload_json: json!({ "message_id": message.id }),
                occurred_at: Utc::now(),
            })
            .await
            .unwrap();
        message.id
    }

    /// Adds a second account with one message in its inbox.
    async fn add_account(&self) -> (AccountId, ThreadId) {
        let storage = self.http.engine.storage();
        let first = storage
            .accounts
            .get_account(self.account)
            .await
            .unwrap()
            .unwrap();
        let account = ConnectedAccount {
            id: AccountId::new_v7(),
            primary_email: "alice@work.example".to_owned(),
            ..first
        };
        storage.accounts.upsert_account(&account).await.unwrap();
        let inbox = folder(account.id, "Inbox", StandardContainerRole::Inbox);
        storage.mail.upsert_container(&inbox).await.unwrap();
        let template = self.deliver(self.mail()).await;
        let mut message = storage.mail.get_message(template).await.unwrap().unwrap();
        storage.mail.delete_message(template).await.unwrap();
        refresh_thread(storage.mail.as_ref(), self.account, message.thread_id)
            .await
            .unwrap();
        message.id = MessageId::new_v7();
        message.account_id = account.id;
        message.thread_id = ThreadId::new_v7();
        message.container_ids = vec![inbox.id];
        storage.mail.upsert_message(&message).await.unwrap();
        refresh_thread(storage.mail.as_ref(), account.id, message.thread_id)
            .await
            .unwrap();
        (account.id, message.thread_id)
    }

    async fn attach(
        &self,
        message: MessageId,
        filename: &str,
        mime_type: &str,
        content_id: Option<&str>,
    ) {
        let storage = self.http.engine.storage();
        let blob = storage
            .blobs
            .put_bytes(Bytes::from_static(b"file data"))
            .await
            .unwrap();
        storage
            .mail
            .upsert_attachment_meta(&AttachmentMeta {
                id: AttachmentId::new_v7(),
                message_id: Some(message),
                draft_id: None,
                account_id: self.account,
                blob_sha256: Some(blob.sha256),
                filename: Some(filename.to_owned()),
                mime_type: mime_type.to_owned(),
                size_bytes: 9,
                disposition: "attachment".to_owned(),
                content_id: content_id.map(ToOwned::to_owned),
                location: AttachmentLocation::StandaloneAttachment,
                is_likely_decorative: false,
                availability: AttachmentAvailability::Stored,
            })
            .await
            .unwrap();
    }

    /// Runs the background worker once, as it does every few seconds.
    async fn run_worker(&self) {
        let worker = WorkerLoop::new(
            self.http.engine.clone(),
            Arc::new(EventBroadcaster::default()),
            "test-worker",
            StdDuration::from_secs(1),
        );
        worker.tick_once().await;
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let path = if path.starts_with("/v1/") {
            path.to_owned()
        } else {
            format!("/v1/accounts/{}{path}", self.account)
        };
        let token = Some(self.http.admin_token.as_str());
        let (status, _, body) = self.http.call(method, &path, token, body, &[]).await;
        (status, body)
    }

    async fn get(&self, path: &str) -> Value {
        let (status, body) = self.request(Method::GET, path, None).await;
        assert_eq!(status, StatusCode::OK, "GET {path}: {body}");
        body
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        let (status, body) = self.request(Method::POST, path, Some(body)).await;
        assert!(status.is_success(), "POST {path}: {status} {body}");
        body
    }

    async fn inbox_threads(&self) -> Vec<String> {
        let page = self.get("/v1/threads?role=inbox").await;
        strings(&page["items"], "id")
    }

    async fn folder_counts(&self, id: ContainerId) -> (u64, u64) {
        let folders = self.get("/containers").await;
        let folder = folders
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == json!(id))
            .unwrap();
        (
            folder["total_messages"].as_u64().unwrap(),
            folder["unread_messages"].as_u64().unwrap(),
        )
    }
}

fn folder(account_id: AccountId, name: &str, role: StandardContainerRole) -> Container {
    Container {
        id: ContainerId::new_v7(),
        account_id,
        parent_id: None,
        name: name.to_owned(),
        full_path: name.to_owned(),
        kind: ContainerKind::Label,
        role: Some(role),
        role_override: None,
        is_exclusive: false,
        is_selectable: true,
        sync_enabled: true,
        visible: true,
        oldest_first: false,
        color: None,
        total_messages: 0,
        unread_messages: 0,
    }
}

fn strings(items: &Value, field: &str) -> Vec<String> {
    items
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item[field].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn sidebar_counts_and_inbox_follow_every_change_at_once() {
    let app = MailApp::start().await;
    let thread = ThreadId::new_v7();
    for _ in 0..2 {
        app.deliver(Mail {
            thread,
            ..app.mail()
        })
        .await;
    }
    let other = app.deliver(app.mail()).await;
    assert_eq!(app.folder_counts(app.inbox).await, (3, 3));
    assert_eq!(app.inbox_threads().await.len(), 2);

    app.post(&format!("/messages/{other}/read"), json!({ "read": true }))
        .await;
    assert_eq!(app.folder_counts(app.inbox).await, (3, 2));
    let unread = app.get("/messages?unread_only=true").await;
    assert_eq!(unread["items"].as_array().unwrap().len(), 2);

    // Archiving a conversation moves all of it, and the inbox no longer lists it.
    let archived = app
        .post(
            "/messages/bulk",
            json!({ "action": "archive", "thread_ids": [thread] }),
        )
        .await;
    assert_eq!(archived["changed"].as_array().unwrap().len(), 2);
    assert_eq!(archived["failed"], json!([]));
    assert_eq!(app.folder_counts(app.inbox).await, (1, 0));
    assert_eq!(app.folder_counts(app.archive).await, (2, 2));
    assert!(!app.inbox_threads().await.contains(&thread.to_string()));

    // One undo brings the whole conversation back.
    let audit_ids = strings(&archived["changed"], "audit_id");
    let undone = app
        .post("/v1/audit/undo", json!({ "audit_ids": audit_ids }))
        .await;
    assert_eq!(undone["undone"].as_array().unwrap().len(), 2);
    assert!(app.inbox_threads().await.contains(&thread.to_string()));
    assert_eq!(app.folder_counts(app.inbox).await, (3, 2));
}

#[tokio::test]
async fn bulk_changes_report_what_failed_and_refuse_bad_requests() {
    let app = MailApp::start().await;
    let message = app.deliver(app.mail()).await;
    let missing = MessageId::new_v7();

    let starred = app
        .post(
            "/messages/bulk",
            json!({ "action": "star", "message_ids": [message, missing] }),
        )
        .await;
    assert_eq!(starred["changed"].as_array().unwrap().len(), 1);
    assert_eq!(starred["failed"][0]["id"], json!(missing));
    assert_eq!(starred["failed"][0]["error_code"], "resource.not_found");

    for (body, expected) in [
        (json!({ "action": "trash" }), StatusCode::BAD_REQUEST),
        (
            json!({ "action": "trash", "message_ids": [missing] }),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({ "action": "explode", "message_ids": [message] }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (status, response) = app
            .request(Method::POST, "/messages/bulk", Some(body))
            .await;
        assert_eq!(status, expected, "{response}");
    }
}

#[tokio::test]
async fn trashed_mail_goes_back_to_the_inbox() {
    let app = MailApp::start().await;
    let message = app.deliver(app.mail()).await;
    app.post(&format!("/messages/{message}/trash"), json!({}))
        .await;
    assert_eq!(app.folder_counts(app.trash).await, (1, 1));

    let restored = app
        .post(&format!("/messages/{message}/inbox"), json!({}))
        .await;
    assert_eq!(restored["message"]["container_ids"], json!([app.inbox]));
    assert_eq!(app.folder_counts(app.trash).await, (0, 0));
    assert_eq!(app.inbox_threads().await.len(), 1);
}

#[tokio::test]
async fn a_conversation_opens_in_one_request() {
    let app = MailApp::start().await;
    let thread = ThreadId::new_v7();
    let now = Utc::now();
    for (subject, minutes) in [("Second", 1), ("First", 5)] {
        app.deliver(Mail {
            subject,
            thread,
            html: Some("<p>Hello</p>"),
            received_at: now - Duration::minutes(minutes),
            ..app.mail()
        })
        .await;
    }
    let messages = app.get(&format!("/threads/{thread}/messages")).await;
    let subjects: Vec<&Value> = messages
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["message"]["subject"])
        .collect();
    assert_eq!(subjects, ["First", "Second"]);
    assert_eq!(messages[0]["content"]["html"], "<p>Hello</p>");
    assert_eq!(messages[0]["content"]["sender_check"], "unknown");

    let (status, _) = app
        .request(
            Method::GET,
            &format!("/threads/{}/messages", ThreadId::new_v7()),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn reply_and_forward_drafts_come_filled_in() {
    let app = MailApp::start().await;
    let message = app
        .deliver(Mail {
            to: &[OWNER, "carol@example.com"],
            html: Some(
                "<p>Numbers</p><img src=\"cid:chart@x\"><img src=\"cid:chart@x2\"><img src=\"cid:evil\">",
            ),
            ..app.mail()
        })
        .await;
    app.attach(message, "numbers.csv", "text/csv", None).await;
    app.attach(message, "chart.png", "image/png", Some("chart@x"))
        .await;
    let evil_type = "image/png\"><script>alert(1)</script>";
    app.attach(message, "evil\r\nBcc: x@y.example", evil_type, Some("evil"))
        .await;
    let path = format!("/messages/{message}/draft");

    let reply = app.post(&path, json!({ "kind": "reply" })).await;
    assert_eq!(strings(&reply["to"], "address"), ["bob@example.com"]);
    assert_eq!(reply["cc"], json!([]));
    assert_eq!(reply["subject"], "Re: Budget");
    assert_eq!(reply["in_reply_to_message_id"], json!(message));
    let text = reply["body_markdown"].as_str().unwrap();
    assert!(
        text.contains("bob@example.com wrote:\n> Numbers attached"),
        "{text}"
    );

    let reply_all = app.post(&path, json!({ "kind": "reply_all" })).await;
    assert_eq!(strings(&reply_all["cc"], "address"), ["carol@example.com"]);

    let forward = app.post(&path, json!({ "kind": "forward" })).await;
    assert_eq!(forward["subject"], "Fwd: Budget");
    assert_eq!(forward["to"], json!([]));
    assert!(forward.get("thread_id").is_none(), "{forward}");
    let html = forward["body_html"].as_str().unwrap();
    assert!(html.contains("From: bob@example.com"), "{html}");
    assert!(
        html.contains("\"data:image/png;base64,ZmlsZSBkYXRh\""),
        "{html}"
    );
    assert!(html.contains("\"cid:chart@x2\""), "{html}");
    assert!(!html.contains("script"), "{html}");
    let draft = forward["id"].as_str().unwrap();
    let files = app.get(&format!("/drafts/{draft}/attachments")).await;
    assert_eq!(files[0]["filename"], "numbers.csv");
    assert_eq!(files.as_array().unwrap().len(), 2);
    assert!(
        !files[1]["filename"]
            .as_str()
            .unwrap()
            .contains(['\r', '\n'])
    );
    assert_eq!(files[1]["mime_type"], "application/octet-stream");
}

#[tokio::test]
async fn answering_your_own_message_writes_to_the_same_people() {
    let app = MailApp::start().await;
    let message = app
        .deliver(Mail {
            from: OWNER,
            to: &["bob@example.com"],
            folder: app.sent,
            ..app.mail()
        })
        .await;
    let reply = app
        .post(
            &format!("/messages/{message}/draft"),
            json!({ "kind": "reply" }),
        )
        .await;
    assert_eq!(strings(&reply["to"], "address"), ["bob@example.com"]);
}

#[tokio::test]
async fn an_edit_based_on_an_old_draft_is_refused() {
    let app = MailApp::start().await;
    let draft = app.post("/drafts", json!({ "subject": "Plan" })).await;
    let path = format!("/drafts/{}", draft["id"].as_str().unwrap());
    let edit = |subject: &str| json!({ "expected_version": draft["version"], "subject": subject });

    let (status, _) = app
        .request(Method::PATCH, &path, Some(edit("Plan A")))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = app
        .request(Method::PATCH, &path, Some(edit("Plan B")))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error_code"], "draft.version_conflict");
    assert_eq!(app.get(&path).await["subject"], "Plan A");
}

#[tokio::test]
async fn a_send_can_be_taken_back_and_keeps_its_draft() {
    let app = MailApp::start().await;
    let draft = app
        .post(
            "/drafts",
            json!({ "to": [{ "address": "bob@example.com" }], "subject": "Oops" }),
        )
        .await;
    let draft_path = format!("/drafts/{}", draft["id"].as_str().unwrap());
    let token = Some(app.http.admin_token.as_str());
    let (_, _, sent) = app
        .http
        .call(
            Method::POST,
            &format!("/v1/accounts/{}{draft_path}/send", app.account),
            token,
            Some(json!({ "undo_send_secs": 30 })),
            &[("idempotency-key", "send-1")],
        )
        .await;
    assert_eq!(sent["status"], "scheduled", "{sent}");

    let waiting = app.get("/scheduled-sends").await;
    assert_eq!(waiting[0]["id"], sent["automation_id"]);
    assert_eq!(waiting[0]["state"], "waiting");
    assert_eq!(waiting[0]["subject"], "Oops");
    assert_eq!(waiting[0]["recipients"], json!(["bob@example.com"]));
    assert_eq!(waiting[0]["draft_id"], draft["id"]);

    let path = format!(
        "/scheduled-sends/{}",
        sent["automation_id"].as_str().unwrap()
    );
    for expected in [true, false] {
        let (status, body) = app.request(Method::DELETE, &path, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["deleted"], expected);
    }
    assert_eq!(app.get("/scheduled-sends").await, json!([]));
    assert_eq!(app.get(&draft_path).await["subject"], "Oops");
}

#[tokio::test]
async fn people_are_suggested_once_mail_has_arrived() {
    let app = MailApp::start().await;
    for (from, to, folder) in [
        ("bob@example.com", OWNER, app.inbox),
        ("noreply@shop.example", OWNER, app.inbox),
        (OWNER, "bobby@example.com", app.sent),
    ] {
        app.deliver(Mail {
            from,
            to: &[to],
            folder,
            ..app.mail()
        })
        .await;
    }
    app.run_worker().await;
    // Handling the same events again must not count people twice.
    app.run_worker().await;

    let found = app.get("/v1/contacts/suggest?q=bob").await;
    assert_eq!(
        strings(&found, "email"),
        ["bobby@example.com", "bob@example.com"],
        "someone you write to ranks above someone who writes to you"
    );
    assert_eq!(found[0]["send_count"], 1);
    assert_eq!(found[1]["recv_count"], 1);
    assert_eq!(app.get("/v1/contacts/suggest?q=noreply").await, json!([]));
}

#[tokio::test]
async fn mail_from_a_blocked_sender_goes_to_the_trash() {
    let app = MailApp::start().await;
    app.post("/blocked-senders", json!({ "address": "bob@example.com" }))
        .await;
    let imported = app
        .deliver(Mail {
            received_at: Utc::now() - Duration::days(400),
            ..app.mail()
        })
        .await;
    let fresh = app.deliver(app.mail()).await;
    app.run_worker().await;

    let folders_of =
        async |id: MessageId| app.get(&format!("/messages/{id}")).await["container_ids"].clone();
    assert_eq!(folders_of(fresh).await, json!([app.trash]));
    assert_eq!(folders_of(imported).await, json!([app.inbox]));
}

#[tokio::test]
async fn an_answer_ends_a_snooze_and_its_reminder() {
    let app = MailApp::start().await;
    let thread = ThreadId::new_v7();
    let message = app
        .deliver(Mail {
            thread,
            received_at: Utc::now() - Duration::hours(1),
            ..app.mail()
        })
        .await;
    app.run_worker().await;
    let tomorrow = Utc::now() + Duration::days(1);
    app.post(
        &format!("/threads/{thread}/snooze"),
        json!({ "snooze_until": tomorrow }),
    )
    .await;
    app.post(
        &format!("/messages/{message}/reminder"),
        json!({ "remind_at": tomorrow }),
    )
    .await;
    assert_eq!(app.get("/snoozes").await[0]["thread_id"], json!(thread));
    assert_eq!(app.get("/reminders").await[0]["message_id"], json!(message));
    assert!(app.inbox_threads().await.is_empty());

    app.deliver(Mail {
        thread,
        ..app.mail()
    })
    .await;
    app.run_worker().await;

    assert_eq!(app.get("/snoozes").await, json!([]));
    assert_eq!(app.get("/reminders").await, json!([]));
    assert_eq!(app.inbox_threads().await, [thread.to_string()]);
}

#[tokio::test]
async fn compose_settings_keep_one_default_and_clean_html() {
    let app = MailApp::start().await;
    let signature = |name: &str| {
        json!({
            "name": name,
            "text_body": "Alice",
            "html_body": "<b>Alice</b><script>alert(1)</script>",
            "is_default_new": true
        })
    };
    let first = app.post("/signatures", signature("Work")).await;
    assert_eq!(first["html_body"], "<b>Alice</b>");
    let second = app.post("/signatures", signature("Home")).await;
    let defaults: Vec<Value> = app.get("/signatures").await.as_array().unwrap().clone();
    let defaults: Vec<&Value> = defaults
        .iter()
        .filter(|s| s["is_default_new"] == true)
        .map(|s| &s["id"])
        .collect();
    assert_eq!(defaults, [&second["id"]]);

    let identity = json!({
        "email": "team@example.com",
        "display_name": "The Team",
        "is_default": true,
        "signature_id": first["id"]
    });
    app.post("/identities", identity).await;
    let draft = app.post("/drafts", json!({})).await;
    assert_eq!(
        draft["from"],
        json!({ "name": "The Team", "address": "team@example.com" })
    );
    let (status, _) = app
        .request(
            Method::POST,
            "/identities",
            Some(json!({ "email": "not an address" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let whole_domain = json!({ "email": "*@example.com", "is_default": true });
    let (status, _) = app
        .request(Method::POST, "/identities", Some(whole_domain))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let template = app
        .post(
            "/templates",
            json!({
                "name": "Intro",
                "subject_template": "Hello {{first_name}}",
                "body_markdown": "Hi {{first_name}}, about {{topic}}"
            }),
        )
        .await;
    assert_eq!(template["placeholders"].as_array().unwrap().len(), 2);
    let path = format!("/templates/{}", template["id"].as_str().unwrap());
    let renamed = json!({ "name": "Opening" });
    let (status, body) = app.request(Method::PUT, &path, Some(renamed)).await;
    assert_eq!((status, &body["name"]), (StatusCode::OK, &json!("Opening")));
    for expected in [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND] {
        let (status, _) = app.request(Method::DELETE, &path, None).await;
        assert_eq!(status, expected);
    }
}

#[tokio::test]
async fn search_pages_through_results_and_can_be_saved() {
    let app = MailApp::start().await;
    for n in 0..5 {
        app.deliver(Mail {
            received_at: Utc::now() - Duration::minutes(n),
            ..app.mail()
        })
        .await;
    }
    let all = app.get("/v1/search?q=numbers&limit=5").await;
    let expected = strings(&all["items"], "message_id");
    assert_eq!(expected.len(), 5);
    assert_eq!(all["has_more"], false);

    let mut paged = Vec::new();
    let mut cursor = String::new();
    loop {
        let page = app
            .get(&format!("/v1/search?q=numbers&limit=2{cursor}"))
            .await;
        paged.extend(strings(&page["items"], "message_id"));
        match page["next_cursor"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(paged, expected, "pages hold each result once, in order");

    let (status, body) = app
        .request(Method::GET, "/v1/search?q=numbers&cursor=junk", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_code"], "request.invalid_cursor");

    let saved = app
        .post(
            "/v1/saved-searches",
            json!({ "name": "Numbers", "query": "numbers from:bob" }),
        )
        .await;
    let path = format!("/v1/saved-searches/{}", saved["id"].as_str().unwrap());
    let results = app.get(&format!("{path}/results?limit=3")).await;
    assert_eq!(results["items"].as_array().unwrap().len(), 3);
    assert_eq!(app.get("/v1/saved-searches").await[0]["name"], "Numbers");
    let (status, _) = app.request(Method::DELETE, &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(app.get("/v1/saved-searches").await, json!([]));
}

#[tokio::test]
async fn folders_labels_and_the_account_can_be_renamed() {
    let app = MailApp::start().await;
    let label = app.post("/labels", json!({ "name": "Tax" })).await;
    let label_path = format!("/labels/{}", label["id"].as_str().unwrap());
    let folder_path = format!("/containers/{}", app.archive);
    let account_path = format!("/v1/accounts/{}", app.account);
    for (path, change) in [
        (&label_path, json!({ "name": "Taxes", "color": "#ff0000" })),
        (&folder_path, json!({ "name": "Done", "color": "#00ff00" })),
        (&account_path, json!({ "display_name": "Alice Doe" })),
    ] {
        let (status, body) = app.request(Method::PATCH, path, Some(change.clone())).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        for (field, value) in change.as_object().unwrap() {
            assert_eq!(&body[field], value, "{path}");
        }
    }
    let (status, _) = app.request(Method::DELETE, &folder_path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(app.get("/containers").await.as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn a_read_only_app_can_look_but_not_change_anything() {
    let app = MailApp::start().await;
    let message = app.deliver(app.mail()).await;
    let token = "cvk_read_only_app";
    app.http
        .add_principal(
            "reader",
            ActorKind::Human,
            PolicyLayer::from_preset(PermissionPreset::ReadOnly),
            ResourceScope::default(),
            token,
        )
        .await;
    let account = format!("/v1/accounts/{}", app.account);
    let call = async |method: Method, path: String, body: Option<Value>| {
        let (status, _, _) = app.http.call(method, &path, Some(token), body, &[]).await;
        status
    };

    for path in [
        "/v1/threads?role=inbox".to_owned(),
        "/v1/events/cursor".to_owned(),
        "/v1/contacts/suggest".to_owned(),
        "/v1/saved-searches".to_owned(),
        format!("{account}/sync"),
        format!("{account}/scheduled-sends"),
        format!("{account}/snoozes"),
        format!("{account}/reminders"),
        format!("{account}/signatures"),
        format!("{account}/identities"),
        format!("{account}/templates"),
    ] {
        assert_eq!(
            call(Method::GET, path.clone(), None).await,
            StatusCode::OK,
            "{path}"
        );
    }
    let star = json!({ "action": "star", "message_ids": [message] });
    for (method, path, body) in [
        (Method::POST, format!("{account}/messages/bulk"), star),
        (
            Method::POST,
            format!("{account}/messages/{message}/inbox"),
            json!({}),
        ),
        (
            Method::POST,
            format!("{account}/messages/{message}/draft"),
            json!({ "kind": "reply" }),
        ),
        (
            Method::POST,
            format!("{account}/signatures"),
            json!({ "name": "A", "text_body": "A" }),
        ),
        (
            Method::POST,
            format!("{account}/identities"),
            json!({ "email": "a@b.example" }),
        ),
        (
            Method::PATCH,
            account.clone(),
            json!({ "display_name": "X" }),
        ),
        (
            Method::DELETE,
            format!("{account}/containers/{}", app.inbox),
            json!({}),
        ),
    ] {
        let status = call(method, path.clone(), Some(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn an_app_can_follow_events_from_now_on() {
    let app = MailApp::start().await;
    app.deliver(app.mail()).await;
    let before = app.get("/v1/events/cursor").await["latest_seq"]
        .as_u64()
        .unwrap();
    assert!(before >= 1);
    let draft = app.post("/drafts", json!({ "subject": "New" })).await;
    let after = app.get("/v1/events/cursor").await["latest_seq"]
        .as_u64()
        .unwrap();
    let events = app
        .http
        .engine
        .storage()
        .outbox
        .list_events_after(before, 10)
        .await
        .unwrap();
    assert_eq!(after, before + 1);
    assert_eq!(events[0].event_type, "draft.created");
    assert_eq!(events[0].resource_id, draft["id"].as_str().unwrap());
}

#[tokio::test]
async fn the_shared_inbox_pages_across_accounts_and_keeps_to_the_tokens_scope() {
    let app = MailApp::start().await;
    let (work, work_thread) = app.add_account().await;
    let first = app.inbox_threads().await;
    assert_eq!(first, [work_thread.to_string()]);
    let own_thread = ThreadId::new_v7();
    app.deliver(Mail {
        thread: own_thread,
        ..app.mail()
    })
    .await;

    let page = app.get("/v1/threads?role=inbox&limit=1").await;
    assert_eq!(strings(&page["items"], "id"), [own_thread.to_string()]);
    let cursor = page["next_cursor"].as_str().unwrap();
    let page = app
        .get(&format!("/v1/threads?role=inbox&limit=1&cursor={cursor}"))
        .await;
    assert_eq!(strings(&page["items"], "account_id"), [work.to_string()]);
    let only_work = app.get(&format!("/v1/threads?account_ids={work}")).await;
    assert_eq!(
        strings(&only_work["items"], "id"),
        [work_thread.to_string()]
    );
    assert_eq!(app.get("/v1/threads?role=junk").await["items"], json!([]));

    let scopes = [
        (
            "cvk_one_account",
            ResourceScope {
                allowed_accounts: Some([app.account].into()),
                ..ResourceScope::default()
            },
            vec![own_thread.to_string()],
        ),
        (
            "cvk_no_inbox",
            ResourceScope {
                denied_containers: [app.inbox].into(),
                ..ResourceScope::default()
            },
            vec![work_thread.to_string()],
        ),
    ];
    for (token, scope, expected) in scopes {
        let policy = PolicyLayer::from_preset(PermissionPreset::ReadOnly);
        app.http
            .add_principal(token, ActorKind::Human, policy, scope, token)
            .await;
        for path in ["/v1/threads", "/v1/threads?role=inbox"] {
            let (_, _, page) = app
                .http
                .call(Method::GET, path, Some(token), None, &[])
                .await;
            assert_eq!(strings(&page["items"], "id"), expected, "{token} {path}");
        }
    }
    let (status, _, _) = app
        .http
        .call(
            Method::GET,
            &format!("/v1/threads?account_ids={work}"),
            Some("cvk_one_account"),
            None,
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
