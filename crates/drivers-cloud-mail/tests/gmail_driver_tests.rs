#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use core_model::{
    ContainerKind, EmailAddress, Keyword, ResourceDomain, SearchExpr, SearchFilterField,
    SearchMode, SearchQueryAst, StandardContainerRole,
};
use drivers_cloud_mail::{
    GMAIL_TOKEN_AUDIENCE, GmailConfig, GmailQuotaCost, GmailRestDriver, GmailSyncCursor,
    GmailSyncMode, GmailWatchRequest, LabelFilterBehavior, PubSubMessage, PubSubPushEnvelope,
    RetryPolicy, decode_pubsub_notification, dispatch_pubsub_wakeup, needs_watch_renewal,
    translate_gmail_search_query,
};
use engine::{
    ContainerCreateInput, ContainerUpdateInput, DriverError, MailDriver, MessageMutation,
    SendMailOutcome, SendMailRequest, SyncSupervisor,
};
use tokio::io::AsyncReadExt;

use common::{
    MockHttpServer, MockResponse, make_driver_ctx, make_engine_with_driver, make_http_client,
    make_token_broker,
};

#[tokio::test]
async fn gmail_quota_unit_accounting_label_first_model_and_label_crud() {
    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/users/me/labels") => MockResponse::json(
            200,
            serde_json::json!({
                "labels": [
                    { "id": "INBOX", "name": "INBOX", "type": "system", "messagesTotal": 42, "messagesUnread": 3 },
                    { "id": "SENT", "name": "SENT", "type": "system" },
                    { "id": "DRAFT", "name": "DRAFT", "type": "system" },
                    { "id": "TRASH", "name": "TRASH", "type": "system" },
                    { "id": "SPAM", "name": "SPAM", "type": "system" },
                    { "id": "STARRED", "name": "STARRED", "type": "system" },
                    { "id": "UNREAD", "name": "UNREAD", "type": "system" },
                    { "id": "IMPORTANT", "name": "IMPORTANT", "type": "system" },
                    { "id": "CATEGORY_PROMOTIONS", "name": "CATEGORY_PROMOTIONS", "type": "system" },
                    { "id": "Label_1", "name": "Work", "type": "user", "color": { "backgroundColor": "#16a765" } },
                    { "id": "Label_2", "name": "Work/Projects", "type": "user", "labelListVisibility": "labelShow" }
                ]
            }),
        ),
        ("POST", "/users/me/labels") => MockResponse::json(
            200,
            serde_json::json!({
                "id": "Label_3",
                "name": "Work/Projects/Alpha",
                "type": "user",
                "color": { "backgroundColor": "#4986e7" }
            }),
        ),
        ("PATCH", "/users/me/labels/Label_3") => MockResponse::json(
            200,
            serde_json::json!({
                "id": "Label_3",
                "name": "Work/Projects/AlphaRenamed",
                "type": "user",
                "labelListVisibility": "labelHide"
            }),
        ),
        ("PATCH", "/users/me/labels/Label_deleted") => MockResponse::json(
            404,
            serde_json::json!({ "error": { "code": 404, "message": "Label not found" } }),
        ),
        ("DELETE", "/users/me/labels/Label_3") => MockResponse::empty(204),
        _ => MockResponse::json(404, serde_json::json!({ "error": { "message": "unexpected" } })),
    })
    .await;

    let (oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-gmail-1").with_base_url(server.base_url());
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    // Capabilities reflect label-first Gmail semantics + implicit server Sent copy.
    let caps = driver.capabilities();
    assert!(caps.multi_mailbox_per_message);
    assert!(caps.server_threading);
    assert!(caps.supports_push);
    assert!(caps.submission_auto_files_sent);
    assert!(caps.supports_server_search);

    // 1. sync_containers -> 1 unit
    let containers = driver.sync_containers(&ctx).await.unwrap();
    assert_eq!(containers.len(), 11);
    assert!(
        containers
            .iter()
            .all(|c| c.kind == ContainerKind::Label && !c.is_exclusive)
    );

    let inbox = containers.iter().find(|c| c.name == "INBOX").unwrap();
    assert_eq!(inbox.role, Some(StandardContainerRole::Inbox));
    assert_eq!(inbox.total_messages, 42);
    assert_eq!(inbox.unread_messages, 3);

    let promo = containers
        .iter()
        .find(|c| c.name == "CATEGORY_PROMOTIONS")
        .unwrap();
    assert_eq!(promo.role, Some(StandardContainerRole::CategoryPromotions));

    let work = containers.iter().find(|c| c.full_path == "Work").unwrap();
    let projects = containers
        .iter()
        .find(|c| c.full_path == "Work/Projects")
        .unwrap();
    assert_eq!(projects.name, "Projects");
    assert_eq!(projects.parent_id, Some(work.id));
    assert_eq!(driver.quota_units_consumed(), GmailQuotaCost::LABELS_LIST);

    // 2. create_container -> +5 units
    let created = driver
        .create_container(
            &ctx,
            &ContainerCreateInput {
                name: "Alpha".to_owned(),
                parent_remote_id: Some("Work/Projects".to_owned()),
                role: None,
                color: Some("#4986e7".to_owned()),
            },
        )
        .await
        .unwrap();
    assert_eq!(created.full_path, "Work/Projects/Alpha");
    assert_eq!(created.color.as_deref(), Some("#4986e7"));
    assert_eq!(
        driver.quota_units_consumed(),
        GmailQuotaCost::LABELS_LIST + GmailQuotaCost::LABELS_CREATE
    );

    // 3. update_container -> +5 units
    let updated = driver
        .update_container(
            &ctx,
            "Label_3",
            &ContainerUpdateInput {
                name: Some("Work/Projects/AlphaRenamed".to_owned()),
                visible: Some(false),
                ..ContainerUpdateInput::default()
            },
        )
        .await
        .unwrap();
    assert!(!updated.visible);

    // 4. Reconcile missing/deleted label on update -> clean DriverError::NotFound (+5 units)
    let missing = driver
        .update_container(
            &ctx,
            "Label_deleted",
            &ContainerUpdateInput {
                name: Some("Ghost".to_owned()),
                ..ContainerUpdateInput::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        missing,
        DriverError::NotFound {
            resource: "label",
            ref id
        } if id == "Label_deleted"
    ));

    // 5. delete_container -> +5 units
    driver.delete_container(&ctx, "Label_3").await.unwrap();
    assert_eq!(
        driver.quota_units_consumed(),
        GmailQuotaCost::LABELS_LIST
            + GmailQuotaCost::LABELS_CREATE
            + GmailQuotaCost::LABELS_PATCH * 2
            + GmailQuotaCost::LABELS_DELETE
    );

    // Verify OAuth TokenBroker used Gmail audience.
    let refreshes = oauth.refreshes();
    assert_eq!(refreshes.len(), 1);
    assert_eq!(refreshes[0].1, GMAIL_TOKEN_AUDIENCE);
}

#[tokio::test]
async fn gmail_history_list_draft_churn_coalescing_and_vanished_404_tolerance() {
    let fetched_ids = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let fetched_bg = Arc::clone(&fetched_ids);

    let server = MockHttpServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/users/me/history") => MockResponse::json(
            200,
            serde_json::json!({
                "historyId": "2050",
                "history": [
                    {
                        "id": "2001",
                        "messagesAdded": [
                            { "message": { "id": "draft_churn_1", "labelIds": ["DRAFT"] } },
                            { "message": { "id": "msg_vanished", "labelIds": ["INBOX"] } }
                        ]
                    },
                    {
                        "id": "2002",
                        "labelsAdded": [
                            { "message": { "id": "draft_churn_1" }, "labelIds": ["STARRED"] },
                            { "message": { "id": "msg_multi" }, "labelIds": ["STARRED"] },
                            { "message": { "id": "msg_existing_del" }, "labelIds": ["TRASH"] }
                        ],
                        "labelsRemoved": [
                            { "message": { "id": "msg_multi" }, "labelIds": ["UNREAD"] }
                        ]
                    },
                    {
                        "id": "2003",
                        "labelsAdded": [
                            { "message": { "id": "msg_multi" }, "labelIds": ["IMPORTANT"] }
                        ],
                        "messagesDeleted": [
                            { "message": { "id": "draft_churn_1" } },
                            { "message": { "id": "msg_existing_del" } }
                        ]
                    }
                ]
            }),
        ),
        ("GET", path) if path.starts_with("/users/me/messages/") => {
            let id = path.trim_start_matches("/users/me/messages/").to_owned();
            fetched_bg.lock().unwrap().push(id.clone());
            if id == "msg_vanished" {
                MockResponse::json(
                    404,
                    serde_json::json!({ "error": { "code": 404, "message": "Requested entity was not found." } }),
                )
            } else {
                MockResponse::json(200, serde_json::json!({ "id": id, "threadId": "thr_1" }))
            }
        }
        _ => MockResponse::json(404, serde_json::json!({ "error": { "message": "unexpected" } })),
    })
    .await;

    let (_oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-history").with_base_url(server.base_url());
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    let batch = driver.sync_delta(&ctx, Some("2000")).await.unwrap();

    // Only `msg_multi` (1 fetch despite 3 label events!) and `msg_vanished` (404 tolerated) were fetched.
    // `draft_churn_1` (added+modified+deleted) and `msg_existing_del` (modified+deleted) triggered ZERO fetches!
    let mut fetched = fetched_ids.lock().unwrap().clone();
    fetched.sort();
    assert_eq!(fetched, vec!["msg_multi", "msg_vanished"]);

    assert_eq!(batch.upserted_count, 1); // msg_multi
    assert_eq!(batch.deleted_count, 2); // msg_existing_del + msg_vanished (404)
    assert!(!batch.has_more);

    let next = GmailSyncCursor::parse(batch.next_checkpoint.as_deref().unwrap()).unwrap();
    assert_eq!(next.mode, GmailSyncMode::Incremental);
    assert_eq!(next.history_id, "2050");

    // Quota units: 1 history.list (2) + 2 messages.get (40) = 42 units total.
    assert_eq!(
        driver.quota_units_consumed(),
        GmailQuotaCost::HISTORY_LIST + GmailQuotaCost::MESSAGES_GET * 2
    );
}

#[tokio::test]
async fn gmail_expired_history_404_triggers_full_reconciliation_cursor_reset() {
    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/users/me/history") => MockResponse::json(
            404,
            serde_json::json!({ "error": { "code": 404, "message": "startHistoryId is too old" } }),
        ),
        ("GET", "/users/me/profile") => MockResponse::json(
            200,
            serde_json::json!({ "emailAddress": "alice@example.com", "historyId": "9900" }),
        ),
        ("GET", "/users/me/messages") => MockResponse::json(
            200,
            serde_json::json!({
                "messages": [
                    { "id": "m1", "threadId": "t1" },
                    { "id": "m2", "threadId": "t2" }
                ]
            }),
        ),
        ("GET", "/users/me/messages/m1") => {
            MockResponse::json(200, serde_json::json!({ "id": "m1" }))
        }
        ("GET", "/users/me/messages/m2") => {
            MockResponse::json(200, serde_json::json!({ "id": "m2" }))
        }
        _ => MockResponse::json(
            404,
            serde_json::json!({ "error": { "message": "unexpected" } }),
        ),
    })
    .await;

    let (_oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-expired").with_base_url(server.base_url());
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    let batch = driver.sync_delta(&ctx, Some("100")).await.unwrap();
    assert_eq!(batch.upserted_count, 2);
    assert_eq!(batch.deleted_count, 0);

    let cursor = GmailSyncCursor::parse(batch.next_checkpoint.as_deref().unwrap()).unwrap();
    assert_eq!(cursor.history_id, "9900");
    assert_eq!(cursor.mode, GmailSyncMode::Incremental);
    assert!(cursor.reset_from_expired_history);

    // Quota: history.list (2) + getProfile (1) + messages.list (5) + 2*messages.get (40) = 48.
    assert_eq!(
        driver.quota_units_consumed(),
        GmailQuotaCost::HISTORY_LIST
            + GmailQuotaCost::USERS_GET_PROFILE
            + GmailQuotaCost::MESSAGES_LIST
            + GmailQuotaCost::MESSAGES_GET * 2
    );
}

#[tokio::test]
async fn gmail_mutations_drafts_raw_fetch_and_search_translation() {
    let raw_mime_bytes = b"From: alice@example.com\r\nSubject: Hello\r\n\r\nBody text";
    let raw_b64 = URL_SAFE_NO_PAD.encode(raw_mime_bytes);
    let att_b64 = URL_SAFE_NO_PAD.encode(b"PDF-BYTES");

    let server = MockHttpServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/users/me/messages/m1/modify") => {
            MockResponse::json(200, serde_json::json!({ "id": "m1" }))
        }
        ("GET", "/users/me/messages/m1") if req.query.contains("format=raw") => {
            MockResponse::json(200, serde_json::json!({ "id": "m1", "raw": raw_b64 }))
        }
        ("GET", "/users/me/messages/m1/attachments/att1") => {
            MockResponse::json(200, serde_json::json!({ "data": att_b64 }))
        }
        ("POST", "/users/me/drafts") => MockResponse::json(
            200,
            serde_json::json!({ "id": "drf_new", "message": { "id": "m_drf" } }),
        ),
        ("PUT", "/users/me/drafts/drf_stale") => MockResponse::json(
            404,
            serde_json::json!({ "error": { "code": 404, "message": "Draft not found" } }),
        ),
        ("DELETE", "/users/me/drafts/drf_new") => MockResponse::empty(204),
        ("GET", "/users/me/messages") => MockResponse::json(
            200,
            serde_json::json!({ "messages": [{ "id": "hit_1" }, { "id": "hit_2" }] }),
        ),
        _ => MockResponse::json(
            404,
            serde_json::json!({ "error": { "message": "unexpected" } }),
        ),
    })
    .await;

    let (_oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-mut").with_base_url(server.base_url());
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    // Mark Seen + Starred + add Label_Work -> removes UNREAD, adds STARRED & Label_Work.
    driver
        .mutate_message(
            &ctx,
            "m1",
            &MessageMutation {
                add_remote_containers: vec!["Label_Work".to_owned()],
                remove_remote_containers: vec!["INBOX".to_owned()],
                add_keywords: vec![Keyword::Seen, Keyword::Flagged],
                remove_keywords: Vec::new(),
            },
        )
        .await
        .unwrap();

    // Fetch raw MIME & attachment stream.
    let fetched_raw = driver.fetch_raw_message(&ctx, "m1").await.unwrap();
    assert_eq!(fetched_raw.as_ref(), raw_mime_bytes);

    let mut att_reader = driver
        .fetch_attachment_stream(&ctx, "m1", "att1")
        .await
        .unwrap();
    let mut att_buf = Vec::new();
    att_reader.read_to_end(&mut att_buf).await.unwrap();
    assert_eq!(att_buf, b"PDF-BYTES");

    // Stale draft update returning 404 seamlessly falls back to drafts.create.
    let uploaded = driver
        .upsert_draft(&ctx, Some("drf_stale"), Bytes::from_static(raw_mime_bytes))
        .await
        .unwrap();
    assert_eq!(uploaded.remote_id, "drf_new");
    driver.delete_draft(&ctx, "drf_new").await.unwrap();

    // SearchQueryAst -> Gmail q= translation + remote execution.
    let ast = SearchQueryAst {
        raw_query: String::new(),
        mode: SearchMode::Server,
        expr: Some(SearchExpr::And {
            children: vec![
                SearchExpr::Filter {
                    field: SearchFilterField::From,
                    value: "ceo@example.com".to_owned(),
                },
                SearchExpr::Phrase {
                    value: "Q4 budget".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::IsUnread,
                    value: "true".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::HasAttachment,
                    value: "true".to_owned(),
                },
                SearchExpr::Not {
                    child: Box::new(SearchExpr::Filter {
                        field: SearchFilterField::Label,
                        value: "noise".to_owned(),
                    }),
                },
            ],
        }),
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: true,
        limit: 25,
        cursor: None,
    };
    let q = translate_gmail_search_query(&ast);
    assert_eq!(
        q,
        "from:ceo@example.com \"Q4 budget\" is:unread has:attachment -label:noise"
    );

    let hits = driver.server_search(&ctx, &ast).await.unwrap();
    assert_eq!(hits, vec!["hit_1", "hit_2"]);

    let reqs = server.recorded_requests();
    let modify_req = reqs
        .iter()
        .find(|r| r.path == "/users/me/messages/m1/modify")
        .unwrap();
    let modify_body = modify_req.body_json();
    assert_eq!(
        modify_body["addLabelIds"],
        serde_json::json!(["Label_Work", "STARRED"])
    );
    assert_eq!(
        modify_body["removeLabelIds"],
        serde_json::json!(["INBOX", "UNREAD"])
    );

    let search_req = reqs
        .iter()
        .find(|r| r.path == "/users/me/messages")
        .unwrap();
    assert!(search_req.query.contains("includeSpamTrash=true"));
    assert!(search_req.query.contains("maxResults=25"));
}

#[tokio::test]
async fn gmail_rate_limit_429_inline_retry_and_403_rate_limit_exceeded() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = Arc::clone(&attempts);

    let server = MockHttpServer::start(move |req| match req.path.as_str() {
        "/users/me/labels" => {
            let n = attempts_bg.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // First attempt: 401 -> triggers single-flight OAuth refresh.
                MockResponse::json(
                    401,
                    serde_json::json!({ "error": { "message": "expired" } }),
                )
            } else if n == 1 {
                // Second attempt: 429 with Retry-After: 0 -> retries inline.
                MockResponse::json_with_headers(
                    429,
                    vec![("Retry-After", "0")],
                    serde_json::json!({ "error": { "code": 429, "message": "Too many requests" } }),
                )
            } else {
                MockResponse::json(200, serde_json::json!({ "labels": [] }))
            }
        }
        "/users/me/messages" => MockResponse::json_with_headers(
            403,
            vec![("Retry-After", "120")],
            serde_json::json!({
                "error": {
                    "code": 403,
                    "message": "User-rate limit exceeded.",
                    "errors": [{ "domain": "usageLimits", "reason": "rateLimitExceeded" }]
                }
            }),
        ),
        _ => MockResponse::empty(404),
    })
    .await;

    let (oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-rl")
        .with_base_url(server.base_url())
        .with_retry_policy(RetryPolicy {
            max_retries: 2,
            max_inline_sleep: Duration::from_secs(2),
            transient_base_delay: Duration::from_millis(10),
        });
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    // 401 -> refresh -> 429 Retry-After: 0 -> 200 OK.
    let labels = driver.sync_containers(&ctx).await.unwrap();
    assert!(labels.is_empty());
    assert_eq!(oauth.refreshes().len(), 2);

    // 403 rateLimitExceeded with Retry-After: 120 (> max_inline_sleep) -> RateLimited(Some(120)).
    let err = driver
        .server_search(
            &ctx,
            &SearchQueryAst {
                raw_query: "invoice".to_owned(),
                mode: SearchMode::Server,
                expr: None,
                account_ids: Vec::new(),
                profile_id: None,
                include_spam_trash: false,
                limit: 10,
                cursor: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DriverError::RateLimited {
            retry_after_secs: Some(120),
            ..
        }
    ));
}

#[tokio::test]
async fn gmail_verified_outbound_send_and_ambiguous_send_never_retries() {
    let drop_next = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let drop_bg = Arc::clone(&drop_next);

    let server = MockHttpServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/users/me/messages/send") => {
            if drop_bg.load(Ordering::SeqCst) {
                MockResponse::DropAfterReceive
            } else {
                MockResponse::json(
                    200,
                    serde_json::json!({ "id": "gmail_sent_1", "threadId": "thr_99" }),
                )
            }
        }
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-send").with_base_url(server.base_url());
    let driver =
        Arc::new(GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap());

    let (engine, storage, account, principal) =
        make_engine_with_driver(Arc::clone(&driver) as Arc<dyn MailDriver>).await;
    let mail = engine.scope(&principal).mail(account.id).await.unwrap();

    // 1. Successful send through GuardrailGate -> VerifiedOutbound -> GmailRestDriver::send_raw.
    let outcome = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Hello Gmail".to_owned(),
            body_markdown: "Sent via VerifiedOutbound".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    match outcome {
        SendMailOutcome::Sent {
            remote_message_id,
            sent_copy_filed,
            ..
        } => {
            assert_eq!(remote_message_id.as_deref(), Some("gmail_sent_1"));
            assert!(sent_copy_filed);
        }
        other => panic!("expected SendMailOutcome::Sent, got {other:?}"),
    }
    assert_eq!(driver.quota_units_consumed(), GmailQuotaCost::MESSAGES_SEND);

    // 2. Post-dispatch TCP drop -> AmbiguousSend -> MaybeSent with ZERO retries!
    drop_next.store(true, Ordering::SeqCst);
    let ambiguous = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Maybe Sent".to_owned(),
            body_markdown: "Drop connection after receive".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    assert!(matches!(ambiguous, SendMailOutcome::MaybeSent { .. }));
    assert_eq!(storage.maybe_sent_count(), 1);

    // Exactly 2 POST /users/me/messages/send calls total (1st succeeded, 2nd dropped once and never retried).
    let send_reqs: Vec<_> = server
        .recorded_requests()
        .into_iter()
        .filter(|r| r.path == "/users/me/messages/send")
        .collect();
    assert_eq!(send_reqs.len(), 2);
}

#[tokio::test]
async fn gmail_watch_renewal_and_pubsub_notification_wakeup_decoding() {
    // Server returns an expiration 10 days out; driver MUST clamp it strictly < 7 days.
    let far_future_ms = (Utc::now() + ChronoDuration::days(10)).timestamp_millis();
    let server = MockHttpServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/users/me/watch") => MockResponse::json(
            200,
            serde_json::json!({
                "historyId": "7777",
                "expiration": far_future_ms.to_string(),
            }),
        ),
        ("POST", "/users/me/stop") => MockResponse::empty(204),
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-watch").with_base_url(server.base_url());
    let driver =
        Arc::new(GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap());
    let ctx = make_driver_ctx();

    let watch = driver
        .watch_mailbox(
            &ctx,
            &GmailWatchRequest {
                topic_name: "projects/corvus/topics/gmail-push".to_owned(),
                label_ids: vec!["INBOX".to_owned()],
                label_filter_behavior: LabelFilterBehavior::Include,
            },
        )
        .await
        .unwrap();
    assert_eq!(watch.history_id, "7777");
    let now = Utc::now();
    assert!(watch.expiration < now + ChronoDuration::days(7));
    assert!(!needs_watch_renewal(
        watch.expiration,
        now,
        ChronoDuration::hours(24)
    ));
    assert!(needs_watch_renewal(
        now + ChronoDuration::hours(6),
        now,
        ChronoDuration::hours(24)
    ));

    driver.stop_watch(&ctx).await.unwrap();

    // Decode Pub/Sub push notification (with numeric historyId as emitted by Gmail).
    let payload_json = r#"{"emailAddress":"alice@example.com","historyId":88889999}"#;
    let envelope = PubSubPushEnvelope {
        message: PubSubMessage {
            data: BASE64_STANDARD.encode(payload_json.as_bytes()),
            message_id: Some("pubsub-msg-42".to_owned()),
            publish_time: Some(Utc::now()),
        },
        subscription: Some("projects/corvus/subscriptions/gmail-pull".to_owned()),
    };

    let notif = decode_pubsub_notification(&envelope).unwrap();
    assert_eq!(notif.email_address, "alice@example.com");
    assert_eq!(notif.history_id, "88889999");

    // Dispatch directly into SyncSupervisor wakeup sequence.
    let (engine, storage, account, _principal) =
        make_engine_with_driver(driver as Arc<dyn MailDriver>).await;
    let supervisor = SyncSupervisor::new(
        engine.storage().clone(),
        Arc::clone(engine.drivers()),
        Arc::clone(engine.runtime()),
        "worker-test",
    );
    let (trigger, seq) = dispatch_pubsub_wakeup(&supervisor, account.id, &envelope)
        .await
        .unwrap();
    assert_eq!(trigger.account_id, account.id);
    assert_eq!(trigger.domain, ResourceDomain::Mail);
    assert_eq!(trigger.history_id, "88889999");
    assert_eq!(seq, 1);
    assert_eq!(storage.wakeup_seq(account.id, ResourceDomain::Mail), 1);
}

#[tokio::test]
async fn gmail_append_purge_and_complex_search_translation() {
    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/users/me/messages") => {
            MockResponse::json(200, serde_json::json!({ "id": "ins_1" }))
        }
        ("DELETE", "/users/me/messages/ins_1") => MockResponse::empty(204),
        ("DELETE", "/users/me/messages/already_gone") => MockResponse::json(
            404,
            serde_json::json!({ "error": { "code": 404, "message": "Not found" } }),
        ),
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-append").with_base_url(server.base_url());
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    let inserted_id = driver
        .append_raw_message(
            &ctx,
            "INBOX",
            Bytes::from_static(b"From: a@b.com\r\nSubject: Hi\r\n\r\nBody"),
            &[Keyword::Flagged],
        )
        .await
        .unwrap();
    assert_eq!(inserted_id, "ins_1");

    // Verify UNREAD was added automatically because Keyword::Seen was omitted.
    let reqs = server.recorded_requests();
    let ins_body = reqs[0].body_json();
    assert_eq!(
        ins_body["labelIds"],
        serde_json::json!(["INBOX", "STARRED", "UNREAD"])
    );

    driver.purge_message(&ctx, "ins_1").await.unwrap();
    driver.purge_message(&ctx, "already_gone").await.unwrap();
    assert_eq!(
        driver.quota_units_consumed(),
        GmailQuotaCost::MESSAGES_INSERT + GmailQuotaCost::MESSAGES_DELETE * 2
    );

    // Complex OR / date / size / filename / category search translation.
    let complex_ast = SearchQueryAst {
        raw_query: String::new(),
        mode: SearchMode::Server,
        expr: Some(SearchExpr::And {
            children: vec![
                SearchExpr::Or {
                    children: vec![
                        SearchExpr::Filter {
                            field: SearchFilterField::Subject,
                            value: "monthly report".to_owned(),
                        },
                        SearchExpr::Filter {
                            field: SearchFilterField::Filename,
                            value: "invoice.pdf".to_owned(),
                        },
                    ],
                },
                SearchExpr::Filter {
                    field: SearchFilterField::After,
                    value: "2026/01/01".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::Before,
                    value: "2026/12/31".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::LargerThan,
                    value: "5M".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::Category,
                    value: "updates".to_owned(),
                },
            ],
        }),
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 50,
        cursor: None,
    };
    assert_eq!(
        translate_gmail_search_query(&complex_ast),
        "(subject:\"monthly report\" OR filename:invoice.pdf) after:2026/01/01 before:2026/12/31 larger:5M category:updates"
    );
}

#[tokio::test]
async fn gmail_propagates_cursor_expired_on_404_and_rejected_on_permanent_send_errors() {
    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/users/me/history") => MockResponse::json(
            404,
            serde_json::json!({ "error": { "code": 404, "message": "startHistoryId expired" } }),
        ),
        ("POST", "/users/me/messages/send") => MockResponse::json(
            403,
            serde_json::json!({
                "error": {
                    "code": 403,
                    "status": "FAILED_PRECONDITION",
                    "message": "Mail service not enabled for sending",
                    "errors": [{ "reason": "mailServiceNotEnabled" }]
                }
            }),
        ),
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-cursor-exp")
        .with_base_url(server.base_url())
        .with_propagate_cursor_expired(true);
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    let err = driver.sync_delta(&ctx, Some("100")).await.unwrap_err();
    assert!(
        matches!(err, DriverError::CursorExpired { .. }),
        "expected CursorExpired on Gmail history 404, got {err:?}"
    );
    assert!(!err.is_retryable());

    let (engine, _storage, account, principal) =
        make_engine_with_driver(Arc::new(driver) as Arc<dyn MailDriver>).await;
    let mail = engine.scope(&principal).mail(account.id).await.unwrap();
    let send_err = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Policy blocked".to_owned(),
            body_markdown: "Hello".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap_err();
    assert!(
        matches!(send_err, core_model::CorvusError::Validation { .. }),
        "expected non-retryable validation/rejected error, got {send_err:?}"
    );
}
