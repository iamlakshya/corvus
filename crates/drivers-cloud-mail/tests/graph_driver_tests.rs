#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use core_model::{
    ContainerKind, EmailAddress, Keyword, SearchExpr, SearchFilterField, SearchMode,
    SearchQueryAst, StandardContainerRole,
};
use drivers_cloud_mail::{
    GRAPH_IMMUTABLE_ID_HEADER, GRAPH_TOKEN_AUDIENCE, GraphConfig, GraphDeltaCheckpoint,
    GraphMailDriver, GraphSearchPlan, RetryPolicy, translate_graph_search_query,
};
use engine::{
    ContainerCreateInput, ContainerUpdateInput, DriverError, MailDriver, MessageMutation,
    SendMailOutcome, SendMailRequest,
};
use tokio::io::AsyncReadExt;

use common::{
    MockHttpServer, MockResponse, RecordedRequest, make_driver_ctx, make_engine_with_driver,
    make_http_client, make_token_broker,
};

fn assert_every_request_has_immutable_id(requests: &[RecordedRequest]) {
    assert!(
        !requests.is_empty(),
        "expected at least one recorded Graph request"
    );
    for req in requests {
        let prefer = req.header("prefer").unwrap_or_else(|| {
            panic!(
                "missing Prefer header on Graph request {} {}",
                req.method, req.path
            )
        });
        assert!(
            prefer.contains(GRAPH_IMMUTABLE_ID_HEADER),
            "Graph request {} {} had Prefer='{prefer}', missing mandatory {GRAPH_IMMUTABLE_ID_HEADER}",
            req.method,
            req.path
        );
    }
}

#[tokio::test]
async fn graph_immutable_id_enforced_on_every_request_and_folder_crud() {
    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/me/mailFolders") => MockResponse::json(
            200,
            serde_json::json!({
                "value": [
                    { "id": "fld_inbox", "displayName": "Inbox", "wellKnownName": "inbox", "totalItemCount": 12, "unreadItemCount": 4, "childFolderCount": 1 },
                    { "id": "fld_sent", "displayName": "Sent Items", "wellKnownName": "sentitems", "totalItemCount": 5, "unreadItemCount": 0, "childFolderCount": 0 },
                    { "id": "fld_drafts", "displayName": "Drafts", "wellKnownName": "drafts", "childFolderCount": 0 },
                    { "id": "fld_trash", "displayName": "Deleted Items", "wellKnownName": "deleteditems", "childFolderCount": 0 },
                    { "id": "fld_junk", "displayName": "Junk Email", "wellKnownName": "junkemail", "childFolderCount": 0 },
                    { "id": "fld_arch", "displayName": "Archive", "wellKnownName": "archive", "childFolderCount": 0 }
                ]
            }),
        ),
        ("GET", "/me/mailFolders/fld_inbox/childFolders") => MockResponse::json(
            200,
            serde_json::json!({
                "value": [
                    { "id": "fld_vip", "displayName": "VIP", "parentFolderId": "fld_inbox", "totalItemCount": 2, "unreadItemCount": 1, "childFolderCount": 0 }
                ]
            }),
        ),
        ("POST", "/me/mailFolders/fld_inbox/childFolders") => MockResponse::json(
            201,
            serde_json::json!({ "id": "fld_child", "displayName": "Receipts", "parentFolderId": "fld_inbox", "childFolderCount": 0 }),
        ),
        ("PATCH", "/me/mailFolders/fld_child") => MockResponse::json(
            200,
            serde_json::json!({ "id": "fld_child", "displayName": "Tax Receipts", "parentFolderId": "fld_inbox", "childFolderCount": 0 }),
        ),
        ("DELETE", "/me/mailFolders/fld_child") => MockResponse::empty(204),
        ("GET", "/me/messages/imm_1/$value") => MockResponse::raw(
            200,
            "message/rfc822",
            b"From: bob@contoso.com\r\nSubject: Graph MIME\r\n\r\nHello".to_vec(),
        ),
        ("GET", "/me/messages/imm_1") => MockResponse::json(
            200,
            serde_json::json!({
                "id": "imm_1",
                "conversationId": "conv_1",
                "parentFolderId": "fld_inbox",
                "subject": "Graph MIME",
                "isRead": false,
                "hasAttachments": true
            }),
        ),
        ("GET", "/me/messages/imm_1/attachments/att_1/$value") => {
            MockResponse::raw(200, "application/octet-stream", b"BIN-ATT".to_vec())
        }
        _ => MockResponse::json(404, serde_json::json!({ "error": { "code": "ErrorItemNotFound", "message": "not found" } })),
    })
    .await;

    let (oauth, broker) = make_token_broker("graph");
    let config = GraphConfig::new("acc-graph-1").with_base_url(server.base_url());
    let driver = GraphMailDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    let caps = driver.capabilities();
    assert!(!caps.multi_mailbox_per_message);
    assert!(caps.server_threading);
    assert!(caps.submission_auto_files_sent);
    assert!(caps.quirks.supports_move);
    assert!(!caps.quirks.delegated_shared_mailbox);

    // Sync folders + recursive childFolders.
    let containers = driver.sync_containers(&ctx).await.unwrap();
    assert_eq!(containers.len(), 7);
    assert!(
        containers
            .iter()
            .all(|c| c.kind == ContainerKind::Folder && c.is_exclusive)
    );

    let inbox = containers.iter().find(|c| c.name == "Inbox").unwrap();
    assert_eq!(inbox.role, Some(StandardContainerRole::Inbox));
    let sent = containers.iter().find(|c| c.name == "Sent Items").unwrap();
    assert_eq!(sent.role, Some(StandardContainerRole::Sent));
    let archive = containers.iter().find(|c| c.name == "Archive").unwrap();
    assert_eq!(archive.role, Some(StandardContainerRole::Archive));
    let vip = containers.iter().find(|c| c.name == "VIP").unwrap();
    assert_eq!(vip.parent_id, Some(inbox.id));
    assert_eq!(vip.full_path, "Inbox/VIP");

    // Folder CRUD.
    let created = driver
        .create_container(
            &ctx,
            &ContainerCreateInput {
                name: "Receipts".to_owned(),
                parent_remote_id: Some("fld_inbox".to_owned()),
                role: None,
                color: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(created.name, "Receipts");

    let updated = driver
        .update_container(
            &ctx,
            "fld_child",
            &ContainerUpdateInput {
                name: Some("Tax Receipts".to_owned()),
                ..ContainerUpdateInput::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.name, "Tax Receipts");
    driver.delete_container(&ctx, "fld_child").await.unwrap();

    // Raw MIME ($value), structured metadata, and attachment stream.
    let mime = driver.fetch_raw_message(&ctx, "imm_1").await.unwrap();
    assert!(String::from_utf8_lossy(&mime).contains("Graph MIME"));

    let meta = driver.fetch_message_metadata(&ctx, "imm_1").await.unwrap();
    assert_eq!(meta.conversation_id.as_deref(), Some("conv_1"));
    assert_eq!(meta.is_read, Some(false));

    let mut att_reader = driver
        .fetch_attachment_stream(&ctx, "imm_1", "att_1")
        .await
        .unwrap();
    let mut att_bytes = Vec::new();
    att_reader.read_to_end(&mut att_bytes).await.unwrap();
    assert_eq!(att_bytes, b"BIN-ATT");

    // Verify Entra audience and mandatory Prefer: IdType="ImmutableId" on EVERY single request!
    let refreshes = oauth.refreshes();
    assert_eq!(refreshes.len(), 1);
    assert_eq!(refreshes[0].1, GRAPH_TOKEN_AUDIENCE);
    assert_every_request_has_immutable_id(&server.recorded_requests());
}

#[tokio::test]
async fn graph_delta_sync_next_link_delta_link_removed_and_410_recovery() {
    let base_holder: Arc<std::sync::Mutex<String>> = Arc::new(std::sync::Mutex::new(String::new()));
    let base_bg = Arc::clone(&base_holder);
    let delta_calls = Arc::new(AtomicUsize::new(0));
    let delta_calls_bg = Arc::clone(&delta_calls);

    let server = MockHttpServer::start(move |req| {
        let base = base_bg.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str(), req.query.as_str()) {
            ("GET", "/me/mailFolders", _) => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [
                        { "id": "fld_inbox", "displayName": "Inbox", "wellKnownName": "inbox", "childFolderCount": 0 }
                    ]
                }),
            ),
            // Fresh delta page 1 -> returns @odata.nextLink.
            ("GET", "/me/mailFolders/fld_inbox/messages/delta", "") => {
                let n = delta_calls_bg.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    MockResponse::json(
                        200,
                        serde_json::json!({
                            "value": [{ "id": "imm_1" }, { "id": "imm_2" }],
                            "@odata.nextLink": format!("{base}/me/mailFolders/fld_inbox/messages/delta?page=2")
                        }),
                    )
                } else {
                    // Fresh resync after 410 Gone recovery!
                    MockResponse::json(
                        200,
                        serde_json::json!({
                            "value": [{ "id": "imm_rebuilt_1" }],
                            "@odata.deltaLink": format!("{base}/me/mailFolders/fld_inbox/messages/delta?token=delta_fresh")
                        }),
                    )
                }
            }
            // Page 2 -> includes an @removed tombstone + final @odata.deltaLink.
            ("GET", "/me/mailFolders/fld_inbox/messages/delta", "page=2") => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [
                        { "id": "imm_3" },
                        { "id": "imm_old", "@removed": { "reason": "deleted" } }
                    ],
                    "@odata.deltaLink": format!("{base}/me/mailFolders/fld_inbox/messages/delta?token=delta_v1")
                }),
            ),
            // Persisted delta_v1 expires with 410 Gone!
            ("GET", "/me/mailFolders/fld_inbox/messages/delta", "token=delta_v1") => {
                MockResponse::json(
                    410,
                    serde_json::json!({ "error": { "code": "syncStateNotFound", "message": "Sync state expired" } }),
                )
            }
            _ => MockResponse::json(404, serde_json::json!({ "error": { "code": "notFound", "message": "unexpected" } })),
        }
    })
    .await;
    *base_holder.lock().unwrap() = server.base_url();

    let (_oauth, broker) = make_token_broker("graph");
    let config = GraphConfig::new("acc-delta").with_base_url(server.base_url());
    let driver = GraphMailDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    // Pass 1: initial multi-page delta (@odata.nextLink -> @odata.deltaLink) + @removed tombstone.
    let batch1 = driver.sync_delta(&ctx, None).await.unwrap();
    assert_eq!(batch1.upserted_count, 3);
    assert_eq!(batch1.deleted_count, 1);
    assert!(!batch1.has_more);

    let cp1 = GraphDeltaCheckpoint::parse(batch1.next_checkpoint.as_deref().unwrap()).unwrap();
    assert!(
        cp1.folders["fld_inbox"]
            .delta_link
            .as_deref()
            .unwrap()
            .ends_with("token=delta_v1")
    );
    assert_eq!(cp1.resync_recoveries, 0);

    // Pass 2: persisted delta_v1 hits 410 Gone -> graceful full folder resync -> delta_fresh!
    let batch2 = driver
        .sync_delta(&ctx, batch1.next_checkpoint.as_deref())
        .await
        .unwrap();
    assert_eq!(batch2.upserted_count, 1);
    assert_eq!(batch2.deleted_count, 0);

    let cp2 = GraphDeltaCheckpoint::parse(batch2.next_checkpoint.as_deref().unwrap()).unwrap();
    assert!(
        cp2.folders["fld_inbox"]
            .delta_link
            .as_deref()
            .unwrap()
            .ends_with("token=delta_fresh")
    );
    assert_eq!(cp2.resync_recoveries, 1);

    assert_every_request_has_immutable_id(&server.recorded_requests());
}

#[tokio::test]
async fn graph_shared_mailbox_routing_mutations_move_search_and_large_upload() {
    let server = MockHttpServer::start(|req| {
        let shared = "/users/ops-shared%40contoso.com";
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p == format!("{shared}/mailFolders") => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [{ "id": "sh_inbox", "displayName": "Inbox", "wellKnownName": "inbox", "childFolderCount": 0 }]
                }),
            ),
            ("PATCH", p) if p == format!("{shared}/messages/imm_99") => MockResponse::empty(200),
            ("POST", p) if p == format!("{shared}/messages/imm_99/move") => {
                MockResponse::json(200, serde_json::json!({ "id": "imm_99" }))
            }
            ("DELETE", p) if p == format!("{shared}/messages/imm_99") => MockResponse::empty(204),
            ("GET", p) if p == format!("{shared}/messages") => MockResponse::json(
                200,
                serde_json::json!({ "value": [{ "id": "hit_a" }, { "id": "hit_b" }] }),
            ),
            // Large > simple_send_limit_bytes flow: create draft -> upload session -> PUT chunk -> POST /send
            ("POST", p) if p == format!("{shared}/messages") => {
                MockResponse::json(201, serde_json::json!({ "id": "drf_large_1" }))
            }
            ("POST", p)
                if p == format!("{shared}/messages/drf_large_1/attachments/createUploadSession") =>
            {
                let host = req.header("host").unwrap();
                MockResponse::json(
                    200,
                    serde_json::json!({
                        "uploadUrl": format!("http://{host}/upload/session_1")
                    }),
                )
            }
            ("PUT", "/upload/session_1") => MockResponse::empty(200),
            ("POST", p) if p == format!("{shared}/messages/drf_large_1/send") => {
                MockResponse::empty(202)
            }
            _ => MockResponse::json(404, serde_json::json!({ "error": { "code": "notFound", "message": "unexpected" } })),
        }
    })
    .await;

    let (_oauth, broker) = make_token_broker("graph");
    let config = GraphConfig::new("acc-shared")
        .with_base_url(server.base_url())
        .with_shared_mailbox("ops-shared@contoso.com")
        // Set low threshold so we exercise the >3 MiB draft+upload-session path cleanly!
        .with_simple_send_limit_bytes(32);
    let driver =
        Arc::new(GraphMailDriver::with_http_client(config, broker, make_http_client()).unwrap());
    let ctx = make_driver_ctx();

    assert!(driver.capabilities().quirks.delegated_shared_mailbox);

    let folders = driver.sync_containers(&ctx).await.unwrap();
    assert_eq!(folders.len(), 1);

    // PATCH (isRead + flag) + POST /move.
    driver
        .mutate_message(
            &ctx,
            "imm_99",
            &MessageMutation {
                add_remote_containers: vec!["fld_archive".to_owned()],
                remove_remote_containers: Vec::new(),
                add_keywords: vec![Keyword::Seen, Keyword::Flagged],
                remove_keywords: Vec::new(),
            },
        )
        .await
        .unwrap();
    driver.purge_message(&ctx, "imm_99").await.unwrap();

    // $filter translation for structured queries.
    let filter_ast = SearchQueryAst {
        raw_query: String::new(),
        mode: SearchMode::Server,
        expr: Some(SearchExpr::And {
            children: vec![
                SearchExpr::Filter {
                    field: SearchFilterField::IsUnread,
                    value: "true".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::HasAttachment,
                    value: "true".to_owned(),
                },
            ],
        }),
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 10,
        cursor: None,
    };
    assert_eq!(
        translate_graph_search_query(&filter_ast),
        GraphSearchPlan::Filter {
            filter: "isRead eq false and hasAttachments eq true".to_owned(),
            folder_scope: None,
        }
    );
    let hits = driver.server_search(&ctx, &filter_ast).await.unwrap();
    assert_eq!(hits, vec!["hit_a", "hit_b"]);

    // $search KQL translation with ConsistencyLevel: eventual.
    let kql_ast = SearchQueryAst {
        raw_query: String::new(),
        mode: SearchMode::Server,
        expr: Some(SearchExpr::Phrase {
            value: "quarterly forecast".to_owned(),
        }),
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 10,
        cursor: None,
    };
    let kql_hits = driver.server_search(&ctx, &kql_ast).await.unwrap();
    assert_eq!(kql_hits, vec!["hit_a", "hit_b"]);

    // Large outbound send (> simple_send_limit_bytes) via CorvusEngine VerifiedOutbound!
    let (engine, _storage, account, principal) =
        make_engine_with_driver(driver as Arc<dyn MailDriver>).await;
    let mail = engine.scope(&principal).mail(account.id).await.unwrap();
    let outcome = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("partner@contoso.com")],
            subject: "Large Shared Mailbox Dispatch".to_owned(),
            body_markdown: "This payload exceeds the 32-byte test threshold for upload sessions."
                .to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        SendMailOutcome::Sent {
            sent_copy_filed: true,
            ..
        }
    ));

    let reqs = server.recorded_requests();
    assert_every_request_has_immutable_id(&reqs);

    // Verify PATCH body & ConsistencyLevel on $search & Content-Range on PUT chunk.
    let patch_req = reqs
        .iter()
        .find(|r| r.method == "PATCH" && r.path.ends_with("/messages/imm_99"))
        .unwrap();
    assert_eq!(patch_req.body_json()["isRead"], true);
    assert_eq!(patch_req.body_json()["flag"]["flagStatus"], "flagged");

    let kql_req = reqs
        .iter()
        .find(|r| r.query.contains("%24search=") || r.query.contains("$search="))
        .unwrap();
    assert_eq!(kql_req.header("consistencylevel"), Some("eventual"));

    let put_req = reqs.iter().find(|r| r.method == "PUT").unwrap();
    assert!(
        put_req
            .header("content-range")
            .unwrap()
            .starts_with("bytes ")
    );
}

#[tokio::test]
async fn graph_verified_outbound_sendmail_ambiguous_send_and_retry_after() {
    let drop_send = Arc::new(AtomicBool::new(false));
    let drop_bg = Arc::clone(&drop_send);
    let throttle_count = Arc::new(AtomicUsize::new(0));
    let throttle_bg = Arc::clone(&throttle_count);

    let server = MockHttpServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/me/sendMail") => {
            if drop_bg.load(Ordering::SeqCst) {
                MockResponse::DropAfterReceive
            } else {
                MockResponse::empty(202)
            }
        }
        ("GET", "/me/mailFolders") => {
            let n = throttle_bg.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // 401 -> single-flight Entra refresh.
                MockResponse::json(401, serde_json::json!({ "error": { "code": "InvalidAuthenticationToken", "message": "expired" } }))
            } else if n == 1 {
                // 429 with Retry-After: 0 -> inline retry succeeds.
                MockResponse::json_with_headers(
                    429,
                    vec![("Retry-After", "0")],
                    serde_json::json!({ "error": { "code": "ApplicationThrottled", "message": "throttled" } }),
                )
            } else {
                MockResponse::json(200, serde_json::json!({ "value": [] }))
            }
        }
        ("GET", "/me/messages") => MockResponse::json_with_headers(
            503,
            vec![("Retry-After", "90")],
            serde_json::json!({ "error": { "code": "ServiceNotAvailable", "message": "busy" } }),
        ),
        _ => MockResponse::empty(404),
    })
    .await;

    let (oauth, broker) = make_token_broker("graph");
    let config = GraphConfig::new("acc-graph-send")
        .with_base_url(server.base_url())
        .with_retry_policy(RetryPolicy {
            max_retries: 2,
            max_inline_sleep: Duration::from_secs(2),
            transient_base_delay: Duration::from_millis(10),
        });
    let driver =
        Arc::new(GraphMailDriver::with_http_client(config, broker, make_http_client()).unwrap());
    let ctx = make_driver_ctx();

    // 1. 401 refresh + 429 Retry-After: 0 inline retry.
    let folders = driver.sync_containers(&ctx).await.unwrap();
    assert!(folders.is_empty());
    assert_eq!(oauth.refreshes().len(), 2);

    // 2. 503 with Retry-After: 90 (> max_inline_sleep) -> DriverError::RateLimited(Some(90)).
    let rl_err = driver
        .server_search(
            &ctx,
            &SearchQueryAst {
                raw_query: "budget".to_owned(),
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
        rl_err,
        DriverError::RateLimited {
            retry_after_secs: Some(90),
            ..
        }
    ));

    // 3. VerifiedOutbound -> POST /me/sendMail (text/plain base64 MIME).
    let (engine, storage, account, principal) =
        make_engine_with_driver(Arc::clone(&driver) as Arc<dyn MailDriver>).await;
    let mail = engine.scope(&principal).mail(account.id).await.unwrap();

    let sent = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@contoso.com")],
            subject: "Graph Simple Send".to_owned(),
            body_markdown: "Direct MIME sendMail body".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    assert!(matches!(
        sent,
        SendMailOutcome::Sent {
            sent_copy_filed: true,
            ..
        }
    ));

    // 4. Post-dispatch drop on /me/sendMail -> AmbiguousSend -> MaybeSent with ZERO retries!
    drop_send.store(true, Ordering::SeqCst);
    let maybe = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@contoso.com")],
            subject: "Graph Ambiguous Send".to_owned(),
            body_markdown: "Drop connection after receive".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    assert!(matches!(maybe, SendMailOutcome::MaybeSent { .. }));
    assert_eq!(storage.maybe_sent_count(), 1);

    let reqs = server.recorded_requests();
    assert_every_request_has_immutable_id(&reqs);

    let send_reqs: Vec<_> = reqs.iter().filter(|r| r.path == "/me/sendMail").collect();
    assert_eq!(send_reqs.len(), 2);
    assert_eq!(send_reqs[0].header("content-type"), Some("text/plain"));
    let decoded_mime = BASE64_STANDARD.decode(&send_reqs[0].body).unwrap();
    assert!(String::from_utf8_lossy(&decoded_mime).contains("Graph Simple Send"));
}

#[tokio::test]
async fn graph_rejects_cross_origin_odata_next_link_and_rotates_drafts() {
    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/me/mailFolders/fld_inbox/messages/delta") => MockResponse::json(
            200,
            serde_json::json!({
                "value": [{ "id": "imm_1" }],
                "@odata.nextLink": "https://evil.example.com/steal-bearer-token"
            }),
        ),
        ("POST", "/me/messages") => MockResponse::json(
            201,
            serde_json::json!({ "id": "drf_v2", "changeKey": "ck_2" }),
        ),
        ("DELETE", "/me/messages/drf_v1") => MockResponse::empty(204),
        ("POST", "/me/mailFolders/fld_sent/messages") => {
            MockResponse::json(201, serde_json::json!({ "id": "app_1" }))
        }
        ("PATCH", "/me/messages/app_1") => MockResponse::empty(200),
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("graph");
    let config = GraphConfig::new("acc-sec").with_base_url(server.base_url());
    let driver = GraphMailDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    // Cross-origin @odata.nextLink MUST be rejected before dispatching any request to evil host.
    let err = driver
        .sync_folder_delta(&ctx, "fld_inbox", None)
        .await
        .unwrap_err();
    assert!(matches!(err, DriverError::InvalidInput { .. }));

    // Draft upsert rotates to new MIME draft and deletes superseded draft cleanly.
    let res = driver
        .upsert_draft(
            &ctx,
            Some("drf_v1"),
            bytes::Bytes::from_static(b"Subject: Draft v2\r\n\r\nUpdated body"),
        )
        .await
        .unwrap();
    assert_eq!(res.remote_id, "drf_v2");
    assert_eq!(res.etag_or_modseq.as_deref(), Some("ck_2"));

    // Append raw message with Seen keyword.
    let appended = driver
        .append_raw_message(
            &ctx,
            "fld_sent",
            bytes::Bytes::from_static(b"Subject: Saved\r\n\r\nBody"),
            &[Keyword::Seen],
        )
        .await
        .unwrap();
    assert_eq!(appended, "app_1");

    assert_every_request_has_immutable_id(&server.recorded_requests());
}

#[tokio::test]
async fn graph_propagates_cursor_expired_and_policy_send_rejections() {
    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/me/mailFolders/fld_inbox/messages/delta") => MockResponse::json(
            410,
            serde_json::json!({
                "error": { "code": "syncStateNotFound", "message": "Delta token expired" }
            }),
        ),
        ("POST", "/me/sendMail") => MockResponse::json(
            403,
            serde_json::json!({
                "error": { "code": "ErrorSendAsDenied", "message": "User cannot send as mailbox" }
            }),
        ),
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("graph");
    let config = GraphConfig::new("acc-graph-hardened")
        .with_base_url(server.base_url())
        .with_propagate_cursor_expired(true);
    let driver = GraphMailDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    let err = driver
        .sync_folder_delta(&ctx, "fld_inbox", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, DriverError::CursorExpired { .. }),
        "expected CursorExpired on Graph 410 syncStateNotFound, got {err:?}"
    );
    assert!(!err.is_retryable());

    let (engine, _storage, account, principal) =
        make_engine_with_driver(Arc::new(driver) as Arc<dyn MailDriver>).await;
    let mail = engine.scope(&principal).mail(account.id).await.unwrap();
    let send_err = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "SendAs denied".to_owned(),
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
