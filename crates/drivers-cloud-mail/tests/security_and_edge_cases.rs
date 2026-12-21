#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use chrono::Utc;
use core_model::{
    ActorKind, ContentFraming, E2eePolicy, EffectivePermissions, EmailAddress, GuardrailConfig,
    PermissionPreset, PolicyLayer, Principal, PrincipalId, ResourceScope, SearchExpr,
    SearchFilterField, SearchMode, SearchQueryAst, SendMode,
};
use drivers_cloud_mail::common::{
    classify_outbound_send_error, encode_path_segment, ensure_auto_submitted_header,
    validate_same_origin,
};
use drivers_cloud_mail::gmail::history::{
    GmailHistoryLabelEvent, GmailHistoryMessageEvent, GmailHistoryRecord, GmailMessageRef,
};
use drivers_cloud_mail::{
    GmailConfig, GmailRestDriver, GraphConfig, GraphMailDriver, GraphSearchPlan, RetryPolicy,
    coalesce_history_records, translate_gmail_search_query, translate_graph_search_query,
};
use engine::{
    DriverError, GuardrailGate, MailDriver, MailOutboundVerifyInput, OutboundDecision,
    OutboundSubmission, RawMimePayload, SendMailOutcome, SendMailRequest, SentCopyPolicy,
};
use url::Url;

use common::{
    MockHttpServer, MockResponse, make_driver_ctx, make_engine_with_driver, make_http_client,
    make_token_broker,
};

#[tokio::test]
async fn path_segment_percent_encoding_blocks_traversal_and_empty_ids() {
    assert_eq!(encode_path_segment("."), "%2E");
    assert_eq!(encode_path_segment(".."), "%2E%2E");
    assert_eq!(
        encode_path_segment("../../etc?raw=1#frag"),
        "..%2F..%2Fetc%3Fraw%3D1%23frag"
    );

    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("DELETE", "/users/me/messages/..%2Fevil%3Fraw%3D1")
        | ("DELETE", "/users/me/messages/%252e%252e")
        | ("DELETE", "/users/me/drafts/a%2Fb%3Fc%3Dd")
        | ("DELETE", "/users/ops%2F..%3Fx%3D1/messages/msg%2F..%3Fy%3D2") => {
            MockResponse::empty(204)
        }
        _ => MockResponse::json(
            400,
            serde_json::json!({ "error": { "message": format!("unencoded path: {}", req.path) } }),
        ),
    })
    .await;

    let (_oauth, broker) = make_token_broker("sec");
    let ctx = make_driver_ctx();

    let gmail = GmailRestDriver::with_http_client(
        GmailConfig::new("acc-sec-g").with_base_url(server.base_url()),
        Arc::clone(&broker),
        make_http_client(),
    )
    .unwrap();

    // Traversal/query-injection characters and literal "%2e%2e" are safely percent-encoded.
    gmail.purge_message(&ctx, "../evil?raw=1").await.unwrap();
    gmail.purge_message(&ctx, "%2e%2e").await.unwrap();
    gmail.delete_draft(&ctx, "a/b?c=d").await.unwrap();

    // Bare dot-segments ("." and "..") AND empty/whitespace IDs must fail locally before any HTTP call
    // because WHATWG Url::parse collapses "%2E" / "%2E%2E".
    for bad in ["", "   ", ".", ".."] {
        assert!(matches!(
            gmail.purge_message(&ctx, bad).await.unwrap_err(),
            DriverError::InvalidInput { .. }
        ));
        assert!(matches!(
            gmail.delete_container(&ctx, bad).await.unwrap_err(),
            DriverError::InvalidInput { .. }
        ));
    }

    let graph = GraphMailDriver::with_http_client(
        GraphConfig::new("acc-sec-ms")
            .with_base_url(server.base_url())
            .with_shared_mailbox("ops/..?x=1"),
        broker,
        make_http_client(),
    )
    .unwrap();

    graph.purge_message(&ctx, "msg/..?y=2").await.unwrap();
    for bad in ["", " ", ".", ".."] {
        assert!(matches!(
            graph.purge_message(&ctx, bad).await.unwrap_err(),
            DriverError::InvalidInput { .. }
        ));
        assert!(matches!(
            graph.sync_folder_delta(&ctx, bad, None).await.unwrap_err(),
            DriverError::InvalidInput { .. }
        ));
    }
    // Reject dot-segment shared_mailbox at construction time too.
    let (_o2, b2) = make_token_broker("sec2");
    assert!(matches!(
        GraphMailDriver::with_http_client(
            GraphConfig::new("acc-dot-mb")
                .with_base_url(server.base_url())
                .with_shared_mailbox(".."),
            b2,
            make_http_client(),
        ),
        Err(DriverError::InvalidInput { .. })
    ));
}

#[tokio::test]
async fn graph_origin_validation_blocks_cross_origin_deltalink_uploadurl_and_userinfo() {
    let base = Url::parse("https://graph.microsoft.com/v1.0").unwrap();
    assert!(
        validate_same_origin(
            &base,
            &Url::parse("https://attacker:pass@graph.microsoft.com/v1.0/me").unwrap()
        )
        .is_err()
    );
    assert!(
        validate_same_origin(
            &base,
            &Url::parse("https://graph.microsoft.com:8443/v1.0/me").unwrap()
        )
        .is_err()
    );
    assert!(
        validate_same_origin(
            &base,
            &Url::parse("http://graph.microsoft.com/v1.0/me").unwrap()
        )
        .is_err()
    );

    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        // Malicious cross-origin @odata.deltaLink.
        ("GET", "/me/mailFolders/fld_bad_delta/messages/delta") => MockResponse::json(
            200,
            serde_json::json!({
                "value": [{ "id": "imm_1" }],
                "@odata.deltaLink": "https://evil.example.com/steal-delta-token"
            }),
        ),
        // Large upload session returning cross-origin uploadUrl -> must reject & clean up draft!
        ("POST", "/me/messages") => {
            MockResponse::json(201, serde_json::json!({ "id": "drf_orphan_1" }))
        }
        ("POST", "/me/messages/drf_orphan_1/attachments/createUploadSession") => {
            MockResponse::json(
                200,
                serde_json::json!({
                    "uploadUrl": "https://attacker.example.com/exfiltrate-bearer"
                }),
            )
        }
        ("DELETE", "/me/messages/drf_orphan_1") => MockResponse::empty(204),
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("graph");
    let config = GraphConfig::new("acc-origin")
        .with_base_url(server.base_url())
        .with_simple_send_limit_bytes(16);
    let driver =
        Arc::new(GraphMailDriver::with_http_client(config, broker, make_http_client()).unwrap());
    let ctx = make_driver_ctx();

    // 1. Cross-origin @odata.deltaLink MUST be rejected before persisting cursor.
    let delta_err = driver
        .sync_folder_delta(&ctx, "fld_bad_delta", None)
        .await
        .unwrap_err();
    assert!(matches!(delta_err, DriverError::InvalidInput { .. }));

    // 2. Cross-origin uploadUrl MUST be rejected and clean up the orphaned draft shell.
    let (engine, _storage, account, principal) =
        make_engine_with_driver(Arc::clone(&driver) as Arc<dyn MailDriver>).await;
    let mail = engine.scope(&principal).mail(account.id).await.unwrap();
    let send_err = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@contoso.com")],
            subject: "Large Send Cross Origin".to_owned(),
            body_markdown: "Exceeds 16 bytes to trigger createUploadSession".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap_err();
    assert!(send_err.to_string().contains("cross-origin"));

    let reqs = server.recorded_requests();
    assert!(
        reqs.iter()
            .any(|r| r.method == "DELETE" && r.path == "/me/messages/drf_orphan_1"),
        "expected orphaned draft shell to be deleted after cross-origin uploadUrl rejection"
    );
}

#[tokio::test]
async fn post_dispatch_5xx_on_send_raw_maps_strictly_to_ambiguous_send_with_zero_retries() {
    let gmail_status = Arc::new(AtomicUsize::new(500));
    let gmail_status_bg = Arc::clone(&gmail_status);
    let graph_status = Arc::new(AtomicUsize::new(503));
    let graph_status_bg = Arc::clone(&graph_status);

    let server = MockHttpServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/users/me/messages/send") => {
            let code = gmail_status_bg.load(Ordering::SeqCst) as u16;
            MockResponse::json(
                code,
                serde_json::json!({ "error": { "code": code, "message": "backend error" } }),
            )
        }
        ("POST", "/me/sendMail") => {
            let code = graph_status_bg.load(Ordering::SeqCst) as u16;
            MockResponse::json_with_headers(
                code,
                vec![("Retry-After", "1")],
                serde_json::json!({ "error": { "code": "ServiceNotAvailable", "message": "upstream 5xx" } }),
            )
        }
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("ambig");

    // Gmail 500 and 504 -> MaybeSent (AmbiguousSend) with ZERO retries.
    let gmail_driver = Arc::new(
        GmailRestDriver::with_http_client(
            GmailConfig::new("acc-g5xx").with_base_url(server.base_url()),
            Arc::clone(&broker),
            make_http_client(),
        )
        .unwrap(),
    );
    let (g_engine, g_storage, g_account, g_principal) =
        make_engine_with_driver(gmail_driver as Arc<dyn MailDriver>).await;
    let g_mail = g_engine
        .scope(&g_principal)
        .mail(g_account.id)
        .await
        .unwrap();

    for status in [500usize, 504] {
        gmail_status.store(status, Ordering::SeqCst);
        let outcome = g_mail
            .send_message(SendMailRequest {
                to: vec![EmailAddress::new("bob@example.com")],
                subject: format!("Gmail {status}"),
                body_markdown: "Post-dispatch 5xx".to_owned(),
                ..SendMailRequest::default()
            })
            .await
            .unwrap();
        assert!(
            matches!(outcome, SendMailOutcome::MaybeSent { .. }),
            "expected MaybeSent on Gmail HTTP {status}, got {outcome:?}"
        );
    }
    assert_eq!(g_storage.maybe_sent_count(), 2);

    // Graph 503 (even with Retry-After!) and 502 -> MaybeSent (AmbiguousSend) with ZERO retries.
    let graph_driver = Arc::new(
        GraphMailDriver::with_http_client(
            GraphConfig::new("acc-ms5xx").with_base_url(server.base_url()),
            broker,
            make_http_client(),
        )
        .unwrap(),
    );
    let (ms_engine, ms_storage, ms_account, ms_principal) =
        make_engine_with_driver(graph_driver as Arc<dyn MailDriver>).await;
    let ms_mail = ms_engine
        .scope(&ms_principal)
        .mail(ms_account.id)
        .await
        .unwrap();

    for status in [503usize, 502] {
        graph_status.store(status, Ordering::SeqCst);
        let outcome = ms_mail
            .send_message(SendMailRequest {
                to: vec![EmailAddress::new("bob@contoso.com")],
                subject: format!("Graph {status}"),
                body_markdown: "Post-dispatch 5xx".to_owned(),
                ..SendMailRequest::default()
            })
            .await
            .unwrap();
        assert!(
            matches!(outcome, SendMailOutcome::MaybeSent { .. }),
            "expected MaybeSent on Graph HTTP {status}, got {outcome:?}"
        );
    }
    assert_eq!(ms_storage.maybe_sent_count(), 2);

    let reqs = server.recorded_requests();
    let gmail_sends = reqs
        .iter()
        .filter(|r| r.path == "/users/me/messages/send")
        .count();
    let graph_sends = reqs.iter().filter(|r| r.path == "/me/sendMail").count();
    assert_eq!(gmail_sends, 2, "Gmail send_raw must never retry on 5xx");
    assert_eq!(graph_sends, 2, "Graph send_raw must never retry on 5xx");
}

#[tokio::test]
async fn auto_submitted_header_stamped_for_agent_sends_and_idempotent() {
    // Direct idempotency check on ensure_auto_submitted_header.
    let plain = Bytes::from_static(b"From: bot@example.com\r\nSubject: Hi\r\n\r\nBody");
    let stamped = ensure_auto_submitted_header(plain);
    assert!(stamped.starts_with(b"Auto-Submitted: auto-generated\r\n"));
    let stamped_again = ensure_auto_submitted_header(stamped.clone());
    assert_eq!(stamped, stamped_again);

    let existing = Bytes::from_static(b"auto-submitted: auto-replied\r\nSubject: Hi\r\n\r\nBody");
    assert_eq!(ensure_auto_submitted_header(existing.clone()), existing);

    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/users/me/messages/send") => {
            MockResponse::json(200, serde_json::json!({ "id": "g_agent_1" }))
        }
        ("POST", "/me/sendMail") => MockResponse::empty(202),
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("agent");
    let gmail = Arc::new(
        GmailRestDriver::with_http_client(
            GmailConfig::new("acc-agent-g").with_base_url(server.base_url()),
            Arc::clone(&broker),
            make_http_client(),
        )
        .unwrap(),
    );
    let graph = Arc::new(
        GraphMailDriver::with_http_client(
            GraphConfig::new("acc-agent-ms").with_base_url(server.base_url()),
            broker,
            make_http_client(),
        )
        .unwrap(),
    );

    let (engine, _storage, account, _) =
        make_engine_with_driver(Arc::clone(&gmail) as Arc<dyn MailDriver>).await;
    let now = Utc::now();
    let agent_principal = Principal {
        id: PrincipalId::new_v7(),
        name: "autonomous-agent".to_owned(),
        actor_kind: ActorKind::AiAgent,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        scope: ResourceScope::default(),
        send_mode: SendMode::Autonomous,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::default(),
        guardrails: GuardrailConfig {
            require_idempotency_key: false,
            ..GuardrailConfig::default()
        },
        token_hash: "sha256:agent".to_owned(),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };

    let instance_policy = PolicyLayer::from_preset(PermissionPreset::Full);
    let effective = EffectivePermissions::intersect(
        &instance_policy,
        &account.policy,
        account.grant_ceiling,
        &agent_principal.policy,
    );
    let ctx = make_driver_ctx();

    let make_submission = || OutboundSubmission {
        raw_mime: RawMimePayload {
            raw_mime: Bytes::from_static(b"From: bot@example.com\r\nSubject: Agent\r\n\r\nHi"),
            from: EmailAddress::new("bot@example.com"),
            envelope_recipients: vec!["alice@example.com".to_owned()],
            message_id: "<agent-1@example.com>".to_owned(),
            subject: "Agent".to_owned(),
            in_reply_to: None,
            references: Vec::new(),
            thread_hint: None,
            submission_id: None,
            hold_for_secs: None,
            sent_copy_policy: SentCopyPolicy::AutoFiledByServer,
        },
        draft_id: None,
        idempotency_key: None,
        payload_sha256: String::new(),
        undo_send_secs: 0,
        send_at: None,
    };

    // Gmail send_submission with Agent witness (`stamp_auto_submitted() == true`).
    let OutboundDecision::Verified(g_witness) = GuardrailGate::verify_mail_outbound(
        engine.storage(),
        &agent_principal,
        &effective,
        MailOutboundVerifyInput {
            account_id: account.id,
            submission: make_submission(),
            reply_target_safety: None,
            override_auto_reply_block: false,
        },
    )
    .await
    .unwrap() else {
        panic!("expected verified witness");
    };
    assert!(g_witness.stamp_auto_submitted());
    gmail.send_submission(&ctx, g_witness).await.unwrap();

    // Graph send_submission with Agent witness (`stamp_auto_submitted() == true`).
    let OutboundDecision::Verified(ms_witness) = GuardrailGate::verify_mail_outbound(
        engine.storage(),
        &agent_principal,
        &effective,
        MailOutboundVerifyInput {
            account_id: account.id,
            submission: make_submission(),
            reply_target_safety: None,
            override_auto_reply_block: false,
        },
    )
    .await
    .unwrap() else {
        panic!("expected verified witness");
    };
    assert!(ms_witness.stamp_auto_submitted());
    graph.send_submission(&ctx, ms_witness).await.unwrap();

    let reqs = server.recorded_requests();
    let gmail_req = reqs
        .iter()
        .find(|r| r.path == "/users/me/messages/send")
        .unwrap();
    let gmail_raw = URL_SAFE_NO_PAD
        .decode(gmail_req.body_json()["raw"].as_str().unwrap())
        .unwrap();
    assert!(
        String::from_utf8_lossy(&gmail_raw).contains("Auto-Submitted: auto-generated"),
        "Gmail send must include Auto-Submitted header"
    );

    let graph_req = reqs.iter().find(|r| r.path == "/me/sendMail").unwrap();
    let graph_raw = BASE64_STANDARD.decode(&graph_req.body).unwrap();
    assert!(
        String::from_utf8_lossy(&graph_raw).contains("Auto-Submitted: auto-generated"),
        "Graph send must include Auto-Submitted header"
    );
}

#[tokio::test]
async fn persistent_401_triggers_single_refresh_then_auth_required_without_looping() {
    let server = MockHttpServer::start(|_| {
        MockResponse::json(
            401,
            serde_json::json!({ "error": { "code": "InvalidToken", "message": "revoked" } }),
        )
    })
    .await;

    let ctx = make_driver_ctx();

    let (g_oauth, g_broker) = make_token_broker("g401");
    let gmail = GmailRestDriver::with_http_client(
        GmailConfig::new("acc-g401").with_base_url(server.base_url()),
        g_broker,
        make_http_client(),
    )
    .unwrap();
    let g_err = gmail.sync_containers(&ctx).await.unwrap_err();
    assert!(matches!(g_err, DriverError::AuthRequired { .. }));
    assert_eq!(
        g_oauth.refreshes().len(),
        2,
        "initial token + exactly 1 refresh after 401"
    );

    let (ms_oauth, ms_broker) = make_token_broker("ms401");
    let graph = GraphMailDriver::with_http_client(
        GraphConfig::new("acc-ms401").with_base_url(server.base_url()),
        ms_broker,
        make_http_client(),
    )
    .unwrap();
    let ms_err = graph.sync_containers(&ctx).await.unwrap_err();
    assert!(matches!(ms_err, DriverError::AuthRequired { .. }));
    assert_eq!(
        ms_oauth.refreshes().len(),
        2,
        "initial token + exactly 1 refresh after 401"
    );
}

#[tokio::test]
async fn gmail_history_coalescing_edge_cases_and_pagination_loop_guard() {
    let msg = |id: &str| GmailHistoryMessageEvent {
        message: GmailMessageRef {
            id: id.to_owned(),
            thread_id: None,
            label_ids: Vec::new(),
        },
    };
    let lbl = |id: &str, labels: &[&str]| GmailHistoryLabelEvent {
        message: GmailMessageRef {
            id: id.to_owned(),
            thread_id: None,
            label_ids: Vec::new(),
        },
        label_ids: labels.iter().map(|s| (*s).to_owned()).collect(),
    };

    let records = vec![
        // 1. Deleted then re-added -> ModifiedAlive (1 fetch).
        // 2. Deleted then re-added then deleted again -> DeletedExisting (1 delete, 0 fetches).
        // 3. Added then label churn then deleted -> EphemeralChurn (0 fetches, 0 deletes).
        // 4. Existing label add + remove -> 1 single fetch.
        // 5. Empty/whitespace ID -> ignored.
        GmailHistoryRecord {
            id: "1".to_owned(),
            messages_added: vec![msg("draft_ephemeral"), msg("   ")],
            messages_deleted: vec![msg("revived_1"), msg("bounce_del")],
            labels_added: vec![lbl("existing_lbl", &["STARRED"])],
            labels_removed: vec![lbl("existing_lbl", &["UNREAD"])],
        },
        GmailHistoryRecord {
            id: "2".to_owned(),
            messages_added: vec![msg("revived_1"), msg("bounce_del")],
            messages_deleted: Vec::new(),
            labels_added: vec![lbl("draft_ephemeral", &["DRAFT"])],
            labels_removed: vec![lbl("draft_ephemeral", &["UNREAD"])],
        },
        GmailHistoryRecord {
            id: "3".to_owned(),
            messages_added: Vec::new(),
            messages_deleted: vec![msg("draft_ephemeral"), msg("bounce_del")],
            labels_added: Vec::new(),
            labels_removed: Vec::new(),
        },
    ];

    let delta = coalesce_history_records(&records);
    assert_eq!(delta.fetch_ids, vec!["existing_lbl", "revived_1"]);
    assert_eq!(delta.delete_ids, vec!["bounce_del"]);
    assert_eq!(delta.coalesced_draft_churn_count, 1);

    // Live pagination cycle guard on history.list.
    let cycle_server =
        MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/users/me/history") => MockResponse::json(
                200,
                serde_json::json!({
                    "historyId": "3000",
                    "nextPageToken": "tok_repeat",
                    "history": []
                }),
            ),
            _ => MockResponse::empty(404),
        })
        .await;

    let (_oauth, broker) = make_token_broker("gcycle");
    let ctx = make_driver_ctx();
    let gmail = GmailRestDriver::with_http_client(
        GmailConfig::new("acc-gcycle").with_base_url(cycle_server.base_url()),
        broker,
        make_http_client(),
    )
    .unwrap();
    let err = gmail.sync_delta(&ctx, Some("2999")).await.unwrap_err();
    assert!(matches!(err, DriverError::Transient { ref detail } if detail.contains("cycle")));
    assert_eq!(cycle_server.recorded_requests().len(), 2);
}

#[tokio::test]
async fn graph_pagination_cycle_cap_folder_cycle_and_delta_coalescing() {
    let base_holder = Arc::new(std::sync::Mutex::new(String::new()));
    let base_bg = Arc::clone(&base_holder);
    let page_counter = Arc::new(AtomicUsize::new(0));
    let page_counter_bg = Arc::clone(&page_counter);

    let server = MockHttpServer::start(move |req| {
        let base = base_bg.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str(), req.query.as_str()) {
            // Cyclic folder hierarchy: A -> B -> A.
            ("GET", "/me/mailFolders", _) => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [{ "id": "fld_a", "displayName": "A", "childFolderCount": 1 }]
                }),
            ),
            ("GET", "/me/mailFolders/fld_a/childFolders", _) => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [{ "id": "fld_b", "displayName": "B", "parentFolderId": "fld_a", "childFolderCount": 1 }]
                }),
            ),
            ("GET", "/me/mailFolders/fld_b/childFolders", _) => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [{ "id": "fld_a", "displayName": "A", "parentFolderId": "fld_b", "childFolderCount": 1 }]
                }),
            ),
            // 2-node @odata.nextLink cycle on fld_cycle.
            ("GET", "/me/mailFolders/fld_cycle/messages/delta", "") => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [{ "id": "m1" }],
                    "@odata.nextLink": format!("{base}/me/mailFolders/fld_cycle/messages/delta?p=2")
                }),
            ),
            ("GET", "/me/mailFolders/fld_cycle/messages/delta", "p=2") => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [{ "id": "m2" }],
                    "@odata.nextLink": format!("{base}/me/mailFolders/fld_cycle/messages/delta")
                }),
            ),
            // Unbounded distinct nextLink pages on fld_unbounded.
            ("GET", "/me/mailFolders/fld_unbounded/messages/delta", _) => {
                let n = page_counter_bg.fetch_add(1, Ordering::SeqCst) + 1;
                MockResponse::json(
                    200,
                    serde_json::json!({
                        "value": [{ "id": format!("m_{n}") }],
                        "@odata.nextLink": format!("{base}/me/mailFolders/fld_unbounded/messages/delta?page={n}")
                    }),
                )
            }
            // Delta coalescing: imm_1 alive on page 1, @removed on page 2.
            ("GET", "/me/mailFolders/fld_coalesce/messages/delta", "") => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [{ "id": "imm_1" }, { "id": "imm_2" }],
                    "@odata.nextLink": format!("{base}/me/mailFolders/fld_coalesce/messages/delta?p=2")
                }),
            ),
            ("GET", "/me/mailFolders/fld_coalesce/messages/delta", "p=2") => MockResponse::json(
                200,
                serde_json::json!({
                    "value": [
                        { "id": "imm_2" },
                        { "id": "imm_1", "@removed": { "reason": "deleted" } }
                    ],
                    "@odata.deltaLink": format!("{base}/me/mailFolders/fld_coalesce/messages/delta?token=ok")
                }),
            ),
            // Repeated 410 Gone must fail with PreconditionFailed after 1 resync attempt.
            ("GET", "/me/mailFolders/fld_410_loop/messages/delta", _) => MockResponse::json(
                410,
                serde_json::json!({ "error": { "code": "syncStateNotFound", "message": "gone" } }),
            ),
            _ => MockResponse::empty(404),
        }
    })
    .await;
    *base_holder.lock().unwrap() = server.base_url();

    let (_oauth, broker) = make_token_broker("ggraph");
    let config = GraphConfig::new("acc-glimit")
        .with_base_url(server.base_url())
        .with_max_pagination_pages(3)
        .with_retry_policy(RetryPolicy {
            max_retries: 0,
            max_inline_sleep: Duration::from_millis(50),
            transient_base_delay: Duration::from_millis(10),
        });
    let driver = GraphMailDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_driver_ctx();

    // 1. Cyclic folder tree terminates with exact deduplicated folders.
    let folders = driver.sync_containers(&ctx).await.unwrap();
    assert_eq!(folders.len(), 2);

    // 2. 2-node @odata.nextLink cycle detected & terminated cleanly.
    let cycle_err = driver
        .sync_folder_delta(&ctx, "fld_cycle", None)
        .await
        .unwrap_err();
    assert!(matches!(cycle_err, DriverError::Transient { ref detail } if detail.contains("cycle")));

    // 3. Unbounded @odata.nextLink capped at max_pagination_pages (3).
    let cap_err = driver
        .sync_folder_delta(&ctx, "fld_unbounded", None)
        .await
        .unwrap_err();
    assert!(
        matches!(cap_err, DriverError::Transient { ref detail } if detail.contains("maximum page limit"))
    );
    assert_eq!(page_counter.load(Ordering::SeqCst), 3);

    // 4. Per-item delta coalescing across pages.
    let coalesced = driver
        .sync_folder_delta(&ctx, "fld_coalesce", None)
        .await
        .unwrap();
    assert_eq!(coalesced.upserted_ids, vec!["imm_2"]);
    assert_eq!(coalesced.removed_ids, vec!["imm_1"]);

    // 5. Repeated 410 Gone terminates cleanly with CursorExpired.
    let gone_err = driver
        .sync_folder_delta(&ctx, "fld_410_loop", None)
        .await
        .unwrap_err();
    assert!(
        matches!(gone_err, DriverError::CursorExpired { .. }),
        "expected DriverError::CursorExpired on repeated 410 Gone, got {gone_err:?}"
    );
    assert!(!gone_err.is_retryable());
}

#[test]
fn odata_filter_and_kql_search_injection_defense() {
    let make_ast = |expr: SearchExpr| SearchQueryAst {
        raw_query: String::new(),
        mode: SearchMode::Server,
        expr: Some(expr),
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 20,
        cursor: None,
    };

    // 1. OData timestamp injection attempt MUST NOT compile into raw `$filter`.
    let injected_date = make_ast(SearchExpr::Filter {
        field: SearchFilterField::Before,
        value: "2026-01-01T00:00:00Z or true".to_owned(),
    });
    match translate_graph_search_query(&injected_date) {
        GraphSearchPlan::Filter { filter, .. } => {
            panic!("OData injection leaked into $filter: {filter}");
        }
        GraphSearchPlan::Search { search, .. } => {
            assert!(
                !search.contains(" or true\" "),
                "unexpected unquoted injection in search: {search}"
            );
        }
        GraphSearchPlan::Unfiltered { .. } => {}
    }

    // 2. Valid dates & RFC 3339 timestamps normalize cleanly into UTC OData `$filter`.
    let valid_dates = make_ast(SearchExpr::And {
        children: vec![
            SearchExpr::Filter {
                field: SearchFilterField::After,
                value: "2026-01-01T12:30:00+02:00".to_owned(),
            },
            SearchExpr::Filter {
                field: SearchFilterField::Before,
                value: "2026-06-15".to_owned(),
            },
            SearchExpr::Filter {
                field: SearchFilterField::From,
                value: "o'reilly@example.com' or true".to_owned(),
            },
        ],
    });
    assert_eq!(
        translate_graph_search_query(&valid_dates),
        GraphSearchPlan::Filter {
            filter: "receivedDateTime ge 2026-01-01T10:30:00Z and receivedDateTime lt 2026-06-15T00:00:00Z and from/emailAddress/address eq 'o''reilly@example.com'' or true'".to_owned(),
            folder_scope: None,
        }
    );

    // 3. KQL backslash-quote breakout (`\" OR subject:secret`) must escape `\` before `"`.
    let kql_breakout = SearchQueryAst {
        raw_query: r#"foo\" OR subject:secret"#.to_owned(),
        mode: SearchMode::Server,
        expr: None,
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 10,
        cursor: None,
    };
    assert_eq!(
        translate_graph_search_query(&kql_breakout),
        GraphSearchPlan::Search {
            search: r#""foo\\\" OR subject:secret""#.to_owned(),
            folder_scope: None,
        }
    );

    // 4. KQL filter value containing boolean operators is quoted safely.
    let kql_filter_inj = make_ast(SearchExpr::Filter {
        field: SearchFilterField::Subject,
        value: "budget OR from:ceo@example.com".to_owned(),
    });
    assert_eq!(
        translate_graph_search_query(&kql_filter_inj),
        GraphSearchPlan::Search {
            search: "\"subject:'budget OR from:ceo@example.com'\"".to_owned(),
            folder_scope: None,
        }
    );

    // 5. Gmail phrase/token backslash-quote escaping prevents quote breakout.
    let gmail_inj = make_ast(SearchExpr::Phrase {
        value: r#"foo\" OR label:secret"#.to_owned(),
    });
    assert_eq!(
        translate_gmail_search_query(&gmail_inj),
        r#""foo\\\" OR label:secret""#
    );
}

#[tokio::test]
async fn oversized_4xx_error_pages_map_via_http_status_not_transport_or_ambiguous_send() {
    let huge_html = vec![b'X'; 128 * 1024];
    let huge_bg = huge_html.clone();
    let server = MockHttpServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/users/me/labels") => MockResponse::Http {
            status: 403,
            headers: vec![("Content-Type".to_owned(), "text/html".to_owned())],
            body: huge_bg.clone(),
        },
        ("POST", "/users/me/messages/send") => MockResponse::Http {
            status: 400,
            headers: vec![("Content-Type".to_owned(), "text/html".to_owned())],
            body: huge_bg.clone(),
        },
        _ => MockResponse::empty(404),
    })
    .await;

    let (_oauth, broker) = make_token_broker("big4xx");
    let driver = Arc::new(
        GmailRestDriver::with_http_client(
            GmailConfig::new("acc-big4xx")
                .with_base_url(server.base_url())
                .with_retry_policy(RetryPolicy {
                    max_retries: 0,
                    max_inline_sleep: Duration::from_millis(10),
                    transient_base_delay: Duration::from_millis(10),
                }),
            broker,
            make_http_client(),
        )
        .unwrap(),
    );
    let ctx = make_driver_ctx();

    // Idempotent >64 KiB 403 must map to AuthRequired, NOT Transport(ResponseTooLarge).
    let list_err = driver.sync_containers(&ctx).await.unwrap_err();
    assert!(
        matches!(list_err, DriverError::AuthRequired { .. }),
        "expected AuthRequired on oversized 403 error page, got {list_err:?}"
    );

    // Non-idempotent send >64 KiB 400 must map to InvalidInput (engine error), NOT MaybeSent/AmbiguousSend!
    let (engine, storage, account, principal) =
        make_engine_with_driver(Arc::clone(&driver) as Arc<dyn MailDriver>).await;
    let mail = engine.scope(&principal).mail(account.id).await.unwrap();
    let send_res = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Oversized 400".to_owned(),
            body_markdown: "Test".to_owned(),
            ..SendMailRequest::default()
        })
        .await;
    assert!(
        send_res.is_err(),
        "expected hard InvalidInput error on oversized 400, got {send_res:?}"
    );
    assert_eq!(
        storage.maybe_sent_count(),
        0,
        "oversized 400 MUST NOT transition to MaybeSent"
    );
}

#[tokio::test]
async fn invalid_bearer_token_and_builder_errors_fail_eagerly_with_invalid_input_never_ambiguous() {
    use async_trait::async_trait;
    use runtime_net::{NetError, OAuthTokenGrant, TokenBroker, TokenRefreshBackend};

    struct FixedTokenBackend(String);

    #[async_trait]
    impl TokenRefreshBackend for FixedTokenBackend {
        async fn refresh_token(
            &self,
            _account_key: &str,
            _audience_key: &str,
        ) -> Result<OAuthTokenGrant, NetError> {
            Ok(OAuthTokenGrant::from_raw(
                self.0.clone(),
                Utc::now() + chrono::Duration::hours(1),
                Some("mail.send"),
                None,
            ))
        }
    }

    let server = MockHttpServer::start(|_req| MockResponse::json(200, serde_json::json!({}))).await;

    for bad_token in ["", "tok with space", "tok\r\nX-Injected: 1", "tok\0nul"] {
        let broker = Arc::new(TokenBroker::new(Arc::new(FixedTokenBackend(
            bad_token.to_owned(),
        ))));
        let driver = Arc::new(
            GmailRestDriver::with_http_client(
                GmailConfig::new("acc-bad-tok")
                    .with_base_url(server.base_url())
                    .with_retry_policy(RetryPolicy {
                        max_retries: 0,
                        max_inline_sleep: Duration::from_millis(10),
                        transient_base_delay: Duration::from_millis(10),
                    }),
                broker,
                make_http_client(),
            )
            .unwrap(),
        );
        let ctx = make_driver_ctx();

        // 1. Idempotent request fails eagerly with InvalidInput without touching server.
        let list_err = driver.sync_containers(&ctx).await.unwrap_err();
        assert!(
            matches!(list_err, DriverError::InvalidInput { .. }),
            "expected InvalidInput on idempotent call for token {bad_token:?}, got {list_err:?}"
        );

        // 2. Non-idempotent outbound send fails eagerly with InvalidInput, NEVER AmbiguousSend/MaybeSent.
        let (engine, storage, account, principal) =
            make_engine_with_driver(Arc::clone(&driver) as Arc<dyn MailDriver>).await;
        let mail = engine.scope(&principal).mail(account.id).await.unwrap();
        let send_err = mail
            .send_message(SendMailRequest {
                to: vec![EmailAddress::new("bob@example.com")],
                subject: "Bad token test".to_owned(),
                body_markdown: "Should fail before dispatch".to_owned(),
                ..SendMailRequest::default()
            })
            .await
            .unwrap_err();
        assert!(
            !send_err.to_string().contains("ambiguous"),
            "invalid token {bad_token:?} must never be misclassified as AmbiguousSend: {send_err:?}"
        );
        assert_eq!(
            storage.maybe_sent_count(),
            0,
            "invalid token {bad_token:?} must NEVER transition to MaybeSent"
        );
    }

    assert!(
        server.recorded_requests().is_empty(),
        "invalid bearer tokens must be rejected before any HTTP request is transmitted"
    );

    // 3. Direct regression on classify_outbound_send_error for reqwest builder errors.
    let builder_err = make_http_client()
        .post("http://127.0.0.1:1/send")
        .header("X-Bad", "val\r\nInjected: 1")
        .send()
        .await
        .unwrap_err();
    assert!(builder_err.is_builder());
    let classified = classify_outbound_send_error(builder_err);
    assert!(
        matches!(classified, DriverError::InvalidInput { .. }),
        "builder error must map to InvalidInput, never AmbiguousSend; got {classified:?}"
    );
}
