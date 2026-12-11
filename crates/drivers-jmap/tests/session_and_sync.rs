#![allow(clippy::expect_used, clippy::unwrap_used)]
#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use core_model::StandardContainerRole;
use drivers_jmap::{
    CAPABILITY_BLOB, CAPABILITY_CORE, CAPABILITY_MAIL, CAPABILITY_SUBMISSION, JmapBatchBuilder,
    JmapDriverConfig, JmapMailDriver, ResultReference,
};
use engine::{ContainerCreateInput, ContainerUpdateInput, DriverError, MailDriver};
use runtime_net::{NetError, OAuthTokenGrant, TokenBroker, TokenRefreshBackend};
use serde_json::json;
use tokio::io::AsyncReadExt as _;

use common::{MockJmapServer, MockJmapState, build_driver, make_ctx, make_loopback_transport};

#[tokio::test]
async fn discovers_session_via_well_known_and_detects_capabilities() {
    let server = MockJmapServer::start(MockJmapState::default()).await;
    let driver = build_driver(&server.base_url(), "test-token");
    let ctx = make_ctx();

    let session = driver.discover_session(&ctx).await.unwrap();
    assert_eq!(session.username, "alice@example.com");
    assert!(session.has_capability(CAPABILITY_CORE));
    assert!(session.has_capability(CAPABILITY_MAIL));
    assert!(session.has_capability(CAPABILITY_SUBMISSION));
    assert!(session.has_capability(CAPABILITY_BLOB));
    assert_eq!(session.max_objects_in_get(), 2);
    assert_eq!(session.max_calls_in_request(), 16);
    assert_eq!(session.max_delayed_send(Some("u123")), 300);

    let caps = driver.capabilities();
    assert!(caps.server_threading);
    assert!(caps.supports_push);
    assert!(caps.supports_server_held_send);
    assert!(caps.supports_server_search);
    assert!(caps.multi_mailbox_per_message);
    assert!(caps.submission_auto_files_sent);
    assert_eq!(caps.quirks.max_held_send_secs, Some(300));
}

#[tokio::test]
async fn default_runtime_transport_blocks_ssrf_loopback_and_imds() {
    let ctx = make_ctx();
    for blocked in [
        "http://127.0.0.1:8080/.well-known/jmap",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost/.well-known/jmap",
    ] {
        let driver =
            JmapMailDriver::new(JmapDriverConfig::bearer(blocked, "tok")).expect("driver init");
        let err = driver.discover_session(&ctx).await.unwrap_err();
        assert!(
            matches!(err, DriverError::InvalidInput { ref detail } if detail.contains("SSRF")),
            "expected SSRF rejection for {blocked}, got {err:?}"
        );
    }
}

struct RotatingOAuthBackend {
    refresh_calls: AtomicUsize,
}

#[async_trait]
impl TokenRefreshBackend for RotatingOAuthBackend {
    async fn refresh_token(
        &self,
        _account_key: &str,
        _audience_key: &str,
    ) -> Result<OAuthTokenGrant, NetError> {
        let n = self.refresh_calls.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(OAuthTokenGrant::from_raw(
            format!("fresh-oauth-token-{n}"),
            Utc::now() + chrono::Duration::hours(1),
            Some("jmap:mail"),
            None,
        ))
    }
}

#[tokio::test]
async fn oauth_token_broker_recovers_from_401_and_handles_retry_after_429() {
    let state = MockJmapState {
        expected_auth: "Bearer fresh-oauth-token-1".to_owned(),
        rate_limit_429_remaining: 1,
        rate_limit_retry_after: Some("0".to_owned()),
        ..MockJmapState::default()
    };
    let server = MockJmapServer::start(state).await;

    let backend = Arc::new(RotatingOAuthBackend {
        refresh_calls: AtomicUsize::new(0),
    });
    let broker = Arc::new(TokenBroker::new(Arc::clone(&backend)));
    broker
        .seed_token(
            "acc-1",
            "jmap",
            OAuthTokenGrant::from_raw(
                "stale-token",
                Utc::now() + chrono::Duration::hours(1),
                Some("jmap:mail"),
                None,
            ),
        )
        .await;

    let driver = JmapMailDriver::with_transport(
        JmapDriverConfig::oauth(server.session_url(), broker, "acc-1", "jmap")
            .with_max_inline_retry_wait(Duration::from_secs(2)),
        make_loopback_transport(),
    )
    .unwrap();

    let ctx = make_ctx();
    let session = driver.discover_session(&ctx).await.unwrap();
    assert_eq!(session.username, "alice@example.com");
    assert_eq!(backend.refresh_calls.load(Ordering::SeqCst), 1);

    // Long Retry-After surfaces DriverError::RateLimited without sleeping.
    {
        let mut st = server.state.lock().unwrap();
        st.rate_limit_429_remaining = 1;
        st.rate_limit_retry_after = Some("120".to_owned());
    }
    let err = driver.sync_containers(&ctx).await.unwrap_err();
    match err {
        DriverError::RateLimited {
            retry_after_secs: Some(secs),
            ..
        } => assert!((120..=135).contains(&secs), "unexpected retry_after {secs}"),
        other => panic!("expected RateLimited, got {other:?}"),
    }
}

#[tokio::test]
async fn batched_result_of_back_references_work_in_single_roundtrip() {
    let server = MockJmapServer::start(MockJmapState::default()).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    let mut batch = JmapBatchBuilder::new([CAPABILITY_CORE, CAPABILITY_MAIL]);
    let q_id = batch.push(
        "Email/query",
        json!({ "accountId": "u123", "limit": 10 }),
        "q0",
    );
    let mut get_args = serde_json::Map::new();
    get_args.insert("accountId".to_owned(), json!("u123"));
    get_args.insert("properties".to_owned(), json!(["id", "subject"]));
    batch
        .push_with_ref(
            "Email/get",
            get_args,
            "ids",
            &ResultReference::new(q_id, "Email/query", "/ids"),
            "g0",
        )
        .unwrap();

    let (using, calls) = batch.build();
    let resp = driver
        .client()
        .call_batch(&ctx, using, calls)
        .await
        .unwrap();
    let get_inv = resp.find_call("g0").unwrap();
    let list = get_inv.args().get("list").unwrap().as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], "eml-1");
    assert_eq!(list[0]["subject"], "Hello JMAP");
}

#[tokio::test]
async fn syncs_mailboxes_roles_hierarchy_and_crud() {
    let server = MockJmapServer::start(MockJmapState::default()).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    let containers = driver.sync_containers(&ctx).await.unwrap();
    assert_eq!(containers.len(), 10);

    let role_of = |name: &str| {
        containers
            .iter()
            .find(|c| c.name == name)
            .and_then(|c| c.role)
    };
    assert_eq!(role_of("Inbox"), Some(StandardContainerRole::Inbox));
    assert_eq!(role_of("Sent"), Some(StandardContainerRole::Sent));
    assert_eq!(role_of("Drafts"), Some(StandardContainerRole::Drafts));
    assert_eq!(role_of("Trash"), Some(StandardContainerRole::Trash));
    assert_eq!(role_of("Spam"), Some(StandardContainerRole::Junk));
    assert_eq!(role_of("Archive"), Some(StandardContainerRole::Archive));
    assert_eq!(role_of("Important"), Some(StandardContainerRole::Important));
    assert_eq!(role_of("Flagged"), Some(StandardContainerRole::Flagged));

    let work = containers.iter().find(|c| c.name == "Work").unwrap();
    let proj = containers.iter().find(|c| c.name == "Projects").unwrap();
    assert_eq!(proj.parent_id, Some(work.id));
    assert_eq!(proj.full_path, "Work/Projects");
    assert_eq!(proj.total_messages, 2);
    assert_eq!(proj.unread_messages, 1);

    // Mailbox/set CRUD: create child -> rename -> destroy.
    let created = driver
        .create_container(
            &ctx,
            &ContainerCreateInput {
                name: "Q4".to_owned(),
                parent_remote_id: Some("mbx-proj".to_owned()),
                role: None,
                color: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(created.full_path, "Work/Projects/Q4");

    let created_remote_id = {
        let st = server.state.lock().unwrap();
        st.mailboxes
            .iter()
            .find(|(_, v)| v["name"] == "Q4")
            .map(|(k, _)| k.clone())
            .unwrap()
    };

    let updated = driver
        .update_container(
            &ctx,
            &created_remote_id,
            &ContainerUpdateInput {
                name: Some("Q4-Final".to_owned()),
                ..ContainerUpdateInput::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.name, "Q4-Final");
    assert_eq!(updated.full_path, "Work/Projects/Q4-Final");

    driver
        .delete_container(&ctx, &created_remote_id)
        .await
        .unwrap();
    assert!(
        !server
            .state
            .lock()
            .unwrap()
            .mailboxes
            .contains_key(&created_remote_id)
    );
}

#[tokio::test]
async fn email_changes_chunked_get_cannot_calculate_fallback_and_blob_downloads() {
    let mut state = MockJmapState {
        max_objects_in_get: 2,
        ..MockJmapState::default()
    };
    // Seed 5 emails so initial resync and delta changes chunk by maxObjectsInGet=2.
    for i in 2..=5 {
        let id = format!("eml-{i}");
        state.emails.insert(
            id.clone(),
            json!({
                "id": id,
                "blobId": "blob-raw-1",
                "threadId": format!("thd-{i}"),
                "mailboxIds": { "mbx-inbox": true },
                "keywords": { "$seen": true },
                "size": 512,
                "receivedAt": "2026-12-09T12:05:00Z",
                "subject": format!("Message {i}")
            }),
        );
    }
    let server = MockJmapServer::start(state).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    // 1. Initial sync (checkpoint = None) -> full resync chunked into 2 + 2 + 1 = 5 emails.
    let initial = driver.sync_changes_detailed(&ctx, None).await.unwrap();
    assert!(initial.full_resync_triggered);
    assert_eq!(initial.emails.len(), 5);
    assert_eq!(initial.batch.upserted_count, 5);
    let cp1 = initial.batch.next_checkpoint.clone().unwrap();

    // Verify server never received an Email/get batch larger than maxObjectsInGet (2).
    {
        let st = server.state.lock().unwrap();
        assert!(
            st.recorded_email_get_batch_sizes.iter().all(|&n| n <= 2),
            "expected all Email/get chunks <= 2, got {:?}",
            st.recorded_email_get_batch_sizes
        );
        assert!(st.recorded_email_get_batch_sizes.len() >= 3);
    }

    // Verify RFC 8621 bodyStructure / textBody / htmlBody / attachments mapping on eml-1.
    let eml1 = initial.emails.iter().find(|e| e.id == "eml-1").unwrap();
    assert!(eml1.body_structure.is_some());
    assert_eq!(eml1.text_body.len(), 1);
    assert_eq!(eml1.html_body.len(), 1);
    assert_eq!(eml1.attachments.len(), 1);
    assert_eq!(eml1.attachments[0].name.as_deref(), Some("report.pdf"));

    // 2. Incremental Email/changes with 3 created/updated + 1 destroyed.
    {
        let mut st = server.state.lock().unwrap();
        st.email_changes_created = vec!["eml-1".to_owned(), "eml-2".to_owned()];
        st.email_changes_updated = vec!["eml-3".to_owned()];
        st.email_changes_destroyed = vec!["eml-99".to_owned()];
    }
    let delta = driver
        .sync_changes_detailed(&ctx, Some(&cp1))
        .await
        .unwrap();
    assert!(!delta.full_resync_triggered);
    assert_eq!(delta.batch.upserted_count, 3);
    assert_eq!(delta.batch.deleted_count, 1);
    assert_eq!(delta.destroyed_email_ids, vec!["eml-99"]);
    let cp2 = delta.batch.next_checkpoint.clone().unwrap();

    // `cannotCalculateChanges` falls back to full Email/query resync.
    {
        let mut st = server.state.lock().unwrap();
        st.force_cannot_calculate_email_changes = true;
    }
    let fallback = driver
        .sync_changes_detailed(&ctx, Some(&cp2))
        .await
        .unwrap();
    assert!(fallback.full_resync_triggered);
    assert_eq!(fallback.emails.len(), 5);

    // 4. Raw message & attachment blob download via downloadUrl template.
    let raw = driver.fetch_raw_message(&ctx, "eml-1").await.unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("Subject: Hello JMAP"));

    let mut att_stream = driver
        .fetch_attachment_stream(&ctx, "eml-1", "p-att")
        .await
        .unwrap();
    let mut att_bytes = Vec::new();
    att_stream.read_to_end(&mut att_bytes).await.unwrap();
    assert_eq!(att_bytes, b"%PDF-1.7 mock-report-bytes");
}

#[tokio::test]
async fn jmap_401_redacts_url_query_string_and_oversized_error_preserves_prefix() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. HTTP 401 on a URL carrying query-string secrets must never leak the query string.
    let listener_401 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_401 = listener_401.local_addr().unwrap().port();
    let srv_401 = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener_401.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
    });

    let secret_query_url =
        format!("http://127.0.0.1:{port_401}/.well-known/jmap?access_token=super_secret_qs_tok");
    let driver_401 = build_driver(&secret_query_url, "bad-token");
    let err_401 = driver_401.discover_session(&make_ctx()).await.unwrap_err();
    match err_401 {
        DriverError::AuthRequired { detail } => {
            assert!(
                detail.contains("/.well-known/jmap"),
                "expected origin+path in 401 detail: {detail}"
            );
            assert!(
                !detail.contains("super_secret_qs_tok") && !detail.contains("access_token"),
                "query string leaked in 401 detail: {detail}"
            );
        }
        other => panic!("expected AuthRequired, got {other:?}"),
    }
    srv_401.abort();

    // 2. Oversized non-2xx error body (>64 KiB) preserves diagnostic prefix via read_truncated_bytes.
    let listener_400 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_400 = listener_400.local_addr().unwrap().port();
    let srv_400 = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener_400.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        let prefix = "jmap diagnostic prefix: bad filter ";
        let padding_len = 128 * 1024;
        let total_len = prefix.len() + padding_len;
        let hdr = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n{prefix}"
        );
        let _ = sock.write_all(hdr.as_bytes()).await;
        let pad = vec![b'z'; padding_len];
        let _ = sock.write_all(&pad).await;
    });

    let driver_400 = build_driver(
        &format!("http://127.0.0.1:{port_400}/.well-known/jmap"),
        "test-token",
    );
    let err_400 = driver_400.discover_session(&make_ctx()).await.unwrap_err();
    match err_400 {
        DriverError::InvalidInput { detail } => {
            assert!(
                detail.contains("jmap diagnostic prefix: bad filter"),
                "oversized 400 error body prefix was discarded: {detail}"
            );
        }
        other => panic!("expected InvalidInput for 400, got {other:?}"),
    }
    srv_400.abort();
}
