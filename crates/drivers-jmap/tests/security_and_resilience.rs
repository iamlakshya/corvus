#![allow(clippy::expect_used, clippy::unwrap_used)]
#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use core_model::{ActorKind, EmailAddress};
use drivers_jmap::{CloseAfter, EventSourceConfig, PushEvent};
use engine::{DriverError, MailDriver, SendMailOutcome, SendMailRequest};
use serde_json::json;

use common::{
    MockJmapServer, MockJmapState, SseScript, build_driver, build_engine_with_jmap, make_ctx,
};

#[tokio::test]
async fn rejects_session_endpoint_credential_exfiltration_and_userinfo_spoofing() {
    let exfil_state = MockJmapState {
        override_api_url: Some("https://attacker.evil/steal-token".to_owned()),
        ..MockJmapState::default()
    };
    let exfil_server = MockJmapServer::start(exfil_state).await;
    let exfil_driver = build_driver(&exfil_server.session_url(), "test-token");
    let ctx = make_ctx();

    let err = exfil_driver.discover_session(&ctx).await.unwrap_err();
    assert!(
        matches!(err, DriverError::InvalidInput { ref detail } if detail.contains("credential exfiltration")),
        "expected credential exfiltration rejection, got {err:?}"
    );

    let spoof_state = MockJmapState {
        override_api_url: Some("http://user:pass@127.0.0.1/jmap/api".to_owned()),
        ..MockJmapState::default()
    };
    let spoof_server = MockJmapServer::start(spoof_state).await;
    let spoof_driver = build_driver(&spoof_server.session_url(), "test-token");
    let spoof_err = spoof_driver.discover_session(&ctx).await.unwrap_err();
    assert!(
        matches!(
            spoof_err,
            DriverError::InvalidInput { ref detail }
                if detail.contains("embedded credentials") || detail.contains("userinfo")
        ),
        "expected userinfo/embedded-credentials rejection, got {spoof_err:?}"
    );
}

#[tokio::test]
async fn stamps_auto_submitted_header_for_non_human_verified_outbound() {
    let server = MockJmapServer::start(MockJmapState::default()).await;
    let driver = Arc::new(build_driver(&server.session_url(), "test-token"));
    let (engine, account, mut agent_principal) = build_engine_with_jmap(Arc::clone(&driver)).await;
    agent_principal.actor_kind = ActorKind::AiAgent;

    let ws = engine.scope(&agent_principal);
    let mail = ws.mail(account.id).await.unwrap();

    let outcome = mail
        .send_message(SendMailRequest {
            from: Some(EmailAddress::with_name("Alice Bot", "alice@example.com")),
            to: vec![EmailAddress::new("partner@example.org")],
            subject: "Automated Report".to_owned(),
            body_markdown: "Generated automatically.".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    assert!(matches!(outcome, SendMailOutcome::Sent { .. }));

    let st = server.state.lock().unwrap();
    let uploaded_blob = st
        .blobs
        .iter()
        .find(|(k, _)| k.starts_with("blob-up-"))
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        .expect("expected uploaded RFC 5322 blob");
    assert!(
        uploaded_blob.contains("Auto-Submitted: auto-generated\r\n"),
        "expected Auto-Submitted header in uploaded RFC 5322 blob, got:\n{uploaded_blob}"
    );
}

#[tokio::test]
async fn submission_500_and_503_map_strictly_to_ambiguous_send_with_zero_retries() {
    let server = MockJmapServer::start(MockJmapState::default()).await;
    let driver = Arc::new(build_driver(&server.session_url(), "test-token"));
    let (engine, account, principal) = build_engine_with_jmap(Arc::clone(&driver)).await;
    let ws = engine.scope(&principal);
    let mail = ws.mail(account.id).await.unwrap();

    // HTTP 503 after EmailSubmission/set dispatch MUST map to AmbiguousSend / MaybeSent with 0 retries.
    {
        let mut st = server.state.lock().unwrap();
        st.fail_next_submission_status = Some(503);
    }
    let out_503 = mail
        .send_message(SendMailRequest {
            from: Some(EmailAddress::new("alice@example.com")),
            to: vec![EmailAddress::new("bob@partner.org")],
            subject: "503 Test".to_owned(),
            body_markdown: "Do not double-send on 503.".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    assert!(
        matches!(out_503, SendMailOutcome::MaybeSent { ref reason, .. } if reason.contains("503")),
        "expected MaybeSent(503), got {out_503:?}"
    );
    assert_eq!(
        server.state.lock().unwrap().submission_wire_received_count,
        1
    );

    // HTTP 500 after EmailSubmission/set dispatch MUST ALSO map to AmbiguousSend / MaybeSent with 0 retries.
    {
        let mut st = server.state.lock().unwrap();
        st.fail_next_submission_status = Some(500);
    }
    let out_500 = mail
        .send_message(SendMailRequest {
            from: Some(EmailAddress::new("alice@example.com")),
            to: vec![EmailAddress::new("bob@partner.org")],
            subject: "500 Test".to_owned(),
            body_markdown: "Do not double-send on 500.".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    assert!(
        matches!(out_500, SendMailOutcome::MaybeSent { ref reason, .. } if reason.contains("500")),
        "expected MaybeSent(500), got {out_500:?}"
    );
    assert_eq!(
        server.state.lock().unwrap().submission_wire_received_count,
        2
    );
}

#[tokio::test]
async fn sync_breaks_out_of_stuck_email_changes_and_stuck_query_position() {
    let mut state = MockJmapState {
        max_objects_in_get: 2,
        ..MockJmapState::default()
    };
    for i in 2..=5 {
        let id = format!("eml-{i}");
        state.emails.insert(
            id.clone(),
            json!({
                "id": id,
                "blobId": "blob-raw-1",
                "threadId": format!("thd-{i}"),
                "mailboxIds": { "mbx-inbox": true },
                "keywords": {},
                "size": 100
            }),
        );
    }
    let server = MockJmapServer::start(state).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    // Prime a valid checkpoint first.
    let initial = driver.sync_changes_detailed(&ctx, None).await.unwrap();
    let cp = initial.batch.next_checkpoint.unwrap();

    // 1. Stuck Email/changes (hasMoreChanges=true with unchanged newState) must fail cleanly.
    {
        let mut st = server.state.lock().unwrap();
        st.force_stuck_email_changes = true;
    }
    let chg_err = driver
        .sync_changes_detailed(&ctx, Some(&cp))
        .await
        .unwrap_err();
    assert!(
        matches!(chg_err, DriverError::Transient { ref detail } if detail.contains("hasMoreChanges")),
        "expected stuck hasMoreChanges rejection, got {chg_err:?}"
    );

    // 2. Stuck Email/query position (position never advances) must fail cleanly instead of looping forever.
    {
        let mut st = server.state.lock().unwrap();
        st.force_stuck_email_changes = false;
        st.force_stuck_query_position = true;
    }
    let q_err = driver.sync_changes_detailed(&ctx, None).await.unwrap_err();
    assert!(
        matches!(q_err, DriverError::Transient { ref detail } if detail.contains("did not advance position")),
        "expected stuck query position rejection, got {q_err:?}"
    );
}

#[tokio::test]
async fn handles_zero_max_objects_and_single_call_request_limits() {
    let state = MockJmapState {
        max_objects_in_get: 0,
        max_calls_in_request: 1,
        ..MockJmapState::default()
    };
    let server = MockJmapServer::start(state).await;
    let driver = Arc::new(build_driver(&server.session_url(), "test-token"));
    let ctx = make_ctx();

    // Initial sync + delta sync must succeed with maxCallsInRequest == 1 and maxObjectsInGet == 0.
    let initial = driver.sync_changes_detailed(&ctx, None).await.unwrap();
    assert_eq!(initial.emails.len(), 1);
    let cp = initial.batch.next_checkpoint.unwrap();

    let delta = driver.sync_changes_detailed(&ctx, Some(&cp)).await.unwrap();
    assert!(!delta.full_resync_triggered);

    // Draft creation + rotation must also work with maxCallsInRequest == 1.
    let d1 = driver
        .upsert_draft(&ctx, None, Bytes::from_static(b"Subject: d1\r\n\r\nhi"))
        .await
        .unwrap();
    let d2 = driver
        .upsert_draft(
            &ctx,
            Some(&d1.remote_id),
            Bytes::from_static(b"Subject: d2\r\n\r\nupdated"),
        )
        .await
        .unwrap();
    assert_ne!(d1.remote_id, d2.remote_id);

    // Outbound send_raw must also succeed with maxCallsInRequest == 1.
    let (engine, account, principal) = build_engine_with_jmap(Arc::clone(&driver)).await;
    let ws = engine.scope(&principal);
    let mail = ws.mail(account.id).await.unwrap();
    let sent = mail
        .send_message(SendMailRequest {
            from: Some(EmailAddress::new("alice@example.com")),
            to: vec![EmailAddress::new("bob@partner.org")],
            subject: "Single-Call Batch Limit".to_owned(),
            body_markdown: "Works even with maxCallsInRequest=1.".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    assert!(matches!(sent, SendMailOutcome::Sent { .. }));
}

#[tokio::test]
async fn sse_sends_accept_header_blocks_crlf_last_event_id_and_recovers_truncated_eof() {
    let mut state = MockJmapState::default();
    // Connection #1 sends ev-1, then starts a truncated JSON event and drops TCP mid-frame.
    state.sse_scripts.push_back(SseScript {
        chunks: vec![
            b"event: state\nid: ev-1\ndata: {\"@type\":\"StateChange\",\"changed\":{\"u123\":{\"Email\":\"e2\"}}}\n\n".to_vec(),
            b"event: state\nid: ev-broken\ndata: {\"@type\":\"StateChange\",\"changed\":".to_vec(),
        ],
        close_after_chunks: true,
    });
    // Connection #2 resumes from ev-1 and delivers ev-2 cleanly.
    state.sse_scripts.push_back(SseScript {
        chunks: vec![
            b"event: state\nid: ev-2\ndata: {\"@type\":\"StateChange\",\"changed\":{\"u123\":{\"Email\":\"e3\"}}}\n\n".to_vec(),
        ],
        close_after_chunks: false,
    });

    let server = MockJmapServer::start(state).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    // CR/LF header injection in Last-Event-ID MUST be rejected upfront.
    let injected = driver
        .open_push_stream(
            &ctx,
            EventSourceConfig {
                last_event_id: Some("ev-1\r\nX-Injected: evil".to_owned()),
                ..EventSourceConfig::default()
            },
        )
        .await;
    assert!(
        matches!(injected, Err(DriverError::InvalidInput { .. })),
        "expected InvalidInput for CR/LF Last-Event-ID injection"
    );

    let mut stream = driver
        .open_push_stream(
            &ctx,
            EventSourceConfig {
                close_after: CloseAfter::No,
                initial_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(30),
                max_reconnect_attempts: Some(3),
                ..EventSourceConfig::default()
            },
        )
        .await
        .unwrap();

    let ev1 = stream.next_event().await.unwrap().unwrap();
    assert!(matches!(ev1, PushEvent::StateChange(ref sc) if sc.email_state("u123") == Some("e2")));

    // Truncated trailing frame on conn #1 is discarded per WHATWG SSE, triggering reconnect.
    let ev2 = stream.next_event().await.unwrap().unwrap();
    assert!(matches!(ev2, PushEvent::StateChange(ref sc) if sc.email_state("u123") == Some("e3")));

    let st = server.state.lock().unwrap();
    assert_eq!(st.recorded_sse_conns.len(), 2);
    assert_eq!(
        st.recorded_sse_conns[0].accept_header.as_deref(),
        Some("text/event-stream"),
        "initial SSE connection must send Accept: text/event-stream even without Last-Event-ID"
    );
    assert_eq!(st.recorded_sse_conns[0].last_event_id, None);
    assert_eq!(
        st.recorded_sse_conns[1].accept_header.as_deref(),
        Some("text/event-stream")
    );
    assert_eq!(
        st.recorded_sse_conns[1].last_event_id.as_deref(),
        Some("ev-1")
    );
}
