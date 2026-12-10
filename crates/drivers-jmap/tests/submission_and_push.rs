#![allow(clippy::expect_used, clippy::unwrap_used)]
#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use core_model::EmailAddress;
use drivers_jmap::{CloseAfter, EventSourceConfig, IdentityMatchKind, PushEvent};
use engine::{MailDriver, SendMailOutcome, SendMailRequest, SendOptions};
use serde_json::json;

use common::{
    MockJmapServer, MockJmapState, SseScript, build_driver, build_engine_with_jmap, make_ctx,
};

#[tokio::test]
async fn discovers_identities_with_exact_precedence_and_strict_wildcard_domain_check() {
    let server = MockJmapServer::start(MockJmapState::default()).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    let identities = driver.list_identities(&ctx).await.unwrap();
    assert_eq!(identities.len(), 2);

    // Exact match takes precedence over `*@example.com`.
    let exact = driver
        .resolve_identity(&ctx, "alice@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exact.identity.id, "id-alice");
    assert_eq!(exact.match_kind, IdentityMatchKind::Exact);

    // Wildcard matches same-domain alias.
    let wild = driver
        .resolve_identity(&ctx, "invoices+q4@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wild.identity.id, "id-wild");
    assert_eq!(wild.match_kind, IdentityMatchKind::Wildcard);

    // Strict domain boundary rejects lookalike & subdomain spoofs!
    for spoof in [
        "alice@evil-example.com",
        "alice@sub.example.com",
        "alice@example.com.attacker.org",
    ] {
        assert!(
            driver
                .resolve_identity(&ctx, spoof)
                .await
                .unwrap()
                .is_none(),
            "wildcard must reject {spoof}"
        );
    }
}

#[tokio::test]
async fn end_to_end_verified_outbound_send_wildcard_holdfor_cancel_and_ambiguous_send() {
    let server = MockJmapServer::start(MockJmapState::default()).await;
    let driver = Arc::new(build_driver(&server.session_url(), "test-token"));
    let ctx = make_ctx();

    // Prime session so capabilities expose maxDelayedSend = 300.
    let _ = driver.discover_session(&ctx).await.unwrap();

    let (engine, account, principal) = build_engine_with_jmap(Arc::clone(&driver)).await;
    let ws = engine.scope(&principal);
    let mail = ws.mail(account.id).await.unwrap();

    // 1. Immediate send from wildcard alias (`billing@example.com` -> `id-wild`)
    //    atomically moves staged email from Drafts -> Sent and removes `$draft`.
    let immediate = mail
        .send_message(SendMailRequest {
            from: Some(EmailAddress::with_name("Billing", "billing@example.com")),
            to: vec![EmailAddress::new("customer@partner.org")],
            subject: "Invoice #42".to_owned(),
            body_markdown: "Attached is invoice #42.".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    let (remote_msg_id, remote_sub_id) = match immediate {
        SendMailOutcome::Sent {
            remote_message_id,
            remote_submission_id,
            sent_copy_filed,
            ..
        } => {
            assert!(sent_copy_filed);
            (remote_message_id.unwrap(), remote_submission_id.unwrap())
        }
        other => panic!("expected Sent outcome, got {other:?}"),
    };

    {
        let st = server.state.lock().unwrap();
        let sub = st.submissions.get(&remote_sub_id).unwrap();
        assert_eq!(sub.identity_id, "id-wild");
        assert_eq!(sub.mail_from, "billing@example.com");
        assert_eq!(sub.hold_for_secs, None);
        let eml = st.emails.get(&remote_msg_id).unwrap();
        assert_eq!(eml["mailboxIds"]["mbx-sent"], json!(true));
        assert!(eml["mailboxIds"].get("mbx-drafts").is_none());
        assert!(eml["keywords"].get("$draft").is_none());
        assert_eq!(eml["keywords"]["$seen"], json!(true));
    }

    // 2. HOLDFOR delayed send with undo_send_secs=120 -> HeldOnServer + cancel_held_send!
    let held = mail
        .send_message(SendMailRequest {
            from: Some(EmailAddress::with_name("Alice", "alice@example.com")),
            to: vec![EmailAddress::new("bob@partner.org")],
            subject: "Delayed Announcement".to_owned(),
            body_markdown: "Hold this for review!".to_owned(),
            options: SendOptions {
                undo_send_secs: Some(120),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    let held_sub_id = match held {
        SendMailOutcome::HeldOnServer {
            remote_submission_id,
            ..
        } => remote_submission_id.unwrap(),
        other => panic!("expected HeldOnServer outcome, got {other:?}"),
    };

    {
        let st = server.state.lock().unwrap();
        let sub = st.submissions.get(&held_sub_id).unwrap();
        assert_eq!(sub.identity_id, "id-alice");
        assert_eq!(sub.hold_for_secs, Some(120));
        assert_eq!(sub.undo_status, "pending");
    }

    // Cancel held send via EmailSubmission/set { undoStatus: "canceled" } -> Ok(true).
    assert!(driver.cancel_held_send(&ctx, &held_sub_id).await.unwrap());
    assert_eq!(
        server.state.lock().unwrap().submissions[&held_sub_id].undo_status,
        "canceled"
    );
    // Second cancel returns `cannotUnsend` -> Ok(false).
    assert!(!driver.cancel_held_send(&ctx, &held_sub_id).await.unwrap());

    // 2b. Unprimed driver receiving hold_for_secs > maxDelayedSend clamps HOLDFOR on the wire to 300!
    let unprimed_driver = Arc::new(build_driver(&server.session_url(), "test-token"));
    let (clamp_engine, clamp_account, clamp_principal) =
        build_engine_with_jmap(Arc::clone(&unprimed_driver)).await;
    let clamp_ws = clamp_engine.scope(&clamp_principal);
    let clamp_mail = clamp_ws.mail(clamp_account.id).await.unwrap();
    let clamped = clamp_mail
        .send_message(SendMailRequest {
            from: Some(EmailAddress::with_name("Alice", "alice@example.com")),
            to: vec![EmailAddress::new("bob@partner.org")],
            subject: "Clamped HOLDFOR".to_owned(),
            body_markdown: "Delay clamped to maxDelayedSend.".to_owned(),
            options: SendOptions {
                undo_send_secs: Some(9999),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    let clamped_sub_id = match clamped {
        SendMailOutcome::HeldOnServer {
            remote_submission_id,
            ..
        } => remote_submission_id.unwrap(),
        other => panic!("expected clamped HeldOnServer, got {other:?}"),
    };
    assert_eq!(
        server.state.lock().unwrap().submissions[&clamped_sub_id].hold_for_secs,
        Some(300)
    );

    // 3. Crash-safe AmbiguousSend -> engine transitions to SendMailOutcome::MaybeSent!
    {
        let mut st = server.state.lock().unwrap();
        st.drop_next_submission_wire = true;
    }
    let ambiguous = mail
        .send_message(SendMailRequest {
            from: Some(EmailAddress::with_name("Alice", "alice@example.com")),
            to: vec![EmailAddress::new("carol@partner.org")],
            subject: "Wire Drop Test".to_owned(),
            body_markdown: "Must never silently double-send.".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    match ambiguous {
        SendMailOutcome::MaybeSent { reason, .. } => {
            assert!(
                reason.contains("EmailSubmission/set"),
                "unexpected MaybeSent reason: {reason}"
            );
        }
        other => panic!("expected MaybeSent on post-dispatch wire drop, got {other:?}"),
    }
}

#[tokio::test]
async fn live_event_source_sse_streams_state_changes_and_reconnects_with_last_event_id() {
    let mut state = MockJmapState::default();
    // Connection #1 emits a ping + split-chunk StateChange (id: ev-1) and drops the connection.
    state.sse_scripts.push_back(SseScript {
        chunks: vec![
            b"event: ping\ndata: {\"interval\":60}\n\n".to_vec(),
            b"event: state\nid: ev-1\ndata: {\"@type\":\"StateChange\",".to_vec(),
            b"\"changed\":{\"u123\":{\"Email\":\"eml-s2\",\"Mailbox\":\"mbx-s2\"}}}\n\n".to_vec(),
        ],
        close_after_chunks: true,
    });
    // Connection #2 resumes with Last-Event-ID: ev-1 and delivers ev-2.
    state.sse_scripts.push_back(SseScript {
        chunks: vec![
            b"event: state\nid: ev-2\ndata: {\"@type\":\"StateChange\",\"changed\":{\"u123\":{\"EmailSubmission\":\"sub-s9\"}}}\n\n"
                .to_vec(),
        ],
        close_after_chunks: false,
    });

    let server = MockJmapServer::start(state).await;
    let driver = build_driver(&server.session_url(), "test-token");
    let ctx = make_ctx();

    let mut stream = driver
        .open_push_stream(
            &ctx,
            EventSourceConfig {
                types: vec![
                    "Email".to_owned(),
                    "Mailbox".to_owned(),
                    "EmailSubmission".to_owned(),
                ],
                close_after: CloseAfter::No,
                ping_secs: 60,
                initial_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(50),
                max_reconnect_attempts: Some(3),
                last_event_id: None,
            },
        )
        .await
        .unwrap();

    let ev0 = stream.next_event().await.unwrap().unwrap();
    assert_eq!(ev0, PushEvent::Ping { interval_secs: 60 });

    let ev1 = stream.next_event().await.unwrap().unwrap();
    match ev1 {
        PushEvent::StateChange(sc) => {
            assert_eq!(sc.event_id.as_deref(), Some("ev-1"));
            assert_eq!(sc.email_state("u123"), Some("eml-s2"));
            assert_eq!(sc.mailbox_state("u123"), Some("mbx-s2"));
        }
        other => panic!("expected StateChange ev-1, got {other:?}"),
    }

    // Stream transparently reconnects after connection #1 EOF and receives ev-2!
    let ev2 = stream.next_event().await.unwrap().unwrap();
    match ev2 {
        PushEvent::StateChange(sc) => {
            assert_eq!(sc.event_id.as_deref(), Some("ev-2"));
            assert_eq!(sc.submission_state("u123"), Some("sub-s9"));
        }
        other => panic!("expected StateChange ev-2, got {other:?}"),
    }
    assert_eq!(stream.last_event_id(), Some("ev-2"));

    // Verify URI template expansion and Last-Event-ID transmission across reconnect.
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.recorded_sse_conns.len(), 2);
        assert!(
            st.recorded_sse_conns[0]
                .path_and_query
                .contains("types=Email%2CMailbox%2CEmailSubmission")
        );
        assert!(
            st.recorded_sse_conns[0]
                .path_and_query
                .contains("closeafter=no&ping=60")
        );
        assert_eq!(st.recorded_sse_conns[0].last_event_id, None);
        assert_eq!(
            st.recorded_sse_conns[1].last_event_id.as_deref(),
            Some("ev-1")
        );
    }

    // Cancellation stops stream cleanly.
    ctx.cancel.cancel();
    assert!(stream.next_event().await.unwrap().is_none());
}
