#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Messaging, channel ownership, CAS delivery transitions, A2A task send/listing,
//! and outbound A2A gateway regression tests.

mod common;

use chrono::{Duration, Utc};
use core_model::{
    ActorKind, AgentDeliveryState, AgentMailboxStatus, AgentMessagePart, AgentRuntimeKind,
    AgentTaskId, AgentThreadId, CorvusError, PermissionPreset, PolicyLayer, SendMode,
};
use engine::{
    A2aMessagePartInput, A2aSenderHint, CreateChannelInput, EnableMailboxInput,
    MAX_HEARTBEAT_TTL_SECS, MAX_MESSAGE_PARTS, MAX_METADATA_BYTES, MAX_RECIPIENT_SELECTORS,
    MAX_RESOLVED_RECIPIENTS, MAX_SESSION_ID_CHARS, MAX_SUBJECT_CHARS, MailDriverCapabilities,
    RemoteA2aDiscoverInput, RemoteA2aSendInput, SendA2aMessageInput, normalize_channel_slug,
    normalize_handle,
};
use serde_json::json;
use storage_core::AgentInboxFilter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use common::agent_mail_fixtures::{
    agent_principal, assert_policy_denied, assert_validation, base_send_input, enable_mbx,
    fetch_delivery, seed_unswept_expired_delivery,
};
use common::{build_harness, make_principal};

#[tokio::test]
async fn channel_ownership_and_send_caps_enforced() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let p_bob = agent_principal("bob");
    let ws_a = h.engine.scope(&p_alice);
    let ws_b = h.engine.scope(&p_bob);

    let mbx_a = enable_mbx(&ws_a, "alice", AgentRuntimeKind::Codex, "sa").await;
    let mbx_b = enable_mbx(&ws_b, "bob", AgentRuntimeKind::Claude, "sb").await;

    // Non-admin Alice cannot forcibly enroll Bob's mailbox in create_channel.
    assert_policy_denied(
        ws_a.agent_mail()
            .create_channel(CreateChannelInput {
                slug: "forced-enroll".to_owned(),
                member_mailbox_ids: vec![mbx_a.id, mbx_b.id],
                ..CreateChannelInput::default()
            })
            .await,
        "policy.agent_mailbox_not_owned",
    );

    // AGENT_MAIL_ADMIN can enroll multiple principals' mailboxes in create_channel.
    h.engine
        .set_instance_policy(PolicyLayer::from_preset(PermissionPreset::Full));
    let admin = make_principal(
        "am-admin",
        ActorKind::AiAgent,
        PermissionPreset::Full,
        SendMode::Disabled,
    );
    let admin_chan = h
        .engine
        .scope(&admin)
        .agent_mail()
        .create_channel(CreateChannelInput {
            slug: "admin-channel".to_owned(),
            member_mailbox_ids: vec![mbx_a.id, mbx_b.id],
            ..CreateChannelInput::default()
        })
        .await
        .unwrap();
    assert_eq!(admin_chan.member_mailbox_ids.len(), 2);

    // Selector count > 64 rejected.
    let too_many_sel = base_send_input(
        mbx_a.id,
        (0..=MAX_RECIPIENT_SELECTORS)
            .map(|_| "@bob".to_owned())
            .collect(),
    );
    assert_validation(
        ws_a.agent_mail().send_message(too_many_sel).await,
        "agent_message.too_many_selectors",
    );

    // Parts > 32 rejected.
    let mut too_many_parts = base_send_input(mbx_a.id, vec!["@bob".to_owned()]);
    too_many_parts.parts = (0..=MAX_MESSAGE_PARTS)
        .map(|i| AgentMessagePart::Text {
            text: format!("part {i}"),
            media_type: None,
        })
        .collect();
    assert_validation(
        ws_a.agent_mail().send_message(too_many_parts).await,
        "agent_message.too_many_parts",
    );

    // Subject > 512 chars rejected.
    let mut long_subj = base_send_input(mbx_a.id, vec!["@bob".to_owned()]);
    long_subj.subject = Some("x".repeat(MAX_SUBJECT_CHARS + 1));
    assert_validation(
        ws_a.agent_mail().send_message(long_subj).await,
        "agent_message.subject_too_long",
    );

    // Serialized metadata > 64 KiB rejected.
    let mut huge_meta = base_send_input(mbx_a.id, vec!["@bob".to_owned()]);
    huge_meta.metadata = json!({"blob": "a".repeat(MAX_METADATA_BYTES + 16)});
    assert_validation(
        ws_a.agent_mail().send_message(huge_meta).await,
        "agent_message.metadata_too_large",
    );

    // Resolved recipients > 256 via role: selector rejected.
    for i in 0..=MAX_RESOLVED_RECIPIENTS {
        ws_b.agent_mail()
            .enable_mailbox(EnableMailboxInput {
                handle: format!("fanout-w-{i}"),
                runtime: AgentRuntimeKind::Custom,
                session_id: format!("fanout-s-{i}"),
                role: Some("swarm-worker".to_owned()),
                ..EnableMailboxInput::default()
            })
            .await
            .unwrap();
    }
    assert_validation(
        ws_a.agent_mail()
            .send_message(base_send_input(
                mbx_a.id,
                vec!["role:swarm-worker".to_owned()],
            ))
            .await,
        "agent_message.too_many_recipients",
    );
}

#[tokio::test]
async fn cas_expiry_idempotency_ttl_status_and_normalizers() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let ws = h.engine.scope(&p_alice);

    // Public normalizers strip optional leading '@' / '#' and lowercase cleanly.
    assert_eq!(normalize_handle("  @Worker-1.A  ").unwrap(), "worker-1.a");
    assert_eq!(normalize_channel_slug(" #Eng-Sync ").unwrap(), "eng-sync");

    // heartbeat_ttl_secs > 30 days rejected.
    assert_validation(
        ws.agent_mail()
            .enable_mailbox(EnableMailboxInput {
                handle: "ttl-bad".to_owned(),
                session_id: "s-ttl-bad".to_owned(),
                heartbeat_ttl_secs: Some(MAX_HEARTBEAT_TTL_SECS + 1),
                ..EnableMailboxInput::default()
            })
            .await,
        "agent_mailbox.invalid_heartbeat_ttl",
    );

    // Whitespace-only optional fields are trimmed to None on enable_mailbox.
    let mbx1 = ws
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "@Alpha".to_owned(),
            runtime: AgentRuntimeKind::Codex,
            session_id: "s-alpha".to_owned(),
            git_branch: Some("   ".to_owned()),
            role: Some("  lead  ".to_owned()),
            swarm_id: Some("\t".to_owned()),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    assert_eq!(mbx1.handle, "alpha");
    assert_eq!(mbx1.git_branch, None);
    assert_eq!(mbx1.role.as_deref(), Some("lead"));
    assert_eq!(mbx1.swarm_id, None);

    let mbx2 = enable_mbx(&ws, "beta", AgentRuntimeKind::Claude, "s-beta").await;

    // send_message rejects past expires_at.
    let mut past_msg = base_send_input(mbx1.id, vec!["@beta".to_owned()]);
    past_msg.expires_at = Some(Utc::now() - Duration::seconds(5));
    assert_validation(
        ws.agent_mail().send_message(past_msg).await,
        "agent_message.expired_in_past",
    );

    // Unswept expired delivery cannot be marked read, acked, or nacked.
    let expired_del = seed_unswept_expired_delivery(&h.engine, &mbx1, mbx2.id).await;
    for err in [
        ws.agent_mail().mark_read(expired_del.id).await.unwrap_err(),
        ws.agent_mail()
            .ack_delivery(expired_del.id)
            .await
            .unwrap_err(),
        ws.agent_mail()
            .nack_delivery(expired_del.id, Some("no".to_owned()))
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(
            err,
            CorvusError::Conflict { ref code, .. } if code == "agent_delivery.expired"
        ));
    }

    // mailbox_status is strictly read-only and excludes unswept expired deliveries.
    let fresh = ws
        .agent_mail()
        .send_message(base_send_input(mbx1.id, vec!["@beta".to_owned()]))
        .await
        .unwrap();
    let status = ws.agent_mail().mailbox_status(mbx2.id, 10).await.unwrap();
    assert_eq!(status.unread_count, 1);
    assert_eq!(status.recent_unread.len(), 1);
    assert_eq!(status.recent_unread[0].delivery.id, fresh.deliveries[0].id);
    assert_eq!(
        fetch_delivery(&h.engine, fresh.deliveries[0].id)
            .await
            .state,
        AgentDeliveryState::Queued
    );

    // Dormant -> Active via heartbeat_mailbox bumps lease_generation, trims git_branch, and emits resumed event.
    ws.agent_mail().deactivate_mailbox(mbx1.id).await.unwrap();
    let events_before = h
        .engine
        .storage()
        .outbox
        .list_events_after(0, 200)
        .await
        .unwrap()
        .len();
    let hb = ws
        .agent_mail()
        .heartbeat_mailbox(mbx1.id, Some("  feat/trimmed  ".to_owned()))
        .await
        .unwrap();
    assert_eq!(hb.mailbox.status, AgentMailboxStatus::Active);
    assert_eq!(hb.mailbox.lease_generation, 2);
    assert_eq!(hb.mailbox.git_branch.as_deref(), Some("feat/trimmed"));

    let new_events = h
        .engine
        .storage()
        .outbox
        .list_events_after(events_before as u64, 200)
        .await
        .unwrap();
    assert!(
        new_events
            .iter()
            .any(|e| e.event_type == "agent_mail.mailbox.resumed")
    );

    // Whitespace-only git_branch on subsequent heartbeat preserves existing trimmed branch.
    let hb2 = ws
        .agent_mail()
        .heartbeat_mailbox(mbx1.id, Some("   ".to_owned()))
        .await
        .unwrap();
    assert_eq!(hb2.mailbox.git_branch.as_deref(), Some("feat/trimmed"));
    assert_eq!(hb2.mailbox.lease_generation, 2);

    // Concurrent idempotency TOCTOU: both tasks succeed with the same message ID.
    let mut idem_a = base_send_input(mbx1.id, vec!["@beta".to_owned()]);
    idem_a.idempotency_key = Some("concurrent-idem-key".to_owned());
    let idem_b = idem_a.clone();
    let (ws_clone1, ws_clone2) = (ws.clone(), ws.clone());
    let (r1, r2) = tokio::join!(
        async move { ws_clone1.agent_mail().send_message(idem_a).await.unwrap() },
        async move { ws_clone2.agent_mail().send_message(idem_b).await.unwrap() }
    );
    assert_eq!(r1.message.id, r2.message.id);
    assert_ne!(r1.idempotent_replay, r2.idempotent_replay);

    // Poll inbox transitions Queued -> Delivered, and concurrent ack/nack are mutually exclusive.
    let polled = ws
        .agent_mail()
        .poll_inbox(mbx2.id, AgentInboxFilter::for_mailbox(mbx2.id))
        .await
        .unwrap();
    assert_eq!(polled.len(), 2);
    assert!(
        polled
            .iter()
            .all(|i| i.delivery.state == AgentDeliveryState::Delivered)
    );
    let target_del_id = polled[0].delivery.id;
    let (ws_ack, ws_nack) = (ws.clone(), ws.clone());
    let (ack_res, nack_res) = tokio::join!(
        async move { ws_ack.agent_mail().ack_delivery(target_del_id).await },
        async move {
            ws_nack
                .agent_mail()
                .nack_delivery(target_del_id, Some("race".to_owned()))
                .await
        }
    );
    assert_ne!(
        ack_res.is_ok(),
        nack_res.is_ok(),
        "CAS ack vs nack must be mutually exclusive"
    );
}

#[tokio::test]
async fn in_reply_to_probe_checks_participation_before_thread_mismatch() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let p_bob = agent_principal("bob");
    let p_mallory = agent_principal("mallory");
    let (ws_a, ws_b, ws_m) = (
        h.engine.scope(&p_alice),
        h.engine.scope(&p_bob),
        h.engine.scope(&p_mallory),
    );
    let mbx_a = enable_mbx(&ws_a, "alice", AgentRuntimeKind::Codex, "sa").await;
    let mbx_b = enable_mbx(&ws_b, "bob", AgentRuntimeKind::Claude, "sb").await;
    let mbx_m = enable_mbx(&ws_m, "mallory", AgentRuntimeKind::Custom, "sm").await;

    let sent = ws_a
        .agent_mail()
        .send_message(base_send_input(mbx_a.id, vec!["@bob".to_owned()]))
        .await
        .unwrap();
    let victim_thread = sent.message.thread_id.to_string();

    // Non-participant probing in_reply_to with a mismatched thread_id receives 403 without leaking thread_id.
    let mut probe = base_send_input(mbx_m.id, vec!["@mallory".to_owned()]);
    probe.in_reply_to = Some(sent.message.id);
    probe.thread_id = Some(AgentThreadId::new_v7());
    let err = ws_m.agent_mail().send_message(probe).await.unwrap_err();
    assert_eq!(err.to_problem_detail().status, 403);
    assert!(matches!(
        err,
        CorvusError::PolicyDenied { ref code, ref detail, .. }
            if code == "policy.agent_thread_not_participant" && !detail.contains(&victim_thread)
    ));
    let mallory_audits = ws_m.audit().list_audit(None, None, 50, None).await.unwrap();
    assert!(
        !mallory_audits
            .items
            .iter()
            .any(|a| a.resource_id.as_deref() == Some(victim_thread.as_str())),
        "denial audit must not leak parent thread_id to non-participant"
    );

    // Legitimate participant (Bob) with a mismatched explicit thread_id receives 422 thread_mismatch.
    let mut mismatch = base_send_input(mbx_b.id, vec!["@alice".to_owned()]);
    mismatch.in_reply_to = Some(sent.message.id);
    mismatch.thread_id = Some(AgentThreadId::new_v7());
    let bob_err = ws_b.agent_mail().send_message(mismatch).await.unwrap_err();
    let bob_pd = bob_err.to_problem_detail();
    assert_eq!(
        (bob_pd.status, bob_pd.code.as_str()),
        (422, "agent_message.thread_mismatch")
    );
}

#[tokio::test]
async fn session_id_validation_rejects_control_invisible_and_overlong() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let ws = h.engine.scope(&p_alice);

    let too_long = "s".repeat(MAX_SESSION_ID_CHARS + 1);
    let invalid_sessions = [
        "",
        "   ",
        too_long.as_str(),
        "sess\nid",
        "sess\rid",
        "sess\tid",
        "sess\0id",
        "sess\x1bid",
        "sess-trailing\n",
        "sess\u{200B}zwsp",
        "sess\u{202E}bidi",
        "sess\u{FEFF}bom",
    ];
    for (idx, bad_session) in invalid_sessions.into_iter().enumerate() {
        assert_validation(
            ws.agent_mail()
                .enable_mailbox(EnableMailboxInput {
                    handle: format!("sess-check-{idx}"),
                    session_id: bad_session.to_owned(),
                    ..EnableMailboxInput::default()
                })
                .await,
            "agent_mailbox.invalid_session_id",
        );
    }

    let max_valid = "a".repeat(MAX_SESSION_ID_CHARS);
    let ok = ws
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "sess-max-valid".to_owned(),
            session_id: format!("  {max_valid}  "),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    assert_eq!(ok.session_id, max_valid);
}

#[tokio::test]
async fn poll_inbox_include_expired_never_transitions_unswept_expired_to_delivered() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let ws = h.engine.scope(&p_alice);
    let mbx1 = enable_mbx(&ws, "sender-exp", AgentRuntimeKind::Codex, "s-exp-1").await;
    let mbx2 = enable_mbx(&ws, "recv-exp", AgentRuntimeKind::Claude, "s-exp-2").await;

    let expired_del = seed_unswept_expired_delivery(&h.engine, &mbx1, mbx2.id).await;
    let fresh = ws
        .agent_mail()
        .send_message(base_send_input(mbx1.id, vec!["@recv-exp".to_owned()]))
        .await
        .unwrap();
    let fresh_del_id = fresh.deliveries[0].id;

    let mut filter = AgentInboxFilter::for_mailbox(mbx2.id);
    filter.include_expired = true;
    let items = ws
        .agent_mail()
        .poll_inbox_with_options(mbx2.id, filter, true)
        .await
        .unwrap();
    assert_eq!(items.len(), 2);

    let expired_item = items
        .iter()
        .find(|i| i.delivery.id == expired_del.id)
        .expect("expired delivery returned when include_expired=true");
    assert_eq!(expired_item.delivery.state, AgentDeliveryState::Queued);
    assert_eq!(expired_item.delivery.delivered_at, None);

    let fresh_item = items
        .iter()
        .find(|i| i.delivery.id == fresh_del_id)
        .expect("fresh delivery returned");
    assert_eq!(fresh_item.delivery.state, AgentDeliveryState::Delivered);
    assert!(fresh_item.delivery.delivered_at.is_some());

    let persisted_expired = fetch_delivery(&h.engine, expired_del.id).await;
    assert_eq!(persisted_expired.state, AgentDeliveryState::Queued);
    assert_eq!(persisted_expired.delivered_at, None);
}

#[tokio::test]
async fn send_a2a_message_validates_before_persisting_raw_blobs_and_lists_authorized_tasks() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let p_bob = agent_principal("bob");
    let p_eve = agent_principal("eve");
    let (ws_a, ws_b, ws_e) = (
        h.engine.scope(&p_alice),
        h.engine.scope(&p_bob),
        h.engine.scope(&p_eve),
    );
    let mbx_a = enable_mbx(&ws_a, "alice", AgentRuntimeKind::Codex, "sa").await;
    let mbx_b = enable_mbx(&ws_b, "bob", AgentRuntimeKind::Claude, "sb").await;
    let _mbx_e = enable_mbx(&ws_e, "eve", AgentRuntimeKind::Agy, "se").await;

    // Alice sends an A2A message with a raw blob to Bob.
    let task_id = AgentTaskId::new_v7();
    let res = ws_a
        .agent_mail()
        .send_a2a_message(SendA2aMessageInput {
            target_handle: "bob".to_owned(),
            sender: A2aSenderHint::MailboxId(mbx_a.id),
            explicit_task_id: Some(task_id),
            thread_id: None,
            correlation_id: Some("a2a-corr-1".to_owned()),
            parts: vec![A2aMessagePartInput::RawBlob {
                bytes: b"hello-a2a-blob".to_vec(),
                filename: Some("note.txt".to_owned()),
                media_type: "text/plain".to_owned(),
            }],
            metadata: json!({"a2a_role": "ROLE_USER"}),
            task_message_limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(res.task_id, task_id);
    assert_eq!(res.task.messages.len(), 1);
    assert_eq!(res.task.deliveries.len(), 1);

    // Eve trying to append a raw blob to Alice/Bob's task fails BEFORE persisting the blob!
    let evil_bytes = b"should-never-be-persisted-in-cas";
    let evil_sha = {
        use sha2::{Digest, Sha256};
        core_model::hex_encode(&Sha256::digest(evil_bytes))
    };
    assert_policy_denied(
        ws_e.agent_mail()
            .send_a2a_message(SendA2aMessageInput {
                target_handle: "bob".to_owned(),
                sender: A2aSenderHint::DefaultActive,
                explicit_task_id: Some(task_id),
                thread_id: None,
                correlation_id: None,
                parts: vec![A2aMessagePartInput::RawBlob {
                    bytes: evil_bytes.to_vec(),
                    filename: Some("evil.bin".to_owned()),
                    media_type: "application/octet-stream".to_owned(),
                }],
                metadata: json!({}),
                task_message_limit: 50,
            })
            .await,
        "policy.agent_task_not_participant",
    );
    assert_eq!(
        ws_e.agent_mail()
            .get_agent_blob_meta(&evil_sha)
            .await
            .unwrap(),
        None,
        "raw blob must NOT be persisted when pre-send task authorization fails"
    );

    // list_authorized_tasks returns the task for Bob & Alice, and nothing for Eve.
    assert_eq!(
        ws_b.agent_mail()
            .list_authorized_tasks(mbx_b.id, None, 50, 50)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        ws_a.agent_mail()
            .list_authorized_tasks(mbx_b.id, None, 50, 50)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        ws_e.agent_mail()
            .list_authorized_tasks(mbx_b.id, None, 50, 50)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn outbound_a2a_gateway_enforces_https_ssrf_redirects_and_audits_calls() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let ws = h.engine.scope(&p_alice);
    let mbx = enable_mbx(&ws, "alice", AgentRuntimeKind::Codex, "sa").await;

    // Plaintext HTTP public peer rejected with a2a.https_required when using default SSRF client.
    assert_validation(
        ws.agent_mail()
            .discover_remote_a2a(
                RemoteA2aDiscoverInput {
                    agent_url: "http://peer.example.com/a2a/agents/worker".to_owned(),
                    bearer_token: Some("cvk_secret".to_owned()),
                },
                None,
            )
            .await,
        "a2a.https_required",
    );
    assert_validation(
        ws.agent_mail()
            .send_remote_a2a(
                RemoteA2aSendInput {
                    agent_url: "http://127.0.0.1:9999/a2a/agents/worker".to_owned(),
                    text: Some("hi".to_owned()),
                    ..RemoteA2aSendInput::default()
                },
                None,
            )
            .await,
        "a2a.ssrf_blocked",
    );

    // Spawn a minimal loopback TCP server testing 302 redirect denial and 200 JSON + audit logging.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);
            assert!(req_text.to_ascii_lowercase().contains("a2a-version: 1.0"));
            let resp = if req_text.starts_with("GET /redirect") {
                "HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n"
                    .to_owned()
            } else if req_text.starts_with("GET ") {
                let body = r#"{"name":"Remote Worker","version":"1.0"}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            } else {
                let body = r#"{"id":"atk_remote","status":{"state":"TASK_STATE_SUBMITTED"}}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let no_redirect_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 302 redirect MUST be rejected with 403 a2a.redirect_blocked.
    assert_policy_denied(
        ws.agent_mail()
            .discover_remote_a2a(
                RemoteA2aDiscoverInput {
                    agent_url: format!("http://{addr}/redirect/card.json"),
                    bearer_token: None,
                },
                Some(&no_redirect_client),
            )
            .await,
        "a2a.redirect_blocked",
    );

    // 200 discover + send succeed and append audit records.
    let card = ws
        .agent_mail()
        .discover_remote_a2a(
            RemoteA2aDiscoverInput {
                agent_url: format!("http://{addr}/agent"),
                bearer_token: None,
            },
            Some(&no_redirect_client),
        )
        .await
        .unwrap();
    assert_eq!(card.status_code, 200);
    assert_eq!(card.payload["name"], json!("Remote Worker"));

    let sent = ws
        .agent_mail()
        .send_remote_a2a(
            RemoteA2aSendInput {
                agent_url: format!("http://{addr}/agent"),
                sender_mailbox_id: Some(mbx.id),
                text: Some("hello remote".to_owned()),
                ..RemoteA2aSendInput::default()
            },
            Some(&no_redirect_client),
        )
        .await
        .unwrap();
    assert_eq!(sent.status_code, 200);
    assert_eq!(sent.payload["id"], json!("atk_remote"));

    let audits = ws.audit().list_audit(None, None, 50, None).await.unwrap();
    assert!(
        audits
            .items
            .iter()
            .any(|a| a.operation == "agent_mail.a2a.discover")
    );
    assert!(
        audits
            .items
            .iter()
            .any(|a| a.operation == "agent_mail.a2a.send")
    );
    let _ = server.await;
}
