#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Security and correctness regression tests for Agent Mail, cross-plane isolation,
//! approvals, audit pagination, CAS delivery state transitions, and task management.

mod common;

use bytes::Bytes;
use chrono::{Duration, Utc};
use core_model::{
    AccountId, ActorKind, AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentMailbox,
    AgentMailboxId, AgentMailboxStatus, AgentMessage, AgentMessageId, AgentMessageKind,
    AgentMessagePart, AgentMessagePriority, AgentRuntimeKind, AgentTaskId, AgentThreadId,
    CorvusError, EmailAddress, PermissionPreset, PolicyLayer, Principal, SendMode,
    SenderContextSnapshot, ThreadId,
};
use engine::{
    CorvusEngine, CreateChannelInput, EnableMailboxInput, MAX_AGENT_BLOB_BYTES,
    MAX_HEARTBEAT_TTL_SECS, MAX_MESSAGE_PARTS, MAX_METADATA_BYTES, MAX_RECIPIENT_SELECTORS,
    MAX_RESOLVED_RECIPIENTS, MAX_SESSION_ID_CHARS, MAX_SUBJECT_CHARS, MailDriverCapabilities,
    ScopedWorkspace, SendAgentMessageInput, SendMailOutcome, SendMailRequest,
    normalize_channel_slug, normalize_handle,
};
use serde_json::json;
use storage_core::AgentInboxFilter;

use common::{build_harness, make_message, make_principal};

fn blob_part(sha: &str, filename: Option<&str>, media_type: &str) -> Vec<AgentMessagePart> {
    vec![AgentMessagePart::BlobRef {
        blob_sha256: sha.to_owned(),
        filename: filename.map(str::to_owned),
        media_type: media_type.to_owned(),
        size_bytes: 0,
    }]
}

fn text_part(text: &str) -> Vec<AgentMessagePart> {
    vec![AgentMessagePart::Text {
        text: text.to_owned(),
        media_type: Some("text/plain".to_owned()),
    }]
}

fn agent_principal(name: &str) -> Principal {
    make_principal(
        name,
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    )
}

async fn enable_mbx(
    ws: &ScopedWorkspace,
    handle: &str,
    runtime: AgentRuntimeKind,
    session_id: &str,
) -> AgentMailbox {
    ws.agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: handle.to_owned(),
            runtime,
            session_id: session_id.to_owned(),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap()
}

async fn seed_unswept_expired_delivery(
    engine: &CorvusEngine,
    sender: &AgentMailbox,
    recipient_id: AgentMailboxId,
) -> AgentDelivery {
    let now = Utc::now();
    let msg_id = AgentMessageId::new_v7();
    let thread_id = AgentThreadId::new_v7();
    let msg = AgentMessage {
        id: msg_id,
        thread_id,
        sender_mailbox_id: sender.id,
        sender_handle: sender.handle.clone(),
        sender_context: SenderContextSnapshot::from_mailbox(sender),
        channel_id: None,
        to_mailbox_ids: vec![recipient_id],
        cc_mailbox_ids: vec![],
        kind: AgentMessageKind::Request,
        priority: AgentMessagePriority::High,
        subject: Some("Unswept".to_owned()),
        parts: text_part("expired"),
        in_reply_to: None,
        task_id: None,
        correlation_id: None,
        idempotency_key: None,
        requires_ack: true,
        ack_deadline_at: None,
        expires_at: Some(now - Duration::seconds(10)),
        metadata: json!({}),
        created_at: now - Duration::seconds(60),
    };
    let del = AgentDelivery {
        id: AgentDeliveryId::new_v7(),
        message_id: msg_id,
        thread_id,
        recipient_mailbox_id: recipient_id,
        state: AgentDeliveryState::Queued,
        delivered_at: None,
        read_at: None,
        acked_at: None,
        nack_reason: None,
        expires_at: Some(now - Duration::seconds(10)),
        created_at: now - Duration::seconds(60),
        updated_at: now - Duration::seconds(60),
    };
    engine
        .storage()
        .agent_mail
        .insert_message_with_deliveries(&msg, std::slice::from_ref(&del))
        .await
        .unwrap();
    del
}

async fn fetch_delivery(engine: &CorvusEngine, id: AgentDeliveryId) -> AgentDelivery {
    engine
        .storage()
        .agent_mail
        .get_delivery(id)
        .await
        .unwrap()
        .unwrap()
}

fn assert_validation<T: std::fmt::Debug>(res: Result<T, CorvusError>, expected: &str) {
    let err = res.unwrap_err();
    assert!(
        matches!(err, CorvusError::Validation { ref code, .. } if code == expected),
        "expected Validation({expected}), got {err:?}"
    );
}

fn assert_policy_denied<T: std::fmt::Debug>(res: Result<T, CorvusError>, expected: &str) {
    let err = res.unwrap_err();
    assert!(
        matches!(err, CorvusError::PolicyDenied { ref code, .. } if code == expected),
        "expected PolicyDenied({expected}), got {err:?}"
    );
}

fn base_send_input(sender: AgentMailboxId, to: Vec<String>) -> SendAgentMessageInput {
    SendAgentMessageInput {
        sender_mailbox_id: sender,
        to,
        cc: vec![],
        channel_id: None,
        channel_slug: None,
        thread_id: None,
        in_reply_to: None,
        kind: AgentMessageKind::Chat,
        priority: AgentMessagePriority::Normal,
        subject: Some("Test".to_owned()),
        parts: text_part("hello"),
        task_id: None,
        correlation_id: None,
        idempotency_key: None,
        requires_ack: false,
        ack_deadline_at: None,
        expires_at: None,
        metadata: json!({}),
    }
}

#[tokio::test]
async fn p0_1_agent_blob_isolation_rejects_human_and_unowned_blobs_and_stamps_authoritative_size() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let alice = agent_principal("alice-agent");
    let bob = agent_principal("bob-agent");
    let ws_alice = h.engine.scope(&alice);
    let ws_bob = h.engine.scope(&bob);

    let mbx_alice = enable_mbx(&ws_alice, "alice", AgentRuntimeKind::Codex, "s-alice").await;
    let mbx_bob = enable_mbx(&ws_bob, "bob", AgentRuntimeKind::Claude, "s-bob").await;

    // Seed a human email attachment directly in shared CAS (never registered in agent_blobs).
    let human_blob = h
        .engine
        .storage()
        .blobs
        .put_bytes(Bytes::from_static(b"TOP SECRET HUMAN PAYROLL PDF"))
        .await
        .unwrap();
    assert_eq!(
        ws_alice
            .agent_mail()
            .get_agent_blob_meta(&human_blob.sha256)
            .await
            .unwrap(),
        None
    );

    // Alice tries to exfiltrate the human CAS blob via BlobRef with forged size_bytes = 0 -> DENIED!
    let mut exfil = base_send_input(mbx_alice.id, vec![mbx_alice.id.to_string()]);
    exfil.parts = blob_part(&human_blob.sha256, Some("payroll.pdf"), "application/pdf");
    assert_policy_denied(
        ws_alice.agent_mail().send_message(exfil).await,
        "policy.agent_blob_not_owned",
    );

    // Alice registers a legitimate agent blob; Bob cannot reference Alice's blob.
    let payload = b"legitimate agent artifact payload";
    let rec = ws_alice
        .agent_mail()
        .put_agent_blob(payload, "text/plain")
        .await
        .unwrap();
    assert_eq!(rec.size_bytes, payload.len() as u64);
    assert_eq!(rec.owner_principal_id, alice.id);
    assert_eq!(
        ws_bob
            .agent_mail()
            .get_agent_blob_meta(&rec.blob_sha256)
            .await
            .unwrap(),
        Some(rec.clone())
    );

    let mut steal = base_send_input(mbx_bob.id, vec![mbx_bob.id.to_string()]);
    steal.parts = blob_part(&rec.blob_sha256, None, "text/plain");
    assert_policy_denied(
        ws_bob.agent_mail().send_message(steal).await,
        "policy.agent_blob_not_owned",
    );

    // Alice sends her own blob with forged size_bytes = 0 -> engine overwrites with authoritative size!
    let mut legit = base_send_input(mbx_alice.id, vec!["@bob".to_owned()]);
    legit.parts = blob_part(&rec.blob_sha256, Some("report.txt"), "text/plain");
    let sent = ws_alice.agent_mail().send_message(legit).await.unwrap();
    match &sent.message.parts[0] {
        AgentMessagePart::BlobRef { size_bytes, .. } => {
            assert_eq!(*size_bytes, payload.len() as u64);
        }
        other => panic!("expected BlobRef, got {other:?}"),
    }

    // Oversized agent blob (> 16 MiB) is rejected.
    let oversized = vec![0u8; MAX_AGENT_BLOB_BYTES + 1];
    assert_validation(
        ws_alice
            .agent_mail()
            .put_agent_blob(&oversized, "application/octet-stream")
            .await,
        "agent_blob.too_large",
    );
}

#[tokio::test]
async fn p0_2_thread_hijacking_blocked_and_read_thread_filters_other_recipients_deliveries() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let p_bob = agent_principal("bob");
    let p_carol = agent_principal("carol");
    let p_mallory = agent_principal("mallory");
    let (ws_a, ws_b, ws_c, ws_m) = (
        h.engine.scope(&p_alice),
        h.engine.scope(&p_bob),
        h.engine.scope(&p_carol),
        h.engine.scope(&p_mallory),
    );

    let mbx_a = enable_mbx(&ws_a, "alice", AgentRuntimeKind::Codex, "sa").await;
    let mbx_b = enable_mbx(&ws_b, "bob", AgentRuntimeKind::Claude, "sb").await;
    let mbx_c = enable_mbx(&ws_c, "carol", AgentRuntimeKind::Agy, "sc").await;
    let mbx_m = enable_mbx(&ws_m, "mallory", AgentRuntimeKind::Custom, "sm").await;

    // Alice sends a private message to Bob and Carol.
    let sent = ws_a
        .agent_mail()
        .send_message(base_send_input(
            mbx_a.id,
            vec!["@bob".to_owned(), "@carol".to_owned()],
        ))
        .await
        .unwrap();
    let victim_thread = sent.message.thread_id;

    // Mallory tries to hijack via explicit thread_id, in_reply_to, or read_thread -> DENIED!
    let mut hijack_tid = base_send_input(mbx_m.id, vec!["@mallory".to_owned()]);
    hijack_tid.thread_id = Some(victim_thread);
    assert_policy_denied(
        ws_m.agent_mail().send_message(hijack_tid).await,
        "policy.agent_thread_not_participant",
    );
    let mut hijack_reply = base_send_input(mbx_m.id, vec!["@mallory".to_owned()]);
    hijack_reply.in_reply_to = Some(sent.message.id);
    assert_policy_denied(
        ws_m.agent_mail().send_message(hijack_reply).await,
        "policy.agent_thread_not_participant",
    );
    assert_policy_denied(
        ws_m.agent_mail().read_thread(victim_thread, None, 20).await,
        "policy.agent_thread_not_participant",
    );

    // Delivery filtering in read_thread: sender sees both, each co-recipient sees only their own.
    let alice_view = ws_a
        .agent_mail()
        .read_thread(victim_thread, Some(mbx_a.id), 20)
        .await
        .unwrap();
    assert_eq!(alice_view.deliveries.len(), 2);
    for (ws, mbx_id) in [(&ws_b, mbx_b.id), (&ws_c, mbx_c.id)] {
        let view = ws
            .agent_mail()
            .read_thread(victim_thread, Some(mbx_id), 20)
            .await
            .unwrap();
        assert_eq!(view.deliveries.len(), 1);
        assert_eq!(view.deliveries[0].recipient_mailbox_id, mbx_id);
    }
}

#[tokio::test]
async fn p0_3_and_p1_8_task_hijacking_reserved_system_kind_and_managed_cancel() {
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
    let mbx_e = enable_mbx(&ws_e, "eve", AgentRuntimeKind::Agy, "se").await;

    // Public send_message rejects AgentMessageKind::System and metadata.a2a_action.
    let mut sys_msg = base_send_input(mbx_a.id, vec!["@bob".to_owned()]);
    sys_msg.kind = AgentMessageKind::System;
    assert_validation(
        ws_a.agent_mail().send_message(sys_msg).await,
        "agent_message.reserved_system_kind",
    );
    let mut forged_action = base_send_input(mbx_a.id, vec!["@bob".to_owned()]);
    forged_action.metadata = json!({"a2a_action": "cancel"});
    assert_validation(
        ws_a.agent_mail().send_message(forged_action).await,
        "agent_message.reserved_system_kind",
    );

    // Alice initiates a task addressed to Bob.
    let task_id = AgentTaskId::new_v7();
    let mut init = base_send_input(mbx_a.id, vec!["@bob".to_owned()]);
    init.kind = AgentMessageKind::A2aTask;
    init.task_id = Some(task_id);
    ws_a.agent_mail().send_message(init).await.unwrap();

    // Eve cannot append to Alice & Bob's task or authorize/cancel it!
    let mut hijack_task = base_send_input(mbx_e.id, vec!["@eve".to_owned()]);
    hijack_task.task_id = Some(task_id);
    assert_policy_denied(
        ws_e.agent_mail().send_message(hijack_task).await,
        "policy.agent_task_not_participant",
    );
    assert_policy_denied(
        ws_e.agent_mail()
            .authorize_task_messages(task_id, mbx_b.id, 50, "a2a.task.get")
            .await,
        "policy.agent_task_not_participant",
    );
    assert_policy_denied(
        ws_e.agent_mail()
            .cancel_a2a_task(task_id, mbx_b.id, None, Some("forged".to_owned()))
            .await,
        "policy.agent_task_not_participant",
    );

    // Alice (authorized participant) cancels the task via engine-managed cancel_a2a_task.
    let canceled = ws_a
        .agent_mail()
        .cancel_a2a_task(task_id, mbx_b.id, None, Some("user requested".to_owned()))
        .await
        .unwrap();
    assert_eq!(canceled.kind, AgentMessageKind::System);
    assert_eq!(canceled.metadata["a2a_action"], json!("cancel"));
    assert_eq!(canceled.sender_mailbox_id, mbx_a.id);

    // Outbox event has canonical schema_version == "1" AND an audit entry was recorded!
    let events = h
        .engine
        .storage()
        .outbox
        .list_events_after(0, 100)
        .await
        .unwrap();
    let cancel_ev = events
        .iter()
        .find(|e| e.resource_id == canceled.id.to_string())
        .expect("cancel outbox event");
    assert_eq!(cancel_ev.schema_version, "1");
    assert_eq!(cancel_ev.payload_json["a2a_action"], json!("cancel"));

    let audits = ws_a.audit().list_audit(None, None, 50, None).await.unwrap();
    assert!(
        audits
            .items
            .iter()
            .any(|a| a.resource_id.as_deref() == Some(&canceled.id.to_string()))
    );

    // Archived sender is rejected with 410 Gone on cancel_a2a_task!
    ws_a.agent_mail().archive_mailbox(mbx_a.id).await.unwrap();
    let arch_err = ws_a
        .agent_mail()
        .cancel_a2a_task(task_id, mbx_b.id, None, None)
        .await
        .unwrap_err();
    let arch_pd = arch_err.to_problem_detail();
    assert_eq!(
        (arch_pd.status, arch_pd.code.as_str()),
        (410, "agent_mailbox.archived")
    );
}

#[tokio::test]
async fn p0_6_and_p0_7_approvals_audit_and_resolve_account_permissions_block_cross_plane_leaks() {
    let h = build_harness(MailDriverCapabilities::default()).await;

    // Seed two pending human send approvals and two human mail audit entries.
    let human_requester = make_principal(
        "human-queue",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::ApprovalQueue,
    );
    let human_mail = h
        .engine
        .scope(&human_requester)
        .mail(h.account.id)
        .await
        .unwrap();
    let mut apr_ids = Vec::new();
    for idx in [1, 2] {
        let SendMailOutcome::ApprovalRequired(apr) = human_mail
            .send_message(SendMailRequest {
                to: vec![EmailAddress::new("bob@example.com")],
                subject: format!("Confidential Deal {idx}"),
                body_markdown: format!("Secret {idx}"),
                ..SendMailRequest::default()
            })
            .await
            .unwrap()
        else {
            panic!("expected ApprovalRequired");
        };
        apr_ids.push(apr.id);
    }
    let apr1_id = apr_ids[0];

    // Seed human mail audit entries as well.
    let msg = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![h.inbox_id],
        "bob@example.com",
        "Private",
        Some("<p1@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine.storage().mail.upsert_message(&msg).await.unwrap();
    human_mail.mark_read(msg.id, true).await.unwrap();

    // P0-6a: A Human-kind principal with AgentMailOnly preset MUST NOT see any approvals or cursors!
    let human_agent_only = make_principal(
        "human-agent-mail-only",
        ActorKind::Human,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );
    let ws_hao = h.engine.scope(&human_agent_only);
    let apr_page = ws_hao
        .approvals()
        .list_approvals(None, None, 1, None)
        .await
        .unwrap();
    assert!(apr_page.items.is_empty());
    assert!(apr_page.next_cursor.is_none());
    assert!(matches!(
        ws_hao.approvals().get_approval(apr1_id).await,
        Err(CorvusError::NotFound {
            resource: "approval",
            ..
        })
    ));

    // P0-6b: An AiAgent with Standard preset (who didn't request apr1/apr2) querying limit=1
    // MUST NOT receive an unfiltered next_cursor pointing to invisible human approvals!
    let other_ai = make_principal(
        "other-ai",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::ApprovalQueue,
    );
    let other_apr_page = h
        .engine
        .scope(&other_ai)
        .approvals()
        .list_approvals(None, None, 1, None)
        .await
        .unwrap();
    assert!(other_apr_page.items.is_empty());
    assert!(other_apr_page.next_cursor.is_none());

    // P0-6c & P0-7: AgentMailOnly passing account_id to list_audit, resolve_account_permissions,
    // or effective_capabilities returns uniform 403 policy.human_plane_denied (for existing & missing IDs),
    // and list_audit(account_id=None) never leaks next_cursor for human audit rows!
    let missing_acc = AccountId::new_v7();
    for err in [
        ws_hao
            .audit()
            .list_audit(None, Some(h.account.id), 1, None)
            .await
            .unwrap_err(),
        ws_hao
            .resolve_account_permissions(h.account.id)
            .await
            .unwrap_err(),
        ws_hao
            .resolve_account_permissions(missing_acc)
            .await
            .unwrap_err(),
        ws_hao
            .effective_capabilities(h.account.id)
            .await
            .unwrap_err(),
        ws_hao
            .effective_capabilities(missing_acc)
            .await
            .unwrap_err(),
    ] {
        let pd = err.to_problem_detail();
        assert_eq!(
            (pd.status, pd.code.as_str()),
            (403, "policy.human_plane_denied")
        );
    }

    let audit_page = ws_hao
        .audit()
        .list_audit(None, None, 1, None)
        .await
        .unwrap();
    assert!(audit_page.items.is_empty());
    assert!(audit_page.next_cursor.is_none());
}

#[tokio::test]
async fn p0_8_and_p0_10_channel_ownership_and_send_caps_enforced() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let p_bob = agent_principal("bob");
    let ws_a = h.engine.scope(&p_alice);
    let ws_b = h.engine.scope(&p_bob);

    let mbx_a = enable_mbx(&ws_a, "alice", AgentRuntimeKind::Codex, "sa").await;
    let mbx_b = enable_mbx(&ws_b, "bob", AgentRuntimeKind::Claude, "sb").await;

    // P0-8: Non-admin Alice cannot forcibly enroll Bob's mailbox in create_channel!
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

    // P0-8: AGENT_MAIL_ADMIN CAN enroll multiple principals' mailboxes in create_channel.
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

    // P0-10: Selector count > 64 rejected.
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

    // P0-10: Parts > 32 rejected.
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

    // P0-10: Subject > 512 chars rejected.
    let mut long_subj = base_send_input(mbx_a.id, vec!["@bob".to_owned()]);
    long_subj.subject = Some("x".repeat(MAX_SUBJECT_CHARS + 1));
    assert_validation(
        ws_a.agent_mail().send_message(long_subj).await,
        "agent_message.subject_too_long",
    );

    // P0-10: Serialized metadata > 64 KiB rejected.
    let mut huge_meta = base_send_input(mbx_a.id, vec!["@bob".to_owned()]);
    huge_meta.metadata = json!({"blob": "a".repeat(MAX_METADATA_BYTES + 16)});
    assert_validation(
        ws_a.agent_mail().send_message(huge_meta).await,
        "agent_message.metadata_too_large",
    );

    // P0-10: Resolved recipients > 256 via role: selector rejected.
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
async fn p1_3_p1_4_p1_5_p1_12_p1_13_p2_3_cas_expiry_idempotency_ttl_status_and_normalizers() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let ws = h.engine.scope(&p_alice);

    // P2-3: Public normalizers strip optional leading '@' / '#' and lowercase cleanly.
    assert_eq!(normalize_handle("  @Worker-1.A  ").unwrap(), "worker-1.a");
    assert_eq!(normalize_channel_slug(" #Eng-Sync ").unwrap(), "eng-sync");

    // P1-12: heartbeat_ttl_secs > 30 days rejected.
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

    // P1-13: Whitespace-only optional fields are trimmed to None on enable_mailbox.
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

    // P1-4: send_message rejects past expires_at.
    let mut past_msg = base_send_input(mbx1.id, vec!["@beta".to_owned()]);
    past_msg.expires_at = Some(Utc::now() - Duration::seconds(5));
    assert_validation(
        ws.agent_mail().send_message(past_msg).await,
        "agent_message.expired_in_past",
    );

    // P1-4: Unswept expired delivery cannot be marked read, acked, or nacked.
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

    // P2-3: mailbox_status is strictly read-only (does not transition Queued -> Delivered)
    // and excludes the unswept expired delivery above!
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

    // P1-13: Dormant -> Active via heartbeat_mailbox bumps lease_generation, trims git_branch,
    // and emits agent_mail.mailbox.resumed audit + outbox event!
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

    // Passing whitespace-only git_branch on subsequent heartbeat preserves existing trimmed branch.
    let hb2 = ws
        .agent_mail()
        .heartbeat_mailbox(mbx1.id, Some("   ".to_owned()))
        .await
        .unwrap();
    assert_eq!(hb2.mailbox.git_branch.as_deref(), Some("feat/trimmed"));
    assert_eq!(hb2.mailbox.lease_generation, 2);

    // P1-5: Concurrent idempotency TOCTOU — two tasks sending the same idempotency_key concurrently
    // MUST both succeed (one original, one idempotent_replay: true) with the same message ID.
    let mut idem_a = base_send_input(mbx1.id, vec!["@beta".to_owned()]);
    idem_a.idempotency_key = Some("concurrent-idem-key".to_owned());
    let idem_b = idem_a.clone();
    let ws_clone1 = ws.clone();
    let ws_clone2 = ws.clone();
    let (r1, r2) = tokio::join!(
        async move { ws_clone1.agent_mail().send_message(idem_a).await.unwrap() },
        async move { ws_clone2.agent_mail().send_message(idem_b).await.unwrap() }
    );
    assert_eq!(r1.message.id, r2.message.id);
    assert_ne!(r1.idempotent_replay, r2.idempotent_replay);

    // P1-3: Poll inbox sees fresh message and transitions Queued -> Delivered, and subsequent
    // ack/nack are strictly exclusive (never regressing).
    let polled = ws
        .agent_mail()
        .poll_inbox(mbx2.id, AgentInboxFilter::for_mailbox(mbx2.id))
        .await
        .unwrap();
    assert_eq!(polled.len(), 2); // fresh + concurrent-idem-key (expired excluded!)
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
async fn p1_10_in_reply_to_probe_checks_participation_before_thread_mismatch() {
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

    // Non-participant probing in_reply_to with a mismatched explicit thread_id MUST receive
    // 403 policy.agent_thread_not_participant and MUST NOT leak parent.thread_id in detail or audit.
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

    // Legitimate participant (Bob) with a mismatched explicit thread_id still receives 422 thread_mismatch.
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
async fn p0_1_companion_session_id_validation_rejects_control_invisible_and_overlong() {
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

    // Valid trimmed 256-char session_id succeeds and is stored trimmed.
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
async fn p2_poll_inbox_include_expired_never_transitions_unswept_expired_to_delivered() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = agent_principal("alice");
    let ws = h.engine.scope(&p_alice);
    let mbx1 = enable_mbx(&ws, "sender-exp", AgentRuntimeKind::Codex, "s-exp-1").await;
    let mbx2 = enable_mbx(&ws, "recv-exp", AgentRuntimeKind::Claude, "s-exp-2").await;

    // Seed an unswept expired delivery still in Queued state.
    let expired_del = seed_unswept_expired_delivery(&h.engine, &mbx1, mbx2.id).await;

    // Send a fresh non-expired message to the same recipient.
    let fresh = ws
        .agent_mail()
        .send_message(base_send_input(mbx1.id, vec!["@recv-exp".to_owned()]))
        .await
        .unwrap();
    let fresh_del_id = fresh.deliveries[0].id;

    // Poll with include_expired: true AND mark_delivered: true.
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

    // Confirm persisted state in storage was NOT mutated for the unswept expired delivery.
    let persisted_expired = fetch_delivery(&h.engine, expired_del.id).await;
    assert_eq!(persisted_expired.state, AgentDeliveryState::Queued);
    assert_eq!(persisted_expired.delivered_at, None);
}
