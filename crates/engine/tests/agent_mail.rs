#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use chrono::{Duration, Utc};
use core_model::{
    ActorKind, AgentDeliveryState, AgentMailboxStatus, AgentMessageKind, AgentMessagePart,
    AgentMessagePriority, AgentRuntimeKind, CorvusError, PermissionPreset, PermissionSet,
    PolicyLayer, PolicyLayerKind, Profile, ProfileId, SendMode, ThreadId,
};
use engine::{
    CreateChannelInput, EnableMailboxInput, MailDriverCapabilities, SendAgentMessageInput,
    sweep_agent_mail_maintenance,
};
use serde_json::json;
use storage_core::{AgentInboxFilter, AgentMailboxFilter};

use common::{build_harness, make_message, make_principal};

fn text_part(text: &str) -> Vec<AgentMessagePart> {
    vec![AgentMessagePart::Text {
        text: text.to_owned(),
        media_type: Some("text/plain".to_owned()),
    }]
}

#[tokio::test]
async fn agent_mail_only_principal_is_isolated_from_human_accounts_profiles_and_audit() {
    let h = build_harness(MailDriverCapabilities::default()).await;

    // Seed a human profile and a human mail audit entry.
    let now = Utc::now();
    let profile = Profile {
        id: ProfileId::new_v7(),
        name: "Personal".to_owned(),
        color: None,
        is_default: false,
        account_ids: vec![h.account.id],
        created_at: now,
        updated_at: now,
    };
    h.engine
        .storage()
        .accounts
        .upsert_profile(&profile)
        .await
        .unwrap();

    let human = make_principal(
        "alice-human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let tid = ThreadId::new_v7();
    let msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "bob@example.com",
        "Confidential Human Email",
        Some("<human-1@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine.storage().mail.upsert_message(&msg).await.unwrap();
    h.engine
        .scope(&human)
        .mail(h.account.id)
        .await
        .unwrap()
        .mark_read(msg.id, true)
        .await
        .unwrap();

    // AgentMailOnly principal MUST be rejected on list_accounts, get_account, and list_profiles.
    let agent = make_principal(
        "codex-agent",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );
    let agent_ws = h.engine.scope(&agent);

    for err in [
        agent_ws.accounts().list_accounts(None).await.unwrap_err(),
        agent_ws
            .accounts()
            .get_account(h.account.id)
            .await
            .unwrap_err(),
        agent_ws.accounts().list_profiles().await.unwrap_err(),
    ] {
        let problem = err.to_problem_detail();
        assert_eq!(problem.status, 403);
        assert_eq!(problem.code, "policy.human_plane_denied");
        assert_eq!(problem.required_capability.as_deref(), Some("mail:read"));
        assert_eq!(problem.violated_layer, Some(PolicyLayerKind::Principal));
    }

    // Agent creates its own mailbox (emitting an agent_mail.* audit entry).
    let peer_agent = make_principal(
        "claude-agent",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );
    agent_ws
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "codex-1".to_owned(),
            runtime: AgentRuntimeKind::Codex,
            session_id: "sess-a".to_owned(),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    h.engine
        .scope(&peer_agent)
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "claude-1".to_owned(),
            runtime: AgentRuntimeKind::Claude,
            session_id: "sess-b".to_owned(),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();

    // Agent sees ONLY its own agent_mail.* audit entries — zero human entries, zero peer entries.
    let agent_audit = agent_ws
        .audit()
        .list_audit(None, None, 50, None)
        .await
        .unwrap();
    assert!(!agent_audit.items.is_empty());
    assert!(
        agent_audit
            .items
            .iter()
            .all(|e| e.principal_id == agent.id && e.operation.starts_with("agent_mail."))
    );

    // Human (Standard, no AGENT_MAIL_ADMIN) sees human audit entries, NOT agent_mail.* entries of agents.
    let human_audit = h
        .engine
        .scope(&human)
        .audit()
        .list_audit(None, None, 50, None)
        .await
        .unwrap();
    assert!(
        human_audit
            .items
            .iter()
            .any(|e| e.account_id == Some(h.account.id))
    );
    assert!(
        human_audit
            .items
            .iter()
            .all(|e| !e.operation.starts_with("agent_mail."))
    );

    // AGENT_MAIL_ADMIN under Full instance policy sees all agent_mail.* audit entries.
    h.engine
        .set_instance_policy(PolicyLayer::from_preset(PermissionPreset::Full));
    let am_admin = make_principal(
        "am-admin",
        ActorKind::AiAgent,
        PermissionPreset::Full,
        SendMode::Autonomous,
    );
    let admin_audit = h
        .engine
        .scope(&am_admin)
        .audit()
        .list_audit(None, None, 50, None)
        .await
        .unwrap();
    let agent_ops_seen = admin_audit
        .items
        .iter()
        .filter(|e| e.operation == "agent_mail.mailbox.enabled")
        .count();
    assert_eq!(agent_ops_seen, 2);
}

#[tokio::test]
async fn mailbox_lifecycle_resume_digest_and_terminal_archive_gone() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p1 = make_principal(
        "agent-1",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );
    let p2 = make_principal(
        "agent-2",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );
    let ws1 = h.engine.scope(&p1);
    let ws2 = h.engine.scope(&p2);

    // Invalid handle & empty session_id rejected.
    assert!(matches!(
        ws1.agent_mail()
            .enable_mailbox(EnableMailboxInput {
                handle: "bad handle!".to_owned(),
                session_id: "s1".to_owned(),
                ..EnableMailboxInput::default()
            })
            .await,
        Err(CorvusError::Validation { ref code, .. }) if code == "agent_mailbox.invalid_handle"
    ));
    assert!(matches!(
        ws1.agent_mail()
            .enable_mailbox(EnableMailboxInput {
                handle: "worker-1".to_owned(),
                session_id: "   ".to_owned(),
                ..EnableMailboxInput::default()
            })
            .await,
        Err(CorvusError::Validation { ref code, .. }) if code == "agent_mailbox.invalid_session_id"
    ));

    // Enable mailbox normalizes uppercase handle and assigns defaults.
    let mbx1 = ws1
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "Worker-One.1".to_owned(),
            runtime: AgentRuntimeKind::Codex,
            session_id: "sess-1".to_owned(),
            role: Some("implementer".to_owned()),
            capabilities: vec!["rust".to_owned(), "rust".to_owned()],
            tags: vec!["wave2".to_owned()],
            git_branch: Some("feat/start".to_owned()),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    assert_eq!(mbx1.handle, "worker-one.1");
    assert_eq!(mbx1.status, AgentMailboxStatus::Active);
    assert_eq!(mbx1.lease_generation, 1);
    assert_eq!(mbx1.heartbeat_ttl_secs, 300);
    assert_eq!(mbx1.capabilities, vec!["rust".to_owned()]);

    // Deactivate Active -> Dormant (idempotent on second call).
    let dormant = ws1.agent_mail().deactivate_mailbox(mbx1.id).await.unwrap();
    assert_eq!(dormant.status, AgentMailboxStatus::Dormant);
    let dormant_again = ws1.agent_mail().deactivate_mailbox(mbx1.id).await.unwrap();
    assert_eq!(dormant_again.status, AgentMailboxStatus::Dormant);

    // Peer sends an Interrupt + requires_ack (overdue) message to the Dormant mailbox — MUST succeed!
    let mbx2 = ws2
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "coordinator".to_owned(),
            runtime: AgentRuntimeKind::Claude,
            session_id: "sess-2".to_owned(),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();

    let sent = ws2
        .agent_mail()
        .send_message(SendAgentMessageInput {
            sender_mailbox_id: mbx2.id,
            to: vec!["@worker-one.1".to_owned()],
            cc: vec![],
            channel_id: None,
            channel_slug: None,
            thread_id: None,
            in_reply_to: None,
            kind: AgentMessageKind::Request,
            priority: AgentMessagePriority::Interrupt,
            subject: Some("Urgent handoff".to_owned()),
            parts: text_part("Check failing test"),
            task_id: None,
            correlation_id: None,
            idempotency_key: None,
            requires_ack: true,
            ack_deadline_at: Some(Utc::now() - Duration::minutes(1)),
            expires_at: None,
            metadata: json!({}),
        })
        .await
        .unwrap();
    assert_eq!(sent.deliveries.len(), 1);
    assert_eq!(sent.deliveries[0].state, AgentDeliveryState::Queued);

    // Heartbeat reactivates Dormant -> Active, bumps lease_generation, updates branch, reports counts.
    let hb = ws1
        .agent_mail()
        .heartbeat_mailbox(mbx1.id, Some("feat/next".to_owned()))
        .await
        .unwrap();
    assert_eq!(hb.mailbox.status, AgentMailboxStatus::Active);
    assert_eq!(hb.mailbox.lease_generation, 2);
    assert_eq!(hb.mailbox.git_branch.as_deref(), Some("feat/next"));
    assert_eq!(hb.unread_count, 1);
    assert_eq!(hb.pending_ack_count, 1);
    assert_eq!(hb.overdue_ack_count, 1);
    assert_eq!(hb.interrupt_count, 1);

    // Re-calling enable_mailbox for same session bumps lease_generation & updates metadata.
    let resumed_via_enable = ws1
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "worker-one.1".to_owned(),
            runtime: AgentRuntimeKind::Codex,
            session_id: "sess-1".to_owned(),
            git_branch: Some("feat/resumed".to_owned()),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    assert_eq!(resumed_via_enable.id, mbx1.id);
    assert_eq!(resumed_via_enable.lease_generation, 3);
    assert_eq!(
        resumed_via_enable.git_branch.as_deref(),
        Some("feat/resumed")
    );

    // resume_mailbox bumps lease_generation again and returns AgentResumeDigest.
    let digest = ws1.agent_mail().resume_mailbox(mbx1.id).await.unwrap();
    assert_eq!(digest.mailbox.lease_generation, 4);
    assert_eq!(digest.unread_count, 1);
    assert_eq!(digest.pending_ack_count, 1);
    assert_eq!(digest.overdue_ack_count, 1);
    assert_eq!(digest.interrupt_count, 1);
    assert_eq!(digest.recent_unread.len(), 1);

    // Non-owner cannot archive mbx1.
    assert!(matches!(
        ws2.agent_mail().archive_mailbox(mbx1.id).await,
        Err(CorvusError::PolicyDenied { ref code, .. }) if code == "policy.agent_mailbox_not_owned"
    ));

    // Archive is terminal; all mutating lifecycle calls return 410 Gone.
    let archived = ws1.agent_mail().archive_mailbox(mbx1.id).await.unwrap();
    assert_eq!(archived.status, AgentMailboxStatus::Archived);
    assert!(archived.archived_at.is_some());

    for err in [
        ws1.agent_mail()
            .enable_mailbox(EnableMailboxInput {
                handle: "worker-one.1".to_owned(),
                runtime: AgentRuntimeKind::Codex,
                session_id: "sess-1".to_owned(),
                ..EnableMailboxInput::default()
            })
            .await
            .unwrap_err(),
        ws1.agent_mail()
            .deactivate_mailbox(mbx1.id)
            .await
            .unwrap_err(),
        ws1.agent_mail().resume_mailbox(mbx1.id).await.unwrap_err(),
        ws1.agent_mail()
            .heartbeat_mailbox(mbx1.id, None)
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(
            err,
            CorvusError::Gone { ref code, .. } if code == "agent_mailbox.archived"
        ));
        assert_eq!(err.to_problem_detail().status, 410);
    }

    // Verify lifecycle outbox events were emitted with account_id = None.
    let events = h
        .engine
        .storage()
        .outbox
        .list_events_after(0, 100)
        .await
        .unwrap();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert!(types.contains(&"agent_mail.mailbox.enabled"));
    assert!(types.contains(&"agent_mail.mailbox.deactivated"));
    assert!(types.contains(&"agent_mail.mailbox.resumed"));
    assert!(types.contains(&"agent_mail.mailbox.archived"));
    assert!(events.iter().all(|e| e.account_id.is_none()));
}

#[tokio::test]
async fn messaging_selectors_atomic_archived_rejection_channels_idempotency_and_delivery_sm() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p_alice = make_principal(
        "alice-agent",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );
    let p_bob = make_principal(
        "bob-agent",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );
    let p_carol = make_principal(
        "carol-agent",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );
    let p_eve = make_principal(
        "eve-agent",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );

    let ws_alice = h.engine.scope(&p_alice);
    let ws_bob = h.engine.scope(&p_bob);
    let ws_carol = h.engine.scope(&p_carol);
    let ws_eve = h.engine.scope(&p_eve);

    let alice = ws_alice
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "alice".to_owned(),
            runtime: AgentRuntimeKind::Codex,
            session_id: "s-alice".to_owned(),
            role: Some("lead".to_owned()),
            capabilities: vec!["planning".to_owned()],
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    let bob = ws_bob
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "bob".to_owned(),
            runtime: AgentRuntimeKind::Claude,
            session_id: "s-bob".to_owned(),
            role: Some("reviewer".to_owned()),
            capabilities: vec!["rust".to_owned(), "security".to_owned()],
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    let carol = ws_carol
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "carol".to_owned(),
            runtime: AgentRuntimeKind::Agy,
            session_id: "s-carol".to_owned(),
            role: Some("reviewer".to_owned()),
            capabilities: vec!["sql".to_owned()],
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    let eve = ws_eve
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "eve".to_owned(),
            runtime: AgentRuntimeKind::Custom,
            session_id: "s-eve".to_owned(),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();

    // Create channel with alice, then bob & carol join their own mailboxes (P0-8 ownership); then archive carol.
    let chan = ws_alice
        .agent_mail()
        .create_channel(CreateChannelInput {
            slug: "#Swarm-Sync".to_owned(),
            name: Some("Swarm Sync".to_owned()),
            swarm_id: Some("swarm-1".to_owned()),
            member_mailbox_ids: vec![alice.id],
            ..CreateChannelInput::default()
        })
        .await
        .unwrap();
    ws_bob
        .agent_mail()
        .join_channel(chan.id, bob.id)
        .await
        .unwrap();
    ws_carol
        .agent_mail()
        .join_channel(chan.id, carol.id)
        .await
        .unwrap();
    assert_eq!(chan.slug, "swarm-sync");
    ws_carol
        .agent_mail()
        .archive_mailbox(carol.id)
        .await
        .unwrap();

    // 1. Direct send with an archived mailbox alongside an active mailbox MUST fail atomically!
    let err = ws_alice
        .agent_mail()
        .send_message(SendAgentMessageInput {
            sender_mailbox_id: alice.id,
            to: vec![bob.id.to_string(), "@carol".to_owned()],
            cc: vec![],
            channel_id: None,
            channel_slug: None,
            thread_id: None,
            in_reply_to: None,
            kind: AgentMessageKind::Chat,
            priority: AgentMessagePriority::Normal,
            subject: Some("Should fail atomically".to_owned()),
            parts: text_part("hi"),
            task_id: None,
            correlation_id: None,
            idempotency_key: None,
            requires_ack: false,
            ack_deadline_at: None,
            expires_at: None,
            metadata: json!({}),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CorvusError::Gone { ref code, .. } if code == "agent_mailbox.archived"
    ));
    // Verify Bob received ZERO deliveries (atomic failure).
    assert!(
        ws_bob
            .agent_mail()
            .poll_inbox(bob.id, AgentInboxFilter::for_mailbox(bob.id))
            .await
            .unwrap()
            .is_empty()
    );

    // 2. Channel send skips archived member (carol) silently and excludes sender (alice)!
    let chan_send = ws_alice
        .agent_mail()
        .send_message(SendAgentMessageInput {
            sender_mailbox_id: alice.id,
            to: vec![],
            cc: vec![],
            channel_id: Some(chan.id),
            channel_slug: None,
            thread_id: None,
            in_reply_to: None,
            kind: AgentMessageKind::Status,
            priority: AgentMessagePriority::High,
            subject: Some("Wave 2".to_owned()),
            parts: text_part("Engine landed"),
            task_id: None,
            correlation_id: Some("corr-1".to_owned()),
            idempotency_key: Some("idem-chan-1".to_owned()),
            requires_ack: true,
            ack_deadline_at: None,
            expires_at: None,
            metadata: json!({}),
        })
        .await
        .unwrap();
    assert!(!chan_send.idempotent_replay);
    assert_eq!(chan_send.deliveries.len(), 1);
    assert_eq!(chan_send.deliveries[0].recipient_mailbox_id, bob.id);

    // Idempotency replay returns same message & deliveries without duplicating.
    let replay = ws_alice
        .agent_mail()
        .send_message(SendAgentMessageInput {
            sender_mailbox_id: alice.id,
            to: vec![],
            cc: vec![],
            channel_id: Some(chan.id),
            channel_slug: None,
            thread_id: None,
            in_reply_to: None,
            kind: AgentMessageKind::Status,
            priority: AgentMessagePriority::High,
            subject: Some("Wave 2".to_owned()),
            parts: text_part("Engine landed"),
            task_id: None,
            correlation_id: None,
            idempotency_key: Some("idem-chan-1".to_owned()),
            requires_ack: true,
            ack_deadline_at: None,
            expires_at: None,
            metadata: json!({}),
        })
        .await
        .unwrap();
    assert!(replay.idempotent_replay);
    assert_eq!(replay.message.id, chan_send.message.id);
    assert_eq!(replay.deliveries, chan_send.deliveries);

    // 3. Reply inherits thread_id and supports role:/cap: selectors.
    let reply = ws_bob
        .agent_mail()
        .send_message(SendAgentMessageInput {
            sender_mailbox_id: bob.id,
            to: vec!["role:lead".to_owned()],
            cc: vec!["cap:planning".to_owned()],
            channel_id: None,
            channel_slug: None,
            thread_id: None,
            in_reply_to: Some(chan_send.message.id),
            kind: AgentMessageKind::Response,
            priority: AgentMessagePriority::Normal,
            subject: None,
            parts: text_part("LGTM"),
            task_id: None,
            correlation_id: None,
            idempotency_key: None,
            requires_ack: false,
            ack_deadline_at: None,
            expires_at: None,
            metadata: json!({}),
        })
        .await
        .unwrap();
    assert_eq!(reply.message.thread_id, chan_send.message.thread_id);
    // Deduplicated across role:lead and cap:planning -> single delivery to alice.
    assert_eq!(reply.deliveries.len(), 1);
    assert_eq!(reply.deliveries[0].recipient_mailbox_id, alice.id);

    // 4. Thread access control: Alice & Bob can read; Eve (non-participant) is denied!
    let thread_for_bob = ws_bob
        .agent_mail()
        .read_thread(chan_send.message.thread_id, Some(bob.id), 20)
        .await
        .unwrap();
    assert_eq!(thread_for_bob.messages.len(), 2);

    assert!(matches!(
        ws_eve
            .agent_mail()
            .read_thread(chan_send.message.thread_id, None, 20)
            .await,
        Err(CorvusError::PolicyDenied { ref code, .. }) if code == "policy.agent_thread_not_participant"
    ));
    assert!(matches!(
        ws_eve
            .agent_mail()
            .read_thread(chan_send.message.thread_id, Some(eve.id), 20)
            .await,
        Err(CorvusError::PolicyDenied { ref code, .. }) if code == "policy.agent_thread_not_participant"
    ));

    // 5. Delivery state machine: poll -> Delivered, mark_read -> Read, ack -> Acked (blocks nack).
    let inbox = ws_bob
        .agent_mail()
        .poll_inbox(bob.id, AgentInboxFilter::for_mailbox(bob.id))
        .await
        .unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].delivery.state, AgentDeliveryState::Delivered);
    let delivery_id = inbox[0].delivery.id;

    // Non-owner cannot mark_read or ack Bob's delivery.
    assert!(matches!(
        ws_eve.agent_mail().mark_read(delivery_id).await,
        Err(CorvusError::PolicyDenied { ref code, .. }) if code == "policy.agent_mailbox_not_owned"
    ));

    let read_d = ws_bob.agent_mail().mark_read(delivery_id).await.unwrap();
    assert_eq!(read_d.state, AgentDeliveryState::Read);
    assert!(read_d.read_at.is_some());

    let acked_d = ws_bob.agent_mail().ack_delivery(delivery_id).await.unwrap();
    assert_eq!(acked_d.state, AgentDeliveryState::Acked);
    assert!(acked_d.acked_at.is_some());

    // Cannot nack an already acked delivery.
    assert!(matches!(
        ws_bob
            .agent_mail()
            .nack_delivery(delivery_id, Some("too late".to_owned()))
            .await,
        Err(CorvusError::Conflict { ref code, .. }) if code == "agent_delivery.already_acked"
    ));

    // Alice nacks Bob's reply delivery with a reason.
    let alice_delivery_id = reply.deliveries[0].id;
    let nacked = ws_alice
        .agent_mail()
        .nack_delivery(alice_delivery_id, Some("missing test".to_owned()))
        .await
        .unwrap();
    assert_eq!(nacked.state, AgentDeliveryState::Nacked);
    assert_eq!(nacked.nack_reason.as_deref(), Some("missing test"));

    // Verify outbox event payload for agent_mail.message.sent.
    let events = h
        .engine
        .storage()
        .outbox
        .list_events_after(0, 100)
        .await
        .unwrap();
    let sent_ev = events
        .iter()
        .find(|e| {
            e.event_type == "agent_mail.message.sent"
                && e.resource_id == chan_send.message.id.to_string()
        })
        .expect("agent_mail.message.sent event");
    assert!(sent_ev.account_id.is_none());
    assert_eq!(sent_ev.resource_kind, "agent_message");
    assert_eq!(sent_ev.payload_json["sender_mailbox_id"], json!(alice.id));
    assert_eq!(
        sent_ev.payload_json["recipient_mailbox_ids"],
        json!([bob.id])
    );
    assert_eq!(sent_ev.payload_json["channel_id"], json!(chan.id));
    assert_eq!(
        sent_ev.payload_json["thread_id"],
        json!(chan_send.message.thread_id)
    );
    assert_eq!(sent_ev.payload_json["priority"], json!("high"));
    assert_eq!(sent_ev.payload_json["kind"], json!("status"));
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "agent_mail.delivery.read")
    );
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "agent_mail.delivery.acked")
    );
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "agent_mail.delivery.nacked")
    );
}

#[tokio::test]
async fn workspace_policy_layers_and_maintenance_sweep() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let agent = make_principal(
        "worker",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    );
    let ws = h.engine.scope(&agent);

    let mbx1 = ws
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "m1".to_owned(),
            runtime: AgentRuntimeKind::Codex,
            session_id: "s1".to_owned(),
            heartbeat_ttl_secs: Some(30),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    let _mbx2 = ws
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "m2".to_owned(),
            runtime: AgentRuntimeKind::Codex,
            session_id: "s2".to_owned(),
            heartbeat_ttl_secs: Some(30),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();

    // Send a short-lived message.
    let exp = Utc::now() + Duration::seconds(10);
    let sent = ws
        .agent_mail()
        .send_message(SendAgentMessageInput {
            sender_mailbox_id: mbx1.id,
            to: vec!["m2".to_owned()],
            cc: vec![],
            channel_id: None,
            channel_slug: None,
            thread_id: None,
            in_reply_to: None,
            kind: AgentMessageKind::Chat,
            priority: AgentMessagePriority::Normal,
            subject: None,
            parts: text_part("ephemeral"),
            task_id: None,
            correlation_id: None,
            idempotency_key: None,
            requires_ack: false,
            ack_deadline_at: None,
            expires_at: Some(exp),
            metadata: json!({}),
        })
        .await
        .unwrap();

    // Sweep 2 minutes in the future: both mailboxes go Dormant and the delivery expires.
    let (dormant_count, expired_count) =
        sweep_agent_mail_maintenance(h.engine.storage(), Utc::now() + Duration::minutes(2))
            .await
            .unwrap();
    assert_eq!(dormant_count, 2);
    assert_eq!(expired_count, 1);

    assert_eq!(
        ws.agent_mail().get_mailbox(mbx1.id).await.unwrap().status,
        AgentMailboxStatus::Dormant
    );
    assert!(matches!(
        ws.agent_mail().mark_read(sent.deliveries[0].id).await,
        Err(CorvusError::Conflict { ref code, .. }) if code == "agent_delivery.expired"
    ));

    // L1 instance policy forbidding AGENT_MAIL_SEND blocks send at Instance layer.
    h.engine.set_instance_policy(PolicyLayer {
        preset: PermissionPreset::Standard,
        allow_extra: PermissionSet::empty(),
        forbid: PermissionSet::AGENT_MAIL_SEND,
    });
    let denied = ws
        .agent_mail()
        .send_message(SendAgentMessageInput {
            sender_mailbox_id: mbx1.id,
            to: vec!["m2".to_owned()],
            cc: vec![],
            channel_id: None,
            channel_slug: None,
            thread_id: None,
            in_reply_to: None,
            kind: AgentMessageKind::Chat,
            priority: AgentMessagePriority::Normal,
            subject: None,
            parts: text_part("blocked"),
            task_id: None,
            correlation_id: None,
            idempotency_key: None,
            requires_ack: false,
            ack_deadline_at: None,
            expires_at: None,
            metadata: json!({}),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        denied,
        CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Instance,
            required_capability: Some(ref cap),
            ..
        } if cap == "agent_mail:send"
    ));

    // Discovery works with list_peers; ReadOnly principal lacks AGENT_MAIL_DISCOVER.
    assert_eq!(
        ws.agent_mail()
            .list_peers(AgentMailboxFilter::default())
            .await
            .unwrap()
            .len(),
        2
    );
    let ro = make_principal(
        "ro-human",
        ActorKind::Human,
        PermissionPreset::ReadOnly,
        SendMode::Disabled,
    );
    assert!(matches!(
        h.engine
            .scope(&ro)
            .agent_mail()
            .list_peers(AgentMailboxFilter::default())
            .await,
        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            ..
        })
    ));
}
