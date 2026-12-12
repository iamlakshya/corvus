#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Security isolation tests for Agent Mail blobs, threads, tasks, cross-plane approvals/audit,
//! capability discovery, and mailbox-scoped delivery acknowledgement.

mod common;

use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AccountId, ActorKind, AgentMessageKind, AgentMessagePart, AgentRuntimeKind, AgentTaskId,
    CorvusError, EmailAddress, PermissionPreset, PermissionSet, PolicyLayer, PolicyLayerKind,
    SendMode, ThreadId,
};
use engine::{MAX_AGENT_BLOB_BYTES, MailDriverCapabilities, SendMailOutcome, SendMailRequest};
use serde_json::json;

use common::agent_mail_fixtures::{
    agent_principal, assert_policy_denied, assert_validation, base_send_input, blob_part,
    enable_mbx,
};
use common::{build_harness, make_message, make_principal};

#[tokio::test]
async fn agent_blob_isolation_rejects_human_and_unowned_blobs_and_stamps_authoritative_size() {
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

    // Alice tries to reference the human CAS blob via BlobRef with forged size_bytes = 0.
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

    // Alice sends her own blob with forged size_bytes = 0; engine overwrites with authoritative size.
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
async fn thread_hijacking_blocked_and_read_thread_filters_other_recipients_deliveries() {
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

    let sent = ws_a
        .agent_mail()
        .send_message(base_send_input(
            mbx_a.id,
            vec!["@bob".to_owned(), "@carol".to_owned()],
        ))
        .await
        .unwrap();
    let victim_thread = sent.message.thread_id;

    // Mallory cannot hijack via explicit thread_id, in_reply_to, or read_thread.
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
async fn task_hijacking_reserved_system_kind_and_managed_cancel() {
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

    // Eve cannot append to Alice & Bob's task or authorize/cancel it.
    let mut hijack_task = base_send_input(mbx_e.id, vec!["@eve".to_owned()]);
    hijack_task.task_id = Some(task_id);
    assert_policy_denied(
        ws_e.agent_mail().send_message(hijack_task).await,
        "policy.agent_task_not_participant",
    );
    assert_policy_denied(
        ws_e.agent_mail()
            .authorize_task(task_id, mbx_b.id, 50, "a2a.task.get")
            .await,
        "policy.agent_task_not_participant",
    );
    assert_policy_denied(
        ws_e.agent_mail()
            .cancel_a2a_task(task_id, mbx_b.id, None, Some("forged".to_owned()))
            .await,
        "policy.agent_task_not_participant",
    );

    // Authorized participant receives both messages AND deliveries from authorize_task.
    let authorized = ws_a
        .agent_mail()
        .authorize_task(task_id, mbx_b.id, 50, "a2a.task.get")
        .await
        .unwrap();
    assert_eq!(authorized.messages.len(), 1);
    assert_eq!(authorized.deliveries.len(), 1);

    // Alice (authorized participant) cancels the task via engine-managed cancel_a2a_task.
    let canceled = ws_a
        .agent_mail()
        .cancel_a2a_task(task_id, mbx_b.id, None, Some("user requested".to_owned()))
        .await
        .unwrap();
    assert_eq!(canceled.kind, AgentMessageKind::System);
    assert_eq!(canceled.metadata["a2a_action"], json!("cancel"));
    assert_eq!(canceled.sender_mailbox_id, mbx_a.id);

    // Outbox event has canonical schema_version == "1" and an audit entry was recorded.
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

    // Archived sender is rejected with 410 Gone on cancel_a2a_task.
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
async fn approvals_audit_and_account_discovery_enforce_cross_plane_isolation() {
    let h = build_harness(MailDriverCapabilities::default()).await;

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

    // Human-kind principal with AgentMailOnly preset sees zero approvals, cursors, or accounts.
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
    assert!(
        ws_hao
            .list_visible_account_capabilities()
            .await
            .unwrap()
            .is_empty()
    );

    // Write-only human principal (MAIL_SEND without MAIL_READ) still discovers its visible accounts.
    let mut write_only = make_principal(
        "write-only-human",
        ActorKind::AiAgent,
        PermissionPreset::Custom,
        SendMode::Autonomous,
    );
    write_only.policy.allow_extra = PermissionSet::MAIL_SEND;
    let visible_for_write_only = h
        .engine
        .scope(&write_only)
        .list_visible_account_capabilities()
        .await
        .unwrap();
    assert_eq!(visible_for_write_only.len(), 1);
    assert_eq!(visible_for_write_only[0].0.id, h.account.id);

    // Other AI agent querying limit=1 never receives an unfiltered cursor for invisible approvals.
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

    // AgentMailOnly passing account_id gets uniform 403 policy.human_plane_denied.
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

    // Instance-layer human-plane denial accurately reports PolicyLayerKind::Instance and instance wording.
    h.engine
        .set_instance_policy(PolicyLayer::from_preset(PermissionPreset::AgentMailOnly));
    let inst_err = h
        .engine
        .scope(&human_requester)
        .audit()
        .list_audit(None, Some(h.account.id), 1, None)
        .await
        .unwrap_err();
    assert!(matches!(
        inst_err,
        CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Instance,
            ref code,
            ref detail,
            ..
        } if code == "policy.human_plane_denied" && detail.contains("instance layer")
    ));

    let audit_page = ws_hao
        .audit()
        .list_audit(None, None, 1, None)
        .await
        .unwrap();
    assert!(audit_page.items.is_empty());
    assert!(audit_page.next_cursor.is_none());
}

#[tokio::test]
async fn ack_and_nack_for_mailbox_reject_mailbox_mismatch_with_audit() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let alice = agent_principal("alice");
    let ws = h.engine.scope(&alice);
    let mbx_a = enable_mbx(&ws, "alice-a", AgentRuntimeKind::Codex, "s-a").await;
    let mbx_b = enable_mbx(&ws, "alice-b", AgentRuntimeKind::Claude, "s-b").await;

    let sent = ws
        .agent_mail()
        .send_message(base_send_input(mbx_a.id, vec!["@alice-b".to_owned()]))
        .await
        .unwrap();
    let del_id = sent.deliveries[0].id;

    // Passing the wrong owned mailbox_id is denied and audited.
    assert_policy_denied(
        ws.agent_mail()
            .ack_delivery_for_mailbox(del_id, Some(mbx_a.id))
            .await,
        "policy.agent_delivery_mailbox_mismatch",
    );
    assert_policy_denied(
        ws.agent_mail()
            .nack_delivery_for_mailbox(del_id, Some("wrong".to_owned()), Some(mbx_a.id))
            .await,
        "policy.agent_delivery_mailbox_mismatch",
    );

    let audits = ws.audit().list_audit(None, None, 50, None).await.unwrap();
    assert!(
        audits
            .items
            .iter()
            .any(|a| !a.allowed && a.resource_id.as_deref() == Some(&del_id.to_string()))
    );

    // Passing the matching recipient mailbox_id succeeds.
    let acked = ws
        .agent_mail()
        .ack_delivery_for_mailbox(del_id, Some(mbx_b.id))
        .await
        .unwrap();
    assert_eq!(acked.id, del_id);
}
