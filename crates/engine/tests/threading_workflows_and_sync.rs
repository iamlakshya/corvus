#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use chrono::{Duration, Utc};
use core_model::{
    ActorKind, AutoReplySafety, MessageCategory, PermissionPreset, ReplyReminderState,
    ResourceDomain, SendMode, SnoozeState, ThreadId,
};
use engine::{
    MailDriverCapabilities, SyncBatch, SyncSupervisor, ThreadMatchKind, ThreadResolutionInput,
    ThreadResolver, auto_unsnooze_on_incoming_reply, check_due_reminders, disarm_on_human_reply,
    wake_due_snoozes,
};

use common::{build_harness, make_message, make_principal};

#[tokio::test]
async fn jwz_lite_links_out_of_order_siblings_and_late_parent_across_inbox_and_sent() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let now = Utc::now();

    // Sibling 1 arrives in Inbox FIRST (parent <root@example.com> has NOT arrived yet).
    let res_sib1 = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: Some("<sib1@example.com>".to_owned()),
            in_reply_to: vec!["<root@example.com>".to_owned()],
            references: vec!["<root@example.com>".to_owned()],
            subject: Some("Re: Architecture Review".to_owned()),
            timestamp: now - Duration::minutes(5),
        },
    )
    .await
    .unwrap();
    assert_eq!(res_sib1.match_kind, ThreadMatchKind::NewThread);

    let sib1 = make_message(
        h.account.id,
        res_sib1.thread_id,
        vec![h.inbox_id],
        "bob@example.com",
        "Re: Architecture Review",
        Some("<sib1@example.com>"),
        vec!["<root@example.com>"],
        vec!["<root@example.com>"],
        now - Duration::minutes(5),
    );
    h.engine.storage().mail.upsert_message(&sib1).await.unwrap();

    // Sibling 2 arrives in Sent (different folder!), sharing <root@example.com> in References.
    let res_sib2 = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: Some("<sib2@example.com>".to_owned()),
            in_reply_to: vec!["<root@example.com>".to_owned()],
            references: vec!["<root@example.com>".to_owned()],
            subject: Some("Re: Architecture Review".to_owned()),
            timestamp: now - Duration::minutes(3),
        },
    )
    .await
    .unwrap();
    assert_eq!(res_sib2.match_kind, ThreadMatchKind::ReferenceGraph);
    assert_eq!(res_sib2.thread_id, res_sib1.thread_id);

    let sib2 = make_message(
        h.account.id,
        res_sib2.thread_id,
        vec![h.sent_id],
        "alice@example.com",
        "Re: Architecture Review",
        Some("<sib2@example.com>"),
        vec!["<root@example.com>"],
        vec!["<root@example.com>"],
        now - Duration::minutes(3),
    );
    h.engine.storage().mail.upsert_message(&sib2).await.unwrap();

    // Finally, the root parent arrives LAST in Archive! Links to the exact same thread!
    let res_root = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: Some("<root@example.com>".to_owned()),
            in_reply_to: vec![],
            references: vec![],
            subject: Some("Architecture Review".to_owned()),
            timestamp: now - Duration::minutes(10),
        },
    )
    .await
    .unwrap();
    assert_eq!(res_root.match_kind, ThreadMatchKind::ReferenceGraph);
    assert_eq!(res_root.thread_id, res_sib1.thread_id);
}

#[tokio::test]
async fn jwz_lite_refuses_subject_only_smearing_of_unrelated_invoices_but_links_re_within_14_days()
{
    let h = build_harness(MailDriverCapabilities::default()).await;
    let now = Utc::now();

    let inv1_tid = ThreadId::new_v7();
    let inv1 = make_message(
        h.account.id,
        inv1_tid,
        vec![h.inbox_id],
        "billing@vendor-a.example",
        "Invoice",
        Some("<inv-1@vendor-a.example>"),
        vec![],
        vec![],
        now - Duration::days(2),
    );
    h.engine.storage().mail.upsert_message(&inv1).await.unwrap();

    // Second standalone "Invoice" (NO reply marker, NO References) MUST NOT smear into inv1_tid!
    let inv2_res = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: Some("<inv-2@vendor-b.example>".to_owned()),
            in_reply_to: vec![],
            references: vec![],
            subject: Some("Invoice".to_owned()),
            timestamp: now - Duration::days(1),
        },
    )
    .await
    .unwrap();
    assert_eq!(inv2_res.match_kind, ThreadMatchKind::NewThread);
    assert_ne!(inv2_res.thread_id, inv1_tid);

    // Reply-marked "Re: Invoice" within 14 days (even with broken client stripping References) DOES link!
    let reply_within_14d = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: Some("<inv-reply@example.com>".to_owned()),
            in_reply_to: vec![],
            references: vec![],
            subject: Some("Re: Invoice".to_owned()),
            timestamp: now,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        reply_within_14d.match_kind,
        ThreadMatchKind::SubjectFallback
    );
    assert_eq!(reply_within_14d.thread_id, inv1_tid);

    // Reply-marked "Re: Invoice" 20 days later (> 14-day window) starts a new thread.
    let reply_after_20d = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: Some("<inv-late@example.com>".to_owned()),
            in_reply_to: vec![],
            references: vec![],
            subject: Some("Re: Invoice".to_owned()),
            timestamp: now + Duration::days(20),
        },
    )
    .await
    .unwrap();
    assert_eq!(reply_after_20d.match_kind, ThreadMatchKind::NewThread);
    assert_ne!(reply_after_20d.thread_id, inv1_tid);
}

#[tokio::test]
async fn server_threading_uses_native_server_thread_id_when_enabled() {
    let h = build_harness(MailDriverCapabilities {
        server_threading: true,
        ..MailDriverCapabilities::default()
    })
    .await;
    let now = Utc::now();

    let first = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: true,
            server_thread_id: Some("gmail-thd-999".to_owned()),
            rfc_message_id: Some("<a@example.com>".to_owned()),
            in_reply_to: vec![],
            references: vec![],
            subject: Some("Topic A".to_owned()),
            timestamp: now,
        },
    )
    .await
    .unwrap();
    assert_eq!(first.match_kind, ThreadMatchKind::ServerThreadId);

    // Completely different subject and no References, but identical server_thread_id!
    let second = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: true,
            server_thread_id: Some("gmail-thd-999".to_owned()),
            rfc_message_id: Some("<b@example.com>".to_owned()),
            in_reply_to: vec![],
            references: vec![],
            subject: Some("Changed Subject".to_owned()),
            timestamp: now + Duration::hours(1),
        },
    )
    .await
    .unwrap();
    assert_eq!(second.match_kind, ThreadMatchKind::ServerThreadId);
    assert_eq!(second.thread_id, first.thread_id);
}

#[tokio::test]
async fn snooze_wake_due_and_auto_unsnooze_on_incoming_reply() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let wf = h
        .engine
        .scope(&human)
        .workflows(h.account.id)
        .await
        .unwrap();

    // Thread 1: wakes when snooze_until is reached.
    let tid1 = ThreadId::new_v7();
    let m1 = make_message(
        h.account.id,
        tid1,
        vec![h.inbox_id],
        "bob@example.com",
        "Follow up tomorrow",
        Some("<snz1@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine.storage().mail.upsert_message(&m1).await.unwrap();

    let snooze_until = Utc::now() + Duration::hours(4);
    let snz1 = wf.snooze_thread(tid1, snooze_until, true).await.unwrap();
    assert_eq!(snz1.state, SnoozeState::Active);
    // Message removed from Inbox while snoozed!
    assert!(
        !h.engine
            .storage()
            .mail
            .get_message(m1.id)
            .await
            .unwrap()
            .unwrap()
            .container_ids
            .contains(&h.inbox_id)
    );

    let woken = wake_due_snoozes(&h.engine, snooze_until + Duration::seconds(1), 50)
        .await
        .unwrap();
    assert_eq!(woken.len(), 1);
    assert_eq!(woken[0].state, SnoozeState::UnsnoozedDue);
    assert!(
        h.engine
            .storage()
            .mail
            .get_message(m1.id)
            .await
            .unwrap()
            .unwrap()
            .container_ids
            .contains(&h.inbox_id)
    );

    // Thread 2: auto-unsnoozes early when an incoming reply arrives!
    let tid2 = ThreadId::new_v7();
    let m2 = make_message(
        h.account.id,
        tid2,
        vec![h.inbox_id],
        "carol@example.com",
        "Waiting on Carol",
        Some("<snz2@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine.storage().mail.upsert_message(&m2).await.unwrap();
    let snz2 = wf
        .snooze_thread(tid2, Utc::now() + Duration::days(3), true)
        .await
        .unwrap();

    let reply = make_message(
        h.account.id,
        tid2,
        vec![h.inbox_id],
        "carol@example.com",
        "Re: Waiting on Carol",
        Some("<snz2-reply@example.com>"),
        vec!["<snz2@example.com>"],
        vec!["<snz2@example.com>"],
        Utc::now(),
    );
    h.engine
        .storage()
        .mail
        .upsert_message(&reply)
        .await
        .unwrap();

    let early_woken = auto_unsnooze_on_incoming_reply(&h.engine, &reply)
        .await
        .unwrap();
    assert_eq!(early_woken.len(), 1);
    assert_eq!(early_woken[0].id, snz2.id);
    assert_eq!(early_woken[0].state, SnoozeState::UnsnoozedReply);
    assert!(
        h.engine
            .storage()
            .mail
            .get_message(m2.id)
            .await
            .unwrap()
            .unwrap()
            .container_ids
            .contains(&h.inbox_id)
    );
}

#[tokio::test]
async fn reply_reminder_ignores_automated_ooo_reply_and_disarms_on_human_reply() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let wf = h
        .engine
        .scope(&human)
        .workflows(h.account.id)
        .await
        .unwrap();

    let tid = ThreadId::new_v7();
    let sent_msg = make_message(
        h.account.id,
        tid,
        vec![h.sent_id],
        "alice@example.com",
        "Checking in",
        Some("<sent-1@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine
        .storage()
        .mail
        .upsert_message(&sent_msg)
        .await
        .unwrap();

    let remind_at = Utc::now() + Duration::days(2);
    let rem = wf.arm_reply_reminder(sent_msg.id, remind_at).await.unwrap();
    assert_eq!(rem.state, ReplyReminderState::Armed);

    // Automated OOO vacation reply arrives -> MUST BE IGNORED (reminder stays Armed)!
    let mut ooo_reply = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "bob@example.com",
        "Re: Checking in (Out of Office)",
        Some("<ooo-1@example.com>"),
        vec!["<sent-1@example.com>"],
        vec!["<sent-1@example.com>"],
        Utc::now(),
    );
    ooo_reply.signals.category = MessageCategory::AutoReplyVacation;
    ooo_reply.signals.auto_reply_safety = AutoReplySafety {
        allowed: false,
        block_reasons: vec!["auto_submitted".to_owned()],
        recommended_reply_target: None,
    };

    let after_ooo = disarm_on_human_reply(&h.engine, &ooo_reply).await.unwrap();
    assert!(after_ooo.is_empty());
    let still_armed = h
        .engine
        .storage()
        .workflows
        .get_reply_reminder(&rem.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_armed.state, ReplyReminderState::Armed);

    // Genuine human reply arrives -> DISARMS the reminder!
    let human_reply = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "bob@example.com",
        "Re: Checking in",
        Some("<human-reply@example.com>"),
        vec!["<sent-1@example.com>"],
        vec!["<sent-1@example.com>"],
        Utc::now(),
    );
    let disarmed = disarm_on_human_reply(&h.engine, &human_reply)
        .await
        .unwrap();
    assert_eq!(disarmed.len(), 1);
    assert_eq!(disarmed[0].state, ReplyReminderState::Replied);

    // Arm a second reminder that receives no reply and fires when due.
    let rem2 = wf
        .arm_reply_reminder(sent_msg.id, Utc::now() + Duration::hours(1))
        .await
        .unwrap();
    let fired = check_due_reminders(&h.engine, Utc::now() + Duration::hours(2), 50)
        .await
        .unwrap();
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].id, rem2.id);
    assert_eq!(fired[0].state, ReplyReminderState::Triggered);
}

#[tokio::test]
async fn blocked_sender_turns_away_mail_and_supports_undo() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let ws = h.engine.scope(&human);
    let wf = ws.workflows(h.account.id).await.unwrap();

    let audit_id = wf.block_sender("Spammer@Evil.Example").await.unwrap();
    assert_eq!(
        wf.list_blocked_senders().await.unwrap(),
        vec!["spammer@evil.example".to_owned()]
    );

    let tid = ThreadId::new_v7();
    let msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "spammer@evil.example",
        "Buy now",
        None,
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine.storage().mail.upsert_message(&msg).await.unwrap();

    assert!(wf.turn_away_if_blocked(msg.id).await.unwrap());
    let updated = h
        .engine
        .storage()
        .mail
        .get_message(msg.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.container_ids, vec![h.trash_id]);

    // Undo block_sender removes address from blocked list!
    ws.audit().undo_audit(audit_id).await.unwrap();
    assert!(wf.list_blocked_senders().await.unwrap().is_empty());
}

#[tokio::test]
async fn sync_supervisor_coalescing_lease_runs_second_pass_immediately_on_mid_sync_wakeup() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let supervisor = SyncSupervisor::new(
        h.engine.storage().clone(),
        Arc::clone(&h.drivers),
        Arc::clone(h.engine.runtime()),
        "worker-1",
    );

    // Trigger an initial wakeup before the sync begins.
    let seq1 = supervisor
        .notify_wakeup(h.account.id, ResourceDomain::Mail)
        .await
        .unwrap();
    assert_eq!(seq1, 1);

    let pass_counter = Arc::new(AtomicU32::new(0));
    let sup_clone = supervisor.clone();
    let acc_id = h.account.id;
    let counter_clone = Arc::clone(&pass_counter);

    let outcome = supervisor
        .run_coalesced_sync(acc_id, ResourceDomain::Mail, move |_epoch, prev_cp| {
            let sup = sup_clone.clone();
            let counter = Arc::clone(&counter_clone);
            async move {
                let pass = counter.fetch_add(1, Ordering::SeqCst) + 1;
                if pass == 1 {
                    // Simulate a push notification arriving MID-SYNC!
                    let seq2 = sup
                        .notify_wakeup(acc_id, ResourceDomain::Mail)
                        .await
                        .unwrap();
                    assert_eq!(seq2, 2);
                }
                Ok(SyncBatch {
                    next_checkpoint: Some(format!(
                        "{}->pass-{pass}",
                        prev_cp.unwrap_or_else(|| "init".to_owned())
                    )),
                    has_more: false,
                    upserted_count: 1,
                    deleted_count: 0,
                })
            }
        })
        .await
        .unwrap()
        .expect("lease acquired");

    // Because pending_wakeup_seq incremented mid-pass-1, supervisor MUST immediately run pass 2!
    assert_eq!(outcome.passes_executed, 2);
    assert_eq!(pass_counter.load(Ordering::SeqCst), 2);
    assert_eq!(outcome.pending_wakeup_seq, 2);
    assert_eq!(outcome.processed_wakeup_seq, 2);
    assert_eq!(
        outcome.final_checkpoint.as_deref(),
        Some("init->pass-1->pass-2")
    );
}
