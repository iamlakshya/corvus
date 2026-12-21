//! Integration tests for reply-aware scheduled send cancellation and
//! `process_due_scheduled_sends` worker execution (dispatch, undo cancellation,
//! human vs automated/self reply checks, permanent `Rejected` failure, transient
//! exponential retry backoff, post-dot `AmbiguousSend` -> `MaybeSent`, and
//! non-send automation coexistence).

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use chrono::{Duration, Utc};
use core_model::{
    ActorKind, AutoReplySafety, EmailAddress, MessageCategory, PermissionPreset, SendMode,
    SnoozeState, ThreadId,
};
use engine::{
    DraftInput, DriverError, MailDriverCapabilities, ReplyMailRequest, SendMailOutcome,
    SendMailRequest, SendOptions, ServerQuirkProfile, process_due_scheduled_sends,
    wake_due_snoozes,
};
use storage_core::{AutomationKind, AutomationState, ScheduledAutomation};

use common::{build_harness, make_message, make_principal};

#[tokio::test]
async fn scheduled_send_dispatches_when_due_files_sent_copy_and_deletes_draft() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();

    let draft = mail
        .create_draft(DraftInput {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Scheduled Draft".to_owned(),
            body_markdown: "Sending later from drafts.".to_owned(),
            ..DraftInput::default()
        })
        .await
        .unwrap();

    let run_at = Utc::now() + Duration::minutes(10);
    let scheduled = mail
        .send_draft(
            draft.id,
            SendOptions {
                send_at: Some(run_at),
                ..SendOptions::default()
            },
        )
        .await
        .unwrap();

    let (automation_id, message_id) = match scheduled {
        SendMailOutcome::Scheduled {
            automation_id,
            message_id,
            ..
        } => (automation_id, message_id),
        other => panic!("expected Scheduled, got {other:?}"),
    };

    // Before run_at: nothing is claimed or dispatched.
    let early =
        process_due_scheduled_sends(&h.engine, "worker-1", run_at - Duration::seconds(1), 10)
            .await
            .unwrap();
    assert_eq!(early.claimed, 0);
    assert_eq!(early.dispatched, 0);
    assert!(h.driver.sent_sends().is_empty());

    // At run_at: claimed, dispatched, Sent copy filed, draft deleted, event emitted.
    let report = process_due_scheduled_sends(&h.engine, "worker-1", run_at, 10)
        .await
        .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.cancelled_on_reply, 0);
    assert_eq!(report.maybe_sent, 0);
    assert_eq!(report.retried, 0);
    assert_eq!(report.failed, 0);

    let sent = h.driver.sent_sends();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload.message_id, message_id);
    assert_eq!(h.driver.appended_messages().len(), 1);

    let job = h
        .engine
        .storage()
        .workflows
        .get_automation(&automation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, AutomationState::Completed);

    // Linked draft was deleted after successful dispatch.
    assert!(
        h.engine
            .storage()
            .mail
            .get_draft(draft.id)
            .await
            .unwrap()
            .is_none()
    );

    let events = h
        .engine
        .storage()
        .outbox
        .list_events_after(0, 100)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "message.sent" && e.resource_id == message_id)
    );
}

#[tokio::test]
async fn undo_cancellation_before_deadline_prevents_worker_dispatch() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();

    let scheduled = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Oops wait".to_owned(),
            body_markdown: "Undo me!".to_owned(),
            options: SendOptions {
                undo_send_secs: Some(30),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    let (automation_id, run_at) = match scheduled {
        SendMailOutcome::Scheduled {
            automation_id,
            run_at,
            ..
        } => (automation_id, run_at),
        other => panic!("expected Scheduled, got {other:?}"),
    };

    assert!(mail.cancel_scheduled_send(&automation_id).await.unwrap());

    let report =
        process_due_scheduled_sends(&h.engine, "worker-undo", run_at + Duration::seconds(60), 10)
            .await
            .unwrap();
    assert_eq!(report.claimed, 0);
    assert_eq!(report.dispatched, 0);
    assert!(h.driver.sent_sends().is_empty());

    let job = h
        .engine
        .storage()
        .workflows
        .get_automation(&automation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, AutomationState::Cancelled);
}

#[tokio::test]
async fn cancel_if_replied_cancels_on_human_reply_and_keeps_draft_intact() {
    // Even with server-held send supported, `cancel_if_replied = true` must schedule locally.
    let caps = MailDriverCapabilities {
        supports_server_held_send: true,
        quirks: ServerQuirkProfile {
            max_held_send_secs: Some(60),
            ..ServerQuirkProfile::default()
        },
        ..MailDriverCapabilities::default()
    };
    let h = build_harness(caps).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );

    let tid = ThreadId::new_v7();
    let parent = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "maya@acme.dev",
        "Release check",
        Some("<rel-1@acme.dev>"),
        vec![],
        vec![],
        Utc::now() - Duration::minutes(10),
    );
    h.engine
        .storage()
        .mail
        .upsert_message(&parent)
        .await
        .unwrap();

    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();
    let draft = mail
        .create_draft(DraftInput {
            thread_id: Some(tid),
            in_reply_to_message_id: Some(parent.id),
            to: vec![EmailAddress::new("maya@acme.dev")],
            subject: "Re: Release check".to_owned(),
            body_markdown: "Following up unless you already answered.".to_owned(),
            ..DraftInput::default()
        })
        .await
        .unwrap();

    let scheduled = mail
        .send_draft(
            draft.id,
            SendOptions {
                undo_send_secs: Some(30),
                cancel_if_replied: true,
                ..SendOptions::default()
            },
        )
        .await
        .unwrap();

    let (automation_id, run_at) = match scheduled {
        SendMailOutcome::Scheduled {
            automation_id,
            run_at,
            ..
        } => (automation_id, run_at),
        other => panic!("expected local Scheduled when cancel_if_replied=true, got {other:?}"),
    };

    // Teammate Maya sends a genuine human reply AFTER the send was scheduled.
    let human_reply = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "maya@acme.dev",
        "Re: Release check",
        Some("<rel-2@acme.dev>"),
        vec!["<rel-1@acme.dev>"],
        vec!["<rel-1@acme.dev>"],
        Utc::now() + Duration::seconds(5),
    );
    h.engine
        .storage()
        .mail
        .upsert_message(&human_reply)
        .await
        .unwrap();

    let report =
        process_due_scheduled_sends(&h.engine, "worker-reply", run_at + Duration::seconds(1), 10)
            .await
            .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.cancelled_on_reply, 1);
    assert_eq!(report.dispatched, 0);
    assert!(h.driver.sent_sends().is_empty());

    let job = h
        .engine
        .storage()
        .workflows
        .get_automation(&automation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, AutomationState::Cancelled);

    // Linked draft MUST remain intact so the user sees it back in Drafts!
    assert!(
        h.engine
            .storage()
            .mail
            .get_draft(draft.id)
            .await
            .unwrap()
            .is_some()
    );

    let events = h
        .engine
        .storage()
        .outbox
        .list_events_after(0, 100)
        .await
        .unwrap();
    let cancel_event = events
        .iter()
        .find(|e| e.event_type == "outbox.cancelled_on_reply" && e.resource_id == automation_id)
        .expect("expected outbox.cancelled_on_reply event");
    assert_eq!(cancel_event.payload_json["automation_id"], automation_id);
    assert_eq!(cancel_event.payload_json["thread_id"], tid.to_string());
    assert_eq!(
        cancel_event.payload_json["reply_message_id"],
        human_reply.id.to_string()
    );
    assert_eq!(cancel_event.payload_json["draft_id"], draft.id.to_string());
}

#[tokio::test]
async fn cancel_if_replied_ignores_automated_ooo_and_self_sent_replies() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );

    let tid = ThreadId::new_v7();
    let parent = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "maya@acme.dev",
        "Design sign-off",
        Some("<design-1@acme.dev>"),
        vec![],
        vec![],
        Utc::now() - Duration::minutes(15),
    );
    h.engine
        .storage()
        .mail
        .upsert_message(&parent)
        .await
        .unwrap();

    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();
    let run_at = Utc::now() + Duration::minutes(5);
    let scheduled = mail
        .reply_to_message(
            parent.id,
            ReplyMailRequest {
                body_markdown: "Checking in on sign-off.".to_owned(),
                options: SendOptions {
                    send_at: Some(run_at),
                    cancel_if_replied: true,
                    ..SendOptions::default()
                },
                ..ReplyMailRequest::default()
            },
        )
        .await
        .unwrap();

    let automation_id = match scheduled {
        SendMailOutcome::Scheduled { automation_id, .. } => automation_id,
        other => panic!("expected Scheduled, got {other:?}"),
    };

    // 1. Automated OOO vacation reply after schedule time -> MUST be ignored.
    let mut ooo_msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "maya@acme.dev",
        "Automatic reply: Out of Office",
        Some("<ooo-1@acme.dev>"),
        vec!["<design-1@acme.dev>"],
        vec!["<design-1@acme.dev>"],
        Utc::now() + Duration::seconds(10),
    );
    ooo_msg.signals.category = MessageCategory::AutoReplyVacation;
    ooo_msg.signals.auto_reply_safety = AutoReplySafety {
        allowed: false,
        block_reasons: vec!["auto_submitted_replied".to_owned()],
        recommended_reply_target: None,
    };
    h.engine
        .storage()
        .mail
        .upsert_message(&ooo_msg)
        .await
        .unwrap();

    // 2. Self-sent message from account's own primary_email after schedule time -> MUST be ignored.
    let self_msg = make_message(
        h.account.id,
        tid,
        vec![h.sent_id],
        "alice@example.com",
        "Re: Design sign-off",
        Some("<self-1@example.com>"),
        vec!["<design-1@acme.dev>"],
        vec!["<design-1@acme.dev>"],
        Utc::now() + Duration::seconds(20),
    );
    h.engine
        .storage()
        .mail
        .upsert_message(&self_msg)
        .await
        .unwrap();

    let report = process_due_scheduled_sends(&h.engine, "worker-ooo", run_at, 10)
        .await
        .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.cancelled_on_reply, 0);
    assert_eq!(report.dispatched, 1);
    assert_eq!(h.driver.sent_sends().len(), 1);

    let job = h
        .engine
        .storage()
        .workflows
        .get_automation(&automation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, AutomationState::Completed);
}

#[tokio::test]
async fn permanent_driver_rejected_fails_immediately_without_retry() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();

    let run_at = Utc::now() + Duration::minutes(1);
    let SendMailOutcome::Scheduled { automation_id, .. } = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("invalid@example.com")],
            subject: "Will be rejected".to_owned(),
            body_markdown: "Permanent 5xx test".to_owned(),
            options: SendOptions {
                send_at: Some(run_at),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected Scheduled");
    };

    h.driver.fail_next_send_with(DriverError::Rejected {
        detail: "550 5.1.1 Recipient address rejected".to_owned(),
    });

    let report = process_due_scheduled_sends(&h.engine, "worker-rej", run_at, 10)
        .await
        .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.failed, 1);
    assert_eq!(report.retried, 0);
    assert_eq!(report.dispatched, 0);

    let job = h
        .engine
        .storage()
        .workflows
        .get_automation(&automation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, AutomationState::Failed);
    assert_eq!(job.attempt, 1);
    assert!(
        job.last_error
            .as_deref()
            .unwrap_or("")
            .contains("550 5.1.1 Recipient address rejected")
    );

    let events = h
        .engine
        .storage()
        .outbox
        .list_events_after(0, 100)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "outbox.failed" && e.resource_id == automation_id)
    );

    // Subsequent sweeps far in the future MUST NOT retry the permanently failed job.
    let later =
        process_due_scheduled_sends(&h.engine, "worker-rej", run_at + Duration::hours(24), 10)
            .await
            .unwrap();
    assert_eq!(later.claimed, 0);
    assert!(h.driver.sent_sends().is_empty());
}

#[tokio::test]
async fn transient_error_schedules_exponential_backoff_and_succeeds_or_exhausts_attempts() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();

    // Job A: fails transiently twice (30s, then 60s backoff), succeeds on attempt 3.
    let t0 = Utc::now() + Duration::minutes(1);
    let SendMailOutcome::Scheduled {
        automation_id: job_a_id,
        ..
    } = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Retry success".to_owned(),
            body_markdown: "Transient recovery".to_owned(),
            options: SendOptions {
                send_at: Some(t0),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected Scheduled");
    };

    // Attempt 1 fails transiently -> rescheduled for t0 + 30s.
    h.driver.fail_next_send_with(DriverError::Transient {
        detail: "421 try again later".to_owned(),
    });
    let r1 = process_due_scheduled_sends(&h.engine, "worker-retry", t0, 10)
        .await
        .unwrap();
    assert_eq!(r1.claimed, 1);
    assert_eq!(r1.retried, 1);
    assert_eq!(r1.failed, 0);

    let after_1 = h
        .engine
        .storage()
        .workflows
        .get_automation(&job_a_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_1.state, AutomationState::Pending);
    assert_eq!(after_1.attempt, 1);
    assert_eq!(after_1.run_at, t0 + Duration::seconds(30));

    // Too early (29s) -> nothing claimed.
    let too_early =
        process_due_scheduled_sends(&h.engine, "worker-retry", t0 + Duration::seconds(29), 10)
            .await
            .unwrap();
    assert_eq!(too_early.claimed, 0);

    // Attempt 2 at t0 + 30s fails transiently -> rescheduled for +60s (t0 + 90s).
    h.driver.fail_next_send_with(DriverError::Transport {
        detail: "connection reset".to_owned(),
    });
    let r2 = process_due_scheduled_sends(&h.engine, "worker-retry", t0 + Duration::seconds(30), 10)
        .await
        .unwrap();
    assert_eq!(r2.retried, 1);
    let after_2 = h
        .engine
        .storage()
        .workflows
        .get_automation(&job_a_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_2.attempt, 2);
    assert_eq!(after_2.run_at, t0 + Duration::seconds(90));

    // Attempt 3 at t0 + 90s succeeds!
    let r3 = process_due_scheduled_sends(&h.engine, "worker-retry", t0 + Duration::seconds(90), 10)
        .await
        .unwrap();
    assert_eq!(r3.dispatched, 1);
    let after_3 = h
        .engine
        .storage()
        .workflows
        .get_automation(&job_a_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_3.state, AutomationState::Completed);
    assert_eq!(h.driver.sent_sends().len(), 1);

    // Job B: fails transiently on all 3 attempts -> permanently fails on attempt 3.
    let t_b = Utc::now() + Duration::hours(1);
    let SendMailOutcome::Scheduled {
        automation_id: job_b_id,
        ..
    } = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Exhaust retries".to_owned(),
            body_markdown: "Always transient".to_owned(),
            options: SendOptions {
                send_at: Some(t_b),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected Scheduled");
    };

    for (step, ts) in [
        (1, t_b),
        (2, t_b + Duration::seconds(30)),
        (3, t_b + Duration::seconds(90)),
    ] {
        h.driver.fail_next_send_with(DriverError::Transient {
            detail: format!("transient failure #{step}"),
        });
        let rep = process_due_scheduled_sends(&h.engine, "worker-retry", ts, 10)
            .await
            .unwrap();
        if step < 3 {
            assert_eq!(rep.retried, 1);
            assert_eq!(rep.failed, 0);
        } else {
            assert_eq!(rep.retried, 0);
            assert_eq!(rep.failed, 1);
        }
    }

    let final_b = h
        .engine
        .storage()
        .workflows
        .get_automation(&job_b_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(final_b.state, AutomationState::Failed);
    assert_eq!(final_b.attempt, 3);
}

#[tokio::test]
async fn ambiguous_send_transitions_to_maybe_sent_without_retrying() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();

    let run_at = Utc::now() + Duration::minutes(2);
    let SendMailOutcome::Scheduled { automation_id, .. } = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Post-dot timeout".to_owned(),
            body_markdown: "Ambiguous delivery".to_owned(),
            options: SendOptions {
                send_at: Some(run_at),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected Scheduled");
    };

    h.driver.fail_next_send_with(DriverError::AmbiguousSend {
        reason: "TCP reset after SMTP DATA dot".to_owned(),
    });

    let report = process_due_scheduled_sends(&h.engine, "worker-ambig", run_at, 10)
        .await
        .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.maybe_sent, 1);
    assert_eq!(report.retried, 0);
    assert_eq!(report.failed, 0);
    assert_eq!(report.dispatched, 0);

    let job = h
        .engine
        .storage()
        .workflows
        .get_automation(&automation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, AutomationState::MaybeSent);

    let events = h
        .engine
        .storage()
        .outbox
        .list_events_after(0, 100)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "outbox.maybe_sent" && e.resource_id == automation_id)
    );

    // Must NEVER auto-retry a MaybeSent job.
    let followup =
        process_due_scheduled_sends(&h.engine, "worker-ambig", run_at + Duration::hours(12), 10)
            .await
            .unwrap();
    assert_eq!(followup.claimed, 0);
    assert!(h.driver.sent_sends().is_empty());
}

#[tokio::test]
async fn non_send_automations_are_retired_when_done_or_released_when_active() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );

    // Seed a thread and snooze it so an `UnsnoozeThread` automation row is enqueued.
    let tid = ThreadId::new_v7();
    let msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "maya@acme.dev",
        "Snooze coexistence",
        Some("<snz-1@acme.dev>"),
        vec![],
        vec![],
        Utc::now() - Duration::minutes(5),
    );
    h.engine.storage().mail.upsert_message(&msg).await.unwrap();

    let snooze_until = Utc::now() + Duration::seconds(20);
    let snooze = h
        .engine
        .scope(&human)
        .workflows(h.account.id)
        .await
        .unwrap()
        .snooze_thread(tid, snooze_until, true)
        .await
        .unwrap();
    assert_eq!(snooze.state, SnoozeState::Active);

    // Also enqueue an unrelated `RenewWatch` automation that is due now.
    let watch_id = "aut_watch_test_1".to_owned();
    let now = Utc::now();
    h.engine
        .storage()
        .workflows
        .enqueue_automation(&ScheduledAutomation {
            id: watch_id.clone(),
            account_id: h.account.id,
            kind: AutomationKind::RenewWatch,
            state: AutomationState::Pending,
            run_at: now - Duration::seconds(1),
            payload_json: serde_json::json!({ "topic": "projects/demo/topics/mail" }),
            attempt: 0,
            max_attempts: 3,
            claim_token: None,
            claim_expires_at: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    // Wake due snoozes first (just like WorkerLoop::tick_once), then run scheduled sends.
    let check_time = snooze_until + Duration::seconds(5);
    let woken = wake_due_snoozes(&h.engine, check_time, 100).await.unwrap();
    assert_eq!(woken.len(), 1);

    // Enqueue one real scheduled send due at `check_time`.
    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();
    let SendMailOutcome::Scheduled {
        automation_id: send_id,
        ..
    } = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Alongside snooze".to_owned(),
            body_markdown: "Should dispatch cleanly".to_owned(),
            options: SendOptions {
                send_at: Some(check_time),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected Scheduled");
    };

    let report = process_due_scheduled_sends(&h.engine, "worker-mixed", check_time, 50)
        .await
        .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.dispatched, 1);

    let send_job = h
        .engine
        .storage()
        .workflows
        .get_automation(&send_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(send_job.state, AutomationState::Completed);

    // Unrelated RenewWatch automation was preserved as Pending with attempt == 0!
    let watch_job = h
        .engine
        .storage()
        .workflows
        .get_automation(&watch_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(watch_job.state, AutomationState::Pending);
    assert_eq!(watch_job.attempt, 0);
}
