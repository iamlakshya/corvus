//! Reply-aware scheduled sends check the provider for replies before they go out.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use chrono::{DateTime, Duration, Utc};
use core_model::{
    ActorKind, EmailAddress, Message, PermissionPreset, Principal, ResourceDomain, SendMode,
    ThreadId,
};
use engine::{
    DraftInput, DriverError, MailDriverCapabilities, SendMailOutcome, SendOptions,
    process_due_scheduled_sends,
};

use common::{TestHarness, build_harness, make_message, make_principal};

struct Scheduled {
    h: TestHarness,
    run_at: DateTime<Utc>,
    /// A reply that has reached the provider but not the local copy.
    reply: Message,
}

async fn schedule_follow_up(cancel_if_replied: bool) -> Scheduled {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human: Principal = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let thread_id = ThreadId::new_v7();
    let message = |subject: &str, rfc_id: &str, refs: Vec<&str>, at| {
        make_message(
            h.account.id,
            thread_id,
            vec![h.inbox_id],
            "maya@acme.dev",
            subject,
            Some(rfc_id),
            refs.clone(),
            refs,
            at,
        )
    };
    let parent = message(
        "Release check",
        "<rel-1@acme.dev>",
        vec![],
        Utc::now() - Duration::minutes(10),
    );
    let reply = message(
        "Re: Release check",
        "<rel-2@acme.dev>",
        vec!["<rel-1@acme.dev>"],
        Utc::now() + Duration::seconds(5),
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
            thread_id: Some(thread_id),
            in_reply_to_message_id: Some(parent.id),
            to: vec![EmailAddress::new("maya@acme.dev")],
            subject: "Re: Release check".to_owned(),
            body_markdown: "Following up unless you already answered.".to_owned(),
            ..DraftInput::default()
        })
        .await
        .unwrap();
    let outcome = mail
        .send_draft(
            draft.id,
            SendOptions {
                undo_send_secs: Some(30),
                cancel_if_replied,
                ..SendOptions::default()
            },
        )
        .await
        .unwrap();
    let SendMailOutcome::Scheduled { run_at, .. } = outcome else {
        panic!("expected a scheduled send, got {outcome:?}");
    };
    Scheduled { h, run_at, reply }
}

#[tokio::test]
async fn reply_still_at_the_provider_cancels_the_send() {
    let s = schedule_follow_up(true).await;
    s.h.driver
        .deliver_on_next_sync(s.h.engine.storage().clone(), s.reply);

    let report =
        process_due_scheduled_sends(&s.h.engine, "worker", s.run_at + Duration::seconds(1), 10)
            .await
            .unwrap();

    assert_eq!((report.cancelled_on_reply, report.dispatched), (1, 0));
    assert!(s.h.driver.sent_sends().is_empty());
}

#[tokio::test]
async fn send_goes_out_when_the_provider_cannot_be_checked() {
    let s = schedule_follow_up(true).await;
    s.h.driver.fail_next_sync_with(DriverError::Transient {
        detail: "provider unavailable".to_owned(),
    });

    let report =
        process_due_scheduled_sends(&s.h.engine, "worker", s.run_at + Duration::seconds(1), 10)
            .await
            .unwrap();

    assert_eq!((report.cancelled_on_reply, report.dispatched), (0, 1));
}

#[tokio::test]
async fn ordinary_scheduled_send_does_not_sync_first() {
    let s = schedule_follow_up(false).await;

    let report =
        process_due_scheduled_sends(&s.h.engine, "worker", s.run_at + Duration::seconds(1), 10)
            .await
            .unwrap();

    assert_eq!(report.dispatched, 1);
    assert_eq!(s.h.driver.sync_calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn reply_check_waits_for_a_sync_already_running_elsewhere() {
    let s = schedule_follow_up(true).await;
    let storage = s.h.engine.storage().clone();
    let account_id = s.h.account.id;
    s.h.driver.deliver_on_next_sync(storage.clone(), s.reply);
    let lease = storage
        .workflows
        .acquire_sync_lease(
            account_id,
            ResourceDomain::Mail,
            "other-worker",
            Utc::now(),
            60,
        )
        .await
        .unwrap()
        .unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        storage
            .workflows
            .release_sync_lease(
                account_id,
                ResourceDomain::Mail,
                "other-worker",
                lease.lease_epoch,
            )
            .await
            .unwrap();
    });

    let report =
        process_due_scheduled_sends(&s.h.engine, "worker", s.run_at + Duration::seconds(1), 10)
            .await
            .unwrap();

    assert_eq!((report.cancelled_on_reply, report.dispatched), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn timed_out_reply_check_sends_and_leaves_the_account_free_to_sync() {
    let s = schedule_follow_up(true).await;
    s.h.driver.hang_syncs();

    let report =
        process_due_scheduled_sends(&s.h.engine, "worker", s.run_at + Duration::seconds(1), 10)
            .await
            .unwrap();
    assert_eq!(report.dispatched, 1);

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let lease =
        s.h.engine
            .storage()
            .workflows
            .acquire_sync_lease(
                s.h.account.id,
                ResourceDomain::Mail,
                "other-worker",
                Utc::now(),
                60,
            )
            .await
            .unwrap();
    assert!(
        lease.is_some(),
        "the abandoned check must release its lease"
    );
}
