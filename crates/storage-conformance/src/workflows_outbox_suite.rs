use chrono::Duration;
use core_model::{
    AccountId, AutoReplyConfig, ContainerId, EventSeqId, MailRule, MessageId, ReplyReminder,
    ReplyReminderState, ResourceDomain, RuleAction, RuleCondition, RuleField, RuleId,
    RuleMatchMode, RuleOp, SnoozeRecord, SnoozeState, ThreadId, WebhookId,
};
use serde_json::json;
use storage_core::{
    AutomationKind, AutomationState, NewOutboxEvent, ScheduledAutomation, ServerRuleMirror,
    StorageBundle, SyncCheckpoint, WebhookDelivery, WebhookDeliveryOutcome, WebhookDeliveryState,
    WebhookPayloadMode, WebhookSubscription,
};

use crate::{must, must_some, seed_account, ts};

/// Exercises all [`storage_core::WorkflowAndLeaseStore`] and
/// [`storage_core::EventOutboxStore`] contracts.
pub async fn run_workflows_outbox_suite(bundle: &StorageBundle) {
    let account = seed_account(bundle, "workflows@example.com", Vec::new()).await;
    test_rules_auto_reply_snoozes_and_checkpoints(bundle, account.id).await;
    test_fenced_sync_leases_and_wakeups(bundle, account.id).await;
    test_scheduled_automations(bundle, account.id).await;
    test_outbox_and_webhook_deliveries(bundle, account.id).await;
}

async fn test_rules_auto_reply_snoozes_and_checkpoints(
    bundle: &StorageBundle,
    account_id: AccountId,
) {
    let base = ts(1_735_040_000);
    let r1 = MailRule {
        id: RuleId::new_v7(),
        account_id,
        name: "Archive newsletters".to_owned(),
        enabled: true,
        priority: 0,
        match_mode: RuleMatchMode::All,
        conditions: vec![RuleCondition {
            field: RuleField::ListId,
            op: RuleOp::Exists,
            value: String::new(),
            case_sensitive: false,
        }],
        actions: vec![RuleAction::MarkRead, RuleAction::Archive],
        stop_processing: true,
        offload_to_server: true,
        created_at: base,
        updated_at: base,
    };
    let r2 = MailRule {
        id: RuleId::new_v7(),
        name: "Star VIP".to_owned(),
        priority: 1,
        actions: vec![RuleAction::Star],
        stop_processing: false,
        ..r1.clone()
    };
    must(bundle.workflows.upsert_rule(&r1).await, "upsert r1");
    must(bundle.workflows.upsert_rule(&r2).await, "upsert r2");
    assert_eq!(
        must(bundle.workflows.get_rule(r1.id).await, "get_rule"),
        Some(r1.clone())
    );

    // Reorder rules: r2 before r1
    must(
        bundle
            .workflows
            .reorder_rules(account_id, &[r2.id, r1.id])
            .await,
        "reorder_rules",
    );
    let ordered = must(
        bundle.workflows.list_rules(account_id).await,
        "list_rules reordered",
    );
    assert_eq!(ordered.len(), 2);
    assert_eq!(ordered[0].id, r2.id);
    assert_eq!(ordered[1].id, r1.id);

    // ServerRuleMirror
    let mirror = ServerRuleMirror {
        account_id,
        rule_id: r1.id,
        remote_rule_id: "sieve:rule-1".to_owned(),
        synced_hash: "h123".to_owned(),
        synced_at: base,
    };
    must(
        bundle.workflows.upsert_server_rule_mirror(&mirror).await,
        "upsert_server_rule_mirror",
    );
    assert_eq!(
        must(
            bundle.workflows.list_server_rule_mirrors(account_id).await,
            "list_server_rule_mirrors"
        ),
        vec![mirror]
    );
    assert!(must(
        bundle.workflows.delete_server_rule_mirror(r1.id).await,
        "delete_server_rule_mirror"
    ));
    assert!(must(
        bundle.workflows.delete_rule(r2.id).await,
        "delete_rule"
    ));

    // AutoReplyConfig CAS on saved_at
    let t1 = base;
    let t2 = base + Duration::seconds(30);
    let cfg1 = AutoReplyConfig {
        account_id,
        enabled: true,
        subject: "OOO".to_owned(),
        body_text: "Out until Monday".to_owned(),
        body_html: None,
        starts_at: Some(base),
        ends_at: Some(base + Duration::days(3)),
        contacts_only: true,
        internal_only: false,
        min_interval_days: 7,
        saved_at: t1,
    };
    assert!(must(
        bundle
            .workflows
            .compare_and_swap_auto_reply(&cfg1, None)
            .await,
        "cas auto_reply insert"
    ));
    // Second insert with expected=None MUST fail
    assert!(!must(
        bundle
            .workflows
            .compare_and_swap_auto_reply(&cfg1, None)
            .await,
        "cas auto_reply duplicate insert"
    ));
    // Stale saved_at MUST fail
    let cfg2 = AutoReplyConfig {
        body_text: "Updated OOO".to_owned(),
        saved_at: t2,
        ..cfg1.clone()
    };
    assert!(!must(
        bundle
            .workflows
            .compare_and_swap_auto_reply(&cfg2, Some(base - Duration::seconds(1)))
            .await,
        "cas auto_reply stale"
    ));
    // Matching saved_at MUST succeed
    assert!(must(
        bundle
            .workflows
            .compare_and_swap_auto_reply(&cfg2, Some(t1))
            .await,
        "cas auto_reply match"
    ));
    assert_eq!(
        must(
            bundle.workflows.get_auto_reply(account_id).await,
            "get_auto_reply"
        ),
        Some(cfg2)
    );

    // Snoozes & ReplyReminders
    let snooze = SnoozeRecord {
        id: format!("snz_{}", uuid::Uuid::now_v7()),
        account_id,
        thread_id: ThreadId::new_v7(),
        original_container_ids: vec![ContainerId::new_v7()],
        snooze_until: base + Duration::minutes(10),
        unsnooze_on_reply: true,
        state: SnoozeState::Active,
        created_at: base,
        updated_at: base,
    };
    must(
        bundle.workflows.upsert_snooze(&snooze).await,
        "upsert_snooze",
    );
    assert_eq!(
        must(bundle.workflows.get_snooze(&snooze.id).await, "get_snooze"),
        Some(snooze.clone())
    );
    let due_snz = must(
        bundle
            .workflows
            .list_due_snoozes(base + Duration::minutes(15), 10)
            .await,
        "list_due_snoozes",
    );
    assert!(due_snz.iter().any(|s| s.id == snooze.id));
    assert!(must(
        bundle
            .workflows
            .update_snooze_state(
                &snooze.id,
                SnoozeState::UnsnoozedDue,
                base + Duration::minutes(16),
            )
            .await,
        "update_snooze_state"
    ));
    let due_snz_after = must(
        bundle
            .workflows
            .list_due_snoozes(base + Duration::minutes(20), 10)
            .await,
        "list_due_snoozes after",
    );
    assert!(!due_snz_after.iter().any(|s| s.id == snooze.id));

    let reminder = ReplyReminder {
        id: format!("rpr_{}", uuid::Uuid::now_v7()),
        account_id,
        message_id: MessageId::new_v7(),
        thread_id: ThreadId::new_v7(),
        remind_at: base + Duration::minutes(20),
        state: ReplyReminderState::Armed,
        created_at: base,
        updated_at: base,
    };
    must(
        bundle.workflows.upsert_reply_reminder(&reminder).await,
        "upsert_reply_reminder",
    );
    assert_eq!(
        must(
            bundle.workflows.get_reply_reminder(&reminder.id).await,
            "get_reply_reminder"
        ),
        Some(reminder.clone())
    );
    assert!(
        must(
            bundle
                .workflows
                .list_due_reply_reminders(base + Duration::minutes(25), 10)
                .await,
            "list_due_reply_reminders"
        )
        .iter()
        .any(|r| r.id == reminder.id)
    );
    assert!(must(
        bundle
            .workflows
            .update_reply_reminder_state(
                &reminder.id,
                ReplyReminderState::Triggered,
                base + Duration::minutes(26),
            )
            .await,
        "update_reply_reminder_state"
    ));

    // SyncCheckpoint
    let cp = SyncCheckpoint {
        account_id,
        domain: ResourceDomain::Mail,
        scope_key: "INBOX".to_owned(),
        cursor: "modseq:999".to_owned(),
        updated_at: base,
    };
    must(
        bundle.workflows.upsert_sync_checkpoint(&cp).await,
        "upsert_sync_checkpoint",
    );
    assert_eq!(
        must(
            bundle
                .workflows
                .get_sync_checkpoint(account_id, ResourceDomain::Mail, "INBOX")
                .await,
            "get_sync_checkpoint"
        ),
        Some(cp)
    );
    assert!(must(
        bundle
            .workflows
            .delete_sync_checkpoint(account_id, ResourceDomain::Mail, "INBOX")
            .await,
        "delete_sync_checkpoint"
    ));
}

async fn test_fenced_sync_leases_and_wakeups(bundle: &StorageBundle, account_id: AccountId) {
    let t0 = ts(1_735_050_000);
    let lease1 = must_some(
        must(
            bundle
                .workflows
                .acquire_sync_lease(account_id, ResourceDomain::Mail, "worker-a", t0, 30)
                .await,
            "acquire_sync_lease worker-a",
        ),
        "worker-a acquires lease",
    );
    assert_eq!(lease1.lease_epoch, 1);
    assert!(!lease1.has_pending_wakeup());
    assert!(!has_pending_wakeup(bundle, account_id).await);

    // Competing worker cannot steal active lease
    assert_eq!(
        must(
            bundle
                .workflows
                .acquire_sync_lease(
                    account_id,
                    ResourceDomain::Mail,
                    "worker-b",
                    t0 + Duration::seconds(5),
                    30
                )
                .await,
            "competing acquire"
        ),
        None
    );

    // Renew succeeds for holder+epoch, fails for wrong holder or stale epoch
    let renewed = must_some(
        must(
            bundle
                .workflows
                .renew_sync_lease(
                    account_id,
                    ResourceDomain::Mail,
                    "worker-a",
                    lease1.lease_epoch,
                    t0 + Duration::seconds(10),
                    30,
                )
                .await,
            "renew valid",
        ),
        "renew succeeds",
    );
    assert_eq!(renewed.expires_at, t0 + Duration::seconds(40));
    assert_eq!(
        must(
            bundle
                .workflows
                .renew_sync_lease(
                    account_id,
                    ResourceDomain::Mail,
                    "worker-b",
                    lease1.lease_epoch,
                    t0 + Duration::seconds(10),
                    30,
                )
                .await,
            "renew wrong holder"
        ),
        None
    );

    // Push wake-ups arrive mid-sync
    let seq1 = must(
        bundle
            .workflows
            .bump_wakeup_seq(account_id, ResourceDomain::Mail)
            .await,
        "bump_wakeup_seq 1",
    );
    let seq2 = must(
        bundle
            .workflows
            .bump_wakeup_seq(account_id, ResourceDomain::Mail)
            .await,
        "bump_wakeup_seq 2",
    );
    assert_eq!(seq1, 1);
    assert_eq!(seq2, 2);
    assert!(has_pending_wakeup(bundle, account_id).await);

    // Stale epoch ack rejected; active epoch ack accepted for seq1
    assert!(!must(
        bundle
            .workflows
            .ack_wakeup_seq(account_id, ResourceDomain::Mail, 999, seq1)
            .await,
        "ack stale epoch"
    ));
    assert!(must(
        bundle
            .workflows
            .ack_wakeup_seq(account_id, ResourceDomain::Mail, lease1.lease_epoch, seq1)
            .await,
        "ack seq1"
    ));

    // release_sync_lease must preserve wakeup sequence counters across handoffs.
    assert!(must(
        bundle
            .workflows
            .release_sync_lease(
                account_id,
                ResourceDomain::Mail,
                "worker-a",
                lease1.lease_epoch
            )
            .await,
        "release_sync_lease"
    ));
    let lease2 = must_some(
        must(
            bundle
                .workflows
                .acquire_sync_lease(
                    account_id,
                    ResourceDomain::Mail,
                    "worker-b",
                    t0 + Duration::seconds(15),
                    30,
                )
                .await,
            "acquire after release",
        ),
        "worker-b acquires released lease",
    );
    assert_eq!(lease2.lease_epoch, 2);
    assert_eq!(lease2.pending_wakeup_seq, 2);
    assert_eq!(lease2.processed_wakeup_seq, 1);
    assert!(lease2.has_pending_wakeup());

    // Expiry takeover after lease2.expires_at
    let lease3 = must_some(
        must(
            bundle
                .workflows
                .acquire_sync_lease(
                    account_id,
                    ResourceDomain::Mail,
                    "worker-c",
                    lease2.expires_at + Duration::seconds(1),
                    30,
                )
                .await,
            "acquire after expiry",
        ),
        "worker-c takes over expired lease",
    );
    assert_eq!(lease3.lease_epoch, 3);
    assert_eq!(lease3.pending_wakeup_seq, 2);

    assert!(has_pending_wakeup(bundle, account_id).await);
    assert!(must(
        bundle
            .workflows
            .ack_wakeup_seq(account_id, ResourceDomain::Mail, lease3.lease_epoch, seq2)
            .await,
        "ack seq2"
    ));
    assert!(!has_pending_wakeup(bundle, account_id).await);
}

async fn has_pending_wakeup(bundle: &StorageBundle, account_id: AccountId) -> bool {
    must(
        bundle
            .workflows
            .list_pending_wakeups(ResourceDomain::Mail)
            .await,
        "list_pending_wakeups",
    )
    .contains(&account_id)
}

async fn test_scheduled_automations(bundle: &StorageBundle, account_id: AccountId) {
    let t0 = ts(1_735_060_000);
    let make_job = |id_prefix: &str, run_at| ScheduledAutomation {
        id: format!("{id_prefix}_{}", uuid::Uuid::now_v7()),
        account_id,
        kind: AutomationKind::SendMessage,
        state: AutomationState::Pending,
        run_at,
        payload_json: json!({"draft_id": "dft_1"}),
        attempt: 0,
        max_attempts: 3,
        claim_token: None,
        claim_expires_at: None,
        last_error: None,
        created_at: t0,
        updated_at: t0,
    };

    let job_complete = make_job("aut_ok", t0);
    let job_maybe = make_job("aut_ambig", t0 + Duration::seconds(1));
    let job_retry = make_job("aut_retry", t0 + Duration::seconds(2));
    let job_future = make_job("aut_fut", t0 + Duration::hours(1));
    let job_cancel = make_job("aut_cancel", t0 + Duration::hours(2));

    for job in [
        &job_complete,
        &job_maybe,
        &job_retry,
        &job_future,
        &job_cancel,
    ] {
        must(
            bundle.workflows.enqueue_automation(job).await,
            "enqueue_automation",
        );
    }

    assert!(must(
        bundle.workflows.cancel_automation(&job_cancel.id).await,
        "cancel_automation"
    ));

    assert!(
        !must(
            bundle.workflows.cancel_automation(&job_cancel.id).await,
            "cancel_automation twice"
        ),
        "a cancelled job cannot be cancelled again"
    );
    let pending = must(
        bundle
            .workflows
            .list_automations(account_id, &[AutomationState::Pending])
            .await,
        "list_automations",
    );
    assert_eq!(
        pending.iter().map(|j| &j.id).collect::<Vec<_>>(),
        [
            &job_complete.id,
            &job_maybe.id,
            &job_retry.id,
            &job_future.id
        ]
    );

    let claimed = must(
        bundle
            .workflows
            .claim_due_automations("worker-1", t0 + Duration::seconds(10), 60, 10)
            .await,
        "claim_due_automations",
    );
    assert_eq!(claimed.len(), 3);
    assert!(claimed.iter().all(|j| j.state == AutomationState::Claimed));
    assert!(claimed.iter().all(|j| j.claim_token.is_some()));

    let tok_ok = must_some(
        claimed
            .iter()
            .find(|j| j.id == job_complete.id)
            .and_then(|j| j.claim_token.clone()),
        "tok_ok",
    );
    let tok_maybe = must_some(
        claimed
            .iter()
            .find(|j| j.id == job_maybe.id)
            .and_then(|j| j.claim_token.clone()),
        "tok_maybe",
    );
    let tok_retry = must_some(
        claimed
            .iter()
            .find(|j| j.id == job_retry.id)
            .and_then(|j| j.claim_token.clone()),
        "tok_retry",
    );

    // Wrong claim token rejected
    assert!(!must(
        bundle
            .workflows
            .complete_automation(&job_complete.id, "wrong-token")
            .await,
        "complete wrong token"
    ));
    assert!(must(
        bundle
            .workflows
            .complete_automation(&job_complete.id, &tok_ok)
            .await,
        "complete valid token"
    ));

    // MaybeSent must not be automatically reclaimed.
    assert!(must(
        bundle
            .workflows
            .mark_automation_maybe_sent(&job_maybe.id, &tok_maybe, "smtp read timeout after DATA")
            .await,
        "mark_automation_maybe_sent"
    ));
    let maybe_loaded = must_some(
        must(
            bundle.workflows.get_automation(&job_maybe.id).await,
            "get maybe_sent",
        ),
        "maybe_sent exists",
    );
    assert_eq!(maybe_loaded.state, AutomationState::MaybeSent);

    // Fail with retry_at re-queues as Pending
    let retry_time = t0 + Duration::seconds(120);
    assert!(must(
        bundle
            .workflows
            .fail_automation(&job_retry.id, &tok_retry, "transient 421", Some(retry_time))
            .await,
        "fail_automation retry"
    ));

    // Only job_retry is reclaimed at retry_time; job_maybe remains untouched.
    let reclaimed = must(
        bundle
            .workflows
            .claim_due_automations("worker-2", retry_time + Duration::seconds(1), 60, 10)
            .await,
        "claim_due_automations retry",
    );
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].id, job_retry.id);
    assert_eq!(reclaimed[0].attempt, 2);

    // Clean up remaining claimed/future jobs so they don't leak across suite runs
    let tok_retry2 = must_some(reclaimed[0].claim_token.clone(), "tok_retry2");
    assert!(must(
        bundle
            .workflows
            .fail_automation(&job_retry.id, &tok_retry2, "permanent 550", None)
            .await,
        "fail_automation terminal"
    ));
    assert!(must(
        bundle.workflows.cancel_automation(&job_future.id).await,
        "cancel job_future"
    ));
    for finished in [&job_retry.id, &job_maybe.id] {
        assert!(
            must(
                bundle.workflows.cancel_automation(finished).await,
                "dismiss failed or uncertain job"
            ),
            "a job that failed or may have been sent can be dismissed"
        );
    }
    assert!(
        !must(
            bundle.workflows.cancel_automation(&job_complete.id).await,
            "cancel completed job"
        ),
        "a completed job cannot be cancelled"
    );
}

async fn test_outbox_and_webhook_deliveries(bundle: &StorageBundle, account_id: AccountId) {
    let base = ts(1_735_070_000);
    let make_evt = |kind: &str| NewOutboxEvent {
        id: EventSeqId::new_v7(),
        event_type: kind.to_owned(),
        schema_version: "v1".to_owned(),
        account_id: Some(account_id),
        resource_kind: "message".to_owned(),
        resource_id: "msg_1".to_owned(),
        payload_json: json!({"ok": true}),
        occurred_at: base,
    };
    let e1 = must(
        bundle
            .outbox
            .append_event(&make_evt("message.created"))
            .await,
        "append e1",
    );
    let e2 = must(
        bundle
            .outbox
            .append_event(&make_evt("message.updated"))
            .await,
        "append e2",
    );
    let e3 = must(
        bundle
            .outbox
            .append_event(&make_evt("message.deleted"))
            .await,
        "append e3",
    );
    assert!(e1.seq < e2.seq && e2.seq < e3.seq);

    let after = must(
        bundle.outbox.list_events_after(e1.seq, 10).await,
        "list_events_after",
    );
    assert_eq!(after.len(), 2);
    assert_eq!(after[0].seq, e2.seq);
    assert_eq!(after[1].seq, e3.seq);

    let min_seq = must_some(
        must(bundle.outbox.min_retained_seq().await, "min_retained_seq"),
        "min_retained_seq present",
    );
    assert!(min_seq <= e1.seq);
    // Other suites may share the database, so newer events are fine.
    assert!(must(bundle.outbox.latest_seq().await, "latest_seq") >= e3.seq);

    // Webhook subscription CRUD
    let hook = WebhookSubscription {
        id: WebhookId::new_v7(),
        url: "https://hooks.example.com/corvus".to_owned(),
        secret_ref: "enc:v1:k1:whsec".to_owned(),
        previous_secret_ref: None,
        event_types: vec!["message.created".to_owned()],
        account_ids: vec![account_id],
        payload_mode: WebhookPayloadMode::Thin,
        filter_expr: None,
        enabled: true,
        consecutive_failures: 0,
        created_at: base,
        updated_at: base,
    };
    must(bundle.outbox.upsert_webhook(&hook).await, "upsert_webhook");
    assert_eq!(
        must(bundle.outbox.get_webhook(hook.id).await, "get_webhook"),
        Some(hook.clone())
    );
    assert!(
        must(bundle.outbox.list_webhooks().await, "list_webhooks")
            .iter()
            .any(|w| w.id == hook.id)
    );

    // WebhookDelivery with InFlight claim_token fencing & lease expiry reclaim
    let delivery = WebhookDelivery {
        id: format!("whd_{}", uuid::Uuid::now_v7()),
        webhook_id: hook.id,
        event_seq: e1.seq,
        attempt: 0,
        state: WebhookDeliveryState::Pending,
        claim_token: None,
        claim_expires_at: None,
        http_status: None,
        error_message: None,
        next_attempt_at: Some(base),
        created_at: base,
        updated_at: base,
    };
    must(
        bundle.outbox.enqueue_webhook_delivery(&delivery).await,
        "enqueue_webhook_delivery",
    );

    let claimed1 = must(
        bundle
            .outbox
            .claim_due_webhook_deliveries("wh-worker-1", base + Duration::seconds(1), 30, 10)
            .await,
        "claim_due_webhook_deliveries 1",
    );
    assert_eq!(claimed1.len(), 1);
    assert_eq!(claimed1[0].state, WebhookDeliveryState::InFlight);
    let token1 = must_some(claimed1[0].claim_token.clone(), "token1");

    // Lease expires -> worker-2 reclaims and gets a fresh token2
    let claimed2 = must(
        bundle
            .outbox
            .claim_due_webhook_deliveries("wh-worker-2", base + Duration::seconds(35), 30, 10)
            .await,
        "claim_due_webhook_deliveries reclaim",
    );
    assert_eq!(claimed2.len(), 1);
    let token2 = must_some(claimed2[0].claim_token.clone(), "token2");
    assert_ne!(token1, token2);

    let ok_outcome = WebhookDeliveryOutcome {
        state: WebhookDeliveryState::Succeeded,
        http_status: Some(200),
        error_message: None,
        next_attempt_at: None,
        updated_at: base + Duration::seconds(36),
    };
    assert!(!must(
        bundle
            .outbox
            .record_webhook_delivery_result(&delivery.id, &token1, &ok_outcome)
            .await,
        "record delivery stale token"
    ));
    assert!(must(
        bundle
            .outbox
            .record_webhook_delivery_result(&delivery.id, &token2, &ok_outcome)
            .await,
        "record delivery active token"
    ));

    let deliveries = must(
        bundle.outbox.list_webhook_deliveries(hook.id, 10).await,
        "list_webhook_deliveries",
    );
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].state, WebhookDeliveryState::Succeeded);
    assert_eq!(deliveries[0].http_status, Some(200));

    assert!(must(
        bundle.outbox.delete_webhook(hook.id).await,
        "delete_webhook"
    ));
}
