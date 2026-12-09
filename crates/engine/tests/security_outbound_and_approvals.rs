#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use core_model::{
    AccountId, ActorKind, ApprovalStatus, CorvusError, EmailAddress, GuardrailViolation,
    PermissionPreset, PermissionSet, PolicyLayer, PolicyLayerKind, SendMode,
};
use engine::{
    DriverError, GuardrailGate, MailDriverCapabilities, MailOutboundVerifyInput, OutboundDecision,
    OutboundSubmission, RawMimePayload, SendMailOutcome, SendMailRequest, SendOptions,
    SentCopyPolicy,
};
use storage_core::AutomationState;

use common::{build_harness, make_principal};

#[tokio::test]
async fn send_message_idempotency_key_replays_exact_retry_without_double_send() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let mut p = make_principal(
        "idem-replay",
        ActorKind::Automation,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    p.guardrails.require_idempotency_key = true;
    let mail = h.engine.scope(&p).mail(h.account.id).await.unwrap();

    let req = SendMailRequest {
        to: vec![EmailAddress::new("bob@example.com")],
        subject: "Monthly Report".to_owned(),
        body_markdown: "Exact deterministic body".to_owned(),
        options: SendOptions {
            idempotency_key: Some("retry-key-42".to_owned()),
            ..SendOptions::default()
        },
        ..SendMailRequest::default()
    };

    let first = mail.send_message(req.clone()).await.unwrap();
    let second = mail.send_message(req).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(h.driver.sent_sends().len(), 1);

    let err = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Monthly Report".to_owned(),
            body_markdown: "Tampered body".to_owned(),
            options: SendOptions {
                idempotency_key: Some("retry-key-42".to_owned()),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CorvusError::Conflict { ref code, .. } if code == "idempotency.payload_mismatch"
    ));
    assert_eq!(h.driver.sent_sends().len(), 1);
}

#[tokio::test]
async fn guardrail_gate_stamps_missing_auto_submitted_and_blocks_inactive_or_out_of_scope() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let agent = make_principal(
        "ai-direct",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let (_, effective) = h
        .engine
        .scope(&agent)
        .resolve_account_permissions(h.account.id)
        .await
        .unwrap();

    let raw_without_auto = RawMimePayload {
        raw_mime: bytes::Bytes::from_static(
            b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hi\r\n\r\nBody",
        ),
        from: EmailAddress::new("alice@example.com"),
        envelope_recipients: vec!["bob@example.com".to_owned()],
        message_id: "<raw-1@example.com>".to_owned(),
        subject: "Hi".to_owned(),
        in_reply_to: None,
        references: vec![],
        thread_hint: None,
        submission_id: None,
        hold_for_secs: None,
        sent_copy_policy: SentCopyPolicy::None,
    };

    let dec = GuardrailGate::verify_mail_outbound(
        h.engine.storage(),
        &agent,
        &effective,
        MailOutboundVerifyInput {
            account_id: h.account.id,
            submission: OutboundSubmission {
                raw_mime: raw_without_auto.clone(),
                draft_id: None,
                idempotency_key: None,
                payload_sha256: String::new(),
                undo_send_secs: 0,
                send_at: None,
            },
            reply_target_safety: None,
            override_auto_reply_block: false,
        },
    )
    .await
    .unwrap();
    let OutboundDecision::Verified(witness) = dec else {
        panic!("expected Verified");
    };
    assert!(witness.stamp_auto_submitted());
    let raw_str = String::from_utf8_lossy(&witness.payload().raw_mime.raw_mime);
    assert!(raw_str.starts_with("Auto-Submitted: auto-generated\r\n"));

    let mut revoked = agent.clone();
    revoked.revoked = true;
    let err_revoked = GuardrailGate::verify_mail_outbound(
        h.engine.storage(),
        &revoked,
        &effective,
        MailOutboundVerifyInput {
            account_id: h.account.id,
            submission: OutboundSubmission {
                raw_mime: raw_without_auto.clone(),
                draft_id: None,
                idempotency_key: None,
                payload_sha256: String::new(),
                undo_send_secs: 0,
                send_at: None,
            },
            reply_target_safety: None,
            override_auto_reply_block: false,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_revoked, CorvusError::PolicyDenied { .. }));

    let mut scoped = agent;
    scoped.scope.allowed_accounts = Some(BTreeSet::from([AccountId::new_v7()]));
    let err_scope = GuardrailGate::verify_mail_outbound(
        h.engine.storage(),
        &scoped,
        &effective,
        MailOutboundVerifyInput {
            account_id: h.account.id,
            submission: OutboundSubmission {
                raw_mime: raw_without_auto,
                draft_id: None,
                idempotency_key: None,
                payload_sha256: String::new(),
                undo_send_secs: 0,
                send_at: None,
            },
            reply_target_safety: None,
            override_auto_reply_block: false,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_scope,
        CorvusError::NotFound {
            resource: "account",
            ..
        }
    ));
}

#[tokio::test]
async fn approve_send_blocks_double_approve_expired_rejected_disabled_mode_self_approval_and_l2_forbid()
 {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let agent = make_principal(
        "agent-q",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::ApprovalQueue,
    );
    let other_agent = make_principal(
        "agent-other",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::ApprovalQueue,
    );
    let human_auto = make_principal(
        "human-auto",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let human_disabled = make_principal(
        "human-disabled",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Disabled,
    );
    let human_queue = make_principal(
        "human-queue",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::ApprovalQueue,
    );

    let agent_mail = h.engine.scope(&agent).mail(h.account.id).await.unwrap();
    let SendMailOutcome::ApprovalRequired(apr1) = agent_mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Queued 1".to_owned(),
            body_markdown: "Hello".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected ApprovalRequired");
    };

    assert!(matches!(
        h.engine
            .scope(&other_agent)
            .approvals()
            .get_approval(apr1.id)
            .await,
        Err(CorvusError::NotFound {
            resource: "approval",
            ..
        })
    ));

    assert!(matches!(
        h.engine
            .scope(&human_disabled)
            .approvals()
            .approve_send(apr1.id, None)
            .await,
        Err(CorvusError::GuardrailDenied(
            GuardrailViolation::SendDisabled
        ))
    ));

    let SendMailOutcome::ApprovalRequired(self_apr) = h
        .engine
        .scope(&human_queue)
        .mail(h.account.id)
        .await
        .unwrap()
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Self Queued".to_owned(),
            body_markdown: "Trying to self-approve".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected ApprovalRequired");
    };
    assert!(matches!(
        h.engine
            .scope(&human_queue)
            .approvals()
            .approve_send(self_apr.id, None)
            .await,
        Err(CorvusError::PolicyDenied { ref code, .. }) if code == "policy.self_approval_forbidden"
    ));

    let approved = h
        .engine
        .scope(&human_auto)
        .approvals()
        .approve_send(apr1.id, Some("Approved"))
        .await
        .unwrap();
    assert_eq!(approved.approval.status, ApprovalStatus::Dispatched);
    assert_eq!(h.driver.sent_sends().len(), 1);

    let replay_err = h
        .engine
        .scope(&human_auto)
        .approvals()
        .approve_send(apr1.id, Some("Second attempt"))
        .await
        .unwrap_err();
    assert!(matches!(
        replay_err,
        CorvusError::Conflict { ref code, .. } if code == "approval.not_pending"
    ));
    assert_eq!(h.driver.sent_sends().len(), 1);

    h.engine
        .scope(&human_auto)
        .approvals()
        .reject_send(self_apr.id, Some("Denied"))
        .await
        .unwrap();
    assert!(matches!(
        h.engine
            .scope(&human_auto)
            .approvals()
            .approve_send(self_apr.id, None)
            .await,
        Err(CorvusError::Conflict { ref code, .. }) if code == "approval.not_pending"
    ));

    let SendMailOutcome::ApprovalRequired(mut expired_apr) = agent_mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Expired".to_owned(),
            body_markdown: "Too late".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected ApprovalRequired");
    };
    expired_apr.expires_at = Some(Utc::now() - Duration::seconds(10));
    h.engine
        .storage()
        .accounts
        .create_approval(&expired_apr)
        .await
        .unwrap();
    assert!(matches!(
        h.engine
            .scope(&human_auto)
            .approvals()
            .approve_send(expired_apr.id, None)
            .await,
        Err(CorvusError::Conflict { ref code, .. }) if code == "approval.expired"
    ));
    let stored_expired = h
        .engine
        .storage()
        .accounts
        .get_approval(expired_apr.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_expired.status, ApprovalStatus::Expired);

    let SendMailOutcome::ApprovalRequired(apr_l2) = agent_mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Blocked by L2".to_owned(),
            body_markdown: "Nope".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected ApprovalRequired");
    };
    h.engine
        .set_instance_policy(PolicyLayer::from_preset(PermissionPreset::Full));
    let mut acct = h.account.clone();
    acct.policy = PolicyLayer {
        preset: PermissionPreset::Full,
        allow_extra: PermissionSet::empty(),
        forbid: PermissionSet::MAIL_SEND,
    };
    h.engine
        .storage()
        .accounts
        .upsert_account(&acct)
        .await
        .unwrap();
    let admin = make_principal(
        "admin",
        ActorKind::Human,
        PermissionPreset::Full,
        SendMode::Autonomous,
    );
    let err_l2 = h
        .engine
        .scope(&admin)
        .approvals()
        .approve_send(apr_l2.id, None)
        .await
        .unwrap_err();
    assert!(matches!(
        err_l2,
        CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Account,
            ..
        }
    ));
    assert_eq!(h.driver.sent_sends().len(), 1);
}

#[tokio::test]
async fn dispatch_scheduled_send_rejects_cancelled_and_transitions_existing_job_to_maybe_sent() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();

    let SendMailOutcome::Scheduled {
        automation_id: cancelled_id,
        ..
    } = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Cancel Me".to_owned(),
            body_markdown: "Undo!".to_owned(),
            options: SendOptions {
                undo_send_secs: Some(30),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected Scheduled");
    };
    assert!(mail.cancel_scheduled_send(&cancelled_id).await.unwrap());
    let err = mail
        .dispatch_scheduled_send(&cancelled_id, "fake-claim")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CorvusError::Conflict { ref code, .. } if code == "automation.not_claimed"
    ));
    assert!(h.driver.sent_sends().is_empty());

    let SendMailOutcome::Scheduled {
        automation_id: due_id,
        ..
    } = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Ambiguous Scheduled".to_owned(),
            body_markdown: "Body".to_owned(),
            options: SendOptions {
                undo_send_secs: Some(5),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected Scheduled");
    };

    let claimed = h
        .engine
        .storage()
        .workflows
        .claim_due_automations("w1", Utc::now() + Duration::seconds(10), 60, 10)
        .await
        .unwrap();
    let job = claimed.into_iter().find(|j| j.id == due_id).unwrap();
    let token = job.claim_token.unwrap();

    h.driver.fail_next_send_with(DriverError::AmbiguousSend {
        reason: "connection dropped after DATA".to_owned(),
    });
    let outcome = mail.dispatch_scheduled_send(&due_id, &token).await.unwrap();
    assert!(matches!(
        outcome,
        SendMailOutcome::MaybeSent { ref automation_id, .. } if automation_id == &due_id
    ));
    let stored = h
        .engine
        .storage()
        .workflows
        .get_automation(&due_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.state, AutomationState::MaybeSent);

    assert!(matches!(
        mail.dispatch_scheduled_send(&due_id, &token).await,
        Err(CorvusError::Conflict { ref code, .. }) if code == "automation.not_claimed"
    ));
}
