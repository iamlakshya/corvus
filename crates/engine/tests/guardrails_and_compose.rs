#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use chrono::{Duration, Utc};
use core_model::{
    ActorKind, ApprovalStatus, AutoReplySafety, CorvusError, EmailAddress, GuardrailViolation,
    IdentityVerificationState, PermissionPreset, PolicyLayerKind, RateLimitWindow, SendMode,
    SenderIdentity, ThreadId,
};
use engine::{
    DraftInput, DraftPatch, DriverError, MailDriverCapabilities, PreflightInput, ReplyMailRequest,
    SendMailOutcome, SendMailRequest, SendOptions, ServerQuirkProfile,
};
use mime_context::preflight::PreflightWarning;
use storage_core::AutomationState;

use common::{build_harness, make_message, make_principal};

#[tokio::test]
async fn approval_queue_parks_send_without_calling_driver_and_approve_dispatches_verified_outbound()
{
    let h = build_harness(MailDriverCapabilities::default()).await;

    let agent = make_principal(
        "agent-approval",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::ApprovalQueue,
    );
    let human = make_principal(
        "human-reviewer",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );

    let agent_mail = h.engine.scope(&agent).mail(h.account.id).await.unwrap();
    let outcome = agent_mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("partner@example.com")],
            subject: "Contract Draft".to_owned(),
            body_markdown: "Please review the attached terms.".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    let approval = match outcome {
        SendMailOutcome::ApprovalRequired(req) => req,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    assert_eq!(approval.status, ApprovalStatus::Pending);
    assert_eq!(approval.requested_by, agent.id);
    // Driver send_raw MUST NOT have been called yet!
    assert!(h.driver.sent_sends().is_empty());

    // Human approves -> mints VerifiedOutbound and dispatches through MailDriver::send_raw!
    let approved = h
        .engine
        .scope(&human)
        .approvals()
        .approve_send(approval.id, Some("Looks good"))
        .await
        .unwrap();
    assert_eq!(approved.approval.status, ApprovalStatus::Dispatched);
    assert_eq!(approved.approval.reviewed_by, Some(human.id));

    let sent = h.driver.sent_sends();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].audit_id, approved.audit_id);
    // Original requester was AiAgent -> Auto-Submitted header was stamped!
    assert!(sent[0].stamp_auto_submitted);
    let raw_str = String::from_utf8_lossy(&sent[0].payload.raw_mime);
    assert!(raw_str.contains("Auto-Submitted: auto-generated"));
}

#[tokio::test]
async fn ai_agent_cannot_self_approve_and_human_can_reject() {
    let h = build_harness(MailDriverCapabilities::default()).await;

    let agent = make_principal(
        "agent-self",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::ApprovalQueue,
    );
    let human = make_principal(
        "human-reject",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );

    let agent_mail = h.engine.scope(&agent).mail(h.account.id).await.unwrap();
    let SendMailOutcome::ApprovalRequired(approval) = agent_mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("ceo@example.com")],
            subject: "Unapproved".to_owned(),
            body_markdown: "Test".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap()
    else {
        panic!("expected ApprovalRequired");
    };

    // AiAgent without ADMIN cannot self-approve.
    let err = h
        .engine
        .scope(&agent)
        .approvals()
        .approve_send(approval.id, None)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            ..
        }
    ));
    assert!(h.driver.sent_sends().is_empty());

    // Human rejects.
    let rejected = h
        .engine
        .scope(&human)
        .approvals()
        .reject_send(approval.id, Some("Wrong recipient"))
        .await
        .unwrap();
    assert_eq!(rejected.status, ApprovalStatus::Rejected);
    assert!(h.driver.sent_sends().is_empty());
}

#[tokio::test]
async fn autonomous_send_enforces_hourly_and_daily_rate_caps() {
    let h = build_harness(MailDriverCapabilities::default()).await;

    let mut p = make_principal(
        "capped",
        ActorKind::Automation,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    p.guardrails.max_sends_per_hour = 2;
    p.guardrails.max_sends_per_day = 5;

    let mail = h.engine.scope(&p).mail(h.account.id).await.unwrap();
    for i in 0..2 {
        mail.send_message(SendMailRequest {
            to: vec![EmailAddress::new("user@example.com")],
            subject: format!("Msg {i}"),
            body_markdown: "Hello".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    }

    let err = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("user@example.com")],
            subject: "Msg 3".to_owned(),
            body_markdown: "Over hourly cap".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CorvusError::GuardrailDenied(GuardrailViolation::SendRateExceeded {
            window: RateLimitWindow::Hourly,
            count: 2,
            limit: 2,
        })
    ));

    // Now test daily cap with higher hourly cap.
    let mut p_daily = make_principal(
        "daily-capped",
        ActorKind::Automation,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    p_daily.guardrails.max_sends_per_hour = 10;
    p_daily.guardrails.max_sends_per_day = 1;
    let mail_daily = h.engine.scope(&p_daily).mail(h.account.id).await.unwrap();
    mail_daily
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("user@example.com")],
            subject: "One".to_owned(),
            body_markdown: "Body".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    let err_daily = mail_daily
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("user@example.com")],
            subject: "Two".to_owned(),
            body_markdown: "Body".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err_daily,
        CorvusError::GuardrailDenied(GuardrailViolation::SendRateExceeded {
            window: RateLimitWindow::Daily,
            count: 1,
            limit: 1,
        })
    ));
}

#[tokio::test]
async fn autonomous_send_enforces_recipient_blocklist_and_allowlist() {
    let h = build_harness(MailDriverCapabilities::default()).await;

    let mut p = make_principal(
        "domain-guarded",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    p.guardrails.recipient_domain_allowlist = vec!["corp.example.com".to_owned()];
    p.guardrails.recipient_domain_blocklist = vec!["restricted.corp.example.com".to_owned()];

    let mail = h.engine.scope(&p).mail(h.account.id).await.unwrap();

    // Blocked subdomain fails.
    let blocked_err = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("sec@restricted.corp.example.com")],
            subject: "Blocked".to_owned(),
            body_markdown: "Hi".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        blocked_err,
        CorvusError::GuardrailDenied(GuardrailViolation::RecipientDomainBlocked { .. })
    ));

    // Outside allowlist fails.
    let outside_err = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("someone@gmail.com")],
            subject: "External".to_owned(),
            body_markdown: "Hi".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        outside_err,
        CorvusError::GuardrailDenied(GuardrailViolation::RecipientDomainNotAllowed { .. })
    ));

    // Allowed subdomain succeeds.
    assert!(
        mail.send_message(SendMailRequest {
            to: vec![EmailAddress::new("team@eng.corp.example.com")],
            subject: "Internal".to_owned(),
            body_markdown: "Hi".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn rfc3834_auto_reply_loop_blocks_reply_to_automated_message() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let tid = ThreadId::new_v7();

    let mut list_msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "noreply@lists.example.com",
        "Weekly Digest",
        Some("<digest-1@lists.example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    list_msg.signals.auto_reply_safety = AutoReplySafety {
        allowed: false,
        block_reasons: vec![
            "mailing_list_header".to_owned(),
            "automated_sender".to_owned(),
        ],
        recommended_reply_target: None,
    };
    h.engine
        .storage()
        .mail
        .upsert_message(&list_msg)
        .await
        .unwrap();

    let agent = make_principal(
        "agent",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&agent).mail(h.account.id).await.unwrap();

    let err = mail
        .reply_to_message(
            list_msg.id,
            ReplyMailRequest {
                body_markdown: "Thanks!".to_owned(),
                ..ReplyMailRequest::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CorvusError::GuardrailDenied(GuardrailViolation::AutoReplyBlocked { .. })
    ));
    assert!(h.driver.sent_sends().is_empty());
}

#[tokio::test]
async fn idempotency_key_deduplicates_retries_and_rejects_payload_mismatch() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let mut p = make_principal(
        "idem-agent",
        ActorKind::Automation,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    p.guardrails.require_idempotency_key = true;
    let mail = h.engine.scope(&p).mail(h.account.id).await.unwrap();

    // Missing Idempotency-Key is rejected when required.
    let missing_err = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "No Key".to_owned(),
            body_markdown: "Hi".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        missing_err,
        CorvusError::GuardrailDenied(GuardrailViolation::MissingIdempotencyKey)
    ));

    // Note: built MIME includes Date + random Message-ID, so to test exact payload
    // replay with deterministic payload hash, we verify key conflict on different body
    // AND verify completed key replay directly via GuardrailGate with identical payload!
    let first = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Invoice 1".to_owned(),
            body_markdown: "Payload A".to_owned(),
            options: SendOptions {
                idempotency_key: Some("key-123".to_owned()),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    assert!(matches!(first, SendMailOutcome::Sent { .. }));
    assert_eq!(h.driver.sent_sends().len(), 1);

    // Reusing the same key with a different payload returns Conflict without double-sending.
    let mismatch = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Invoice 2".to_owned(),
            body_markdown: "Payload B".to_owned(),
            options: SendOptions {
                idempotency_key: Some("key-123".to_owned()),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(
        mismatch,
        CorvusError::Conflict { ref code, .. } if code == "idempotency.payload_mismatch"
    ));
    assert_eq!(h.driver.sent_sends().len(), 1);

    // Exact replay at GuardrailGate returns OutboundDecision::IdempotentReplay!
    let (_, effective) = h
        .engine
        .scope(&p)
        .resolve_account_permissions(h.account.id)
        .await
        .unwrap();
    let fixed_payload = engine::RawMimePayload {
        raw_mime: bytes::Bytes::from_static(
            b"From: alice@example.com\r\nTo: bob@example.com\r\n\r\nFixed",
        ),
        from: EmailAddress::new("alice@example.com"),
        envelope_recipients: vec!["bob@example.com".to_owned()],
        message_id: "<fixed@example.com>".to_owned(),
        subject: "Fixed".to_owned(),
        in_reply_to: None,
        references: vec![],
        thread_hint: None,
        submission_id: None,
        hold_for_secs: None,
        sent_copy_policy: engine::SentCopyPolicy::None,
    };
    let sub1 = engine::OutboundSubmission {
        raw_mime: fixed_payload.clone(),
        draft_id: None,
        idempotency_key: Some("exact-replay-key".to_owned()),
        payload_sha256: String::new(),
        undo_send_secs: 0,
        send_at: None,
    };
    let dec1 = engine::GuardrailGate::verify_mail_outbound(
        h.engine.storage(),
        &p,
        &effective,
        engine::MailOutboundVerifyInput {
            account_id: h.account.id,
            submission: sub1.clone(),
            reply_target_safety: None,
            override_auto_reply_block: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(dec1, engine::OutboundDecision::Verified(_)));
    h.engine
        .storage()
        .accounts
        .complete_idempotency(
            p.id,
            "mail.send",
            "exact-replay-key",
            &serde_json::json!({ "replayed": true }),
        )
        .await
        .unwrap();

    let dec2 = engine::GuardrailGate::verify_mail_outbound(
        h.engine.storage(),
        &p,
        &effective,
        engine::MailOutboundVerifyInput {
            account_id: h.account.id,
            submission: sub1,
            reply_target_safety: None,
            override_auto_reply_block: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        dec2,
        engine::OutboundDecision::IdempotentReplay(val) if val["replayed"] == true
    ));
}

#[tokio::test]
async fn ai_agent_stamps_auto_submitted_while_human_does_not() {
    let h = build_harness(MailDriverCapabilities::default()).await;

    let agent = make_principal(
        "ai",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );

    h.engine
        .scope(&agent)
        .mail(h.account.id)
        .await
        .unwrap()
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "From AI".to_owned(),
            body_markdown: "Automated update".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    h.engine
        .scope(&human)
        .mail(h.account.id)
        .await
        .unwrap()
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "From Human".to_owned(),
            body_markdown: "Personal note".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    let sent = h.driver.sent_sends();
    assert_eq!(sent.len(), 2);
    assert!(sent[0].stamp_auto_submitted);
    assert!(String::from_utf8_lossy(&sent[0].payload.raw_mime).contains("Auto-Submitted:"));

    assert!(!sent[1].stamp_auto_submitted);
    assert!(!String::from_utf8_lossy(&sent[1].payload.raw_mime).contains("Auto-Submitted:"));
}

#[tokio::test]
async fn draft_cas_ownership_handoff_blocks_agent_after_human_edit() {
    let h = build_harness(MailDriverCapabilities::default()).await;

    // Agent holds TriageAndDraft (has MAIL_DRAFT_OWN, NOT MAIL_DRAFT_ANY).
    let agent = make_principal(
        "agent-draft",
        ActorKind::AiAgent,
        PermissionPreset::TriageAndDraft,
        SendMode::ApprovalQueue,
    );
    // Human holds Standard (has MAIL_DRAFT_OWN | MAIL_DRAFT_ANY).
    let human = make_principal(
        "human-editor",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );

    let agent_mail = h.engine.scope(&agent).mail(h.account.id).await.unwrap();
    let draft = agent_mail
        .create_draft(DraftInput {
            to: vec![EmailAddress::new("client@example.com")],
            subject: "Proposal".to_owned(),
            body_markdown: "Initial AI draft".to_owned(),
            ..DraftInput::default()
        })
        .await
        .unwrap();
    assert_eq!(draft.owner_principal, Some(agent.id));

    // Agent can freely edit its own draft.
    let edited_by_agent = agent_mail
        .update_draft(
            draft.id,
            DraftPatch {
                body_markdown: Some("Refined AI draft".to_owned()),
                ..DraftPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(edited_by_agent.owner_principal, Some(agent.id));
    assert_eq!(edited_by_agent.version, 2);

    // Human edits the draft -> CAS transfers ownership to human!
    let human_mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();
    let edited_by_human = human_mail
        .update_draft(
            draft.id,
            DraftPatch {
                body_markdown: Some("Human polished version".to_owned()),
                ..DraftPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(edited_by_human.owner_principal, Some(human.id));
    assert_eq!(edited_by_human.version, 3);

    // Subsequent edit attempt by the agent MUST be blocked!
    let err = agent_mail
        .update_draft(
            draft.id,
            DraftPatch {
                body_markdown: Some("Agent overwrite attempt".to_owned()),
                ..DraftPatch::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            required_capability: Some(ref cap),
            ..
        } if cap == "mail:draft:any"
    ));
}

#[tokio::test]
async fn preflight_automatic_copies_undo_send_schedule_and_jmap_holdfor() {
    let caps = MailDriverCapabilities {
        supports_server_held_send: true,
        quirks: ServerQuirkProfile {
            max_held_send_secs: Some(30),
            ..ServerQuirkProfile::default()
        },
        ..MailDriverCapabilities::default()
    };
    let h = build_harness(caps).await;

    h.engine
        .storage()
        .mail
        .upsert_sender_identity(&SenderIdentity {
            id: "id-primary".to_owned(),
            account_id: h.account.id,
            email: "alice@example.com".to_owned(),
            display_name: Some("Alice".to_owned()),
            reply_to: None,
            auto_cc: vec!["audit-cc@example.com".to_owned()],
            auto_bcc: vec!["archive-bcc@example.com".to_owned()],
            is_wildcard: false,
            is_default: true,
            verification_state: IdentityVerificationState::Verified,
            delivery_enabled: true,
            signature_id: None,
        })
        .await
        .unwrap();

    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();

    // 1. Preflight catches forgotten attachment + unfilled placeholder + empty subject.
    let report = mail.preflight_message(&PreflightInput {
        subject: "".to_owned(),
        body_text: "Hi {{customer}}, please find attached the report.".to_owned(),
        attachment_count: 0,
    });
    assert!(report.has_warnings);
    assert!(report.warnings.contains(&PreflightWarning::EmptySubject));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| matches!(w, PreflightWarning::ForgottenAttachment { .. }))
    );

    // 2. JMAP HOLDFOR: 10s undo-send uses server-held send AND merges AutomaticCopies!
    let held = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Held Message".to_owned(),
            body_markdown: "Hold me for 10s".to_owned(),
            options: SendOptions {
                undo_send_secs: Some(10),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    assert!(matches!(held, SendMailOutcome::HeldOnServer { .. }));
    let sent = h.driver.sent_sends();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload.hold_for_secs, Some(10));
    assert!(
        sent[0]
            .payload
            .envelope_recipients
            .contains(&"audit-cc@example.com".to_owned())
    );
    assert!(
        sent[0]
            .payload
            .envelope_recipients
            .contains(&"archive-bcc@example.com".to_owned())
    );

    // 3. Send-Later uses ScheduledAutomation and supports cancellation before run_at.
    let send_at = Utc::now() + Duration::hours(2);
    let scheduled = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Later".to_owned(),
            body_markdown: "Send in 2 hours".to_owned(),
            options: SendOptions {
                send_at: Some(send_at),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap();
    let automation_id = match scheduled {
        SendMailOutcome::Scheduled { automation_id, .. } => automation_id,
        other => panic!("expected Scheduled, got {other:?}"),
    };
    assert!(mail.cancel_scheduled_send(&automation_id).await.unwrap());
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
async fn ambiguous_pre_dot_send_parks_automation_in_maybe_sent() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    h.driver.fail_next_send_with(DriverError::AmbiguousSend {
        reason: "TCP reset after SMTP DATA dot".to_owned(),
    });

    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();

    let outcome = mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Ambiguous".to_owned(),
            body_markdown: "Did it send?".to_owned(),
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    let automation_id = match outcome {
        SendMailOutcome::MaybeSent {
            automation_id,
            reason,
            ..
        } => {
            assert!(reason.contains("SMTP DATA dot"));
            automation_id
        }
        other => panic!("expected MaybeSent, got {other:?}"),
    };

    let job = h
        .engine
        .storage()
        .workflows
        .get_automation(&automation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, AutomationState::MaybeSent);
}
