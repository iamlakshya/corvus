#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use core_model::{
    AccountId, ActorKind, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta,
    ContentSegment, ContentSegmentKind, CorvusError, EmailAddress, Keyword, MessageBody,
    PermissionPreset, PermissionSet, PolicyLayer, PolicyLayerKind, ResourceScope, SendMode,
    ThreadId, VerificationCode,
};
use engine::{
    ContainerCreateInput, ContainerUpdateInput, DraftInput, MailDriverCapabilities, SearchRequest,
    SendMailOutcome, SendMailRequest, SendOptions, ServerQuirkProfile, ThreadQuery, ThreadResolver,
};
use storage_core::MessageListFilter;

use common::{build_harness, make_message, make_principal};

#[tokio::test]
async fn all_six_permission_presets_enforced_accurately() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let tid = ThreadId::new_v7();
    let msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "bob@example.com",
        "Quarterly Plan",
        Some("<q1@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine.storage().mail.upsert_message(&msg).await.unwrap();

    // 1. Standard (default instance policy): allows read, triage, draft, send; blocks MAIL_PURGE!
    let std_p = make_principal(
        "std",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let std_mail = h.engine.scope(&std_p).mail(h.account.id).await.unwrap();
    assert!(std_mail.get_message(msg.id).await.is_ok());
    assert!(std_mail.mark_read(msg.id, true).await.is_ok());
    assert!(std_mail.create_draft(DraftInput::default()).await.is_ok());
    let send_res = std_mail
        .send_message(SendMailRequest {
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "Hi".to_owned(),
            body_markdown: "Hello".to_owned(),
            ..SendMailRequest::default()
        })
        .await;
    assert!(matches!(send_res, Ok(SendMailOutcome::Sent { .. })));

    let purge_err = std_mail.purge_message(msg.id).await.unwrap_err();
    assert!(matches!(
        purge_err,
        CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Instance,
            required_capability: Some(ref cap),
            ..
        } if cap == "mail:purge"
    ));

    // 2. ReadOnly: reads succeed, all writes fail at Principal layer.
    let ro_p = make_principal(
        "ro",
        ActorKind::Automation,
        PermissionPreset::ReadOnly,
        SendMode::Autonomous,
    );
    let ro_mail = h.engine.scope(&ro_p).mail(h.account.id).await.unwrap();
    assert!(ro_mail.get_message(msg.id).await.is_ok());
    assert!(matches!(
        ro_mail.mark_read(msg.id, false).await,
        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            ..
        })
    ));
    assert!(matches!(
        ro_mail.create_draft(DraftInput::default()).await,
        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            ..
        })
    ));

    // 3. TriageOnly: mark/move succeed, drafts & send fail.
    let to_p = make_principal(
        "triage-only",
        ActorKind::Automation,
        PermissionPreset::TriageOnly,
        SendMode::Autonomous,
    );
    let to_mail = h.engine.scope(&to_p).mail(h.account.id).await.unwrap();
    assert!(to_mail.star(msg.id, true).await.is_ok());
    assert!(matches!(
        to_mail.create_draft(DraftInput::default()).await,
        Err(CorvusError::PolicyDenied { .. })
    ));

    // 4. TriageAndDraft: own draft succeeds, send fails.
    let td_p = make_principal(
        "triage-draft",
        ActorKind::AiAgent,
        PermissionPreset::TriageAndDraft,
        SendMode::ApprovalQueue,
    );
    let td_mail = h.engine.scope(&td_p).mail(h.account.id).await.unwrap();
    assert!(td_mail.create_draft(DraftInput::default()).await.is_ok());
    assert!(matches!(
        td_mail
            .send_message(SendMailRequest {
                to: vec![EmailAddress::new("bob@example.com")],
                subject: "Blocked".to_owned(),
                body_markdown: "No mail:send bit".to_owned(),
                ..SendMailRequest::default()
            })
            .await,
        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            ..
        })
    ));

    // 5. Custom: 0 base bits; only allow_extra works.
    let mut custom_p = make_principal(
        "custom",
        ActorKind::Automation,
        PermissionPreset::Custom,
        SendMode::Disabled,
    );
    custom_p.policy.allow_extra = PermissionSet::MAIL_READ;
    let custom_mail = h.engine.scope(&custom_p).mail(h.account.id).await.unwrap();
    assert!(custom_mail.get_message(msg.id).await.is_ok());
    assert!(matches!(
        custom_mail.star(msg.id, false).await,
        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            ..
        })
    ));

    // 6. Full (when instance policy is live-switched to Full): allows irreversible MAIL_PURGE!
    h.engine
        .set_instance_policy(PolicyLayer::from_preset(PermissionPreset::Full));
    let full_p = make_principal(
        "full",
        ActorKind::Human,
        PermissionPreset::Full,
        SendMode::Autonomous,
    );
    let full_mail = h.engine.scope(&full_p).mail(h.account.id).await.unwrap();
    assert!(full_mail.purge_message(msg.id).await.is_ok());
}

#[tokio::test]
async fn forbid_always_overrides_allow_extra_and_instance_policy_updates_live() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let mut p = make_principal(
        "forbid-test",
        ActorKind::Human,
        PermissionPreset::Full,
        SendMode::Autonomous,
    );
    p.policy.allow_extra = PermissionSet::MAIL_SEND;
    p.policy.forbid = PermissionSet::MAIL_SEND;

    let caps = h
        .engine
        .scope(&p)
        .effective_capabilities(h.account.id)
        .await
        .unwrap();
    assert!(!caps.effective_permissions.allows(PermissionSet::MAIL_SEND));

    // Live-reconfiguring instance policy to ReadOnly immediately removes MAIL_MARK.
    let std_p = make_principal(
        "std",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    assert!(
        h.engine
            .scope(&std_p)
            .effective_capabilities(h.account.id)
            .await
            .unwrap()
            .effective_permissions
            .allows(PermissionSet::MAIL_MARK)
    );

    h.engine
        .set_instance_policy(PolicyLayer::from_preset(PermissionPreset::ReadOnly));
    assert!(
        !h.engine
            .scope(&std_p)
            .effective_capabilities(h.account.id)
            .await
            .unwrap()
            .effective_permissions
            .allows(PermissionSet::MAIL_MARK)
    );
}

#[tokio::test]
async fn out_of_scope_account_returns_not_found() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let other_account_id = AccountId::new_v7();

    let mut p = make_principal(
        "scoped",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::ApprovalQueue,
    );
    p.scope.allowed_accounts = Some(BTreeSet::from([other_account_id]));

    let ws = h.engine.scope(&p);
    assert!(matches!(
        ws.effective_capabilities(h.account.id).await,
        Err(CorvusError::NotFound {
            resource: "account",
            ..
        })
    ));
    assert!(matches!(
        ws.mail(h.account.id).await,
        Err(CorvusError::NotFound {
            resource: "account",
            ..
        })
    ));
    assert!(ws.accounts().list_accounts(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn revoked_and_expired_principals_are_denied() {
    let h = build_harness(MailDriverCapabilities::default()).await;

    let mut revoked = make_principal(
        "revoked",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    revoked.revoked = true;
    assert!(matches!(
        h.engine.scope(&revoked).mail(h.account.id).await,
        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            ref code,
            ..
        }) if code == "policy.principal_inactive"
    ));

    let mut expired = make_principal(
        "expired",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    expired.expires_at = Some(Utc::now() - Duration::seconds(5));
    assert!(matches!(
        h.engine.scope(&expired).mail(h.account.id).await,
        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            ..
        })
    ));
}

#[tokio::test]
async fn strict_container_intersection_hides_dual_inbox_and_spam_message() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let tid = ThreadId::new_v7();

    let clean_msg = make_message(
        h.account.id,
        tid,
        vec![h.all_mail_id, h.inbox_id],
        "friend@example.com",
        "Lunch",
        Some("<m1@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    let dual_msg = make_message(
        h.account.id,
        tid,
        vec![h.all_mail_id, h.inbox_id, h.junk_id],
        "phish@bad.example",
        "Urgent Prize",
        Some("<m2@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    let virtual_only_msg = make_message(
        h.account.id,
        tid,
        vec![h.all_mail_id],
        "ghost@example.com",
        "Virtual Only",
        Some("<m3@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );

    h.engine
        .storage()
        .mail
        .upsert_message(&clean_msg)
        .await
        .unwrap();
    h.engine
        .storage()
        .mail
        .upsert_message(&dual_msg)
        .await
        .unwrap();
    h.engine
        .storage()
        .mail
        .upsert_message(&virtual_only_msg)
        .await
        .unwrap();

    let mut agent = make_principal(
        "agent",
        ActorKind::AiAgent,
        PermissionPreset::Standard,
        SendMode::ApprovalQueue,
    );
    agent.scope = ResourceScope {
        allowed_containers: Some(BTreeSet::from([h.inbox_id])),
        denied_containers: BTreeSet::from([h.junk_id]),
        ..ResourceScope::default()
    };

    let mail = h.engine.scope(&agent).mail(h.account.id).await.unwrap();
    let listed = mail
        .list_messages(MessageListFilter::default())
        .await
        .unwrap();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].id, clean_msg.id);

    // Direct lookup of the Inbox+Spam message returns NotFound.
    assert!(matches!(
        mail.get_message(dual_msg.id).await,
        Err(CorvusError::NotFound {
            resource: "message",
            ..
        })
    ));
    // Virtual-only message (All Mail only) is hidden as well.
    assert!(matches!(
        mail.get_message(virtual_only_msg.id).await,
        Err(CorvusError::NotFound {
            resource: "message",
            ..
        })
    ));
}

#[tokio::test]
async fn messages_without_a_container_are_hidden_only_from_limited_principals() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    // Gmail keeps an archived message without any label.
    let archived = make_message(
        h.account.id,
        ThreadId::new_v7(),
        vec![],
        "friend@example.com",
        "Archived lunch plans",
        Some("<archived@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    let thread = ThreadResolver::build_thread_summary(
        archived.thread_id,
        h.account.id,
        std::slice::from_ref(&archived),
        &[],
    );
    let store = &h.engine.storage().mail;
    store.upsert_message(&archived).await.unwrap();
    store.upsert_thread(&thread.unwrap()).await.unwrap();

    let mut reader = make_principal(
        "reader",
        ActorKind::Human,
        PermissionPreset::ReadOnly,
        SendMode::Disabled,
    );
    h.engine
        .scope(&reader)
        .search()
        .index_message(h.account.id, archived.id)
        .await
        .unwrap();
    let only_inbox = ResourceScope {
        allowed_containers: Some(BTreeSet::from([h.inbox_id])),
        ..ResourceScope::default()
    };
    let all_but_junk = ResourceScope {
        denied_containers: BTreeSet::from([h.junk_id]),
        ..ResourceScope::default()
    };
    for (scope, expected) in [
        (ResourceScope::default(), 1),
        (only_inbox, 0),
        (all_but_junk, 0),
    ] {
        reader.scope = scope;
        let workspace = h.engine.scope(&reader);
        let mail = workspace.mail(h.account.id).await.unwrap();
        let messages = mail.list_messages(MessageListFilter::default()).await;
        let threads = workspace.list_threads(ThreadQuery::default()).await;
        let request = SearchRequest {
            query: "lunch".to_owned(),
            ..SearchRequest::default()
        };
        let found = workspace.search().search(request).await;
        assert_eq!(messages.unwrap().items.len(), expected);
        assert_eq!(mail.get_message(archived.id).await.is_ok(), expected == 1);
        assert_eq!(threads.unwrap().items.len(), expected);
        assert_eq!(found.unwrap().hits.len(), expected);
    }
}

#[tokio::test]
async fn build_thread_context_deduplicates_participants_and_uses_latest_markdown() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let tid = ThreadId::new_v7();
    let t0 = Utc::now() - Duration::minutes(10);
    let t1 = Utc::now() - Duration::minutes(5);

    let mut m1 = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "bob@example.com",
        "Deploy OTP",
        Some("<t1@example.com>"),
        vec![],
        vec![],
        t0,
    );
    m1.keywords.push(Keyword::Seen);

    let mut m2 = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "BOB@EXAMPLE.COM",
        "Re: Deploy OTP",
        Some("<t2@example.com>"),
        vec!["<t1@example.com>"],
        vec!["<t1@example.com>"],
        t1,
    );
    m2.signals.verification_code = Some(VerificationCode {
        code: "482910".to_owned(),
        issuer: Some("DeployBot".to_owned()),
        confidence: 0.99,
    });

    h.engine.storage().mail.upsert_message(&m1).await.unwrap();
    h.engine.storage().mail.upsert_message(&m2).await.unwrap();

    h.engine
        .storage()
        .mail
        .upsert_message_body(&MessageBody {
            message_id: m1.id,
            latest_markdown: "Please deploy release 1.2.".to_owned(),
            latest_text: "Please deploy release 1.2.".to_owned(),
            segments: vec![ContentSegment {
                kind: ContentSegmentKind::Reply,
                markdown: "Please deploy release 1.2.".to_owned(),
            }],
            sanitized_html: None,
            raw_text: Some("Please deploy release 1.2.".to_owned()),
            clean_fallback_used: false,
            projection_version: 1,
        })
        .await
        .unwrap();
    h.engine
        .storage()
        .mail
        .upsert_message_body(&MessageBody {
            message_id: m2.id,
            latest_markdown: "Code is 482910.".to_owned(),
            latest_text: "Code is 482910.".to_owned(),
            segments: vec![
                ContentSegment {
                    kind: ContentSegmentKind::Reply,
                    markdown: "Code is 482910.".to_owned(),
                },
                ContentSegment {
                    kind: ContentSegmentKind::TrailingQuote,
                    markdown: "> Please deploy release 1.2.".to_owned(),
                },
            ],
            sanitized_html: None,
            raw_text: Some("Code is 482910.\n> Please deploy release 1.2.".to_owned()),
            clean_fallback_used: false,
            projection_version: 1,
        })
        .await
        .unwrap();
    h.engine
        .storage()
        .mail
        .upsert_attachment_meta(&AttachmentMeta {
            id: AttachmentId::new_v7(),
            message_id: Some(m1.id),
            draft_id: None,
            account_id: h.account.id,
            blob_sha256: Some("abc".to_owned()),
            filename: Some("release.pdf".to_owned()),
            mime_type: "application/pdf".to_owned(),
            size_bytes: 2048,
            disposition: "attachment".to_owned(),
            content_id: None,
            location: AttachmentLocation::StandaloneAttachment,
            is_likely_decorative: false,
            availability: AttachmentAvailability::Stored,
        })
        .await
        .unwrap();

    let thread = ThreadResolver::build_thread_summary(tid, h.account.id, &[m1, m2], &[]).unwrap();
    h.engine
        .storage()
        .mail
        .upsert_thread(&thread)
        .await
        .unwrap();

    let p = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&p).mail(h.account.id).await.unwrap();
    let ctx = mail.build_thread_context(tid).await.unwrap();

    assert_eq!(ctx.turns.len(), 2);
    assert_eq!(ctx.turns[0].latest_markdown, "Please deploy release 1.2.");
    // Turn 2 contains ONLY latest_markdown — zero duplicated quoted text from Turn 1!
    assert_eq!(ctx.turns[1].latest_markdown, "Code is 482910.");
    assert!(!ctx.turns[1].latest_markdown.contains("release 1.2"));
    // Deduplicated case-insensitively: bob@example.com + alice@example.com = 2.
    assert_eq!(ctx.participants.len(), 2);
    assert_eq!(ctx.unread_count, 1);
    assert_eq!(ctx.attachments.len(), 1);
    assert_eq!(
        ctx.latest_verification_code
            .as_ref()
            .map(|c| c.code.as_str()),
        Some("482910")
    );
}

#[tokio::test]
async fn container_and_label_crud_respects_permissions() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let p = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let mail = h.engine.scope(&p).mail(h.account.id).await.unwrap();

    let created = mail
        .create_container(ContainerCreateInput {
            name: "Receipts".to_owned(),
            parent_remote_id: None,
            role: None,
            color: Some("#00aa88".to_owned()),
        })
        .await
        .unwrap();
    let updated = mail
        .update_container(
            created.id,
            ContainerUpdateInput {
                name: Some("Tax Receipts".to_owned()),
                oldest_first: Some(true),
                ..ContainerUpdateInput::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.name, "Tax Receipts");
    assert!(updated.oldest_first);

    let label = mail
        .create_label("Finance".to_owned(), Some("#ffaa00".to_owned()), None)
        .await
        .unwrap();
    assert_eq!(mail.list_labels().await.unwrap().len(), 1);
    assert!(mail.delete_label(label.id).await.unwrap());
    assert!(mail.delete_container(created.id).await.unwrap());
}

#[tokio::test]
async fn effective_capabilities_exposes_driver_quirk_metadata() {
    let caps = MailDriverCapabilities {
        multi_mailbox_per_message: true,
        server_threading: true,
        supports_push: true,
        syncs_drafts_to_server: true,
        submission_auto_files_sent: true,
        supports_server_held_send: true,
        supports_server_search: true,
        quirks: ServerQuirkProfile {
            profile_name: "jmap-fastmail".to_owned(),
            max_concurrent_connections: 6,
            max_held_send_secs: Some(30),
            ..ServerQuirkProfile::default()
        },
    };
    let h = build_harness(caps.clone()).await;
    let p = make_principal(
        "std",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );

    let summary = h
        .engine
        .scope(&p)
        .effective_capabilities(h.account.id)
        .await
        .unwrap();
    assert_eq!(summary.mail_driver, Some(caps));
    assert!(summary.capabilities.iter().any(|c| c == "mail:send"));
    assert!(!summary.capabilities.iter().any(|c| c == "mail:purge"));
    let _ = SendOptions::default();
}
