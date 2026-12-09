#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, ContainerKind, CorvusError, Keyword,
    PermissionPreset, PermissionSet, PolicyLayer, SendMode, StandardContainerRole, ThreadId,
    TransferStage, TransferState,
};
use engine::{
    AccountDrivers, MailDriver, MailDriverCapabilities, MarkAllReadScope, TransferRequest,
};
use storage_core::{LocatorKind, LocatorRecord};

use common::{RecordingMailDriver, build_harness, make_message, make_principal, seed_container};

#[tokio::test]
async fn archive_and_seven_day_undo_restores_original_containers() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let tid = ThreadId::new_v7();
    let msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "sender@example.com",
        "Archive me",
        Some("<arch-1@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine.storage().mail.upsert_message(&msg).await.unwrap();
    h.engine
        .storage()
        .mail
        .upsert_locator(&LocatorRecord {
            account_id: h.account.id,
            kind: LocatorKind::Message,
            entity_id: msg.id.to_string(),
            remote_id: "uid-42".to_owned(),
            secondary_key: None,
            etag_or_modseq: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let ws = h.engine.scope(&human);
    let mail = ws.mail(h.account.id).await.unwrap();

    let receipt = mail.archive(msg.id).await.unwrap();
    assert!(receipt.undoable);
    assert!(!receipt.message.container_ids.contains(&h.inbox_id));
    assert!(receipt.message.container_ids.contains(&h.archive_id));

    // Undo restores Inbox and removes Archive!
    let undone = ws.audit().undo_audit(receipt.audit_id).await.unwrap();
    assert!(undone.undone_at.is_some());

    let restored = mail.get_message(msg.id).await.unwrap();
    assert_eq!(restored.container_ids, vec![h.inbox_id]);

    // Second undo of the same audit entry fails with Conflict.
    assert!(matches!(
        ws.audit().undo_audit(receipt.audit_id).await,
        Err(CorvusError::Conflict { ref code, .. }) if code == "audit.already_undone"
    ));
}

#[tokio::test]
async fn triage_actions_star_importance_trash_spam_and_labels_are_reversible() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let tid = ThreadId::new_v7();
    let msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "colleague@example.com",
        "Status Update",
        Some("<stat-1@example.com>"),
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine.storage().mail.upsert_message(&msg).await.unwrap();

    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let ws = h.engine.scope(&human);
    let mail = ws.mail(h.account.id).await.unwrap();

    // Star + set_importance
    let starred = mail.star(msg.id, true).await.unwrap();
    assert!(starred.message.keywords.contains(&Keyword::Flagged));
    let imp = mail.set_importance(msg.id, true).await.unwrap();
    assert!(
        imp.message
            .keywords
            .contains(&Keyword::Custom("$important".to_owned()))
    );

    // Label add/remove
    let lbl = mail
        .create_label("Priority".to_owned(), None, None)
        .await
        .unwrap();
    let labeled = mail.add_label(msg.id, lbl.id).await.unwrap();
    assert!(
        labeled
            .message
            .keywords
            .contains(&Keyword::Custom(format!("$label:{}", lbl.id)))
    );
    let unlabeled = mail.remove_label(msg.id, lbl.id).await.unwrap();
    assert!(
        !unlabeled
            .message
            .keywords
            .contains(&Keyword::Custom(format!("$label:{}", lbl.id)))
    );

    // Trash & undo
    let trashed = mail.trash(msg.id).await.unwrap();
    assert_eq!(trashed.message.container_ids, vec![h.trash_id]);
    ws.audit().undo_audit(trashed.audit_id).await.unwrap();
    let after_undo = mail.get_message(msg.id).await.unwrap();
    assert_eq!(after_undo.container_ids, vec![h.inbox_id]);

    // Mark spam & undo
    let spammed = mail.mark_spam(msg.id).await.unwrap();
    assert!(spammed.message.container_ids.contains(&h.junk_id));
    assert!(spammed.message.keywords.contains(&Keyword::Junk));
    ws.audit().undo_audit(spammed.audit_id).await.unwrap();
    let clean = mail.get_message(msg.id).await.unwrap();
    assert!(!clean.keywords.contains(&Keyword::Junk));
    assert_eq!(clean.container_ids, vec![h.inbox_id]);
}

#[tokio::test]
async fn mark_all_read_whole_vs_part_and_undo() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let tid = ThreadId::new_v7();
    let m1 = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "a@example.com",
        "One",
        None,
        vec![],
        vec![],
        Utc::now(),
    );
    let m2 = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "b@example.com",
        "Two",
        None,
        vec![],
        vec![],
        Utc::now(),
    );
    let mut m3 = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "c@example.com",
        "Already Read",
        None,
        vec![],
        vec![],
        Utc::now(),
    );
    m3.keywords.push(Keyword::Seen);

    for m in [&m1, &m2, &m3] {
        h.engine.storage().mail.upsert_message(m).await.unwrap();
    }

    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let ws = h.engine.scope(&human);
    let mail = ws.mail(h.account.id).await.unwrap();

    // Part mode: marks only m1 as read, leaving m2 unread.
    let part = mail
        .mark_all_read(
            h.inbox_id,
            MarkAllReadScope::Part {
                message_ids: vec![m1.id],
            },
        )
        .await
        .unwrap();
    assert_eq!(part.updated_count, 1);
    assert!(
        mail.get_message(m1.id)
            .await
            .unwrap()
            .keywords
            .contains(&Keyword::Seen)
    );
    assert!(
        !mail
            .get_message(m2.id)
            .await
            .unwrap()
            .keywords
            .contains(&Keyword::Seen)
    );

    // Whole mode: marks remaining unread (m2) as read, leaving m3 untouched in undo list.
    let whole = mail
        .mark_all_read(h.inbox_id, MarkAllReadScope::Whole)
        .await
        .unwrap();
    assert_eq!(whole.updated_count, 1);
    assert_eq!(whole.updated_message_ids, vec![m2.id]);

    // Undo whole: m2 becomes unread again, while m1 and m3 remain seen!
    ws.audit().undo_audit(whole.audit_id).await.unwrap();
    assert!(
        mail.get_message(m1.id)
            .await
            .unwrap()
            .keywords
            .contains(&Keyword::Seen)
    );
    assert!(
        !mail
            .get_message(m2.id)
            .await
            .unwrap()
            .keywords
            .contains(&Keyword::Seen)
    );
    assert!(
        mail.get_message(m3.id)
            .await
            .unwrap()
            .keywords
            .contains(&Keyword::Seen)
    );
}

#[tokio::test]
async fn purge_requires_mail_purge_and_is_not_undoable() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    h.engine
        .set_instance_policy(PolicyLayer::from_preset(PermissionPreset::Full));

    let tid = ThreadId::new_v7();
    let msg = make_message(
        h.account.id,
        tid,
        vec![h.trash_id],
        "old@example.com",
        "Delete forever",
        None,
        vec![],
        vec![],
        Utc::now(),
    );
    h.engine.storage().mail.upsert_message(&msg).await.unwrap();

    let full_p = make_principal(
        "full",
        ActorKind::Human,
        PermissionPreset::Full,
        SendMode::Autonomous,
    );
    let ws = h.engine.scope(&full_p);
    let mail = ws.mail(h.account.id).await.unwrap();

    let audit_id = mail.purge_message(msg.id).await.unwrap();
    assert!(matches!(
        mail.get_message(msg.id).await,
        Err(CorvusError::NotFound { .. })
    ));
    assert!(matches!(
        ws.audit().undo_audit(audit_id).await,
        Err(CorvusError::Conflict { ref code, .. }) if code == "audit.not_undoable"
    ));
}

#[tokio::test]
async fn three_stage_cross_account_transfer_fetch_upload_remove() {
    let h = build_harness(MailDriverCapabilities::default()).await;

    // Create second target account + driver + container.
    let now = Utc::now();
    let target_account = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Work".to_owned(),
        primary_email: "alice@work.example.com".to_owned(),
        provider_hint: Some("generic".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        grant_ceiling: PermissionSet::all(),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    h.engine
        .storage()
        .accounts
        .upsert_account(&target_account)
        .await
        .unwrap();
    let target_driver = Arc::new(RecordingMailDriver::new(
        target_account.id,
        MailDriverCapabilities::default(),
    ));
    h.drivers.register_account(
        target_account.id,
        AccountDrivers {
            mail: Some(Arc::clone(&target_driver) as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );
    let target_archive = seed_container(
        &h.engine,
        target_account.id,
        "Archive",
        "WorkArchive",
        ContainerKind::Folder,
        Some(StandardContainerRole::Archive),
    )
    .await;

    // Seed source message + raw MIME in source driver.
    let tid = ThreadId::new_v7();
    let src_msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "boss@example.com",
        "Move Me",
        Some("<move-1@example.com>"),
        vec![],
        vec![],
        now,
    );
    h.engine
        .storage()
        .mail
        .upsert_message(&src_msg)
        .await
        .unwrap();
    h.engine
        .storage()
        .mail
        .upsert_locator(&LocatorRecord {
            account_id: h.account.id,
            kind: LocatorKind::Message,
            entity_id: src_msg.id.to_string(),
            remote_id: "src-remote-99".to_owned(),
            secondary_key: None,
            etag_or_modseq: None,
            updated_at: now,
        })
        .await
        .unwrap();
    h.driver.seed_raw_message(
        "src-remote-99",
        "From: boss@example.com\r\nSubject: Move Me\r\n\r\nRaw body bytes",
    );

    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let src_mail = h.engine.scope(&human).mail(h.account.id).await.unwrap();

    let job = src_mail
        .transfer_message(TransferRequest {
            source_message_id: src_msg.id,
            target_account_id: target_account.id,
            target_container_id: target_archive,
            delete_source: true,
        })
        .await
        .unwrap();

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(job.stage, TransferStage::Remove);
    assert!(job.blob_sha256.is_some());
    assert!(job.target_message_id.is_some());

    // Uploaded to target driver, purged from source driver and source store!
    let appended = target_driver.appended_messages();
    assert_eq!(appended.len(), 1);
    assert_eq!(appended[0].0, "WorkArchive");
    assert_eq!(h.driver.purged_ids(), vec!["src-remote-99".to_owned()]);
    assert!(
        h.engine
            .storage()
            .mail
            .get_message(src_msg.id)
            .await
            .unwrap()
            .is_none()
    );
}
