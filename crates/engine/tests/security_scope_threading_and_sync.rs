#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{Duration, Utc};
use core_model::{
    AccountId, AccountStatus, ActorKind, AuditEntry, AuditId, ConnectedAccount, ContainerKind,
    CorvusError, PermissionPreset, PermissionSet, PolicyLayer, Profile, ProfileId, ResourceDomain,
    ResourceScope, SendMode, StandardContainerRole, ThreadId, TransferId, TransferJob,
    TransferStage, TransferState,
};
use engine::{
    AccountDrivers, MailDriver, MailDriverCapabilities, SyncBatch, SyncSupervisor, ThreadMatchKind,
    ThreadResolutionInput, ThreadResolver, normalize_thread_subject,
};
use storage_core::{AuditUndoOp, SyncCheckpoint};

use common::{RecordingMailDriver, build_harness, make_message, make_principal, seed_container};

#[tokio::test]
async fn undo_audit_enforces_expiry_permissions_scope_and_single_concurrent_undo() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let tid = ThreadId::new_v7();
    let msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "bob@example.com",
        "Undo Guard",
        None,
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
    let receipt = h
        .engine
        .scope(&human)
        .mail(h.account.id)
        .await
        .unwrap()
        .archive(msg.id)
        .await
        .unwrap();

    let ro_human = make_principal(
        "ro-human",
        ActorKind::Human,
        PermissionPreset::ReadOnly,
        SendMode::Disabled,
    );
    assert!(matches!(
        h.engine
            .scope(&ro_human)
            .audit()
            .undo_audit(receipt.audit_id)
            .await,
        Err(CorvusError::PolicyDenied { .. })
    ));

    let mut other_scope = human.clone();
    other_scope.scope.allowed_accounts = Some(BTreeSet::from([AccountId::new_v7()]));
    assert!(matches!(
        h.engine
            .scope(&other_scope)
            .audit()
            .undo_audit(receipt.audit_id)
            .await,
        Err(CorvusError::NotFound {
            resource: "audit",
            ..
        })
    ));

    let audit1 = h.engine.scope(&human).audit();
    let audit2 = h.engine.scope(&human).audit();
    let (r1, r2) = tokio::join!(
        audit1.undo_audit(receipt.audit_id),
        audit2.undo_audit(receipt.audit_id)
    );
    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    let conflict_count = usize::from(matches!(
        r1,
        Err(CorvusError::Conflict { ref code, .. }) if code == "audit.already_undone"
    )) + usize::from(matches!(
        r2,
        Err(CorvusError::Conflict { ref code, .. }) if code == "audit.already_undone"
    ));
    assert_eq!(ok_count, 1);
    assert_eq!(conflict_count, 1);

    let expired_id = AuditId::new_v7();
    let expired_entry = AuditEntry {
        id: expired_id,
        principal_id: human.id,
        actor_kind: ActorKind::Human,
        account_id: Some(h.account.id),
        operation: "mail.triage.archive".to_owned(),
        resource_kind: "message".to_owned(),
        resource_id: Some(msg.id.to_string()),
        allowed: true,
        violated_layer: None,
        required_capability: Some("mail:move".to_owned()),
        undoable: true,
        undone_at: None,
        occurred_at: Utc::now() - Duration::days(8),
    };
    let expired_op = AuditUndoOp {
        audit_id: expired_id,
        op_kind: "mail.triage.archive".to_owned(),
        inverse_payload_json: serde_json::json!({
            "kind": "restore_message_state",
            "account_id": h.account.id,
            "message_id": msg.id,
            "previous_container_ids": [h.inbox_id],
            "previous_keywords": [],
        }),
        expires_at: Utc::now() - Duration::days(1),
    };
    h.engine
        .storage()
        .accounts
        .append_audit(&expired_entry, Some(&expired_op))
        .await
        .unwrap();
    assert!(matches!(
        h.engine.scope(&human).audit().undo_audit(expired_id).await,
        Err(CorvusError::Conflict { ref code, .. }) if code == "audit.undo_expired"
    ));
}

#[tokio::test]
async fn scope_blocks_cross_account_label_idor_thread_leaks_profile_leaks_and_resume_transfer() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let now = Utc::now();

    let prof_a = Profile {
        id: ProfileId::new_v7(),
        name: "Personal".to_owned(),
        color: None,
        account_ids: vec![h.account.id],
        is_default: true,
        created_at: now,
        updated_at: now,
    };
    let prof_b = Profile {
        id: ProfileId::new_v7(),
        name: "SecretWork".to_owned(),
        color: None,
        account_ids: Vec::new(),
        is_default: false,
        created_at: now,
        updated_at: now,
    };
    h.engine
        .storage()
        .accounts
        .upsert_profile(&prof_a)
        .await
        .unwrap();
    h.engine
        .storage()
        .accounts
        .upsert_profile(&prof_b)
        .await
        .unwrap();

    let mut acct_a = h.account.clone();
    acct_a.profile_ids = vec![prof_a.id];
    h.engine
        .storage()
        .accounts
        .upsert_account(&acct_a)
        .await
        .unwrap();

    let acct_b = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Work".to_owned(),
        primary_email: "alice@work.example".to_owned(),
        provider_hint: None,
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        grant_ceiling: PermissionSet::all(),
        profile_ids: vec![prof_b.id],
        created_at: now,
        updated_at: now,
    };
    h.engine
        .storage()
        .accounts
        .upsert_account(&acct_b)
        .await
        .unwrap();
    let driver_b = Arc::new(RecordingMailDriver::new(
        acct_b.id,
        MailDriverCapabilities::default(),
    ));
    h.drivers.register_account(
        acct_b.id,
        AccountDrivers {
            mail: Some(driver_b as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );
    let target_box = seed_container(
        &h.engine,
        acct_b.id,
        "Inbox",
        "WorkInbox",
        ContainerKind::Folder,
        Some(StandardContainerRole::Inbox),
    )
    .await;

    let human = make_principal(
        "human",
        ActorKind::Human,
        PermissionPreset::Standard,
        SendMode::Autonomous,
    );
    let label_b = h
        .engine
        .scope(&human)
        .mail(acct_b.id)
        .await
        .unwrap()
        .create_label("WorkSecret".to_owned(), None, None)
        .await
        .unwrap();

    let mail_a = h.engine.scope(&human).mail(h.account.id).await.unwrap();
    assert!(matches!(
        mail_a.delete_label(label_b.id).await,
        Err(CorvusError::NotFound {
            resource: "label",
            ..
        })
    ));
    assert_eq!(
        h.engine
            .storage()
            .mail
            .list_labels(acct_b.id)
            .await
            .unwrap()
            .len(),
        1
    );

    let mut scoped_a = human.clone();
    scoped_a.scope = ResourceScope {
        allowed_accounts: Some(BTreeSet::from([h.account.id])),
        allowed_containers: Some(BTreeSet::from([h.inbox_id])),
        denied_containers: BTreeSet::from([h.junk_id]),
        ..ResourceScope::default()
    };
    let visible_profiles = h
        .engine
        .scope(&scoped_a)
        .accounts()
        .list_profiles()
        .await
        .unwrap();
    assert_eq!(visible_profiles.len(), 1);
    assert_eq!(visible_profiles[0].id, prof_a.id);

    let tid = ThreadId::new_v7();
    let visible_msg = make_message(
        h.account.id,
        tid,
        vec![h.inbox_id],
        "friend@example.com",
        "Normal Chat",
        Some("<v1@example.com>"),
        vec![],
        vec![],
        now - Duration::minutes(5),
    );
    let mut hidden_msg = make_message(
        h.account.id,
        tid,
        vec![h.junk_id],
        "secret-spammer@evil.example",
        "Normal Chat",
        Some("<v2@example.com>"),
        vec![],
        vec![],
        now,
    );
    hidden_msg.snippet = Some("CONFIDENTIAL LEAK".to_owned());
    h.engine
        .storage()
        .mail
        .upsert_message(&visible_msg)
        .await
        .unwrap();
    h.engine
        .storage()
        .mail
        .upsert_message(&hidden_msg)
        .await
        .unwrap();
    let full_thread = ThreadResolver::build_thread_summary(
        tid,
        h.account.id,
        &[visible_msg.clone(), hidden_msg.clone()],
        &[],
    )
    .unwrap();
    h.engine
        .storage()
        .mail
        .upsert_thread(&full_thread)
        .await
        .unwrap();

    let scoped_mail = h.engine.scope(&scoped_a).mail(h.account.id).await.unwrap();
    let thread_view = scoped_mail.get_thread(tid).await.unwrap();
    assert_eq!(thread_view.message_ids, vec![visible_msg.id]);
    assert!(
        !thread_view
            .participants
            .iter()
            .any(|p| p.address.contains("secret-spammer"))
    );
    assert!(!thread_view.container_ids.contains(&h.junk_id));
    assert_ne!(thread_view.snippet.as_deref(), Some("CONFIDENTIAL LEAK"));

    let scoped_wf = h
        .engine
        .scope(&scoped_a)
        .workflows(h.account.id)
        .await
        .unwrap();
    assert!(matches!(
        scoped_wf
            .arm_reply_reminder(hidden_msg.id, now + Duration::hours(1))
            .await,
        Err(CorvusError::NotFound {
            resource: "message",
            ..
        })
    ));
    assert!(matches!(
        scoped_wf.turn_away_if_blocked(hidden_msg.id).await,
        Err(CorvusError::NotFound {
            resource: "message",
            ..
        })
    ));

    let pending_job = TransferJob {
        id: TransferId::new_v7(),
        source_account_id: h.account.id,
        source_message_id: visible_msg.id,
        target_account_id: acct_b.id,
        target_container_id: target_box,
        delete_source: true,
        stage: TransferStage::Remove,
        state: TransferState::Failed,
        blob_sha256: Some("abc".to_owned()),
        target_message_id: None,
        last_error: Some("crash".to_owned()),
        created_at: now,
        updated_at: now,
    };
    h.engine
        .storage()
        .mail
        .upsert_transfer_job(&pending_job)
        .await
        .unwrap();
    let ro_p = make_principal(
        "ro",
        ActorKind::Automation,
        PermissionPreset::ReadOnly,
        SendMode::Disabled,
    );
    assert!(matches!(
        h.engine
            .scope(&ro_p)
            .mail(h.account.id)
            .await
            .unwrap()
            .resume_transfer(pending_job.id)
            .await,
        Err(CorvusError::PolicyDenied { .. })
    ));
}

#[tokio::test]
async fn thread_resolver_handles_cycles_self_refs_and_avoids_smearing_with_external_refs() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let now = Utc::now();

    let (_, bad_marker) = normalize_thread_subject(Some("Re[abc]: Invoice"));
    assert!(!bad_marker);
    let (norm_good, good_marker) = normalize_thread_subject(Some("Re[2]: Invoice"));
    assert!(good_marker);
    assert_eq!(norm_good, "invoice");

    let a_res = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: Some("<a@cycle.example>".to_owned()),
            in_reply_to: vec![
                "<a@cycle.example>".to_owned(),
                "<c@cycle.example>".to_owned(),
            ],
            references: vec!["<c@cycle.example> <a@cycle.example>".to_owned()],
            subject: Some("Cycle".to_owned()),
            timestamp: now - Duration::minutes(3),
        },
    )
    .await
    .unwrap();
    let a_msg = make_message(
        h.account.id,
        a_res.thread_id,
        vec![h.inbox_id],
        "a@cycle.example",
        "Cycle",
        Some("<a@cycle.example>"),
        vec!["<a@cycle.example>", "<c@cycle.example>"],
        vec!["<c@cycle.example> <a@cycle.example>"],
        now - Duration::minutes(3),
    );
    h.engine
        .storage()
        .mail
        .upsert_message(&a_msg)
        .await
        .unwrap();

    let b_res = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: Some("<b@cycle.example>".to_owned()),
            in_reply_to: vec!["<a@cycle.example>".to_owned()],
            references: vec!["<a@cycle.example>".to_owned()],
            subject: Some("Re: Cycle".to_owned()),
            timestamp: now - Duration::minutes(2),
        },
    )
    .await
    .unwrap();
    assert_eq!(b_res.thread_id, a_res.thread_id);
    assert_eq!(b_res.match_kind, ThreadMatchKind::ReferenceGraph);

    let inv_tid = ThreadId::new_v7();
    let inv = make_message(
        h.account.id,
        inv_tid,
        vec![h.inbox_id],
        "vendor1@example.com",
        "Invoice",
        Some("<inv-vendor1@example.com>"),
        vec![],
        vec![],
        now - Duration::hours(2),
    );
    h.engine.storage().mail.upsert_message(&inv).await.unwrap();

    let unrelated_re = ThreadResolver::resolve_and_link(
        h.engine.storage().mail.as_ref(),
        &ThreadResolutionInput {
            account_id: h.account.id,
            server_threading: false,
            server_thread_id: None,
            rfc_message_id: Some("<inv-vendor2-re@example.com>".to_owned()),
            in_reply_to: vec!["<inv-vendor2-root@example.com>".to_owned()],
            references: vec!["<inv-vendor2-root@example.com>".to_owned()],
            subject: Some("Re: Invoice".to_owned()),
            timestamp: now,
        },
    )
    .await
    .unwrap();
    assert_eq!(unrelated_re.match_kind, ThreadMatchKind::NewThread);
    assert_ne!(unrelated_re.thread_id, inv_tid);
}

#[tokio::test]
async fn sync_supervisor_fences_stale_worker_before_overwriting_checkpoint() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let worker1 = SyncSupervisor::new(
        h.engine.storage().clone(),
        Arc::clone(&h.drivers),
        Arc::clone(h.engine.runtime()),
        "worker-1",
    )
    .with_lease_ttl_secs(1);

    let storage_clone = h.engine.storage().clone();
    let acc_id = h.account.id;

    let err = worker1
        .run_coalesced_sync(acc_id, ResourceDomain::Mail, move |epoch, _| {
            let st = storage_clone.clone();
            async move {
                assert_eq!(epoch, 1);
                let taken = st
                    .workflows
                    .acquire_sync_lease(
                        acc_id,
                        ResourceDomain::Mail,
                        "worker-2",
                        Utc::now() + Duration::seconds(120),
                        60,
                    )
                    .await
                    .unwrap()
                    .expect("worker-2 acquires expired lease");
                assert_eq!(taken.lease_epoch, 2);
                st.workflows
                    .upsert_sync_checkpoint(&SyncCheckpoint {
                        account_id: acc_id,
                        domain: ResourceDomain::Mail,
                        scope_key: "delta".to_owned(),
                        cursor: "worker-2-newer-cursor".to_owned(),
                        updated_at: Utc::now(),
                    })
                    .await
                    .unwrap();

                Ok(SyncBatch {
                    next_checkpoint: Some("worker-1-stale-cursor".to_owned()),
                    has_more: false,
                    upserted_count: 1,
                    deleted_count: 0,
                })
            }
        })
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        CorvusError::Conflict { ref code, .. } if code == "sync.lease_fenced"
    ));

    let cp = h
        .engine
        .storage()
        .workflows
        .get_sync_checkpoint(acc_id, ResourceDomain::Mail, "delta")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cp.cursor, "worker-2-newer-cursor");
}
