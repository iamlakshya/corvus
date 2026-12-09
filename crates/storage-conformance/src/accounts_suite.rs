use chrono::Duration;
use core_model::{
    AccountId, AccountStatus, ActorKind, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry,
    AuditId, BindingId, ConnectedAccount, ContentFraming, E2eePolicy, EmailAddress,
    EndpointBinding, GuardrailConfig, MtaId, MtaRelay, PermissionPreset, PermissionSet,
    PolicyLayer, PolicyLayerKind, Principal, PrincipalId, Profile, ProfileId, ProtocolKind,
    ResourceDomain, ResourceScope, SendMode,
};
use serde_json::json;
use storage_core::{
    AuditUndoOp, IdempotencyRecord, IdempotencyReservation, IdempotencyState, StorageBundle,
};

use crate::{must, must_some, ts};

/// Exercises all [`storage_core::AccountAndPrincipalStore`] contracts.
pub async fn run_accounts_suite(bundle: &StorageBundle) {
    test_health_and_profiles(bundle).await;
    let account_id = test_accounts_bindings_and_mta(bundle).await;
    let principal_id = test_principals_and_idempotency(bundle).await;
    test_audit_undo_and_send_approvals(bundle, account_id, principal_id).await;
}

async fn test_health_and_profiles(bundle: &StorageBundle) {
    let health = must(bundle.accounts.health_check().await, "health_check");
    assert!(health.healthy, "storage backend must report healthy");
    assert!(!health.backend_name.is_empty());
    assert!(health.schema_version >= 1);

    let now = ts(1_735_000_100);
    let profile = Profile {
        id: ProfileId::new_v7(),
        name: "Work".to_owned(),
        color: Some("#2563eb".to_owned()),
        account_ids: Vec::new(),
        is_default: true,
        created_at: now,
        updated_at: now,
    };
    must(
        bundle.accounts.upsert_profile(&profile).await,
        "upsert_profile",
    );
    let loaded = must_some(
        must(bundle.accounts.get_profile(profile.id).await, "get_profile"),
        "profile should exist",
    );
    assert_eq!(loaded, profile);

    let profiles = must(bundle.accounts.list_profiles().await, "list_profiles");
    assert!(profiles.iter().any(|p| p.id == profile.id));

    assert!(must(
        bundle.accounts.delete_profile(profile.id).await,
        "delete_profile"
    ));
    assert!(!must(
        bundle.accounts.delete_profile(profile.id).await,
        "delete_profile second call"
    ));
    assert_eq!(
        must(
            bundle.accounts.get_profile(profile.id).await,
            "get_profile deleted"
        ),
        None
    );
}

async fn test_accounts_bindings_and_mta(bundle: &StorageBundle) -> AccountId {
    let now = ts(1_735_000_200);
    let profile_id = ProfileId::new_v7();
    let profile = Profile {
        id: profile_id,
        name: "Personal".to_owned(),
        color: None,
        account_ids: Vec::new(),
        is_default: false,
        created_at: now,
        updated_at: now,
    };
    must(
        bundle.accounts.upsert_profile(&profile).await,
        "upsert_profile for account",
    );

    let acc1 = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Alice Work".to_owned(),
        primary_email: "alice@work.example".to_owned(),
        provider_hint: Some("fastmail".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Standard),
        grant_ceiling: PermissionSet::all(),
        profile_ids: vec![profile_id],
        created_at: now,
        updated_at: now,
    };
    let acc2 = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Alice Temp".to_owned(),
        primary_email: "temp@work.example".to_owned(),
        provider_hint: None,
        status: AccountStatus::Syncing,
        policy: PolicyLayer::from_preset(PermissionPreset::ReadOnly),
        grant_ceiling: PermissionSet::ALL_READ,
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    must(bundle.accounts.upsert_account(&acc1).await, "upsert acc1");
    must(bundle.accounts.upsert_account(&acc2).await, "upsert acc2");

    let got = must_some(
        must(bundle.accounts.get_account(acc1.id).await, "get_account"),
        "acc1 exists",
    );
    assert_eq!(got, acc1);

    let in_profile = must(
        bundle.accounts.list_accounts(Some(profile_id)).await,
        "list_accounts by profile",
    );
    assert!(in_profile.iter().any(|a| a.id == acc1.id));
    assert!(!in_profile.iter().any(|a| a.id == acc2.id));

    let all_accounts = must(
        bundle.accounts.list_accounts(None).await,
        "list all accounts",
    );
    assert!(all_accounts.iter().any(|a| a.id == acc1.id));
    assert!(all_accounts.iter().any(|a| a.id == acc2.id));

    let binding = EndpointBinding {
        id: BindingId::new_v7(),
        account_id: acc1.id,
        domain: ResourceDomain::Mail,
        protocol: ProtocolKind::Jmap,
        endpoint_url: "https://api.fastmail.com/jmap/session".to_owned(),
        port: Some(443),
        use_tls: true,
        credential_ref: Some("enc:v1:k1:secret".to_owned()),
        proxy_id: None,
        quirk_profile: Some("fastmail".to_owned()),
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    must(
        bundle.accounts.upsert_binding(&binding).await,
        "upsert_binding",
    );
    let bindings = must(
        bundle.accounts.list_bindings_for_account(acc1.id).await,
        "list_bindings_for_account",
    );
    assert_eq!(bindings, vec![binding.clone()]);
    assert!(must(
        bundle.accounts.delete_binding(binding.id).await,
        "delete_binding"
    ));
    assert!(
        must(
            bundle.accounts.list_bindings_for_account(acc1.id).await,
            "list_bindings empty"
        )
        .is_empty()
    );

    assert!(must(
        bundle.accounts.delete_account(acc2.id).await,
        "delete acc2"
    ));
    assert_eq!(
        must(
            bundle.accounts.get_account(acc2.id).await,
            "get acc2 deleted"
        ),
        None
    );

    let relay = MtaRelay {
        id: MtaId::new_v7(),
        name: "Postmark".to_owned(),
        host: "smtp.postmarkapp.com".to_owned(),
        port: 587,
        use_tls: false,
        starttls: true,
        username: Some("pm-user".to_owned()),
        credential_ref: Some("enc:v1:k1:mta".to_owned()),
        default_from: EmailAddress::with_name("Corvus", "noreply@corvus.example"),
        allowed_from_domains: vec!["corvus.example".to_owned()],
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    must(
        bundle.accounts.upsert_mta_relay(&relay).await,
        "upsert_mta_relay",
    );
    assert_eq!(
        must(
            bundle.accounts.get_mta_relay(relay.id).await,
            "get_mta_relay"
        ),
        Some(relay.clone())
    );
    assert!(
        must(bundle.accounts.list_mta_relays().await, "list_mta_relays")
            .iter()
            .any(|r| r.id == relay.id)
    );
    assert!(must(
        bundle.accounts.delete_mta_relay(relay.id).await,
        "delete_mta_relay"
    ));

    acc1.id
}

async fn test_principals_and_idempotency(bundle: &StorageBundle) -> PrincipalId {
    let now = ts(1_735_000_300);
    let token_hash = format!("sha256:{}", uuid::Uuid::now_v7());
    let principal = Principal {
        id: PrincipalId::new_v7(),
        name: "triage-bot".to_owned(),
        actor_kind: ActorKind::AiAgent,
        policy: PolicyLayer::from_preset(PermissionPreset::TriageAndDraft),
        scope: ResourceScope::default(),
        send_mode: SendMode::ApprovalQueue,
        e2ee_policy: E2eePolicy::WithholdEncrypted,
        content_framing: ContentFraming::UntrustedSpotlighting,
        guardrails: GuardrailConfig::default(),
        token_hash: token_hash.clone(),
        revoked: false,
        expires_at: Some(now + Duration::days(30)),
        created_at: now,
        updated_at: now,
    };
    must(
        bundle.accounts.upsert_principal(&principal).await,
        "upsert_principal",
    );
    assert_eq!(
        must(
            bundle.accounts.get_principal(principal.id).await,
            "get_principal"
        ),
        Some(principal.clone())
    );
    assert_eq!(
        must(
            bundle
                .accounts
                .get_principal_by_token_hash(&token_hash)
                .await,
            "get_principal_by_token_hash"
        ),
        Some(principal.clone())
    );
    assert!(
        must(bundle.accounts.list_principals().await, "list_principals")
            .iter()
            .any(|p| p.id == principal.id)
    );

    // Revocation on a throwaway principal
    let revocable = Principal {
        id: PrincipalId::new_v7(),
        token_hash: format!("sha256:{}", uuid::Uuid::now_v7()),
        ..principal.clone()
    };
    must(
        bundle.accounts.upsert_principal(&revocable).await,
        "upsert revocable",
    );
    let revoked_at = now + Duration::seconds(10);
    assert!(must(
        bundle
            .accounts
            .revoke_principal(revocable.id, revoked_at)
            .await,
        "revoke_principal"
    ));
    let revoked_loaded = must_some(
        must(
            bundle.accounts.get_principal(revocable.id).await,
            "get revoked principal",
        ),
        "revoked principal exists",
    );
    assert!(revoked_loaded.revoked);
    assert!(!must(
        bundle
            .accounts
            .revoke_principal(revocable.id, revoked_at)
            .await,
        "revoke_principal second call"
    ));

    // Idempotency: Acquired -> Existing -> Completed -> Expiry replacement -> Failed
    let idem_key = format!("idem-{}", uuid::Uuid::now_v7());
    let rec = IdempotencyRecord {
        principal_id: principal.id,
        operation: "mail.send".to_owned(),
        idempotency_key: idem_key.clone(),
        request_payload_sha256: "abc123".to_owned(),
        state: IdempotencyState::InProgress,
        response_json: None,
        created_at: now,
        expires_at: now + Duration::hours(24),
    };
    assert_eq!(
        must(
            bundle.accounts.reserve_idempotency(&rec, now).await,
            "reserve_idempotency first"
        ),
        IdempotencyReservation::Acquired
    );
    let dup = must(
        bundle
            .accounts
            .reserve_idempotency(&rec, now + Duration::seconds(5))
            .await,
        "reserve_idempotency duplicate",
    );
    assert!(matches!(
        dup,
        IdempotencyReservation::Existing(ref r) if r.state == IdempotencyState::InProgress
    ));

    let resp = json!({"message_id": "msg_123"});
    must(
        bundle
            .accounts
            .complete_idempotency(principal.id, "mail.send", &idem_key, &resp)
            .await,
        "complete_idempotency",
    );
    let completed = must(
        bundle
            .accounts
            .reserve_idempotency(&rec, now + Duration::seconds(10))
            .await,
        "reserve_idempotency after complete",
    );
    assert!(matches!(
        completed,
        IdempotencyReservation::Existing(ref r)
            if r.state == IdempotencyState::Completed && r.response_json.as_ref() == Some(&resp)
    ));

    // After expiry, a new reservation atomically replaces the expired record.
    let after_expiry = now + Duration::hours(25);
    let rec2 = IdempotencyRecord {
        request_payload_sha256: "def456".to_owned(),
        created_at: after_expiry,
        expires_at: after_expiry + Duration::hours(24),
        ..rec
    };
    assert_eq!(
        must(
            bundle
                .accounts
                .reserve_idempotency(&rec2, after_expiry)
                .await,
            "reserve_idempotency after expiry"
        ),
        IdempotencyReservation::Acquired
    );
    assert!(must(
        bundle
            .accounts
            .fail_idempotency(principal.id, "mail.send", &idem_key)
            .await,
        "fail_idempotency"
    ));
    assert!(!must(
        bundle
            .accounts
            .fail_idempotency(principal.id, "mail.send", &idem_key)
            .await,
        "fail_idempotency second call"
    ));

    principal.id
}

async fn test_audit_undo_and_send_approvals(
    bundle: &StorageBundle,
    account_id: AccountId,
    principal_id: PrincipalId,
) {
    let base = ts(1_735_001_000);
    let undo_audit_id = AuditId::new_v7();
    let entry1 = AuditEntry {
        id: undo_audit_id,
        principal_id,
        actor_kind: ActorKind::AiAgent,
        account_id: Some(account_id),
        operation: "mail.move".to_owned(),
        resource_kind: "message".to_owned(),
        resource_id: Some("msg_1".to_owned()),
        allowed: true,
        violated_layer: None,
        required_capability: Some("mail:move".to_owned()),
        undoable: true,
        undone_at: None,
        occurred_at: base,
    };
    let undo_op = AuditUndoOp {
        audit_id: undo_audit_id,
        op_kind: "restore_containers".to_owned(),
        inverse_payload_json: json!({"from": "archive", "to": "inbox"}),
        expires_at: base + Duration::days(7),
    };
    must(
        bundle.accounts.append_audit(&entry1, Some(&undo_op)).await,
        "append_audit with undo",
    );

    // Allowed send inside window, denied send inside window, and older allowed send outside window
    let old_send = AuditEntry {
        id: AuditId::new_v7(),
        principal_id,
        actor_kind: ActorKind::AiAgent,
        account_id: Some(account_id),
        operation: "mail.send".to_owned(),
        resource_kind: "message".to_owned(),
        resource_id: Some("msg_old".to_owned()),
        allowed: true,
        violated_layer: None,
        required_capability: Some("mail:send".to_owned()),
        undoable: false,
        undone_at: None,
        occurred_at: base - Duration::hours(2),
    };
    let denied_send = AuditEntry {
        id: AuditId::new_v7(),
        principal_id,
        actor_kind: ActorKind::AiAgent,
        account_id: Some(account_id),
        operation: "mail.send".to_owned(),
        resource_kind: "message".to_owned(),
        resource_id: None,
        allowed: false,
        violated_layer: Some(PolicyLayerKind::Guardrail),
        required_capability: Some("mail:send".to_owned()),
        undoable: false,
        undone_at: None,
        occurred_at: base + Duration::seconds(10),
    };
    let recent_send = AuditEntry {
        id: AuditId::new_v7(),
        principal_id,
        actor_kind: ActorKind::AiAgent,
        account_id: Some(account_id),
        operation: "mail.send".to_owned(),
        resource_kind: "message".to_owned(),
        resource_id: Some("msg_sent".to_owned()),
        allowed: true,
        violated_layer: None,
        required_capability: Some("mail:send".to_owned()),
        undoable: false,
        undone_at: None,
        occurred_at: base + Duration::seconds(20),
    };
    for e in [&old_send, &denied_send, &recent_send] {
        must(
            bundle.accounts.append_audit(e, None).await,
            "append_audit send entry",
        );
    }

    let (got_entry, got_undo) = must_some(
        must(
            bundle.accounts.get_audit_with_undo(undo_audit_id).await,
            "get_audit_with_undo",
        ),
        "audit entry exists",
    );
    assert_eq!(got_entry, entry1);
    assert_eq!(got_undo, Some(undo_op));

    // Pagination over audit log
    let page1 = must(
        bundle
            .accounts
            .list_audit(Some(principal_id), Some(account_id), 2, None)
            .await,
        "list_audit page1",
    );
    assert_eq!(page1.items.len(), 2);
    assert!(page1.has_more);
    let page2 = must(
        bundle
            .accounts
            .list_audit(
                Some(principal_id),
                Some(account_id),
                2,
                page1.next_cursor.as_ref(),
            )
            .await,
        "list_audit page2",
    );
    assert_eq!(page2.items.len(), 2);

    // Mark undone once
    let undone_at = base + Duration::seconds(30);
    assert!(must(
        bundle
            .accounts
            .mark_audit_undone(undo_audit_id, undone_at)
            .await,
        "mark_audit_undone first"
    ));
    assert!(!must(
        bundle
            .accounts
            .mark_audit_undone(undo_audit_id, undone_at)
            .await,
        "mark_audit_undone second"
    ));
    assert!(!must(
        bundle
            .accounts
            .mark_audit_undone(recent_send.id, undone_at)
            .await,
        "mark_audit_undone non-undoable"
    ));

    // Recent sends count (only allowed sends >= since)
    let count = must(
        bundle
            .accounts
            .count_recent_sends(principal_id, base - Duration::minutes(30))
            .await,
        "count_recent_sends",
    );
    assert_eq!(count, 1);

    // Send approvals with CAS status transition
    let reviewer = PrincipalId::new_v7();
    let approval = ApprovalRequest {
        id: ApprovalId::new_v7(),
        account_id,
        requested_by: principal_id,
        draft_id: None,
        recipients: vec!["ceo@example.com".to_owned()],
        subject: "Quarterly update".to_owned(),
        payload_sha256: "deadbeef".to_owned(),
        status: ApprovalStatus::Pending,
        reviewed_by: None,
        review_note: None,
        created_at: base,
        expires_at: Some(base + Duration::hours(12)),
        reviewed_at: None,
    };
    must(
        bundle.accounts.create_approval(&approval).await,
        "create_approval",
    );
    assert_eq!(
        must(
            bundle.accounts.get_approval(approval.id).await,
            "get_approval"
        ),
        Some(approval.clone())
    );
    let pending_page = must(
        bundle
            .accounts
            .list_approvals(Some(ApprovalStatus::Pending), Some(account_id), 10, None)
            .await,
        "list_approvals pending",
    );
    assert!(pending_page.items.iter().any(|a| a.id == approval.id));

    // Stale CAS fails
    assert!(!must(
        bundle
            .accounts
            .update_approval_status(
                approval.id,
                ApprovalStatus::Approved,
                ApprovalStatus::Dispatched,
                Some(reviewer),
                None,
                base + Duration::seconds(50),
            )
            .await,
        "update_approval_status stale"
    ));
    // Valid CAS succeeds
    let reviewed_at = base + Duration::seconds(60);
    assert!(must(
        bundle
            .accounts
            .update_approval_status(
                approval.id,
                ApprovalStatus::Pending,
                ApprovalStatus::Approved,
                Some(reviewer),
                Some("Looks good"),
                reviewed_at,
            )
            .await,
        "update_approval_status valid"
    ));
    let updated = must_some(
        must(
            bundle.accounts.get_approval(approval.id).await,
            "get_approval updated",
        ),
        "approval exists",
    );
    assert_eq!(updated.status, ApprovalStatus::Approved);
    assert_eq!(updated.reviewed_by, Some(reviewer));
    assert_eq!(updated.review_note.as_deref(), Some("Looks good"));
    assert_eq!(updated.reviewed_at, Some(reviewed_at));
}
