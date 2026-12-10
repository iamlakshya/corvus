#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

pub mod in_memory_mail;
pub mod in_memory_storage;
pub mod in_memory_stubs;
pub mod in_memory_workflows;
pub mod mock_imap;
pub mod mock_pop3;
pub mod mock_smtp;

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, ContentFraming, E2eePolicy,
    EffectivePermissions, EmailAddress, GuardrailConfig, PermissionPreset, PermissionSet,
    PolicyLayer, Principal, PrincipalId, ResourceScope, SendMode,
};
use drivers_mail::{DirectTcpConnector, MailConnector};
use engine::{
    DriverCtx, GuardrailGate, MailOutboundVerifyInput, OutboundDecision, OutboundSubmission,
    RawMimePayload, SentCopyPolicy, VerifiedOutbound,
};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use storage_core::StorageBundle;

#[allow(unused_imports)]
pub use in_memory_storage::InMemoryStorage;

pub fn make_runtime() -> Arc<EndpointRuntime> {
    Arc::new(
        EndpointRuntime::new(EndpointRuntimeConfig::default())
            .expect("EndpointRuntime default init"),
    )
}

pub fn make_ctx(account_id: AccountId) -> DriverCtx {
    DriverCtx::new(account_id, make_runtime())
}

pub fn direct_connector() -> Arc<dyn MailConnector> {
    Arc::new(DirectTcpConnector::new())
}

pub fn make_human_principal(account_id: AccountId) -> Principal {
    let now = Utc::now();
    Principal {
        id: PrincipalId::new_v7(),
        name: "test-human".to_owned(),
        actor_kind: ActorKind::Human,
        token_hash: "hash_test".to_owned(),
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        scope: ResourceScope {
            allowed_accounts: Some(BTreeSet::from([account_id])),
            ..ResourceScope::default()
        },
        send_mode: SendMode::Autonomous,
        guardrails: GuardrailConfig::default(),
        e2ee_policy: E2eePolicy::DecryptIfConfigured,
        content_framing: ContentFraming::StructuredJson,
        expires_at: None,
        revoked: false,
        created_at: now,
        updated_at: now,
    }
}

pub async fn seed_account(storage: &StorageBundle, account_id: AccountId) -> ConnectedAccount {
    let now = Utc::now();
    let account = ConnectedAccount {
        id: account_id,
        display_name: "Alice".to_owned(),
        primary_email: "alice@example.com".to_owned(),
        provider_hint: Some("generic".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        grant_ceiling: PermissionSet::all(),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    storage.accounts.upsert_account(&account).await.unwrap();
    account
}

/// Mints a real unforgeable [`VerifiedOutbound<RawMimePayload>`] witness through
/// [`engine::GuardrailGate`] so outbound driver tests enforce the genuine guardrail seam.
pub async fn mint_verified_outbound(
    storage: &StorageBundle,
    account_id: AccountId,
    payload: RawMimePayload,
) -> VerifiedOutbound<RawMimePayload> {
    let _ = seed_account(storage, account_id).await;
    let principal = make_human_principal(account_id);
    storage.accounts.upsert_principal(&principal).await.unwrap();
    let effective = EffectivePermissions::intersect(
        &PolicyLayer::from_preset(PermissionPreset::Full),
        &PolicyLayer::from_preset(PermissionPreset::Full),
        PermissionSet::all(),
        &principal.policy,
    );
    let decision = GuardrailGate::verify_mail_outbound(
        storage,
        &principal,
        &effective,
        MailOutboundVerifyInput {
            account_id,
            submission: OutboundSubmission {
                raw_mime: payload,
                draft_id: None,
                idempotency_key: Some(format!("idem_{}", uuid::Uuid::now_v7())),
                payload_sha256: String::new(),
                undo_send_secs: 0,
                send_at: None,
            },
            reply_target_safety: None,
            override_auto_reply_block: false,
        },
    )
    .await
    .expect("GuardrailGate verification should succeed");

    match decision {
        OutboundDecision::Verified(witness) => GuardrailGate::into_raw_mime_witness(witness),
        other => panic!("expected OutboundDecision::Verified, got {other:?}"),
    }
}

pub fn sample_raw_mime_payload(
    subject: &str,
    body: &str,
    sent_copy_policy: SentCopyPolicy,
) -> RawMimePayload {
    let message_id = format!("<{}@example.com>", uuid::Uuid::now_v7());
    let raw = format!(
        "From: Alice <alice@example.com>\r\n\
         To: Bob <bob@example.com>\r\n\
         Subject: {subject}\r\n\
         Message-ID: {message_id}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {body}\r\n"
    );
    RawMimePayload {
        raw_mime: Bytes::from(raw),
        from: EmailAddress::with_name("Alice", "alice@example.com"),
        envelope_recipients: vec!["bob@example.com".to_owned()],
        message_id,
        subject: subject.to_owned(),
        in_reply_to: None,
        references: Vec::new(),
        thread_hint: None,
        submission_id: None,
        hold_for_secs: None,
        sent_copy_policy,
    }
}
