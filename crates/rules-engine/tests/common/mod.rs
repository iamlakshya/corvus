#![allow(clippy::expect_used, clippy::unwrap_used, dead_code, unused_imports)]

pub mod aux_stubs;
pub mod mem_store;
pub mod mock_driver;
pub mod mock_http;

use std::sync::Arc;

use chrono::Utc;
use core_model::{
    AccountId, ActorKind, Container, ContainerId, ContainerKind, ContentFraming, E2eePolicy,
    EffectivePermissions, EmailAddress, GuardrailConfig, MailRule, Message, MessageId,
    MessageSignals, PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId,
    ResourceScope, RuleAction, RuleCondition, RuleId, RuleMatchMode, SendMode,
    StandardContainerRole, ThreadId,
};
use engine::DriverCtx;
use rules_engine::RulesHttpTransport;
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use storage_core::{LocatorKind, LocatorRecord, StorageBundle};

pub use mem_store::MemStore;
pub use mock_driver::RecordingMailDriver;
pub use mock_http::{MockHttpServer, MockRequest, MockResponse};

pub fn test_runtime() -> Arc<EndpointRuntime> {
    Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap())
}

pub fn test_ctx(account_id: AccountId) -> DriverCtx {
    DriverCtx::new(account_id, test_runtime())
}

pub fn loopback_transport() -> RulesHttpTransport {
    RulesHttpTransport::Custom(reqwest::Client::builder().no_proxy().build().unwrap())
}

pub fn make_principal(actor_kind: ActorKind, preset: PermissionPreset) -> Principal {
    let now = Utc::now();
    Principal {
        id: PrincipalId::new_v7(),
        name: "test-actor".to_owned(),
        actor_kind,
        policy: PolicyLayer::from_preset(preset),
        scope: ResourceScope::default(),
        send_mode: SendMode::Autonomous,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::default(),
        guardrails: GuardrailConfig {
            require_idempotency_key: true,
            ..GuardrailConfig::default()
        },
        token_hash: "sha256:test".to_owned(),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    }
}

pub fn full_effective_permissions() -> EffectivePermissions {
    let full = PolicyLayer::from_preset(PermissionPreset::Full);
    EffectivePermissions::intersect(&full, &full, PermissionSet::all(), &full)
}

pub fn make_message(
    account_id: AccountId,
    container_ids: Vec<ContainerId>,
    from: &str,
    to: &str,
    subject: &str,
) -> Message {
    let now = Utc::now();
    Message {
        id: MessageId::new_v7(),
        account_id,
        thread_id: ThreadId::new_v7(),
        version: 1,
        container_ids,
        keywords: Vec::new(),
        rfc_message_id: Some("<msg-1@example.org>".to_owned()),
        in_reply_to: Vec::new(),
        references: Vec::new(),
        subject: Some(subject.to_owned()),
        normalized_subject: subject.to_ascii_lowercase(),
        from: vec![EmailAddress::new(from)],
        sender: None,
        to: vec![EmailAddress::new(to)],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        sent_at: Some(now),
        received_at: now,
        size_bytes: 2048,
        snippet: Some(subject.to_owned()),
        has_attachments: false,
        signals: MessageSignals::default(),
    }
}

pub fn make_rule(
    account_id: AccountId,
    name: &str,
    priority: i32,
    conditions: Vec<RuleCondition>,
    actions: Vec<RuleAction>,
    stop_processing: bool,
) -> MailRule {
    let now = Utc::now();
    MailRule {
        id: RuleId::new_v7(),
        account_id,
        name: name.to_owned(),
        enabled: true,
        priority,
        match_mode: RuleMatchMode::All,
        conditions,
        actions,
        stop_processing,
        offload_to_server: true,
        created_at: now,
        updated_at: now,
    }
}

pub async fn seed_container(
    storage: &StorageBundle,
    account_id: AccountId,
    name: &str,
    remote_id: &str,
    role: Option<StandardContainerRole>,
) -> ContainerId {
    let id = ContainerId::new_v7();
    storage
        .mail
        .upsert_container(&Container {
            id,
            account_id,
            parent_id: None,
            name: name.to_owned(),
            full_path: remote_id.to_owned(),
            kind: ContainerKind::Folder,
            role,
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: None,
            total_messages: 0,
            unread_messages: 0,
        })
        .await
        .unwrap();
    storage
        .mail
        .upsert_locator(&LocatorRecord {
            account_id,
            kind: LocatorKind::Container,
            entity_id: id.to_string(),
            remote_id: remote_id.to_owned(),
            secondary_key: None,
            etag_or_modseq: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    id
}
