#![allow(clippy::expect_used, clippy::unwrap_used)]
#![allow(dead_code)]

pub mod agent_mail_fixtures;
pub mod fake_driver;
pub mod in_memory_agent_mail;
pub mod in_memory_mail;
pub mod in_memory_search;
pub mod in_memory_storage;
pub mod in_memory_stubs;
pub mod in_memory_workflows;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, Container, ContainerId, ContainerKind,
    ContentFraming, E2eePolicy, EmailAddress, GuardrailConfig, Message, MessageId, MessageSignals,
    PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId, ResourceScope, SendMode,
    StandardContainerRole, ThreadId,
};
use engine::{
    AccountDrivers, CorvusEngine, DriverRegistry, MailDriverCapabilities, normalize_thread_subject,
};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};

pub use fake_driver::RecordingMailDriver;
pub use in_memory_storage::InMemoryStorage;

pub struct TestHarness {
    pub engine: CorvusEngine,
    pub drivers: Arc<DriverRegistry>,
    pub account: ConnectedAccount,
    pub driver: Arc<RecordingMailDriver>,
    pub inbox_id: ContainerId,
    pub archive_id: ContainerId,
    pub sent_id: ContainerId,
    pub trash_id: ContainerId,
    pub junk_id: ContainerId,
    pub all_mail_id: ContainerId,
}

pub fn make_runtime() -> Arc<EndpointRuntime> {
    Arc::new(
        EndpointRuntime::new(EndpointRuntimeConfig::default())
            .expect("EndpointRuntime default init"),
    )
}

pub async fn build_harness(caps: MailDriverCapabilities) -> TestHarness {
    let storage = InMemoryStorage::new().into_bundle();
    let drivers = Arc::new(DriverRegistry::new());
    let runtime = make_runtime();
    let engine = CorvusEngine::new(storage, Arc::clone(&drivers), runtime);

    let now = Utc::now();
    let account = ConnectedAccount {
        id: AccountId::new_v7(),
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
    engine
        .storage()
        .accounts
        .upsert_account(&account)
        .await
        .unwrap();

    let driver = Arc::new(RecordingMailDriver::new(account.id, caps));
    drivers.register_account(
        account.id,
        AccountDrivers {
            mail: Some(Arc::clone(&driver) as Arc<dyn engine::MailDriver>),
            ..AccountDrivers::default()
        },
    );

    let inbox_id = seed_container(
        &engine,
        account.id,
        "Inbox",
        "INBOX",
        ContainerKind::Folder,
        Some(StandardContainerRole::Inbox),
    )
    .await;
    let archive_id = seed_container(
        &engine,
        account.id,
        "Archive",
        "Archive",
        ContainerKind::Folder,
        Some(StandardContainerRole::Archive),
    )
    .await;
    let sent_id = seed_container(
        &engine,
        account.id,
        "Sent",
        "Sent",
        ContainerKind::Folder,
        Some(StandardContainerRole::Sent),
    )
    .await;
    let trash_id = seed_container(
        &engine,
        account.id,
        "Trash",
        "Trash",
        ContainerKind::Folder,
        Some(StandardContainerRole::Trash),
    )
    .await;
    let junk_id = seed_container(
        &engine,
        account.id,
        "Spam",
        "Spam",
        ContainerKind::Folder,
        Some(StandardContainerRole::Junk),
    )
    .await;
    let all_mail_id = seed_container(
        &engine,
        account.id,
        "All Mail",
        "[Gmail]/All Mail",
        ContainerKind::Virtual,
        Some(StandardContainerRole::All),
    )
    .await;

    TestHarness {
        engine,
        drivers,
        account,
        driver,
        inbox_id,
        archive_id,
        sent_id,
        trash_id,
        junk_id,
        all_mail_id,
    }
}

pub async fn seed_container(
    engine: &CorvusEngine,
    account_id: AccountId,
    name: &str,
    full_path: &str,
    kind: ContainerKind,
    role: Option<StandardContainerRole>,
) -> ContainerId {
    let cid = ContainerId::new_v7();
    let container = Container {
        id: cid,
        account_id,
        parent_id: None,
        name: name.to_owned(),
        full_path: full_path.to_owned(),
        kind,
        role,
        role_override: None,
        is_exclusive: kind == ContainerKind::Folder,
        is_selectable: true,
        sync_enabled: true,
        visible: true,
        oldest_first: false,
        color: None,
        total_messages: 0,
        unread_messages: 0,
    };
    engine
        .storage()
        .mail
        .upsert_container(&container)
        .await
        .unwrap();
    engine
        .storage()
        .mail
        .upsert_locator(&storage_core::LocatorRecord {
            account_id,
            kind: storage_core::LocatorKind::Container,
            entity_id: cid.to_string(),
            remote_id: full_path.to_owned(),
            secondary_key: None,
            etag_or_modseq: None,
            updated_at: Utc::now(),
        })
        .await
        .unwrap();
    cid
}

pub fn make_principal(
    name: &str,
    actor_kind: ActorKind,
    preset: PermissionPreset,
    send_mode: SendMode,
) -> Principal {
    let now = Utc::now();
    Principal {
        id: PrincipalId::new_v7(),
        name: name.to_owned(),
        actor_kind,
        policy: PolicyLayer::from_preset(preset),
        scope: ResourceScope::default(),
        send_mode,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::default(),
        guardrails: GuardrailConfig {
            require_idempotency_key: false,
            ..GuardrailConfig::default()
        },
        token_hash: format!("sha256:{name}"),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn make_message(
    account_id: AccountId,
    thread_id: ThreadId,
    containers: Vec<ContainerId>,
    from_addr: &str,
    subject: &str,
    rfc_message_id: Option<&str>,
    in_reply_to: Vec<&str>,
    references: Vec<&str>,
    received_at: DateTime<Utc>,
) -> Message {
    let (normalized_subject, _) = normalize_thread_subject(Some(subject));
    Message {
        id: MessageId::new_v7(),
        account_id,
        thread_id,
        version: 1,
        container_ids: containers,
        keywords: Vec::new(),
        rfc_message_id: rfc_message_id.map(ToOwned::to_owned),
        in_reply_to: in_reply_to.into_iter().map(ToOwned::to_owned).collect(),
        references: references.into_iter().map(ToOwned::to_owned).collect(),
        subject: Some(subject.to_owned()),
        normalized_subject,
        from: vec![EmailAddress::new(from_addr)],
        sender: None,
        to: vec![EmailAddress::new("alice@example.com")],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        sent_at: Some(received_at),
        received_at,
        size_bytes: 512,
        snippet: Some(format!("Snippet for {subject}")),
        has_attachments: false,
        signals: MessageSignals::default(),
    }
}
