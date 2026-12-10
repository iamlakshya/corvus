#![allow(clippy::expect_used, clippy::unwrap_used, dead_code, unused_imports)]

pub mod mem_store;
pub mod mem_store_aux;
pub mod mem_store_mail;
pub mod mock_jmap_files;
pub mod mock_webdav;

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, ContentFraming, E2eePolicy,
    GuardrailConfig, PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId,
    ResourceScope, SendMode,
};
use drivers_jmap::DirectReqwestTransport;
use engine::{AccountDrivers, CorvusEngine, DriverCtx, DriverRegistry, FilesDriver};
use files_engine::DirectReqwestFilesTransport;
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};

pub use mem_store::TestMemStore;
pub use mock_jmap_files::{MockJmapFilesServer, MockJmapFilesState};
pub use mock_webdav::{MockWebDavServer, MockWebDavState};

pub fn make_runtime() -> Arc<EndpointRuntime> {
    Arc::new(
        EndpointRuntime::new(EndpointRuntimeConfig::default())
            .expect("default EndpointRuntime init"),
    )
}

pub fn make_ctx(account_id: AccountId) -> DriverCtx {
    DriverCtx::new(account_id, make_runtime())
}

pub fn make_loopback_files_transport() -> Arc<DirectReqwestFilesTransport> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("loopback files test client");
    Arc::new(DirectReqwestFilesTransport::new(client))
}

pub fn make_loopback_jmap_transport() -> Arc<DirectReqwestTransport> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("loopback jmap test client");
    Arc::new(DirectReqwestTransport::new(client))
}

pub async fn build_test_engine(
    files_driver: Option<Arc<dyn FilesDriver>>,
) -> (CorvusEngine, TestMemStore, ConnectedAccount, Principal) {
    let mem = TestMemStore::default();
    let storage = mem.clone().into_bundle();
    let drivers = Arc::new(DriverRegistry::new());
    let runtime = make_runtime();
    let engine = CorvusEngine::new(storage, Arc::clone(&drivers), runtime);

    let now = Utc::now();
    let account = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Alice Files".to_owned(),
        primary_email: "alice@example.com".to_owned(),
        provider_hint: Some("nextcloud".to_owned()),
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
        .expect("seed account");

    if let Some(driver) = files_driver {
        drivers.register_account(
            account.id,
            AccountDrivers {
                files: Some(driver),
                ..AccountDrivers::default()
            },
        );
    }

    let principal = make_principal(
        "alice-human",
        PolicyLayer::from_preset(PermissionPreset::Full),
    );
    (engine, mem, account, principal)
}

pub fn make_principal(name: &str, policy: PolicyLayer) -> Principal {
    let now = Utc::now();
    Principal {
        id: PrincipalId::new_v7(),
        name: name.to_owned(),
        actor_kind: ActorKind::Human,
        policy,
        scope: ResourceScope::default(),
        send_mode: SendMode::Autonomous,
        guardrails: GuardrailConfig::default(),
        e2ee_policy: E2eePolicy::DecryptIfConfigured,
        content_framing: ContentFraming::StructuredJson,
        token_hash: format!("sha256:{name}"),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    }
}
