#![allow(clippy::expect_used, clippy::unwrap_used, dead_code, unused_imports)]

pub mod engine_store;
pub mod engine_store_aux;
pub mod mock_jmap;
pub mod mock_jmap_methods;

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, ContentFraming, E2eePolicy,
    GuardrailConfig, PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId,
    ResourceScope, SendMode,
};
use drivers_jmap::{DirectReqwestTransport, JmapDriverConfig, JmapMailDriver};
use engine::{AccountDrivers, CorvusEngine, DriverCtx, DriverRegistry, MailDriver};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};

pub use engine_store::TestMemStore;
pub use mock_jmap::{MockJmapServer, MockJmapState, SseScript};

pub fn make_runtime() -> Arc<EndpointRuntime> {
    Arc::new(
        EndpointRuntime::new(EndpointRuntimeConfig::default())
            .expect("default EndpointRuntime init"),
    )
}

pub fn make_ctx() -> DriverCtx {
    DriverCtx::new(AccountId::new_v7(), make_runtime())
}

pub fn make_loopback_transport() -> Arc<DirectReqwestTransport> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("loopback test reqwest client");
    Arc::new(DirectReqwestTransport::new(client))
}

pub fn build_driver(session_url: &str, token: &str) -> JmapMailDriver {
    JmapMailDriver::with_transport(
        JmapDriverConfig::bearer(session_url, token),
        make_loopback_transport(),
    )
    .expect("build JmapMailDriver")
}

pub async fn build_engine_with_jmap(
    driver: Arc<JmapMailDriver>,
) -> (CorvusEngine, ConnectedAccount, Principal) {
    let storage = TestMemStore::default().into_bundle();
    let drivers = Arc::new(DriverRegistry::new());
    let runtime = make_runtime();
    let engine = CorvusEngine::new(storage, Arc::clone(&drivers), runtime);

    let now = Utc::now();
    let account = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Alice JMAP".to_owned(),
        primary_email: "alice@example.com".to_owned(),
        provider_hint: Some("fastmail".to_owned()),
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

    drivers.register_account(
        account.id,
        AccountDrivers {
            mail: Some(driver as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );

    let principal = Principal {
        id: PrincipalId::new_v7(),
        name: "alice-human".to_owned(),
        actor_kind: ActorKind::Human,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        scope: ResourceScope::default(),
        send_mode: SendMode::Autonomous,
        guardrails: GuardrailConfig {
            require_idempotency_key: false,
            ..GuardrailConfig::default()
        },
        e2ee_policy: E2eePolicy::DecryptIfConfigured,
        content_framing: ContentFraming::StructuredJson,
        token_hash: "sha256:alice-human".to_owned(),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };

    (engine, account, principal)
}
