//! Shared integration-test harnesses, daemon/server launchers, and storage seed helpers
//! for `crates/corvusd/tests/`.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod google;
mod http;

#[allow(unused_imports)]
pub use http::{
    create_agent_principal, delete_json, enable_mailbox_http, get_json, next_sse_json, post_json,
    post_mcp,
};

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use api_http::{ApiConfig, AppState, EventBroadcaster, build_router};
use api_mcp::{McpHttpConfig, mcp_http_router_with_config};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode as AxumStatusCode};
use blob_cas::{KeyringVault, LocalPosixCas};
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, AgentMailbox, AgentMailboxId, AgentMailboxStatus,
    AgentRuntimeKind, ConnectedAccount, ContentFraming, E2eePolicy, EventSeqId, GuardrailConfig,
    PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId, ResourceScope, SendMode,
};
use corvusd::{
    CasBackendConfig, CorvusConfig, CorvusDaemon, CorvusRole, CorvusdError, McpTransport,
    ensure_bootstrap_admin, open_storage,
};
use drivers_cloud_mail::HttpTransport;
use engine::{CorvusEngine, DriverRegistry, hash_bearer_token};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig, IpPolicy};
use serde_json::{Value, json};
use storage_core::{NewOutboxEvent, OutboxEvent};
use storage_sqlite::SqliteStorage;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

/// Constructs a [`Principal`] with the given policy, scope, and raw bearer token.
pub fn make_principal(
    name: &str,
    actor_kind: ActorKind,
    policy: PolicyLayer,
    scope: ResourceScope,
    raw_token: &str,
) -> Principal {
    let now = Utc::now();
    Principal {
        id: PrincipalId::new_v7(),
        name: name.to_owned(),
        actor_kind,
        policy,
        scope,
        send_mode: SendMode::Autonomous,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::UntrustedSpotlighting,
        guardrails: GuardrailConfig::default(),
        token_hash: hash_bearer_token(raw_token),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    }
}

/// Allocates an ephemeral loopback `SocketAddr`.
pub fn pick_ephemeral_addr() -> SocketAddr {
    let listener = StdTcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind ephemeral port");
    listener.local_addr().expect("ephemeral local_addr")
}

/// Builds a standard SQLite + local CAS [`CorvusConfig`] rooted under `dir`.
pub fn base_config(
    dir: &Path,
    role: CorvusRole,
    bind_addr: SocketAddr,
    bootstrap_token: &str,
    worker_id: &str,
) -> CorvusConfig {
    let db_path = dir.join("corvus.db");
    CorvusConfig {
        bind_addr,
        database_url: format!("sqlite://{}?mode=rwc", db_path.display()),
        data_dir: dir.to_path_buf(),
        role,
        cas: CasBackendConfig::Local {
            root: dir.join("blobs"),
        },
        vault_key_id: "k1".to_owned(),
        vault_key_hex: None,
        vault_key_base64: None,
        vault_key_file: None,
        initial_policy: PolicyLayer::from_preset(PermissionPreset::Full),
        bootstrap_token: Some(bootstrap_token.to_owned()),
        bootstrap_token_file: None,
        print_bootstrap_token: false,
        worker_interval: Duration::from_secs(60),
        mail_sync_interval: Duration::from_secs(60),
        worker_id: worker_id.to_owned(),
        cors_allowed_origins: Vec::new(),
        mcp_transport: McpTransport::Http,
        mcp_token: None,
        mcp_token_file: None,
    }
}

/// Polls until a TCP listener on `addr` accepts connections (up to 2 seconds).
pub async fn wait_for_tcp_ready(addr: SocketAddr) {
    for _ in 0..80 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("corvusd did not start listening on {addr} in time");
}

async fn open_in_memory_engine(tmp: &TempDir, ip_policy: IpPolicy) -> CorvusEngine {
    let sqlite = SqliteStorage::open_handle("sqlite::memory:").await.unwrap();
    let cas = Arc::new(LocalPosixCas::open(tmp.path().join("blobs")).await.unwrap());
    let vault = Arc::new(KeyringVault::from_raw_keys("k1", [0x42u8; 32], HashMap::new()).unwrap());
    let bundle = sqlite.into_bundle(vault, cas);
    let runtime_cfg = EndpointRuntimeConfig {
        ip_policy,
        ..EndpointRuntimeConfig::default()
    };
    let runtime = Arc::new(EndpointRuntime::new(runtime_cfg).unwrap());
    CorvusEngine::with_instance_policy(
        bundle,
        Arc::new(DriverRegistry::new()),
        runtime,
        PolicyLayer::from_preset(PermissionPreset::Full),
    )
}

/// In-process `Router::oneshot` test harness backed by in-memory SQLite + local CAS + KeyringVault.
pub struct InProcessHarness {
    _tmp: TempDir,
    pub engine: CorvusEngine,
    pub router: Router,
    pub admin_token: String,
    pub human_account_id: AccountId,
}

impl InProcessHarness {
    pub async fn new(gmail_transport: HttpTransport, mount_mcp: bool) -> Self {
        let tmp = TempDir::new().unwrap();
        let engine = open_in_memory_engine(&tmp, IpPolicy::strict()).await;

        let now = Utc::now();
        let human_account_id = AccountId::new_v7();
        engine
            .storage()
            .accounts
            .upsert_account(&ConnectedAccount {
                id: human_account_id,
                display_name: "Alice Gmail".to_owned(),
                primary_email: "alice@gmail.com".to_owned(),
                provider_hint: Some("gmail".to_owned()),
                status: AccountStatus::Active,
                policy: PolicyLayer::from_preset(PermissionPreset::Full),
                grant_ceiling: PermissionSet::all(),
                profile_ids: Vec::new(),
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();

        let admin_token = "cvk_harness_admin_tok".to_owned();
        let admin = make_principal(
            "admin",
            ActorKind::Human,
            PolicyLayer::from_preset(PermissionPreset::Full),
            ResourceScope::default(),
            &admin_token,
        );
        engine
            .storage()
            .accounts
            .upsert_principal(&admin)
            .await
            .unwrap();

        let state = AppState::with_config(
            engine.clone(),
            Arc::new(EventBroadcaster::default()),
            ApiConfig::default(),
        )
        .with_gmail_http_transport(gmail_transport);
        let mut router = build_router(state);
        if mount_mcp {
            router = router.merge(mcp_http_router_with_config(
                engine.clone(),
                McpHttpConfig::default(),
            ));
        }

        Self {
            _tmp: tmp,
            engine,
            router,
            admin_token,
            human_account_id,
        }
    }

    pub async fn add_principal(
        &self,
        name: &str,
        actor_kind: ActorKind,
        policy: PolicyLayer,
        scope: ResourceScope,
        token: &str,
    ) -> Principal {
        let p = make_principal(name, actor_kind, policy, scope, token);
        self.engine
            .storage()
            .accounts
            .upsert_principal(&p)
            .await
            .unwrap();
        p
    }

    pub async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
        extra_headers: &[(&str, &str)],
    ) -> (AxumStatusCode, String, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(tok) = token {
            builder = builder.header("authorization", format!("Bearer {tok}"));
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let req_body = match body {
            Some(val) => {
                builder = builder.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&val).unwrap())
            }
            None => Body::empty(),
        };
        let resp = self
            .router
            .clone()
            .oneshot(builder.body(req_body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        let parsed = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, content_type, parsed)
    }
}

/// Live TCP HTTP test server running `api_http::build_router` with graceful shutdown on drop.
pub struct LiveTestServer {
    _tmp: TempDir,
    pub base_url: String,
    pub engine: CorvusEngine,
    pub broadcaster: Arc<EventBroadcaster>,
    pub admin_token: String,
    cancel: CancellationToken,
}

impl Drop for LiveTestServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl LiveTestServer {
    /// Spawns a live HTTP server backed by on-disk SQLite + outbox bridge.
    pub async fn spawn_disk(admin_token: &str, outbound_http: Option<reqwest::Client>) -> Self {
        let tmp = TempDir::new().unwrap();
        let cfg = base_config(
            tmp.path(),
            CorvusRole::All,
            "127.0.0.1:0".parse().unwrap(),
            admin_token,
            "e2e-worker",
        );
        let opened = open_storage(&cfg).await.unwrap();
        let admin = ensure_bootstrap_admin(&opened.bundle, cfg.bootstrap_token.as_deref())
            .await
            .unwrap()
            .unwrap();
        let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
        let engine = CorvusEngine::with_instance_policy(
            opened.bundle.clone(),
            Arc::new(DriverRegistry::new()),
            runtime,
            cfg.initial_policy,
        );
        let broadcaster = Arc::new(EventBroadcaster::default());
        let cancel = CancellationToken::new();
        opened.spawn_outbox_bridge(Arc::clone(&broadcaster), cancel.clone());

        Self::serve(
            tmp,
            engine,
            broadcaster,
            admin.raw_token,
            outbound_http,
            cancel,
        )
        .await
    }

    /// Spawns a live HTTP server backed by in-memory SQLite with an explicit [`IpPolicy`].
    pub async fn spawn_with_ip_policy(ip_policy: IpPolicy) -> Self {
        let tmp = TempDir::new().unwrap();
        let engine = open_in_memory_engine(&tmp, ip_policy).await;
        let broadcaster = Arc::new(EventBroadcaster::default());
        Self::serve(
            tmp,
            engine,
            broadcaster,
            String::new(),
            None,
            CancellationToken::new(),
        )
        .await
    }

    async fn serve(
        tmp: TempDir,
        engine: CorvusEngine,
        broadcaster: Arc<EventBroadcaster>,
        admin_token: String,
        outbound_http: Option<reqwest::Client>,
        cancel: CancellationToken,
    ) -> Self {
        let api_cfg = ApiConfig {
            stream_poll_interval: Duration::from_millis(50),
            sse_keepalive_interval: Duration::from_secs(15),
            ws_heartbeat_interval: Duration::from_secs(30),
            ..ApiConfig::default()
        };
        let mut state = AppState::with_config(engine.clone(), Arc::clone(&broadcaster), api_cfg);
        if let Some(client) = outbound_http {
            state = state.with_a2a_outbound_http(client);
        }

        let router = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_cancel = cancel.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    server_cancel.cancelled().await;
                })
                .await;
        });

        Self {
            _tmp: tmp,
            base_url: format!("http://{addr}"),
            engine,
            broadcaster,
            admin_token,
            cancel,
        }
    }
}

/// Running full [`CorvusDaemon`] listening on an ephemeral loopback port.
pub struct RunningDaemon {
    pub tmp: TempDir,
    pub addr: SocketAddr,
    pub base_url: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: JoinHandle<Result<(), CorvusdError>>,
}

impl RunningDaemon {
    pub async fn spawn(role: CorvusRole, bootstrap_token: &str, worker_id: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let addr = pick_ephemeral_addr();
        let cfg = base_config(tmp.path(), role, addr, bootstrap_token, worker_id);
        let daemon = CorvusDaemon::init(cfg).await.unwrap();

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            daemon
                .run(async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        wait_for_tcp_ready(addr).await;

        Self {
            tmp,
            addr,
            base_url: format!("http://{addr}"),
            shutdown_tx: Some(shutdown_tx),
            handle,
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.handle.await.unwrap().unwrap();
    }
}

/// Spawns an ephemeral HTTP listener serving `api_http::build_router` for an initialized daemon.
pub async fn spawn_router_for_daemon(
    daemon: &CorvusDaemon,
    gmail_transport: HttpTransport,
) -> String {
    let state = AppState::with_config(
        daemon.engine.clone(),
        Arc::clone(&daemon.broadcaster),
        ApiConfig::default(),
    )
    .with_gmail_http_transport(gmail_transport);
    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

/// Persists an AI-agent principal directly in storage and returns it.
pub async fn insert_agent_principal(
    engine: &CorvusEngine,
    name: &str,
    policy: PolicyLayer,
    raw_token: &str,
) -> Principal {
    let mut principal = make_principal(
        name,
        ActorKind::AiAgent,
        policy,
        ResourceScope::default(),
        raw_token,
    );
    principal.send_mode = SendMode::Disabled;
    engine
        .storage()
        .accounts
        .upsert_principal(&principal)
        .await
        .unwrap();
    principal
}

/// Persists an active agent mailbox owned by `owner` directly in storage.
pub async fn insert_mailbox(
    engine: &CorvusEngine,
    owner: PrincipalId,
    handle: &str,
) -> AgentMailboxId {
    let now = Utc::now();
    let id = AgentMailboxId::new_v7();
    engine
        .storage()
        .agent_mail
        .upsert_mailbox(&AgentMailbox {
            id,
            handle: handle.to_owned(),
            display_name: handle.to_owned(),
            owner_principal_id: owner,
            runtime: AgentRuntimeKind::Codex,
            session_id: format!("sess-{handle}"),
            machine_id: None,
            workspace_root: None,
            git_repo: None,
            git_branch: None,
            swarm_id: Some("swarm-test".to_owned()),
            parent_mailbox_id: None,
            role: None,
            capabilities: Vec::new(),
            tags: Vec::new(),
            status: AgentMailboxStatus::Active,
            lease_generation: 1,
            last_heartbeat_at: now,
            heartbeat_ttl_secs: 300,
            transcript_path: None,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            archived_at: None,
        })
        .await
        .unwrap();
    id
}

/// Appends an outbox event to storage and publishes it on `broadcaster`.
pub async fn seed_outbox_event(
    engine: &CorvusEngine,
    broadcaster: &EventBroadcaster,
    event_type: &str,
    account_id: Option<AccountId>,
    resource_kind: &str,
    resource_id: &str,
    payload_json: Value,
) -> OutboxEvent {
    let ev = engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: event_type.to_owned(),
            schema_version: "v1".to_owned(),
            account_id,
            resource_kind: resource_kind.to_owned(),
            resource_id: resource_id.to_owned(),
            payload_json,
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();
    broadcaster.publish(ev.clone());
    ev
}
