#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

pub mod stub_aux;
pub mod stub_storage;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, ContentFraming, E2eePolicy,
    GuardrailConfig, PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId,
    ResourceScope, SendMode,
};
use engine::{AccountDrivers, CorvusEngine, DriverCtx, DriverRegistry, MailDriver};
use runtime_net::{
    EndpointRuntime, EndpointRuntimeConfig, NetError, OAuthTokenGrant, TokenBroker,
    TokenRefreshBackend,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub use stub_storage::MinimalInMemoryStorage;

/// Recorded HTTP request observed by [`MockHttpServer`].
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    #[must_use]
    pub fn body_json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("request body should be valid JSON")
    }
}

/// Response directive returned by a [`MockHttpServer`] route handler.
#[derive(Debug, Clone)]
pub enum MockResponse {
    /// Standard HTTP/1.1 response with status, headers, and body.
    Http {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Accept the full HTTP request and immediately close the TCP socket without writing
    /// any response bytes (simulates post-dispatch network drop -> `AmbiguousSend`).
    DropAfterReceive,
}

impl MockResponse {
    #[must_use]
    pub fn json(status: u16, value: serde_json::Value) -> Self {
        Self::Http {
            status,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: serde_json::to_vec(&value).expect("serialize JSON"),
        }
    }

    #[must_use]
    pub fn json_with_headers(
        status: u16,
        headers: Vec<(&str, &str)>,
        value: serde_json::Value,
    ) -> Self {
        let mut hdrs: Vec<(String, String)> = headers
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        hdrs.push(("Content-Type".to_owned(), "application/json".to_owned()));
        Self::Http {
            status,
            headers: hdrs,
            body: serde_json::to_vec(&value).expect("serialize JSON"),
        }
    }

    #[must_use]
    pub fn empty(status: u16) -> Self {
        Self::Http {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[must_use]
    pub fn raw(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self::Http {
            status,
            headers: vec![("Content-Type".to_owned(), content_type.to_owned())],
            body,
        }
    }
}

type HandlerFn = Arc<dyn Fn(&RecordedRequest) -> MockResponse + Send + Sync>;

/// Lightweight in-process HTTP/1.1 mock server supporting arbitrary headers,
/// status codes, request recording, and post-dispatch TCP connection drops.
pub struct MockHttpServer {
    addr: SocketAddr,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl MockHttpServer {
    pub async fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> MockResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock server");
        let addr = listener.local_addr().expect("mock server local_addr");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);
        let handler: HandlerFn = Arc::new(handler);
        let (tx, mut rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let rec = Arc::clone(&recorded_bg);
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let _ = handle_connection(stream, rec, h).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            recorded,
            shutdown: Some(tx),
        }
    }

    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.recorded
            .lock()
            .expect("lock recorded requests")
            .clone()
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    handler: HandlerFn,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or("GET").to_owned();
    let target = req_parts.next().unwrap_or("/");
    let (path, query) = target
        .split_once('?')
        .map_or((target.to_owned(), String::new()), |(p, q)| {
            (p.to_owned(), q.to_owned())
        });

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let val = value.trim().to_owned();
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
    }

    let body_start = header_end + 4;
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    while buf.len() < body_start + content_length {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[body_start..(body_start + content_length).min(buf.len())].to_vec();
    let req = RecordedRequest {
        method,
        path,
        query,
        headers,
        body,
    };

    {
        let mut guard = recorded.lock().expect("lock recorded");
        guard.push(req.clone());
    }

    match handler(&req) {
        MockResponse::DropAfterReceive => {
            // Immediately drop TCP stream without writing response bytes.
            drop(stream);
            Ok(())
        }
        MockResponse::Http {
            status,
            headers,
            body,
        } => {
            let reason = match status {
                200 => "OK",
                201 => "Created",
                202 => "Accepted",
                204 => "No Content",
                400 => "Bad Request",
                401 => "Unauthorized",
                403 => "Forbidden",
                404 => "Not Found",
                409 => "Conflict",
                410 => "Gone",
                429 => "Too Many Requests",
                500 => "Internal Server Error",
                503 => "Service Unavailable",
                _ => "Status",
            };
            let mut raw = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in headers {
                raw.push_str(&format!("{k}: {v}\r\n"));
            }
            raw.push_str("\r\n");
            stream.write_all(raw.as_bytes()).await?;
            stream.write_all(&body).await?;
            stream.shutdown().await?;
            Ok(())
        }
    }
}

/// Deterministic mock [`TokenRefreshBackend`] recording `(account_key, audience_key)` refreshes.
pub struct MockOAuthBackend {
    refreshes: Mutex<Vec<(String, String)>>,
    token_prefix: String,
}

impl MockOAuthBackend {
    #[must_use]
    pub fn new(token_prefix: impl Into<String>) -> Self {
        Self {
            refreshes: Mutex::new(Vec::new()),
            token_prefix: token_prefix.into(),
        }
    }

    #[must_use]
    pub fn refreshes(&self) -> Vec<(String, String)> {
        self.refreshes.lock().expect("lock refreshes").clone()
    }
}

#[async_trait]
impl TokenRefreshBackend for MockOAuthBackend {
    async fn refresh_token(
        &self,
        account_key: &str,
        audience_key: &str,
    ) -> Result<OAuthTokenGrant, NetError> {
        let count = {
            let mut guard = self.refreshes.lock().expect("lock refreshes");
            guard.push((account_key.to_owned(), audience_key.to_owned()));
            guard.len()
        };
        Ok(OAuthTokenGrant::from_raw(
            format!("{}-token-{count}", self.token_prefix),
            Utc::now() + ChronoDuration::hours(1),
            Some("mail.readwrite mail.send"),
            None,
        ))
    }
}

pub fn make_token_broker(
    prefix: &str,
) -> (Arc<MockOAuthBackend>, Arc<TokenBroker<MockOAuthBackend>>) {
    let backend = Arc::new(MockOAuthBackend::new(prefix));
    let broker = Arc::new(TokenBroker::new(Arc::clone(&backend)));
    (backend, broker)
}

pub fn make_runtime() -> Arc<EndpointRuntime> {
    Arc::new(
        EndpointRuntime::new(EndpointRuntimeConfig::default())
            .expect("EndpointRuntime default init"),
    )
}

pub fn make_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build loopback test reqwest client")
}

pub fn make_driver_ctx() -> DriverCtx {
    DriverCtx::new(AccountId::new_v7(), make_runtime())
}

/// Builds a live [`CorvusEngine`] wired with `driver` and a human [`Principal`]
/// authorized for autonomous sending so tests exercise real `VerifiedOutbound<RawMimePayload>`
/// witness minting through `GuardrailGate`.
pub async fn make_engine_with_driver(
    driver: Arc<dyn MailDriver>,
) -> (
    CorvusEngine,
    Arc<MinimalInMemoryStorage>,
    ConnectedAccount,
    Principal,
) {
    let storage = MinimalInMemoryStorage::new();
    let drivers = Arc::new(DriverRegistry::new());
    let runtime = make_runtime();
    let engine = CorvusEngine::new(storage.into_bundle(), Arc::clone(&drivers), runtime);

    let now = Utc::now();
    let account = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Alice Cloud".to_owned(),
        primary_email: "alice@example.com".to_owned(),
        provider_hint: Some("cloud".to_owned()),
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
            mail: Some(driver),
            ..AccountDrivers::default()
        },
    );

    let principal = Principal {
        id: PrincipalId::new_v7(),
        name: "human-sender".to_owned(),
        actor_kind: ActorKind::Human,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        scope: ResourceScope::default(),
        send_mode: SendMode::Autonomous,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::default(),
        guardrails: GuardrailConfig {
            require_idempotency_key: false,
            ..GuardrailConfig::default()
        },
        token_hash: "sha256:human-sender".to_owned(),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };

    (engine, storage, account, principal)
}
