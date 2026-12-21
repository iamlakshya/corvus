#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use blob_cas::{KeyringVault, ObjectStoreCas};
use chrono::{Duration as ChronoDuration, Utc};
use core_model::AccountId;
use engine::DriverCtx;
use object_store::memory::InMemory;
use runtime_net::{
    EndpointRuntime, EndpointRuntimeConfig, NetError, OAuthTokenGrant, TokenBroker,
    TokenRefreshBackend,
};
use storage_core::StorageBundle;
use storage_sqlite::SqliteStorage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Opens an in-memory SQLite [`StorageBundle`] backed by ephemeral vault + in-memory CAS
/// for minting real [`engine::VerifiedOutbound`] witnesses via [`engine::GuardrailGate`].
pub async fn open_test_storage() -> StorageBundle {
    let vault = Arc::new(
        KeyringVault::from_raw_keys("conf-k1", [0x33u8; 32], HashMap::new())
            .expect("valid test vault"),
    );
    let cas = Arc::new(ObjectStoreCas::new(Arc::new(InMemory::new())));
    SqliteStorage::open("sqlite::memory:", vault, cas)
        .await
        .expect("open in-memory sqlite storage")
}

pub fn make_runtime() -> Arc<EndpointRuntime> {
    Arc::new(
        EndpointRuntime::new(EndpointRuntimeConfig::default())
            .expect("default EndpointRuntime init"),
    )
}

pub fn make_ctx() -> DriverCtx {
    DriverCtx::new(AccountId::new_v7(), make_runtime())
}

pub fn make_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("build test reqwest client")
}

pub struct StaticOAuthBackend {
    token: String,
}

#[async_trait]
impl TokenRefreshBackend for StaticOAuthBackend {
    async fn refresh_token(
        &self,
        _account_key: &str,
        _audience_key: &str,
    ) -> Result<OAuthTokenGrant, NetError> {
        Ok(OAuthTokenGrant::from_raw(
            self.token.clone(),
            Utc::now() + ChronoDuration::hours(1),
            Some("mail.readwrite mail.send"),
            None,
        ))
    }
}

pub fn make_token_broker(token: &str) -> Arc<TokenBroker<StaticOAuthBackend>> {
    Arc::new(TokenBroker::new(Arc::new(StaticOAuthBackend {
        token: token.to_owned(),
    })))
}

#[derive(Debug, Clone)]
pub struct RecordedHttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl RecordedHttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

#[derive(Debug, Clone)]
pub struct MockHttpResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl MockHttpResponse {
    pub fn json(status: u16, val: serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json".to_owned(),
            body: serde_json::to_vec(&val).expect("serialize mock json"),
        }
    }

    pub fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: content_type.to_owned(),
            body,
        }
    }

    pub fn empty(status: u16) -> Self {
        Self {
            status,
            content_type: "application/json".to_owned(),
            body: Vec::new(),
        }
    }
}

/// Minimal clean-room loopback HTTP/1.1 mock server for protocol conformance tests.
pub struct MockHttpServer {
    port: u16,
    handle: tokio::task::JoinHandle<()>,
}

impl MockHttpServer {
    pub async fn start<F>(handler: F) -> Self
    where
        F: Fn(RecordedHttpRequest) -> MockHttpResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock HTTP listener");
        let port = listener.local_addr().expect("local_addr").port();
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    if let Some(req) = read_http_request(&mut stream).await {
                        let resp = handler(req);
                        let _ = write_http_response(&mut stream, &resp).await;
                    }
                });
            }
        });

        Self { port, handle }
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<RecordedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 256 * 1024 {
            return None;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let raw_target = parts.next()?;
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (raw_target.to_owned(), String::new()),
    };

    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..(body_start + content_length).min(buf.len())].to_vec();

    Some(RecordedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    resp: &MockHttpResponse,
) -> std::io::Result<()> {
    let reason = match resp.status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        410 => "Gone",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.content_type,
        resp.body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    stream.flush().await
}
