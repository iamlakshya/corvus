#![allow(clippy::expect_used, clippy::unwrap_used, dead_code, unused_imports)]

pub mod stub_aux;
pub mod stub_storage;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, Calendar, CalendarEvent, ConnectedAccount, Container,
    ContentFraming, E2eePolicy, GuardrailConfig, Keyword, PermissionPreset, PermissionSet,
    PolicyLayer, Principal, PrincipalId, ResourceScope, SearchQueryAst, SendMode,
};
use engine::{
    BoxAsyncRead, CalendarCapabilities, CalendarDriver, ContainerCreateInput, ContainerUpdateInput,
    DraftUploadResult, DriverCtx, DriverResult, MailDriver, MailDriverCapabilities,
    MessageMutation, RawMimePayload, SchedulingPayload, SendResult, SyncBatch, VerifiedOutbound,
};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub use stub_storage::InMemoryCalendarTestStorage;

/// Recorded HTTP/WebDAV request captured by [`MockHttpServer`].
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
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    #[must_use]
    pub fn body_json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("request body should be valid JSON")
    }
}

/// HTTP response returned by a [`MockHttpServer`] route handler.
#[derive(Debug, Clone)]
pub struct MockResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl MockResponse {
    #[must_use]
    pub fn json(status: u16, value: serde_json::Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: serde_json::to_vec(&value).expect("serialize JSON"),
        }
    }

    #[must_use]
    pub fn xml(status: u16, xml: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![(
                "Content-Type".to_owned(),
                "application/xml; charset=utf-8".to_owned(),
            )],
            body: xml.into().into_bytes(),
        }
    }

    #[must_use]
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

/// Loopback HTTP/1.1 + WebDAV mock server recording all incoming requests.
pub struct MockHttpServer {
    addr: SocketAddr,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    shutdown: Option<oneshot::Sender<()>>,
}

impl MockHttpServer {
    pub async fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest, usize) -> MockResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock server");
        let addr = listener.local_addr().expect("mock local_addr");
        let recorded: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);
        let handler = Arc::new(handler);
        let (tx, mut rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else { break; };
                        let rec = Arc::clone(&recorded_bg);
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let _ = handle_conn(stream, rec, h).await;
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
        self.recorded.lock().unwrap().clone()
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_conn<F>(
    mut stream: TcpStream,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    handler: Arc<F>,
) -> std::io::Result<()>
where
    F: Fn(&RecordedRequest, usize) -> MockResponse + Send + Sync + 'static,
{
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("GET / HTTP/1.1");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let raw_target = parts.next().unwrap_or("/");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (raw_target.to_owned(), String::new()),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[header_end..buf.len().min(header_end + content_len)].to_vec();
    let req = RecordedRequest {
        method,
        path,
        query,
        headers,
        body,
    };

    let idx = {
        let mut guard = recorded.lock().unwrap();
        let i = guard.len();
        guard.push(req.clone());
        i
    };

    let resp = handler(&req, idx);
    let reason = match resp.status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        207 => "Multi-Status",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        410 => "Gone",
        412 => "Precondition Failed",
        _ => "Status",
    };

    let mut out = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.body.len()
    );
    for (k, v) in resp.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    stream.flush().await?;
    Ok(())
}

#[must_use]
pub fn make_runtime() -> Arc<EndpointRuntime> {
    Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).expect("build EndpointRuntime"))
}

#[must_use]
pub fn make_driver_ctx(account_id: AccountId) -> DriverCtx {
    DriverCtx::new(account_id, make_runtime())
}

#[must_use]
pub fn make_account(account_id: AccountId, email: &str) -> ConnectedAccount {
    let now = Utc::now();
    ConnectedAccount {
        id: account_id,
        display_name: "Test Account".to_owned(),
        primary_email: email.to_owned(),
        provider_hint: Some("caldav".to_owned()),
        status: AccountStatus::Active,
        profile_ids: Vec::new(),
        policy: PolicyLayer::from_preset(PermissionPreset::Standard),
        grant_ceiling: PermissionSet::all(),
        created_at: now,
        updated_at: now,
    }
}

#[must_use]
pub fn make_principal(
    preset: PermissionPreset,
    scope: ResourceScope,
    send_mode: SendMode,
) -> Principal {
    let now = Utc::now();
    Principal {
        id: PrincipalId::new_v7(),
        name: "test-principal".to_owned(),
        actor_kind: ActorKind::Human,
        policy: PolicyLayer::from_preset(preset),
        scope,
        send_mode,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::default(),
        guardrails: GuardrailConfig::default(),
        token_hash: "sha256:test".to_owned(),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    }
}

/// Recording [`MailDriver`] capturing verified outbound iMIP `METHOD:REPLY` sends.
#[derive(Default)]
pub struct RecordingMailDriver {
    pub sent: Mutex<Vec<RawMimePayload>>,
}

#[async_trait]
impl MailDriver for RecordingMailDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        MailDriverCapabilities {
            submission_auto_files_sent: true,
            ..MailDriverCapabilities::default()
        }
    }
    async fn sync_containers(&self, _ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        Ok(Vec::new())
    }
    async fn create_container(
        &self,
        _ctx: &DriverCtx,
        _input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        unreachable!()
    }
    async fn update_container(
        &self,
        _ctx: &DriverCtx,
        _remote_id: &str,
        _input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        unreachable!()
    }
    async fn delete_container(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }
    async fn sync_delta(
        &self,
        _ctx: &DriverCtx,
        _checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        Ok(SyncBatch::default())
    }
    async fn fetch_raw_message(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<Bytes> {
        Ok(Bytes::new())
    }
    async fn fetch_attachment_stream(
        &self,
        _ctx: &DriverCtx,
        _remote_message_id: &str,
        _part_id: &str,
    ) -> DriverResult<BoxAsyncRead> {
        unreachable!()
    }
    async fn mutate_message(
        &self,
        _ctx: &DriverCtx,
        _remote_id: &str,
        _mutation: &MessageMutation,
    ) -> DriverResult<()> {
        Ok(())
    }
    async fn append_raw_message(
        &self,
        _ctx: &DriverCtx,
        _remote_container_id: &str,
        _raw_mime: Bytes,
        _keywords: &[Keyword],
    ) -> DriverResult<String> {
        Ok("sent-1".to_owned())
    }
    async fn purge_message(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }
    async fn upsert_draft(
        &self,
        _ctx: &DriverCtx,
        _existing_remote_id: Option<&str>,
        _raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        Ok(DraftUploadResult {
            remote_id: "d1".to_owned(),
            etag_or_modseq: None,
        })
    }
    async fn delete_draft(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }
    async fn send_raw(
        &self,
        _ctx: &DriverCtx,
        outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        let payload = outbound.into_payload();
        self.sent.lock().unwrap().push(payload);
        Ok(SendResult {
            remote_message_id: Some("imip-msg-1".to_owned()),
            remote_submission_id: None,
            held_until: None,
            sent_copy_filed: true,
        })
    }
    async fn cancel_held_send(
        &self,
        _ctx: &DriverCtx,
        _remote_submission_id: &str,
    ) -> DriverResult<bool> {
        Ok(false)
    }
    async fn server_search(
        &self,
        _ctx: &DriverCtx,
        _query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        Ok(Vec::new())
    }
}

/// Recording [`CalendarDriver`] capturing native scheduling calls.
#[derive(Default)]
pub struct RecordingCalendarDriver {
    pub native_rsvp: bool,
    pub sent_scheduling: Mutex<Vec<SchedulingPayload>>,
    pub upserted_events: Mutex<Vec<CalendarEvent>>,
}

#[async_trait]
impl CalendarDriver for RecordingCalendarDriver {
    fn capabilities(&self) -> CalendarCapabilities {
        CalendarCapabilities {
            supports_sync_token: true,
            supports_native_rsvp: self.native_rsvp,
            supports_online_meetings: true,
            supports_occurrence_overrides: true,
        }
    }
    async fn sync_calendars(&self, _ctx: &DriverCtx) -> DriverResult<Vec<Calendar>> {
        Ok(Vec::new())
    }
    async fn sync_events(
        &self,
        _ctx: &DriverCtx,
        _calendar_remote_id: &str,
        _checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        Ok(SyncBatch::default())
    }
    async fn upsert_event(
        &self,
        _ctx: &DriverCtx,
        _calendar_remote_id: &str,
        event: &CalendarEvent,
    ) -> DriverResult<String> {
        self.upserted_events.lock().unwrap().push(event.clone());
        Ok(event.series_uid.clone())
    }
    async fn delete_event(
        &self,
        _ctx: &DriverCtx,
        _calendar_remote_id: &str,
        _event_remote_id: &str,
    ) -> DriverResult<()> {
        Ok(())
    }
    async fn send_scheduling(
        &self,
        _ctx: &DriverCtx,
        outbound: VerifiedOutbound<SchedulingPayload>,
    ) -> DriverResult<()> {
        self.sent_scheduling
            .lock()
            .unwrap()
            .push(outbound.into_payload());
        Ok(())
    }
}
