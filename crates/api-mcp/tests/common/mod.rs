#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use api_mcp::{SPOTLIGHT_CLOSE_PREFIX, SPOTLIGHT_OPEN_PREFIX, hash_bearer_token};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use blob_cas::{KeyringVault, LocalPosixCas};
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, Container, ContainerId, ContainerKind,
    ContentFraming, E2eePolicy, EmailAddress, GuardrailConfig, Message, MessageBody, MessageId,
    MessageSignals, PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId,
    ResourceScope, SendMode, StandardContainerRole, Thread, ThreadId,
};
use engine::{CorvusEngine, DriverRegistry};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use serde_json::{Value, json};
use storage_sqlite::SqliteStorage;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tower::ServiceExt as _;

pub struct McpTestFixture {
    _tmp: TempDir,
    pub engine: CorvusEngine,
}

impl McpTestFixture {
    pub async fn with_registry(registry: DriverRegistry) -> Self {
        let tmp = TempDir::new().unwrap();
        let sqlite = SqliteStorage::open_handle("sqlite::memory:").await.unwrap();
        let cas = Arc::new(LocalPosixCas::open(tmp.path().join("blobs")).await.unwrap());
        let vault =
            Arc::new(KeyringVault::from_raw_keys("k1", [0x42u8; 32], HashMap::new()).unwrap());
        let bundle = sqlite.into_bundle(vault, cas);
        let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
        let engine = CorvusEngine::with_instance_policy(
            bundle,
            Arc::new(registry),
            runtime,
            PolicyLayer::from_preset(PermissionPreset::Full),
        );
        Self { _tmp: tmp, engine }
    }

    pub async fn new() -> Self {
        Self::with_registry(DriverRegistry::new()).await
    }

    pub async fn seed_account(
        &self,
        display_name: &str,
        primary_email: &str,
        preset: PermissionPreset,
    ) -> AccountId {
        let id = AccountId::new_v7();
        self.seed_account_with_id(id, display_name, primary_email, preset)
            .await;
        id
    }

    pub async fn seed_account_with_id(
        &self,
        id: AccountId,
        display_name: &str,
        primary_email: &str,
        preset: PermissionPreset,
    ) {
        let now = Utc::now();
        self.engine
            .storage()
            .accounts
            .upsert_account(&ConnectedAccount {
                id,
                display_name: display_name.to_owned(),
                primary_email: primary_email.to_owned(),
                provider_hint: Some("jmap".to_owned()),
                status: AccountStatus::Active,
                policy: PolicyLayer::from_preset(preset),
                grant_ceiling: PermissionSet::all(),
                profile_ids: Vec::new(),
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
    }

    pub async fn seed_inbox_message(
        &self,
        account_id: AccountId,
        from: EmailAddress,
        to_email: &str,
        subject: &str,
        snippet: &str,
        body_markdown: &str,
    ) -> (ThreadId, MessageId) {
        let now = Utc::now();
        let mail = &self.engine.storage().mail;
        let inbox_id = ContainerId::new_v7();
        mail.upsert_container(&Container {
            id: inbox_id,
            account_id,
            parent_id: None,
            name: "Inbox".to_owned(),
            full_path: "INBOX".to_owned(),
            kind: ContainerKind::Folder,
            role: Some(StandardContainerRole::Inbox),
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: None,
            total_messages: 1,
            unread_messages: 1,
        })
        .await
        .unwrap();

        let thread_id = ThreadId::new_v7();
        let message_id = MessageId::new_v7();
        let normalized_subject = subject.to_ascii_lowercase();

        mail.upsert_thread(&Thread {
            id: thread_id,
            account_id,
            subject: Some(subject.to_owned()),
            normalized_subject: normalized_subject.clone(),
            message_ids: vec![message_id],
            draft_ids: Vec::new(),
            participants: vec![from.clone()],
            container_ids: vec![inbox_id],
            keywords: Vec::new(),
            snippet: Some(snippet.to_owned()),
            message_count: 1,
            unread_count: 1,
            has_attachments: false,
            first_message_at: now,
            last_message_at: now,
        })
        .await
        .unwrap();

        mail.upsert_message(&Message {
            id: message_id,
            account_id,
            thread_id,
            version: 1,
            container_ids: vec![inbox_id],
            keywords: Vec::new(),
            rfc_message_id: Some(format!("<{message_id}@example.test>")),
            in_reply_to: Vec::new(),
            references: Vec::new(),
            subject: Some(subject.to_owned()),
            normalized_subject,
            from: vec![from],
            sender: None,
            to: vec![EmailAddress::new(to_email)],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            sent_at: Some(now),
            received_at: now,
            size_bytes: 256,
            snippet: Some(snippet.to_owned()),
            has_attachments: false,
            signals: MessageSignals::default(),
        })
        .await
        .unwrap();

        mail.upsert_message_body(&MessageBody {
            message_id,
            latest_markdown: body_markdown.to_owned(),
            latest_text: body_markdown.to_owned(),
            segments: Vec::new(),
            sanitized_html: None,
            raw_text: None,
            clean_fallback_used: false,
            projection_version: 1,
        })
        .await
        .unwrap();

        (thread_id, message_id)
    }

    pub async fn upsert_principal(&self, principal: &Principal) {
        self.engine
            .storage()
            .accounts
            .upsert_principal(principal)
            .await
            .unwrap();
    }

    pub async fn create_principal(
        &self,
        name: &str,
        actor_kind: ActorKind,
        policy: PolicyLayer,
        send_mode: SendMode,
        raw_token: &str,
    ) -> Principal {
        let principal = make_principal(name, actor_kind, policy, send_mode, raw_token);
        self.upsert_principal(&principal).await;
        principal
    }
}

pub fn make_principal(
    name: &str,
    actor_kind: ActorKind,
    policy: PolicyLayer,
    send_mode: SendMode,
    raw_token: &str,
) -> Principal {
    let now = Utc::now();
    Principal {
        id: PrincipalId::new_v7(),
        name: name.to_owned(),
        actor_kind,
        policy,
        scope: ResourceScope::default(),
        send_mode,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::UntrustedSpotlighting,
        guardrails: GuardrailConfig {
            undo_send_secs: 0,
            ..GuardrailConfig::default()
        },
        token_hash: hash_bearer_token(raw_token),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    }
}

pub async fn post_mcp_raw(
    router: &axum::Router,
    auth_headers: &[&str],
    body: Value,
) -> (StatusCode, Option<String>, String) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-03-26");
    for h in auth_headers {
        builder = builder.header(header::AUTHORIZATION, *h);
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let www_auth = resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        www_auth,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

pub async fn post_mcp(
    router: &axum::Router,
    bearer_token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let auth_header = bearer_token.map(|tok| format!("Bearer {tok}"));
    let headers: Vec<&str> = auth_header.as_deref().into_iter().collect();
    let (status, _, text) = post_mcp_raw(router, &headers, body).await;
    let val = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, val)
}

pub async fn list_tools_raw(router: &axum::Router, token: &str, id: u64) -> Vec<Value> {
    let (status, resp) = post_mcp(
        router,
        Some(token),
        json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unexpected response: {resp:?}");
    resp["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| panic!("expected tools array, got: {resp:?}"))
}

pub async fn list_tool_names(router: &axum::Router, token: &str, id: u64) -> BTreeSet<String> {
    list_tools_raw(router, token, id)
        .await
        .into_iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

pub async fn call_tool(
    router: &axum::Router,
    token: &str,
    id: u64,
    name: &str,
    args: Value,
) -> Result<Value, Value> {
    let (status, resp) = post_mcp(
        router,
        Some(token),
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unexpected HTTP status: {resp:?}");
    if let Some(err) = resp.get("error") {
        return Err(err.clone());
    }
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("expected tool text content for '{name}', got: {resp:?}"));
    Ok(serde_json::from_str(text).unwrap())
}

pub async fn call_tool_ok(
    router: &axum::Router,
    token: &str,
    id: u64,
    name: &str,
    args: Value,
) -> Value {
    call_tool(router, token, id, name, args)
        .await
        .unwrap_or_else(|err| panic!("expected success for tool '{name}', got error: {err:?}"))
}

pub async fn call_tool_err(
    router: &axum::Router,
    token: &str,
    id: u64,
    name: &str,
    args: Value,
) -> Value {
    call_tool(router, token, id, name, args)
        .await
        .expect_err(&format!("expected error for tool '{name}'"))
}

pub async fn send_stdio_rpc(
    writer: &mut tokio::io::DuplexStream,
    reader: &mut BufReader<tokio::io::DuplexStream>,
    payload: Value,
) -> Value {
    let line = format!("{}\n", serde_json::to_string(&payload).unwrap());
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await.unwrap();
    serde_json::from_str(&resp_line).unwrap()
}

pub async fn send_stdio_notification(writer: &mut tokio::io::DuplexStream, payload: Value) {
    let line = format!("{}\n", serde_json::to_string(&payload).unwrap());
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
}

pub async fn init_stdio_session(
    writer: &mut tokio::io::DuplexStream,
    reader: &mut BufReader<tokio::io::DuplexStream>,
) {
    let init = send_stdio_rpc(
        writer,
        reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "corvus-test", "version": "0.1.0" }
            }
        }),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "corvus-mcp");
    send_stdio_notification(
        writer,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;
}

pub fn assert_spotlighted(val: &Value, open: &str, close: &str) {
    let s = val
        .as_str()
        .unwrap_or_else(|| panic!("expected spotlighted string, got {val:?}"));
    assert!(s.starts_with(open), "missing open delimiter in {s:?}");
    assert!(s.ends_with(close), "missing close delimiter in {s:?}");
    let inner = s.strip_prefix(open).unwrap().strip_suffix(close).unwrap();
    assert!(!inner.contains(SPOTLIGHT_OPEN_PREFIX));
    assert!(!inner.contains(SPOTLIGHT_CLOSE_PREFIX));
}
