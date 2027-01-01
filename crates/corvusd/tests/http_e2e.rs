//! End-to-end HTTP integration tests running `api_http::build_router` over real `SqliteStorage`
//! wired by `corvusd`: health, Scalar `/docs`, `/openapi.json`, auth, live L1 policy
//! (`Standard` vs `ReadOnly` vs `Custom` vs `Full`), RFC 9457 ProblemDetails, mail CRUD,
//! triage, 7-day undo, drafts, preflight, `Idempotency-Key`, approval queue, and workflows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use api_http::{AppState, EventBroadcaster, PROBLEM_JSON_CONTENT_TYPE, build_router};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use bytes::Bytes;
use chrono::{Duration, Utc};
use core_model::{
    AccountId, Container, ContainerId, ContainerKind, EmailAddress, Keyword, Message, MessageBody,
    MessageId, MessageSignals, PermissionPreset, PolicyLayer, StandardContainerRole, Thread,
    ThreadId,
};
use corvusd::{
    CasBackendConfig, CorvusConfig, CorvusRole, McpTransport, ensure_bootstrap_admin, open_storage,
};
use engine::{
    AccountDrivers, BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, CorvusEngine,
    DraftUploadResult, DriverCtx, DriverError, DriverRegistry, DriverResult, MailDriver,
    MailDriverCapabilities, MessageMutation, RawMimePayload, SendResult, SyncBatch,
    VerifiedOutbound,
};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use serde_json::{Value, json};
use tower::ServiceExt;

struct MockMailDriver {
    sent_count: AtomicUsize,
}

impl MockMailDriver {
    fn new() -> Self {
        Self {
            sent_count: AtomicUsize::new(0),
        }
    }

    fn sends(&self) -> usize {
        self.sent_count.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl MailDriver for MockMailDriver {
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
        ctx: &DriverCtx,
        input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        Ok(Container {
            id: ContainerId::new_v7(),
            account_id: ctx.account_id,
            parent_id: None,
            name: input.name.clone(),
            full_path: input.name.clone(),
            kind: ContainerKind::Folder,
            role: input.role,
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: input.color.clone(),
            total_messages: 0,
            unread_messages: 0,
        })
    }
    async fn update_container(
        &self,
        _ctx: &DriverCtx,
        _remote_id: &str,
        _input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        Err(DriverError::NotSupported {
            detail: "mock".to_owned(),
        })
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
        Err(DriverError::NotSupported {
            detail: "mock".to_owned(),
        })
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
        Ok("remote_appended".to_owned())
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
            remote_id: "remote_draft_1".to_owned(),
            etag_or_modseq: None,
        })
    }
    async fn delete_draft(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }
    async fn send_raw(
        &self,
        _ctx: &DriverCtx,
        _outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        let n = self.sent_count.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(SendResult {
            remote_message_id: Some(format!("remote_sent_{n}")),
            remote_submission_id: Some(format!("sub_remote_{n}")),
            held_until: None,
            sent_copy_filed: true,
        })
    }
    async fn cancel_held_send(
        &self,
        _ctx: &DriverCtx,
        _remote_submission_id: &str,
    ) -> DriverResult<bool> {
        Ok(true)
    }
    async fn server_search(
        &self,
        _ctx: &DriverCtx,
        _query: &core_model::SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        Ok(Vec::new())
    }
}

struct TestHarness {
    _tmp: tempfile::TempDir,
    engine: CorvusEngine,
    router: axum::Router,
    admin_token: String,
    driver: Arc<MockMailDriver>,
}

impl TestHarness {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = CorvusConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            database_url: "sqlite::memory:".to_owned(),
            data_dir: tmp.path().to_path_buf(),
            role: CorvusRole::All,
            cas: CasBackendConfig::Local {
                root: tmp.path().join("blobs"),
            },
            vault_key_id: "k1".to_owned(),
            vault_key_hex: None,
            vault_key_base64: None,
            vault_key_file: None,
            initial_policy: PolicyLayer::default(), // PermissionPreset::Standard!
            bootstrap_token: Some("cvk_bootstrap_admin_test".to_owned()),
            bootstrap_token_file: None,
            print_bootstrap_token: false,
            worker_interval: std::time::Duration::from_secs(60),
            mail_sync_interval: std::time::Duration::from_secs(60),
            worker_id: "test-worker".to_owned(),
            cors_allowed_origins: Vec::new(),
            mcp_transport: McpTransport::Http,
            mcp_token: None,
            mcp_token_file: None,
        };

        let opened = open_storage(&cfg).await.unwrap();
        let admin = ensure_bootstrap_admin(&opened.bundle, cfg.bootstrap_token.as_deref())
            .await
            .unwrap()
            .expect("bootstrap admin created");
        assert!(
            ensure_bootstrap_admin(&opened.bundle, None)
                .await
                .unwrap()
                .is_none()
        );

        let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
        let drivers = Arc::new(DriverRegistry::new());
        let engine =
            CorvusEngine::with_instance_policy(opened.bundle, drivers, runtime, cfg.initial_policy);
        let state = AppState::with_config(
            engine.clone(),
            Arc::new(EventBroadcaster::default()),
            api_http::ApiConfig::default(),
        );
        let router = build_router(state);

        Self {
            _tmp: tmp,
            engine,
            router,
            admin_token: admin.raw_token,
            driver: Arc::new(MockMailDriver::new()),
        }
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
        extra_headers: &[(&str, &str)],
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(tok) = token {
            builder = builder.header("authorization", format!("Bearer {tok}"));
        }
        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        let req = match body {
            Some(v) => builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&v).unwrap()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json_val = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, headers, json_val)
    }

    async fn seed_mail_fixture(
        &self,
        acc_id: AccountId,
    ) -> (ContainerId, ContainerId, ThreadId, MessageId) {
        let inbox_id = ContainerId::new_v7();
        let trash_id = ContainerId::new_v7();
        let archive_id = ContainerId::new_v7();
        let store = &self.engine.storage().mail;

        for (id, name, role) in [
            (inbox_id, "Inbox", StandardContainerRole::Inbox),
            (trash_id, "Trash", StandardContainerRole::Trash),
            (archive_id, "Archive", StandardContainerRole::Archive),
        ] {
            store
                .upsert_container(&Container {
                    id,
                    account_id: acc_id,
                    parent_id: None,
                    name: name.to_owned(),
                    full_path: name.to_owned(),
                    kind: ContainerKind::Folder,
                    role: Some(role),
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
        }

        let now = Utc::now();
        let thread_id = ThreadId::new_v7();
        let msg_id = MessageId::new_v7();
        let sender = EmailAddress::with_name("Alice", "alice@example.com");
        let recipient = EmailAddress::with_name("Operator", "op@corvus.local");

        store
            .upsert_thread(&Thread {
                id: thread_id,
                account_id: acc_id,
                subject: Some("Q4 Plan".to_owned()),
                normalized_subject: "q4 plan".to_owned(),
                snippet: Some("Please review Q4 numbers".to_owned()),
                participants: vec![sender.clone(), recipient.clone()],
                message_ids: vec![msg_id],
                draft_ids: Vec::new(),
                container_ids: vec![inbox_id],
                keywords: Vec::new(),
                message_count: 1,
                unread_count: 1,
                has_attachments: false,
                first_message_at: now,
                last_message_at: now,
            })
            .await
            .unwrap();

        store
            .upsert_message(&Message {
                id: msg_id,
                account_id: acc_id,
                thread_id,
                rfc_message_id: Some("<q4-plan@example.com>".to_owned()),
                in_reply_to: Vec::new(),
                references: Vec::new(),
                from: vec![sender],
                sender: None,
                to: vec![recipient],
                cc: Vec::new(),
                bcc: Vec::new(),
                reply_to: Vec::new(),
                subject: Some("Q4 Plan".to_owned()),
                normalized_subject: "q4 plan".to_owned(),
                snippet: Some("Please review Q4 numbers".to_owned()),
                container_ids: vec![inbox_id],
                keywords: Vec::new(),
                signals: MessageSignals::default(),
                size_bytes: 512,
                has_attachments: false,
                sent_at: Some(now),
                received_at: now,
                version: 1,
            })
            .await
            .unwrap();

        store
            .upsert_message_body(&MessageBody {
                message_id: msg_id,
                latest_markdown: "Please review **Q4** numbers today.".to_owned(),
                latest_text: "Please review Q4 numbers today.".to_owned(),
                segments: Vec::new(),
                sanitized_html: None,
                raw_text: Some("Please review Q4 numbers today.".to_owned()),
                clean_fallback_used: false,
                projection_version: 1,
            })
            .await
            .unwrap();

        (inbox_id, trash_id, thread_id, msg_id)
    }
}

#[tokio::test]
async fn health_docs_openapi_auth_and_live_policy_reconfiguration() {
    let h = TestHarness::new().await;

    // 1. Health, Readiness, Scalar /docs, and /openapi.json.
    let (st, _, hz) = h.call(Method::GET, "/healthz", None, None, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hz["status"], "ok");

    let (st, _, rz) = h.call(Method::GET, "/readyz", None, None, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rz["status"], "ready");
    assert_eq!(rz["backend_name"], "sqlite");

    let (st, _, docs_html) = h.call(Method::GET, "/docs", None, None, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(docs_html.as_str().unwrap().contains("scalar"));

    let (st, _, spec) = h.call(Method::GET, "/openapi.json", None, None, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(spec["openapi"], "3.1.0");

    // 2. Unauthenticated request returns RFC 9457 application/problem+json with request_id & instance.
    let (st, headers, err) = h.call(Method::GET, "/v1/policy", None, None, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers.get("content-type").unwrap().to_str().unwrap(),
        PROBLEM_JSON_CONTENT_TYPE
    );
    assert_eq!(err["error_code"], "auth.missing_token");
    assert_eq!(err["instance"], "/v1/policy");
    assert!(err["request_id"].as_str().is_some());

    // 3. L1 instance policy defaults to `Standard` (NOT hardcoded read_only!).
    let (st, _, pol) = h
        .call(Method::GET, "/v1/policy", Some(&h.admin_token), None, &[])
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pol["preset"], "standard");

    // Elevate L1 to `full` so admin can create accounts/principals, then verify switching L1 live!
    let (st, _, pol) = h
        .call(
            Method::PUT,
            "/v1/policy",
            Some(&h.admin_token),
            Some(json!({ "preset": "full", "allow_extra": [], "forbid": [] })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pol["preset"], "full");

    // Create an account and seed a message.
    let (st, _, acc) = h
        .call(
            Method::POST,
            "/v1/accounts",
            Some(&h.admin_token),
            Some(json!({
                "display_name": "Primary",
                "primary_email": "op@corvus.local",
                "policy": { "preset": "full", "allow_extra": [], "forbid": [] }
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let acc_id: AccountId = acc["id"].as_str().unwrap().parse().unwrap();
    let (_, _, _, msg_id) = h.seed_mail_fixture(acc_id).await;

    // Switch L1 to `read_only` -> write mutation (`star`) is denied at `instance` layer!
    let (st, _, _) = h
        .call(
            Method::PUT,
            "/v1/policy",
            Some(&h.admin_token),
            Some(json!({ "preset": "read_only", "allow_extra": [], "forbid": [] })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, denied) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/{msg_id}/star"),
            Some(&h.admin_token),
            Some(json!({ "starred": true })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(denied["violated_layer"], "instance");
    assert_eq!(denied["required_capability"], "mail:mark");

    // Switch L1 to `custom` allowing ONLY `mail:read` and `mail:mark` -> star succeeds, archive denied!
    let (st, _, _) = h
        .call(
            Method::PUT,
            "/v1/policy",
            Some(&h.admin_token),
            Some(json!({
                "preset": "custom",
                "allow_extra": ["mail:read", "mail:mark"],
                "forbid": ["mail:move"]
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, starred) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/{msg_id}/star"),
            Some(&h.admin_token),
            Some(json!({ "starred": true })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(starred["undoable"].as_bool().unwrap());

    let (st, _, denied_move) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/{msg_id}/archive"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(denied_move["required_capability"], "mail:move");
}

#[tokio::test]
async fn mail_triage_undo_drafts_idempotent_send_approvals_and_workflows_e2e() {
    let h = TestHarness::new().await;
    h.engine
        .set_instance_policy(PolicyLayer::from_preset(PermissionPreset::Full));

    // 1. Create profile, account, and register mock MailDriver.
    let (st, _, prf) = h
        .call(
            Method::POST,
            "/v1/profiles",
            Some(&h.admin_token),
            Some(json!({ "name": "Work", "color": "#2563eb", "is_default": true })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let prf_id = prf["id"].as_str().unwrap().to_owned();

    let (st, _, acc) = h
        .call(
            Method::POST,
            "/v1/accounts",
            Some(&h.admin_token),
            Some(json!({
                "display_name": "Ops",
                "primary_email": "op@corvus.local",
                "profile_ids": [prf_id],
                "policy": { "preset": "full", "allow_extra": [], "forbid": [] }
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let acc_id: AccountId = acc["id"].as_str().unwrap().parse().unwrap();
    h.engine.drivers().register_account(
        acc_id,
        AccountDrivers {
            mail: Some(Arc::clone(&h.driver) as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );
    let (inbox_id, _, thread_id, msg_id) = h.seed_mail_fixture(acc_id).await;

    // 2. Capabilities endpoint reports account & driver features.
    let (st, _, caps) = h
        .call(
            Method::GET,
            "/v1/capabilities",
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(caps["accounts"][0]["has_mail_driver"], true);

    // 3. Thread context returns deduplicated latest_markdown turns.
    let (st, _, ctx) = h
        .call(
            Method::GET,
            &format!("/v1/accounts/{acc_id}/threads/{thread_id}/context"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ctx["turns"][0]["latest_markdown"],
        "Please review **Q4** numbers today."
    );

    // 4. Mark read + 7-day reversible undo via `POST /v1/audit/{id}/undo`.
    let (st, _, receipt) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/{msg_id}/read"),
            Some(&h.admin_token),
            Some(json!({ "read": true })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let audit_id = receipt["audit_id"].as_str().unwrap().to_owned();
    assert!(
        receipt["message"]["keywords"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == "$seen")
    );

    let (st, _, undone) = h
        .call(
            Method::POST,
            &format!("/v1/audit/{audit_id}/undo"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(undone["undone_at"].as_str().is_some());

    let (st, _, after_undo) = h
        .call(
            Method::GET,
            &format!("/v1/accounts/{acc_id}/messages/{msg_id}"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(after_undo["keywords"].as_array().unwrap().is_empty());

    // 5. Mark-all-read on Inbox.
    let (st, _, mar) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/mark-all-read"),
            Some(&h.admin_token),
            Some(json!({ "container_id": inbox_id.to_string(), "mode": "whole" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mar["updated_count"], 1);

    // 6. Labels & containers CRUD.
    let (st, _, lbl) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/labels"),
            Some(&h.admin_token),
            Some(json!({ "name": "Finance", "color": "#10b981" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let lbl_id = lbl["id"].as_str().unwrap().to_owned();

    let (st, _, _) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/{msg_id}/labels"),
            Some(&h.admin_token),
            Some(json!({ "add": [lbl_id] })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 7. Draft CRUD + Preflight check + Idempotent Send (`Idempotency-Key` replays cleanly!).
    let (st, _, pf) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/preflight"),
            Some(&h.admin_token),
            Some(json!({
                "subject": "",
                "body_text": "Please find attached the report for {{client}}.",
                "attachment_count": 0
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pf["ok"], false);
    assert_eq!(pf["warnings"].as_array().unwrap().len(), 3);

    let (st, _, dft) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/drafts"),
            Some(&h.admin_token),
            Some(json!({
                "to": [{ "address": "bob@example.com" }],
                "subject": "Draft Subject",
                "body_markdown": "Hello Bob"
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let dft_id = dft["id"].as_str().unwrap().to_owned();

    let (st, _, patched) = h
        .call(
            Method::PATCH,
            &format!("/v1/accounts/{acc_id}/drafts/{dft_id}"),
            Some(&h.admin_token),
            Some(json!({ "subject": "Final Subject" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(patched["subject"], "Final Subject");

    let send_body = json!({
        "to": [{ "address": "bob@example.com" }],
        "subject": "Idempotent Dispatch",
        "body_markdown": "Sent exactly once."
    });
    let (st1, _, s1) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/send"),
            Some(&h.admin_token),
            Some(send_body.clone()),
            &[("Idempotency-Key", "send-key-001")],
        )
        .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(s1["status"], "sent");
    assert_eq!(h.driver.sends(), 1);

    // Exact retry with same `Idempotency-Key` replays cached response without double-sending!
    let (st2, _, s2) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/send"),
            Some(&h.admin_token),
            Some(send_body),
            &[("Idempotency-Key", "send-key-001")],
        )
        .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(s2["message_id"], s1["message_id"]);
    assert_eq!(h.driver.sends(), 1);

    // 8. Create AI Agent principal with `send_mode: approval_queue`, trigger send -> human approves -> dispatched!
    let (st, _, created_agent) = h
        .call(
            Method::POST,
            "/v1/principals",
            Some(&h.admin_token),
            Some(json!({
                "name": "ai-assistant",
                "actor_kind": "ai_agent",
                "policy": { "preset": "standard", "allow_extra": [], "forbid": [] },
                "send_mode": "approval_queue",
                "guardrails": { "require_idempotency_key": false }
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let agent_id = created_agent["principal"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let agent_token = created_agent["bearer_token"].as_str().unwrap().to_owned();

    let (st, _, queued) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/send"),
            Some(&agent_token),
            Some(json!({
                "to": [{ "address": "partner@example.com" }],
                "subject": "Proposed Update",
                "body_markdown": "Drafted by AI."
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(queued["status"], "approval_required");
    let approval_id = queued["approval_id"].as_str().unwrap().to_owned();
    assert_eq!(h.driver.sends(), 1); // NOT sent yet!

    // Human admin approves -> dispatched via VerifiedOutbound!
    let (st, _, approved) = h
        .call(
            Method::POST,
            &format!("/v1/approvals/{approval_id}/approve"),
            Some(&h.admin_token),
            Some(json!({ "review_note": "LGTM" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(approved["approval"]["status"], "dispatched");
    assert_eq!(h.driver.sends(), 2);

    // Revoking agent immediately rejects subsequent Bearer calls with 401!
    let (st, _, _) = h
        .call(
            Method::POST,
            &format!("/v1/principals/{agent_id}/revoke"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, revoked_err) = h
        .call(Method::GET, "/v1/policy", Some(&agent_token), None, &[])
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(revoked_err["error_code"], "auth.principal_revoked");

    // 9. Snooze, Reply Reminder, and Blocked Senders workflows.
    let future = (Utc::now() + Duration::hours(2)).to_rfc3339();
    let (st, _, snz) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/threads/{thread_id}/snooze"),
            Some(&h.admin_token),
            Some(json!({ "snooze_until": future, "unsnooze_on_reply": true })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(snz["state"], "active");

    let (st, _, unsnz) = h
        .call(
            Method::DELETE,
            &format!("/v1/accounts/{acc_id}/threads/{thread_id}/snooze"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(unsnz["state"], "unsnoozed_manual");

    let (st, _, rem) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/messages/{msg_id}/reminder"),
            Some(&h.admin_token),
            Some(json!({ "remind_at": future })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(rem["state"], "armed");

    let (st, _, cancelled) = h
        .call(
            Method::DELETE,
            &format!("/v1/accounts/{acc_id}/messages/{msg_id}/reminder"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cancelled["deleted"], true);

    let (st, _, blk) = h
        .call(
            Method::POST,
            &format!("/v1/accounts/{acc_id}/blocked-senders"),
            Some(&h.admin_token),
            Some(json!({ "address": "spammer@bad.example" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(blk["address"], "spammer@bad.example");

    let (st, _, list_blk) = h
        .call(
            Method::GET,
            &format!("/v1/accounts/{acc_id}/blocked-senders"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_blk, json!(["spammer@bad.example"]));
}
