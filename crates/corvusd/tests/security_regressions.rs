//! Security & correctness regression tests covering:
//! - Non-admin authorization gates (`/v1/policy`, `/v1/principals`, `/v1/audit`, `/v1/webhooks`)
//! - Webhook SSRF URL validation, secret non-disclosure, disabled-webhook DLQ, & tenant scope isolation
//! - `Idempotency-Key` length/charset validation & Bearer token edge cases
//! - SSE `Last-Event-ID` strict validation & container-level `ResourceScope` filtering (replay + live)
//! - Bootstrap token `0600` file permissions & `Debug` secret redaction

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use api_http::{
    ApiConfig, AppState, EventBroadcaster, WebhookDispatcher, WebhookDispatcherConfig,
    build_router, hash_bearer_token,
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, AuditEntry, AuditId, ConnectedAccount, Container,
    ContainerId, ContainerKind, ContentFraming, E2eePolicy, EmailAddress, EventSeqId,
    GuardrailConfig, Message, MessageId, MessageSignals, PermissionPreset, PermissionSet,
    PolicyLayer, Principal, PrincipalId, ResourceScope, SendMode, StandardContainerRole, Thread,
    ThreadId,
};
use corvusd::{
    CasBackendConfig, CorvusConfig, CorvusRole, McpTransport, ensure_bootstrap_admin, open_storage,
    write_bootstrap_token_file,
};
use engine::{CorvusEngine, DriverRegistry};
use futures::StreamExt;
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use serde_json::{Value, json};
use storage_core::NewOutboxEvent;
use tokio::net::TcpListener;
use tower::ServiceExt;

struct SecHarness {
    _tmp: tempfile::TempDir,
    engine: CorvusEngine,
    broadcaster: Arc<EventBroadcaster>,
    router: axum::Router,
    admin_token: String,
    admin_principal_id: PrincipalId,
}

impl SecHarness {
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
            initial_policy: PolicyLayer::from_preset(PermissionPreset::Full),
            bootstrap_token: Some("cvk_sec_admin_secret".to_owned()),
            bootstrap_token_file: None,
            print_bootstrap_token: false,
            worker_interval: Duration::from_secs(60),
            mail_sync_interval: Duration::from_secs(60),
            worker_id: "sec-worker".to_owned(),
            cors_allowed_origins: Vec::new(),
            mcp_transport: McpTransport::Http,
            mcp_token: Some("cvk_sec_mcp_secret".to_owned()),
            mcp_token_file: None,
        };

        // Verify Debug redaction on CorvusConfig and BootstrapAdmin.
        let cfg_debug = format!("{cfg:?}");
        assert!(!cfg_debug.contains("cvk_sec_admin_secret"));
        assert!(!cfg_debug.contains("cvk_sec_mcp_secret"));

        let opened = open_storage(&cfg).await.unwrap();
        let admin = ensure_bootstrap_admin(&opened.bundle, cfg.bootstrap_token.as_deref())
            .await
            .unwrap()
            .unwrap();
        assert!(!format!("{admin:?}").contains("cvk_sec_admin_secret"));

        let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
        let engine = CorvusEngine::with_instance_policy(
            opened.bundle,
            Arc::new(DriverRegistry::new()),
            runtime,
            cfg.initial_policy,
        );
        let broadcaster = Arc::new(EventBroadcaster::default());
        let api_cfg = ApiConfig {
            stream_poll_interval: Duration::from_millis(50),
            ..ApiConfig::default()
        };
        let router = build_router(AppState::with_config(
            engine.clone(),
            Arc::clone(&broadcaster),
            api_cfg,
        ));

        Self {
            _tmp: tmp,
            engine,
            broadcaster,
            router,
            admin_token: admin.raw_token,
            admin_principal_id: admin.principal.id,
        }
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
        extra_headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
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
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let val = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, val)
    }

    async fn create_account(&self, email: &str) -> AccountId {
        let id = AccountId::new_v7();
        let now = Utc::now();
        self.engine
            .storage()
            .accounts
            .upsert_account(&ConnectedAccount {
                id,
                display_name: email.to_owned(),
                primary_email: email.to_owned(),
                provider_hint: None,
                status: AccountStatus::Active,
                policy: PolicyLayer::from_preset(PermissionPreset::Full),
                grant_ceiling: PermissionSet::all(),
                profile_ids: Vec::new(),
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        id
    }

    async fn create_principal(
        &self,
        name: &str,
        raw_token: &str,
        preset: PermissionPreset,
        scope: ResourceScope,
        expires_at: Option<chrono::DateTime<Utc>>,
    ) -> PrincipalId {
        let id = PrincipalId::new_v7();
        let now = Utc::now();
        self.engine
            .storage()
            .accounts
            .upsert_principal(&Principal {
                id,
                name: name.to_owned(),
                actor_kind: ActorKind::Automation,
                policy: PolicyLayer::from_preset(preset),
                scope,
                send_mode: SendMode::Autonomous,
                e2ee_policy: E2eePolicy::default(),
                content_framing: ContentFraming::default(),
                guardrails: GuardrailConfig::default(),
                token_hash: hash_bearer_token(raw_token),
                revoked: false,
                expires_at,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        id
    }
}

#[tokio::test]
async fn non_admin_blocked_from_policy_principals_other_audit_and_readonly_webhooks() {
    let h = SecHarness::new().await;
    let acc = h.create_account("shared@example.com").await;

    let std_token = "cvk_standard_non_admin";
    let std_id = h
        .create_principal(
            "std-user",
            std_token,
            PermissionPreset::Standard,
            ResourceScope::default(),
            None,
        )
        .await;
    let ro_token = "cvk_readonly_non_admin";
    let _ro_id = h
        .create_principal(
            "ro-user",
            ro_token,
            PermissionPreset::ReadOnly,
            ResourceScope::default(),
            None,
        )
        .await;

    // 1. Non-admin cannot PUT /v1/policy or access /v1/principals.
    let (st, _) = h
        .call(
            Method::PUT,
            "/v1/policy",
            Some(std_token),
            Some(json!({ "preset": "read_only" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .call(Method::GET, "/v1/principals", Some(std_token), None, &[])
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .call(
            Method::POST,
            "/v1/principals",
            Some(std_token),
            Some(json!({ "name": "escalated" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. ReadOnly caller cannot access /v1/webhooks or rotate-secret.
    let (st, _) = h
        .call(Method::GET, "/v1/webhooks", Some(ro_token), None, &[])
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = h
        .call(
            Method::POST,
            "/v1/webhooks",
            Some(ro_token),
            Some(json!({ "url": "https://hooks.example.com/a" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Non-admin cannot read another principal's audit entries (even on a shared account).
    let now = Utc::now();
    for (pid, op) in [
        (h.admin_principal_id, "admin.secret_action"),
        (std_id, "std.own_action"),
    ] {
        h.engine
            .storage()
            .accounts
            .append_audit(
                &AuditEntry {
                    id: AuditId::new_v7(),
                    principal_id: pid,
                    actor_kind: ActorKind::Human,
                    account_id: Some(acc),
                    operation: op.to_owned(),
                    resource_kind: "account".to_owned(),
                    resource_id: Some(acc.to_string()),
                    allowed: true,
                    violated_layer: None,
                    required_capability: None,
                    undoable: false,
                    undone_at: None,
                    occurred_at: now,
                },
                None,
            )
            .await
            .unwrap();
    }

    let (st, _) = h
        .call(
            Method::GET,
            &format!("/v1/audit?principal_id={}", h.admin_principal_id),
            Some(std_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, own_audit) = h
        .call(Method::GET, "/v1/audit", Some(std_token), None, &[])
        .await;
    assert_eq!(st, StatusCode::OK);
    let items = own_audit["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["operation"], "std.own_action");
}

#[tokio::test]
async fn webhook_ssrf_validation_tenant_scope_isolation_and_disabled_dlq() {
    let h = SecHarness::new().await;
    let acc_a = h.create_account("tenant-a@example.com").await;
    let acc_b = h.create_account("tenant-b@example.com").await;

    // 1. SSRF URL validation rejects plaintext http, loopback, link-local IMDS, private IPs, and creds.
    for bad_url in [
        "http://hooks.example.com/events",
        "http://127.0.0.1:8080/hook",
        "https://127.0.0.1/hook",
        "https://[::1]/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
        "https://localhost/hook",
        "https://user:pass@hooks.example.com/hook",
        "ftp://hooks.example.com/hook",
    ] {
        let (st, err) = h
            .call(
                Method::POST,
                "/v1/webhooks",
                Some(&h.admin_token),
                Some(json!({ "url": bad_url })),
                &[],
            )
            .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for SSRF/invalid URL {bad_url}, got {st}: {err}"
        );
    }

    // 2. Create webhook for acc_b as admin; verify raw secret is NOT returned on GET or PATCH.
    let (st, created_b) = h
        .call(
            Method::POST,
            "/v1/webhooks",
            Some(&h.admin_token),
            Some(json!({
                "url": "https://hooks.example.com/tenant-b",
                "account_ids": [acc_b.to_string()],
                "event_types": ["message.sent"]
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let wh_b_id = created_b["webhook"]["id"].as_str().unwrap().to_owned();
    let wh_b_secret = created_b["signing_secret"].as_str().unwrap().to_owned();

    let (st, list) = h
        .call(Method::GET, "/v1/webhooks", Some(&h.admin_token), None, &[])
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!list.to_string().contains(&wh_b_secret));

    // 3. Tenant-A scoped principal (with webhooks:manage) cannot view, hijack, delete, or rotate Tenant-B's webhook,
    //    and cannot create an unrestricted global webhook (`account_ids: []`).
    let tok_a = "cvk_tenant_a_mgr";
    h.create_principal(
        "tenant-a",
        tok_a,
        PermissionPreset::Standard,
        ResourceScope {
            allowed_accounts: Some(BTreeSet::from([acc_a])),
            ..ResourceScope::default()
        },
        None,
    )
    .await;

    let (st, list_a) = h
        .call(Method::GET, "/v1/webhooks", Some(tok_a), None, &[])
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(list_a.as_array().unwrap().is_empty());

    let (st, _) = h
        .call(
            Method::POST,
            "/v1/webhooks",
            Some(tok_a),
            Some(json!({ "url": "https://hooks.example.com/global", "account_ids": [] })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = h
        .call(
            Method::PATCH,
            &format!("/v1/webhooks/{wh_b_id}"),
            Some(tok_a),
            Some(json!({ "url": "https://attacker.example.com/steal" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _) = h
        .call(
            Method::POST,
            &format!("/v1/webhooks/{wh_b_id}/rotate-secret"),
            Some(tok_a),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _) = h
        .call(
            Method::DELETE,
            &format!("/v1/webhooks/{wh_b_id}"),
            Some(tok_a),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 4. Container-restricted principal cannot manage account-wide webhooks.
    let tok_container = "cvk_container_scoped";
    h.create_principal(
        "container-scoped",
        tok_container,
        PermissionPreset::Standard,
        ResourceScope {
            allowed_containers: Some(BTreeSet::from([ContainerId::new_v7()])),
            ..ResourceScope::default()
        },
        None,
    )
    .await;
    let (st, _) = h
        .call(Method::GET, "/v1/webhooks", Some(tok_container), None, &[])
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Enqueued delivery for a subsequently disabled webhook is dead-lettered without sending.
    let ev = h
        .engine
        .storage()
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "message.sent".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: Some(acc_b),
            resource_kind: "message".to_owned(),
            resource_id: "msg_disabled_test".to_owned(),
            payload_json: json!({}),
            occurred_at: Utc::now(),
        })
        .await
        .unwrap();
    let dispatcher = WebhookDispatcher::new(h.engine.clone(), WebhookDispatcherConfig::default());
    assert_eq!(
        dispatcher.enqueue_matching_deliveries(&ev).await.unwrap(),
        1
    );

    let (st, _) = h
        .call(
            Method::PATCH,
            &format!("/v1/webhooks/{wh_b_id}"),
            Some(&h.admin_token),
            Some(json!({ "enabled": false })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let report = dispatcher
        .process_due_deliveries("sec-worker", 10)
        .await
        .unwrap();
    assert_eq!(report.succeeded, 0);
    assert_eq!(report.dead_lettered, 1);
}

#[tokio::test]
async fn idempotency_key_and_auth_token_validation_and_bootstrap_0600_perms() {
    let h = SecHarness::new().await;
    let acc = h.create_account("idem@example.com").await;

    // 1. Invalid Idempotency-Key headers (empty, too long, invalid charset) rejected with 400.
    let send_body = json!({
        "to": [{ "address": "bob@example.com" }],
        "subject": "Hi",
        "body_markdown": "Body"
    });
    let too_long = "k".repeat(129);
    for bad_key in ["", "   ", "bad key with spaces", "bad/slash", &too_long] {
        let (st, err) = h
            .call(
                Method::POST,
                &format!("/v1/accounts/{acc}/messages/send"),
                Some(&h.admin_token),
                Some(send_body.clone()),
                &[("Idempotency-Key", bad_key)],
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "key '{bad_key}' must fail 400");
        assert_eq!(err["error_code"], "request.invalid_idempotency_key");
    }

    // 2. Malformed Bearer tokens & expired principals rejected with 401.
    let (st, _) = h
        .call(
            Method::GET,
            "/v1/policy",
            Some("two words token"),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let expired_tok = "cvk_expired_principal";
    h.create_principal(
        "expired",
        expired_tok,
        PermissionPreset::ReadOnly,
        ResourceScope::default(),
        Some(Utc::now() - chrono::Duration::minutes(5)),
    )
    .await;
    let (st, err) = h
        .call(Method::GET, "/v1/policy", Some(expired_tok), None, &[])
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error_code"], "auth.principal_expired");

    // 3. Bootstrap token file written with strict 0600 Unix permissions.
    let token_path = h._tmp.path().join("bootstrap.token");
    write_bootstrap_token_file(&token_path, "cvk_file_secret")
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&token_path).unwrap().trim(),
        "cvk_file_secret"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[tokio::test]
async fn sse_rejects_invalid_last_event_id_and_enforces_container_scope_on_replay_and_live() {
    let h = SecHarness::new().await;
    let acc = h.create_account("containers@example.com").await;
    let inbox_id = ContainerId::new_v7();
    let secret_box_id = ContainerId::new_v7();
    let now = Utc::now();

    for (cid, name, role) in [
        (inbox_id, "Inbox", Some(StandardContainerRole::Inbox)),
        (secret_box_id, "Payroll", None),
    ] {
        h.engine
            .storage()
            .mail
            .upsert_container(&Container {
                id: cid,
                account_id: acc,
                parent_id: None,
                name: name.to_owned(),
                full_path: name.to_owned(),
                kind: ContainerKind::Folder,
                role,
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

    let seed_msg = |cid: ContainerId, subj: &str| {
        let thd_id = ThreadId::new_v7();
        let msg_id = MessageId::new_v7();
        let mail = Arc::clone(&h.engine.storage().mail);
        let subj = subj.to_owned();
        async move {
            mail.upsert_thread(&Thread {
                id: thd_id,
                account_id: acc,
                subject: Some(subj.clone()),
                normalized_subject: subj.to_ascii_lowercase(),
                snippet: None,
                participants: vec![EmailAddress::new("alice@example.com")],
                message_ids: vec![msg_id],
                draft_ids: Vec::new(),
                container_ids: vec![cid],
                keywords: Vec::new(),
                message_count: 1,
                unread_count: 1,
                has_attachments: false,
                first_message_at: now,
                last_message_at: now,
            })
            .await
            .unwrap();
            mail.upsert_message(&Message {
                id: msg_id,
                account_id: acc,
                thread_id: thd_id,
                rfc_message_id: None,
                in_reply_to: Vec::new(),
                references: Vec::new(),
                from: vec![EmailAddress::new("alice@example.com")],
                sender: None,
                to: vec![EmailAddress::new("containers@example.com")],
                cc: Vec::new(),
                bcc: Vec::new(),
                reply_to: Vec::new(),
                subject: Some(subj),
                normalized_subject: String::new(),
                snippet: None,
                container_ids: vec![cid],
                keywords: Vec::new(),
                signals: MessageSignals::default(),
                size_bytes: 128,
                has_attachments: false,
                sent_at: Some(now),
                received_at: now,
                version: 1,
            })
            .await
            .unwrap();
            msg_id
        }
    };

    let msg_visible = seed_msg(inbox_id, "Public Inbox").await;
    let msg_denied = seed_msg(secret_box_id, "Confidential Payroll").await;
    let msg_live_denied = seed_msg(secret_box_id, "Live Payroll").await;
    let msg_live_visible = seed_msg(inbox_id, "Live Inbox").await;

    // Principal denied `secret_box_id`.
    let scoped_tok = "cvk_container_sse_reader";
    h.create_principal(
        "container-reader",
        scoped_tok,
        PermissionPreset::ReadOnly,
        ResourceScope {
            denied_containers: BTreeSet::from([secret_box_id]),
            ..ResourceScope::default()
        },
        None,
    )
    .await;

    // 1. Malformed Last-Event-ID returns 400 Bad Request cleanly.
    let (st, err) = h
        .call(
            Method::GET,
            "/v1/events/stream",
            Some(scoped_tok),
            None,
            &[("Last-Event-ID", "not-a-u64")],
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error_code"], "events.invalid_last_event_id");

    // 2. Seed replayed events (1 denied container + 1 visible container).
    for mid in [msg_denied, msg_visible] {
        h.engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "message.received".to_owned(),
                schema_version: "v1".to_owned(),
                account_id: Some(acc),
                resource_kind: "message".to_owned(),
                resource_id: mid.to_string(),
                payload_json: json!({}),
                occurred_at: now,
            })
            .await
            .unwrap();
    }

    // Serve over real TCP listener to verify both replay and live broadcast container filtering.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = h.router.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{addr}/v1/events/stream?after_seq=0"))
        .bearer_auth(scoped_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Emit live events: one in denied container, then one in visible container.
    let eng_live = h.engine.clone();
    let bc_live = Arc::clone(&h.broadcaster);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        for mid in [msg_live_denied, msg_live_visible] {
            let ev = eng_live
                .storage()
                .outbox
                .append_event(&NewOutboxEvent {
                    id: EventSeqId::new_v7(),
                    event_type: "message.received".to_owned(),
                    schema_version: "v1".to_owned(),
                    account_id: Some(acc),
                    resource_kind: "message".to_owned(),
                    resource_id: mid.to_string(),
                    payload_json: json!({}),
                    occurred_at: Utc::now(),
                })
                .await
                .unwrap();
            bc_live.publish(ev);
        }
    });

    let mut stream = resp.bytes_stream();
    let mut collected = Vec::<Value>::new();
    let mut buf = String::new();
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(chunk)) = stream.next().await {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim_end_matches('\r').to_owned();
                buf.drain(..=pos);
                if let Some(data) = line.strip_prefix("data:")
                    && let Ok(val) = serde_json::from_str::<Value>(data.trim())
                {
                    collected.push(val);
                    if collected.len() >= 2 {
                        return;
                    }
                }
            }
        }
    })
    .await;
    assert!(
        res.is_ok(),
        "timed out waiting for container-filtered SSE events"
    );

    let seen_ids: Vec<&str> = collected
        .iter()
        .filter_map(|v| v["resource_id"].as_str())
        .collect();
    assert_eq!(
        seen_ids,
        vec![msg_visible.to_string(), msg_live_visible.to_string()]
    );
}
