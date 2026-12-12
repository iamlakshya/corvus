//! End-to-end Gmail hardening, Code Mode discovery, status/idempotency, and `/mcp` body-limit tests:
//! - P0-5 & P1-6: Gmail HTTPS + Google host allowlist under `RuntimeSsrf`, verify-before-persist,
//!   4-layer `sync`, and `pubsub` write/admin gate + email mismatch rejection
//! - P0-10: Merged `/mcp` endpoint enforces 16 MiB body limit (`413 Payload Too Large`)
//! - P1-5 & Discovery: `Idempotency-Key` header (`201` -> `200`), `GET /v1/agent-mail/mailboxes/{id}/status`,
//!   `GET /llms.txt`, and `GET /v1/agent-mail/openapi.json`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Arc;

use api_http::{ApiConfig, AppState, DEFAULT_MAX_BODY_BYTES, EventBroadcaster, build_router};
use api_mcp::{McpHttpConfig, mcp_http_router_with_config};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use blob_cas::{KeyringVault, LocalPosixCas};
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, ContentFraming, E2eePolicy,
    GuardrailConfig, PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId,
    ResourceScope, SendMode,
};
use drivers_cloud_mail::HttpTransport;
use engine::{CorvusEngine, DriverRegistry, hash_bearer_token};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use serde_json::{Value, json};
use storage_sqlite::SqliteStorage;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

struct Harness {
    _tmp: TempDir,
    engine: CorvusEngine,
    router: Router,
    admin_token: String,
    human_account_id: AccountId,
}

impl Harness {
    async fn new(gmail_transport: HttpTransport) -> Self {
        let tmp = TempDir::new().unwrap();
        let sqlite = SqliteStorage::open_handle("sqlite::memory:").await.unwrap();
        let cas = Arc::new(LocalPosixCas::open(tmp.path().join("blobs")).await.unwrap());
        let vault =
            Arc::new(KeyringVault::from_raw_keys("k1", [0x42u8; 32], HashMap::new()).unwrap());
        let bundle = sqlite.into_bundle(vault, cas);

        let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
        let engine = CorvusEngine::with_instance_policy(
            bundle.clone(),
            Arc::new(DriverRegistry::new()),
            runtime,
            PolicyLayer::from_preset(PermissionPreset::Full),
        );

        let now = Utc::now();
        let human_account_id = AccountId::new_v7();
        bundle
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

        let admin_token = "cvk_gmail_hardening_admin_tok".to_owned();
        let admin = make_principal(
            "admin",
            ActorKind::Human,
            PolicyLayer::from_preset(PermissionPreset::Full),
            ResourceScope::default(),
            &admin_token,
        );
        bundle.accounts.upsert_principal(&admin).await.unwrap();

        let state = AppState::with_config(
            engine.clone(),
            Arc::new(EventBroadcaster::default()),
            ApiConfig::default(),
        )
        .with_gmail_http_transport(gmail_transport);
        let router = build_router(state).merge(mcp_http_router_with_config(
            engine.clone(),
            McpHttpConfig::default(),
        ));

        Self {
            _tmp: tmp,
            engine,
            router,
            admin_token,
            human_account_id,
        }
    }

    async fn add_principal(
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

    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
        extra_headers: &[(&str, &str)],
    ) -> (StatusCode, String, Value) {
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

fn make_principal(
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

#[tokio::test]
async fn p0_5_and_p1_6_gmail_https_allowlist_verify_before_persist_sync_and_pubsub_gates() {
    // Part A: Strict RuntimeSsrf rejects plaintext HTTP, non-Google hosts, and IMDS SSRF even with verify=false.
    let h = Harness::new(HttpTransport::RuntimeSsrf).await;
    let acc = h.human_account_id.to_string();

    for bad_auth in [
        "http://accounts.google.com/o/oauth2/v2/auth",
        "https://evil.example/oauth/auth",
        "javascript:alert(1)",
    ] {
        let (st, _, _) = h
            .call(
                Method::POST,
                "/v1/providers/google/oauth/start",
                Some(&h.admin_token),
                Some(json!({
                    "client_id": "cid",
                    "redirect_uri": "https://corvus.example/cb",
                    "authorization_endpoint": bad_auth
                })),
                &[],
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad_auth}");
    }

    for (tok_ep, api_ep) in [
        (
            "http://oauth2.googleapis.com/token",
            "https://gmail.googleapis.com/gmail/v1",
        ),
        (
            "https://evil.example/token",
            "https://gmail.googleapis.com/gmail/v1",
        ),
        (
            "https://oauth2.googleapis.com/token",
            "http://169.254.169.254/latest",
        ),
        (
            "https://oauth2.googleapis.com/token",
            "https://evil.example/gmail/v1",
        ),
    ] {
        let (st, _, _) = h
            .call(
                Method::POST,
                &format!("/v1/accounts/{acc}/gmail/connect"),
                Some(&h.admin_token),
                Some(json!({
                    "client_id": "cid",
                    "refresh_token": "rt-1",
                    "token_endpoint": tok_ep,
                    "api_base_url": api_ep,
                    "scopes": ["https://www.googleapis.com/auth/gmail.readonly"],
                    "verify": false,
                    "sync_now": false
                })),
                &[],
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    assert!(
        h.engine
            .storage()
            .accounts
            .list_bindings_for_account(h.human_account_id)
            .await
            .unwrap()
            .is_empty()
    );

    // Part B: Verify-before-persist leaves ZERO bindings/drivers when fetch_profile fails!
    let mock_app = Router::new()
        .route(
            "/oauth2/token",
            post(|Form(_f): Form<HashMap<String, String>>| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "access_token": "ya29.ephemeral",
                        "expires_in": 3600,
                        "scope": "https://www.googleapis.com/auth/gmail.send",
                        "token_type": "Bearer"
                    })),
                )
            }),
        )
        .route(
            "/gmail/v1/users/me/profile",
            get(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": { "code": 401, "message": "invalid credentials" } })),
                )
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let h_mock = Harness::new(HttpTransport::Custom(reqwest::Client::new())).await;
    let mock_acc = h_mock.human_account_id.to_string();
    let (st, _, _) = h_mock
        .call(
            Method::POST,
            &format!("/v1/accounts/{mock_acc}/gmail/connect"),
            Some(&h_mock.admin_token),
            Some(json!({
                "client_id": "cid",
                "refresh_token": "rt-bad",
                "token_endpoint": format!("http://{mock_addr}/oauth2/token"),
                "api_base_url": format!("http://{mock_addr}/gmail/v1"),
                "verify": true,
                "sync_now": false
            })),
            &[],
        )
        .await;
    assert!(!st.is_success(), "expected verification failure, got {st}");
    assert!(
        h_mock
            .engine
            .storage()
            .accounts
            .list_bindings_for_account(h_mock.human_account_id)
            .await
            .unwrap()
            .is_empty(),
        "failed verification must persist ZERO bindings"
    );
    assert!(
        h_mock
            .engine
            .drivers()
            .mail_driver(h_mock.human_account_id)
            .is_none(),
        "failed verification must register ZERO drivers"
    );

    // Part C: 4-layer sync blocks gmail.send-only L3 grant ceiling, and pubsub rejects ReadOnly + email mismatch!
    let (st, _, _) = h_mock
        .call(
            Method::POST,
            &format!("/v1/accounts/{mock_acc}/gmail/connect"),
            Some(&h_mock.admin_token),
            Some(json!({
                "client_id": "cid",
                "refresh_token": "rt-send-only",
                "token_endpoint": format!("http://{mock_addr}/oauth2/token"),
                "api_base_url": format!("http://{mock_addr}/gmail/v1"),
                "scopes": ["https://www.googleapis.com/auth/gmail.send"],
                "verify": false,
                "sync_now": false
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, sync_err) = h_mock
        .call(
            Method::POST,
            &format!("/v1/accounts/{mock_acc}/sync"),
            Some(&h_mock.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(sync_err["violated_layer"], "provider_grant");

    let ro_tok = "cvk_p1_6_readonly";
    let _ro = h_mock
        .add_principal(
            "readonly-human",
            ActorKind::Human,
            PolicyLayer::from_preset(PermissionPreset::ReadOnly),
            ResourceScope::default(),
            ro_tok,
        )
        .await;

    let valid_payload = BASE64_STANDARD.encode(
        serde_json::to_vec(&json!({ "emailAddress": "alice@gmail.com", "historyId": "900" }))
            .unwrap(),
    );
    let (st, _, _) = h_mock
        .call(
            Method::POST,
            &format!("/v1/accounts/{mock_acc}/gmail/pubsub"),
            Some(ro_tok),
            Some(json!({ "message": { "data": valid_payload } })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let wrong_email_payload = BASE64_STANDARD.encode(
        serde_json::to_vec(&json!({ "emailAddress": "mallory@gmail.com", "historyId": "901" }))
            .unwrap(),
    );
    let (st, _, mismatch_err) = h_mock
        .call(
            Method::POST,
            &format!("/v1/accounts/{mock_acc}/gmail/pubsub"),
            Some(&h_mock.admin_token),
            Some(json!({ "message": { "data": wrong_email_payload } })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(mismatch_err["error_code"], "gmail.pubsub_email_mismatch");
}

#[tokio::test]
async fn discovery_endpoints_status_idempotency_header_and_merged_mcp_body_limit() {
    let h = Harness::new(HttpTransport::RuntimeSsrf).await;

    // 1. Unauthenticated GET /llms.txt
    let (st, ct, llms_val) = h.call(Method::GET, "/llms.txt", None, None, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.starts_with("text/plain"));
    let llms_text = llms_val.as_str().unwrap();
    assert!(llms_text.contains("mailctl agent --help"));
    assert!(llms_text.contains("/v1/agent-mail/openapi.json"));
    assert!(llms_text.contains("/.well-known/agent-card.json"));
    assert!(llms_text.contains("agent_mail_only"));
    assert!(llms_text.contains("/v1/agent-mail/events/stream"));
    assert!(llms_text.contains("/mcp"));
    assert!(llms_text.len() < 3_000, "llms.txt should stay concise");

    // 2. Unauthenticated GET /v1/agent-mail/openapi.json
    let (st, ct, spec) = h
        .call(Method::GET, "/v1/agent-mail/openapi.json", None, None, &[])
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.starts_with("application/json"));
    assert_eq!(spec["openapi"], "3.1.0");
    let paths = spec["paths"].as_object().unwrap();
    assert!(paths.contains_key("/v1/agent-mail/mailboxes/{id}/status"));
    assert!(paths.contains_key("/.well-known/agent-card.json"));
    assert!(!paths.contains_key("/v1/accounts"));
    assert!(!paths.contains_key("/v1/webhooks"));

    // 3. Idempotency-Key HTTP header returns 201 first, 200 on replay + GET .../status works read-only!
    let agent_tok = "cvk_discovery_agent";
    let _agent_p = h
        .add_principal(
            "disc-agent",
            ActorKind::AiAgent,
            PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
            ResourceScope::default(),
            agent_tok,
        )
        .await;

    let (_, _, mbx_a) = h
        .call(
            Method::POST,
            "/v1/agent-mail/mailboxes",
            Some(agent_tok),
            Some(json!({ "handle": "disc-a", "runtime": "codex", "session_id": "s-da" })),
            &[],
        )
        .await;
    let a_id = mbx_a["id"].as_str().unwrap().to_owned();
    let (_, _, mbx_b) = h
        .call(
            Method::POST,
            "/v1/agent-mail/mailboxes",
            Some(agent_tok),
            Some(json!({ "handle": "disc-b", "runtime": "claude", "session_id": "s-db" })),
            &[],
        )
        .await;
    let b_id = mbx_b["id"].as_str().unwrap().to_owned();

    let msg_body = json!({
        "sender_mailbox_id": a_id,
        "to": ["@disc-b"],
        "subject": "Idempotent via header",
        "parts": [{ "type": "text", "text": "hello" }],
        "requires_ack": true
    });
    let (st1, _, res1) = h
        .call(
            Method::POST,
            "/v1/agent-mail/messages",
            Some(agent_tok),
            Some(msg_body.clone()),
            &[("Idempotency-Key", "hdr-idem-001")],
        )
        .await;
    assert_eq!(st1, StatusCode::CREATED);
    assert_eq!(res1["idempotent_replay"], false);

    let (st2, _, res2) = h
        .call(
            Method::POST,
            "/v1/agent-mail/messages",
            Some(agent_tok),
            Some(msg_body),
            &[("Idempotency-Key", "hdr-idem-001")],
        )
        .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(res2["idempotent_replay"], true);
    assert_eq!(res2["message"]["id"], res1["message"]["id"]);

    let (st_status, _, digest) = h
        .call(
            Method::GET,
            &format!("/v1/agent-mail/mailboxes/{b_id}/status?recent_limit=5"),
            Some(agent_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st_status, StatusCode::OK);
    assert_eq!(digest["mailbox"]["id"], b_id);
    assert_eq!(digest["unread_count"], 1);
    assert_eq!(digest["pending_ack_count"], 1);
    assert_eq!(digest["recent_unread"].as_array().unwrap().len(), 1);
    // Read-only status endpoint MUST NOT transition queued -> delivered!
    assert_eq!(digest["recent_unread"][0]["delivery"]["state"], "queued");

    // 4. Merged /mcp router enforces 16 MiB RequestBodyLimitLayer -> 413 Payload Too Large!
    let oversized = vec![b'x'; DEFAULT_MAX_BODY_BYTES + 2048];
    let mcp_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {agent_tok}"))
        .body(Body::from(oversized))
        .unwrap();
    let mcp_resp = h.router.clone().oneshot(mcp_req).await.unwrap();
    assert_eq!(mcp_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
