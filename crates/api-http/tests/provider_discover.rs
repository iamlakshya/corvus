//! Integration tests for `POST /v1/providers/discover` (auth/capability gating, offline
//! well-known resolution, 400/404 validation) and `cancel_if_replied` outbound send DTOs.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use api_http::dto::{
    ProviderDiscoveryDto, ReplyMessageRequest, SendDraftRequest, SendMessageRequest,
};
use api_http::{AppState, ProblemDetails, build_router, generate_bearer_token};
use chrono::Utc;
use core_model::{
    ActorKind, ContentFraming, E2eePolicy, GuardrailConfig, PermissionPreset, PolicyLayer,
    Principal, PrincipalId, ResourceScope, SendMode,
};
use engine::{CorvusEngine, DriverRegistry};
use reqwest::StatusCode;
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use serde_json::json;
use tokio::net::TcpListener;

use common::TestAuthStorage;

fn make_principal(
    name: &str,
    actor_kind: ActorKind,
    preset: PermissionPreset,
) -> (String, Principal) {
    let (token, token_hash) = generate_bearer_token();
    let now = Utc::now();
    let principal = Principal {
        id: PrincipalId::new_v7(),
        name: name.to_owned(),
        actor_kind,
        policy: PolicyLayer::from_preset(preset),
        scope: ResourceScope::default(),
        send_mode: SendMode::Autonomous,
        e2ee_policy: E2eePolicy::DecryptIfConfigured,
        content_framing: ContentFraming::StructuredJson,
        guardrails: GuardrailConfig::default(),
        token_hash,
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    (token, principal)
}

async fn spawn_test_server(
    instance_preset: PermissionPreset,
    principals: Vec<Principal>,
) -> (String, tokio::task::JoinHandle<()>) {
    let storage = TestAuthStorage::with_principals(principals).into_bundle();
    let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
    let engine = CorvusEngine::with_instance_policy(
        storage,
        Arc::new(DriverRegistry::new()),
        runtime,
        PolicyLayer::from_preset(instance_preset),
    );
    let router = build_router(AppState::new(engine));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn provider_discover_resolves_well_known_offline_and_enforces_admin_and_validation() {
    let (admin_tok, admin) = make_principal("admin", ActorKind::Human, PermissionPreset::Full);
    let (agent_tok, agent) = make_principal(
        "agent-isolated",
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
    );
    let (std_tok, std_human) = make_principal(
        "standard-user",
        ActorKind::Human,
        PermissionPreset::Standard,
    );

    let (base_url, server) =
        spawn_test_server(PermissionPreset::Full, vec![admin, agent, std_human]).await;
    let client = reqwest::Client::new();

    // 1. Offline well-known Gmail discovery returns `gmail_rest`.
    let gmail_resp = client
        .post(format!("{base_url}/v1/providers/discover"))
        .bearer_auth(&admin_tok)
        .json(&json!({ "email": "Alice@Gmail.COM", "offline_only": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(gmail_resp.status(), StatusCode::OK);
    let gmail: ProviderDiscoveryDto = gmail_resp.json().await.unwrap();
    assert_eq!(gmail.email, "Alice@gmail.com");
    assert_eq!(gmail.domain, "gmail.com");
    assert_eq!(gmail.provider_id, "gmail");
    assert_eq!(gmail.recommended_protocol, "gmail_rest");
    assert_eq!(gmail.source, "well_known_table");
    assert!(gmail.auth_methods.iter().any(|m| m == "oauth2"));
    assert!(gmail.endpoints.iter().any(|e| e.protocol == "gmail_rest"));

    // 2. Offline well-known Fastmail discovery returns `jmap`.
    let fm_resp = client
        .post(format!("{base_url}/v1/providers/discover"))
        .bearer_auth(&admin_tok)
        .json(&json!({ "email": "bob@fastmail.com", "offline_only": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(fm_resp.status(), StatusCode::OK);
    let fm: ProviderDiscoveryDto = fm_resp.json().await.unwrap();
    assert_eq!(fm.domain, "fastmail.com");
    assert_eq!(fm.provider_id, "fastmail");
    assert_eq!(fm.recommended_protocol, "jmap");
    assert_eq!(fm.supported_protocols, vec!["jmap", "imap_smtp"]);
    assert_eq!(fm.source, "well_known_table");

    // 3. Offline unknown domain returns 404 Not Found with zero network probes.
    let unknown_resp = client
        .post(format!("{base_url}/v1/providers/discover"))
        .bearer_auth(&admin_tok)
        .json(&json!({ "email": "carol@unknown.invalid", "offline_only": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), StatusCode::NOT_FOUND);
    let unknown_problem: ProblemDetails = unknown_resp.json().await.unwrap();
    assert_eq!(unknown_problem.error_code, "resource.not_found");

    // 4. Invalid emails are rejected with 400 Bad Request.
    for bad in ["", "not-an-email", "alice@bad domain", "alice@localhost"] {
        let bad_resp = client
            .post(format!("{base_url}/v1/providers/discover"))
            .bearer_auth(&admin_tok)
            .json(&json!({ "email": bad, "offline_only": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            bad_resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for invalid email {bad:?}"
        );
        let problem: ProblemDetails = bad_resp.json().await.unwrap();
        assert_eq!(problem.error_code, "provider.invalid_email");
    }

    // 5. `agent_mail_only` principal ALWAYS receives 403 Forbidden (can never trigger probes).
    let agent_resp = client
        .post(format!("{base_url}/v1/providers/discover"))
        .bearer_auth(&agent_tok)
        .json(&json!({ "email": "alice@gmail.com", "offline_only": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(agent_resp.status(), StatusCode::FORBIDDEN);
    let agent_problem: ProblemDetails = agent_resp.json().await.unwrap();
    assert_eq!(agent_problem.required_capability.as_deref(), Some("admin"));

    // 6. Non-admin human principal also receives 403 Forbidden.
    let std_resp = client
        .post(format!("{base_url}/v1/providers/discover"))
        .bearer_auth(&std_tok)
        .json(&json!({ "email": "alice@gmail.com", "offline_only": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(std_resp.status(), StatusCode::FORBIDDEN);

    // 7. Missing Authorization header returns 401 Unauthorized.
    let unauth_resp = client
        .post(format!("{base_url}/v1/providers/discover"))
        .json(&json!({ "email": "alice@gmail.com", "offline_only": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    server.abort();
}

#[tokio::test]
async fn provider_discover_respects_l1_instance_policy_when_admin_is_disabled() {
    let (admin_tok, admin) = make_principal("admin", ActorKind::Human, PermissionPreset::Full);
    // Standard instance preset omits `admin` by default.
    let (base_url, server) = spawn_test_server(PermissionPreset::Standard, vec![admin]).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{base_url}/v1/providers/discover"))
        .bearer_auth(&admin_tok)
        .json(&json!({ "email": "alice@gmail.com", "offline_only": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let problem: ProblemDetails = resp.json().await.unwrap();
    assert_eq!(problem.error_code, "policy.instance_capability_disabled");
    assert_eq!(problem.violated_layer.as_deref(), Some("instance"));
    assert_eq!(problem.required_capability.as_deref(), Some("admin"));

    server.abort();
}

#[test]
fn cancel_if_replied_deserializes_with_backwards_compatible_false_default_and_accepts_true() {
    let send_default: SendMessageRequest = serde_json::from_value(json!({
        "to": [{ "address": "bob@example.com" }],
        "subject": "Follow-up",
        "body_markdown": "Checking in"
    }))
    .unwrap();
    assert!(!send_default.cancel_if_replied);

    let send_enabled: SendMessageRequest = serde_json::from_value(json!({
        "to": [{ "address": "bob@example.com" }],
        "subject": "Follow-up",
        "body_markdown": "Checking in",
        "cancel_if_replied": true
    }))
    .unwrap();
    assert!(send_enabled.cancel_if_replied);

    let reply_default: ReplyMessageRequest = serde_json::from_value(json!({
        "body_markdown": "Sounds good"
    }))
    .unwrap();
    assert!(!reply_default.cancel_if_replied);

    let reply_enabled: ReplyMessageRequest = serde_json::from_value(json!({
        "reply_all": true,
        "body_markdown": "Sounds good",
        "cancel_if_replied": true
    }))
    .unwrap();
    assert!(reply_enabled.cancel_if_replied);

    let draft_default: SendDraftRequest = serde_json::from_value(json!({})).unwrap();
    assert!(!draft_default.cancel_if_replied);

    let draft_enabled: SendDraftRequest =
        serde_json::from_value(json!({ "cancel_if_replied": true })).unwrap();
    assert!(draft_enabled.cancel_if_replied);
}
