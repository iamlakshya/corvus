//! End-to-end Gmail hardening, agent guide, and `/mcp` body-limit tests:
//! - Gmail HTTPS + Google host allowlist under `RuntimeSsrf`, verify-before-persist,
//!   4-layer `sync`, and `pubsub` write/admin gate + email mismatch rejection
//! - Merged `/mcp` endpoint enforces 16 MiB body limit (`413 Payload Too Large`)
//! - `GET /llms.txt`

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;

use api_http::DEFAULT_MAX_BODY_BYTES;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use core_model::{ActorKind, PermissionPreset, PolicyLayer, ResourceScope};
use drivers_cloud_mail::HttpTransport;
use serde_json::json;
use tokio::net::TcpListener;
use tower::ServiceExt as _;

use common::InProcessHarness;

#[tokio::test]
async fn gmail_https_allowlist_verify_before_persist_sync_and_pubsub_gates() {
    // Part A: Strict RuntimeSsrf rejects plaintext HTTP, non-Google hosts, and IMDS SSRF even with verify=false.
    let h = InProcessHarness::new(HttpTransport::RuntimeSsrf, true).await;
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

    // Part B: Verify-before-persist leaves zero bindings/drivers when fetch_profile fails.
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

    let h_mock = InProcessHarness::new(HttpTransport::Custom(reqwest::Client::new()), true).await;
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

    // Part C: 4-layer sync blocks gmail.send-only L3 grant ceiling, and pubsub rejects ReadOnly + email mismatch.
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

    let ro_tok = "cvk_gmail_readonly_human";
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
async fn the_agent_guide_names_real_endpoints_and_mcp_limits_its_body() {
    let h = InProcessHarness::new(HttpTransport::RuntimeSsrf, true).await;

    // 1. Unauthenticated GET /llms.txt
    let (st, ct, llms_val) = h.call(Method::GET, "/llms.txt", None, None, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.starts_with("text/plain"));
    let llms_text = llms_val.as_str().unwrap();
    assert!(llms_text.len() < 3_000, "llms.txt should stay concise");
    let (_, _, spec) = h.call(Method::GET, "/openapi.json", None, None, &[]).await;
    let documented = spec["paths"].as_object().unwrap();
    // `/mcp` speaks its own protocol, and the last two describe the API itself.
    let elsewhere = ["/mcp", "/docs", "/openapi.json"];
    let paths = llms_text
        .split(['`', ' ', '?'])
        .filter(|word| word.starts_with("/v1/") || elsewhere.contains(word));
    let mut count = 0;
    for path in paths {
        assert!(
            documented.contains_key(path) || elsewhere.contains(&path),
            "{path} does not exist"
        );
        count += 1;
    }
    assert!(count > 10);

    // 2. Merged /mcp router enforces 16 MiB RequestBodyLimitLayer -> 413 Payload Too Large.
    let oversized = vec![b'x'; DEFAULT_MAX_BODY_BYTES + 2048];
    let mcp_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {}", h.admin_token))
        .body(Body::from(oversized))
        .unwrap();
    let mcp_resp = h.router.clone().oneshot(mcp_req).await.unwrap();
    assert_eq!(mcp_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
