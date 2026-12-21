//! `mailctl` CLI parsing, `--jq` filter, JSON/table/YAML output formatting,
//! 3-path OAuth PKCE flows, shell completion, and live mock-server integration tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use mailctl::{
    Cli, EXIT_AUTH_OR_POLICY, EXIT_NOT_FOUND, EXIT_OK, OutputFormat, await_loopback_callback,
    eval_jq, load_credentials, prepare_pkce_flow, render_value, run_cli,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

#[derive(Clone)]
struct MockServerState {
    expected_token: String,
}

async fn start_mock_server(expected_token: &str) -> String {
    let state = MockServerState {
        expected_token: expected_token.to_owned(),
    };

    let app = Router::new()
        .route(
            "/healthz",
            get(|| async { Json(json!({ "status": "ok" })) }),
        )
        .route(
            "/readyz",
            get(|| async { Json(json!({ "status": "ready", "backend_name": "sqlite" })) }),
        )
        .route(
            "/v1/policy",
            get(
                |State(st): State<MockServerState>, headers: HeaderMap| async move {
                    if !is_authorized(&headers, &st.expected_token) {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({
                                "type": "https://corvus.dev/problems/auth.invalid_token",
                                "title": "Unauthorized",
                                "status": 401,
                                "detail": "invalid bearer token",
                                "error_code": "auth.invalid_token"
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({ "preset": "standard", "allow_extra": [], "forbid": [] })),
                    )
                },
            )
            .put(|Json(body): Json<Value>| async move { (StatusCode::OK, Json(body)) }),
        )
        .route(
            "/v1/accounts",
            get(|| async {
                Json(json!([
                    { "id": "acc_1", "display_name": "Work", "primary_email": "work@example.com" },
                    { "id": "acc_2", "display_name": "Personal", "primary_email": "me@example.com" }
                ]))
            }),
        )
        .route(
            "/v1/providers/discover",
            post(|Json(body): Json<Value>| async move {
                let email = body["email"].as_str().unwrap_or_default().to_owned();
                let offline_only = body["offline_only"].as_bool().unwrap_or(false);
                let domain = email.split_once('@').map_or("", |(_, d)| d).to_owned();
                let recommended = if domain.eq_ignore_ascii_case("fastmail.com") {
                    "jmap"
                } else {
                    "gmail_rest"
                };
                Json(json!({
                    "email": email,
                    "domain": domain,
                    "provider_id": if recommended == "jmap" { "fastmail" } else { "gmail" },
                    "display_name": if recommended == "jmap" { "Fastmail" } else { "Gmail" },
                    "recommended_protocol": recommended,
                    "supported_protocols": [recommended, "imap_smtp"],
                    "endpoints": [],
                    "auth_methods": ["oauth2"],
                    "source": "well_known_table",
                    "offline_only_seen": offline_only
                }))
            }),
        )
        .route(
            "/v1/accounts/{acc}/messages/send",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                let idem = headers
                    .get("idempotency-key")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                Json(json!({
                    "status": "sent",
                    "subject": body["subject"],
                    "idempotency_key_seen": idem,
                    "cancel_if_replied_seen": body.get("cancel_if_replied").cloned().unwrap_or(Value::Null)
                }))
            }),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}/reply",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                let idem = headers
                    .get("idempotency-key")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                Json(json!({
                    "status": "sent",
                    "reply_all": body["reply_all"],
                    "body_markdown": body["body_markdown"],
                    "idempotency_key_seen": idem,
                    "cancel_if_replied_seen": body.get("cancel_if_replied").cloned().unwrap_or(Value::Null)
                }))
            }),
        )
        .route(
            "/v1/accounts/{acc}/drafts/{id}/send",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                let idem = headers
                    .get("idempotency-key")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                Json(json!({
                    "status": "sent",
                    "idempotency_key_seen": idem,
                    "cancel_if_replied_seen": body.get("cancel_if_replied").cloned().unwrap_or(Value::Null)
                }))
            }),
        )
        .route(
            "/v1/accounts/{acc}/messages/{id}",
            get(|| async {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "type": "https://corvus.dev/problems/resource.not_found",
                        "title": "Resource Not Found",
                        "status": 404,
                        "detail": "message not found",
                        "error_code": "resource.not_found"
                    })),
                )
            }),
        )
        .route(
            "/v1/events/stream",
            get(|| async {
                let events = vec![
                    Ok::<SseEvent, Infallible>(
                        SseEvent::default()
                            .id("1")
                            .event("message.sent")
                            .data(r#"{"seq":1,"event_type":"message.sent"}"#),
                    ),
                    Ok::<SseEvent, Infallible>(
                        SseEvent::default()
                            .id("2")
                            .event("approval.requested")
                            .data(r#"{"seq":2,"event_type":"approval.requested"}"#),
                    ),
                ];
                Sse::new(futures::stream::iter(events))
            }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn is_authorized(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Bearer {expected}"))
}

#[tokio::test]
async fn mailctl_executes_status_policy_accounts_send_jq_formats_and_errors() {
    let base_url = start_mock_server("cvk_secret_test").await;
    let tmp = tempfile::tempdir().unwrap();
    let creds = tmp.path().join("creds.json");

    // 1. `mailctl auth set-token` stores credentials with restricted permissions.
    let cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--credentials-file",
        creds.to_str().unwrap(),
        "auth",
        "set-token",
        "--bearer-token",
        "cvk_secret_test",
    ])
    .unwrap();
    let mut buf = Vec::new();
    let code = run_cli(cli, &mut buf).await.unwrap();
    assert_eq!(code, EXIT_OK);
    let saved = load_credentials(&creds).unwrap().unwrap();
    assert_eq!(saved.bearer_token.as_deref(), Some("cvk_secret_test"));
    assert!(!format!("{saved:?}").contains("cvk_secret_test"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&creds).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "credentials file must be strictly 0600");
    }

    // 2. `mailctl health` alias works with saved URL & token.
    let cli = Cli::try_parse_from([
        "mailctl",
        "--credentials-file",
        creds.to_str().unwrap(),
        "health",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli, &mut buf).await.unwrap(), EXIT_OK);
    let parsed: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(parsed["healthz"]["status"], "ok");
    assert_eq!(parsed["readyz"]["backend_name"], "sqlite");

    // 3. `mailctl accounts list` with `--jq` and `--output table` / `--output yaml`.
    let cli = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "--jq",
        ".[] | select(.display_name == \"Work\") | .primary_email",
        "accounts",
        "list",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli, &mut buf).await.unwrap(), EXIT_OK);
    assert_eq!(
        String::from_utf8(buf).unwrap().trim(),
        "\"work@example.com\""
    );

    let cli_table = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "--output",
        "table",
        "accounts",
        "list",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_table, &mut buf).await.unwrap(), EXIT_OK);
    let table_out = String::from_utf8(buf).unwrap();
    assert!(table_out.contains("DISPLAY_NAME"));
    assert!(table_out.contains("work@example.com"));

    // 4. `mailctl mail send` passes Idempotency-Key header cleanly.
    let cli_send = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "mail",
        "send",
        "--account",
        "acc_1",
        "--to",
        "bob@example.com",
        "--subject",
        "Launch",
        "--body",
        "Ready!",
        "--idempotency-key",
        "idem-42",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_send, &mut buf).await.unwrap(), EXIT_OK);
    let send_val: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(send_val["idempotency_key_seen"], "idem-42");

    // 5. Unauthorized maps deterministically to exit code 3; NotFound maps to exit code 4.
    let cli_unauth = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "wrong_token",
        "policy",
        "get",
    ])
    .unwrap();
    let mut buf = Vec::new();
    let err = run_cli(cli_unauth, &mut buf).await.unwrap_err();
    assert_eq!(err.exit_code(), EXIT_AUTH_OR_POLICY);

    let cli_nf = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "mail",
        "read",
        "--account",
        "acc_1",
        "msg_missing",
    ])
    .unwrap();
    let mut buf = Vec::new();
    let err = run_cli(cli_nf, &mut buf).await.unwrap_err();
    assert_eq!(err.exit_code(), EXIT_NOT_FOUND);

    // 6. `mailctl events watch --max-events 2` tails SSE stream cleanly.
    let cli_watch = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "events",
        "watch",
        "--max-events",
        "2",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_watch, &mut buf).await.unwrap(), EXIT_OK);
    let watched = String::from_utf8(buf).unwrap();
    assert!(watched.contains("\"message.sent\""));
    assert!(watched.contains("\"approval.requested\""));
}

#[tokio::test]
async fn mailctl_oauth_3_paths_and_shell_completions() {
    // 1. Manual & headless PKCE preparation.
    let (manual, _v) = prepare_pkce_flow(
        "manual",
        "https://accounts.example.com/oauth2/auth",
        "corvus-cli",
        "https://corvus.local/callback",
        &["mail:read".to_owned(), "mail:send".to_owned()],
    )
    .unwrap();
    assert!(
        manual
            .authorization_url
            .contains("code_challenge_method=S256")
    );

    // 2. Manual callback paste-back via CLI.
    let cb_url = format!(
        "https://corvus.local/callback?code=auth_code_99&state={}",
        manual.state
    );
    let cli_manual = Cli::try_parse_from([
        "mailctl",
        "auth",
        "login",
        "--mode",
        "manual",
        "--auth-endpoint",
        "https://accounts.example.com/oauth2/auth",
        "--client-id",
        "corvus-cli",
        "--callback-url",
        &cb_url,
        "--expected-state",
        &manual.state,
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_manual, &mut buf).await.unwrap(), EXIT_OK);
    let parsed: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(parsed["code"], "auth_code_99");

    // 3. Ephemeral loopback OAuth callback server ignores /favicon.ico and captures /callback.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_token = "state_loopback_123";
    let server_task = tokio::spawn(await_loopback_callback(
        listener,
        state_token,
        Duration::from_secs(5),
    ));
    let client = reqwest::Client::new();
    let favicon_resp = client
        .get(format!("http://{addr}/favicon.ico"))
        .send()
        .await
        .unwrap();
    assert_eq!(favicon_resp.status(), StatusCode::NOT_FOUND);
    let resp = client
        .get(format!(
            "http://{addr}/callback?code=loop_code_77&state={state_token}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cb_res = server_task.await.unwrap().unwrap();
    assert_eq!(cb_res.code, "loop_code_77");

    // 3b. Reject non-HTTPS non-loopback OAuth auth endpoints and CSRF state mismatch.
    assert!(
        prepare_pkce_flow(
            "manual",
            "http://evil.example.com/oauth",
            "corvus-cli",
            "https://corvus.local/callback",
            &[],
        )
        .is_err()
    );
    let listener_bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_bad = listener_bad.local_addr().unwrap();
    let bad_task = tokio::spawn(await_loopback_callback(
        listener_bad,
        "expected_csrf_state",
        Duration::from_secs(5),
    ));
    let bad_resp = client
        .get(format!(
            "http://{addr_bad}/callback?code=c1&state=wrong_state"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    assert!(bad_task.await.unwrap().is_err());

    // 4. Shell completion generation & YAML / jq formatting sanity.
    let cli_comp = Cli::try_parse_from(["mailctl", "completion", "zsh"]).unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_comp, &mut buf).await.unwrap(), EXIT_OK);
    assert!(String::from_utf8(buf).unwrap().contains("mailctl"));

    let yaml = render_value(
        &json!({"preset": "standard", "items": ["a", "b"]}),
        OutputFormat::Yaml,
    )
    .unwrap();
    assert!(yaml.contains("preset: standard"));
    assert_eq!(
        eval_jq(".items | length", &json!({"items": [1, 2, 3]})).unwrap(),
        vec![json!(3)]
    );
}

#[tokio::test]
async fn watch_events_handles_broken_pipe_and_caps_sse_line_length() {
    use std::io::{self, Write};

    struct BrokenPipeWriter;
    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let base_url = start_mock_server("cvk_secret_test").await;
    let client =
        mailctl::CorvusClient::new(base_url.clone(), Some("cvk_secret_test".to_owned())).unwrap();
    let mut broken = BrokenPipeWriter;
    let count = client
        .watch_events(None, None, None, Some(2), &mut broken)
        .await
        .unwrap();
    assert_eq!(count, 0, "BrokenPipe should exit cleanly with 0 written");

    // Non-SSE commands (e.g. `mailctl status | head`) also exit cleanly on BrokenPipe.
    let cli_status = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "status",
    ])
    .unwrap();
    let mut broken_non_sse = BrokenPipeWriter;
    assert_eq!(
        run_cli(cli_status, &mut broken_non_sse).await.unwrap(),
        EXIT_OK
    );

    // Oversized SSE line (>4 MiB without newline) must error cleanly instead of OOMing.
    let app = Router::new().route(
        "/v1/events/stream",
        get(|| async {
            let huge = "a".repeat(4 * 1024 * 1024 + 1024);
            (StatusCode::OK, huge)
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let bad_client = mailctl::CorvusClient::new(format!("http://{addr}"), None).unwrap();
    let mut out = Vec::new();
    let err = bad_client
        .watch_events(None, None, None, None, &mut out)
        .await
        .unwrap_err();
    assert!(matches!(err, mailctl::ApiClientError::Transport(_)));
    server.abort();
}

#[tokio::test]
async fn auth_set_token_validates_and_recovers_from_corrupt_stored_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let creds_file = dir.path().join("creds.json");
    std::fs::write(
        &creds_file,
        r#"{"server_url":"not a url","bearer_token":"bad token with space"}"#,
    )
    .unwrap();

    // Rejects invalid token with EXIT_USAGE_OR_VALIDATION (2).
    let bad_cli = Cli::try_parse_from([
        "mailctl",
        "--credentials-file",
        creds_file.to_str().unwrap(),
        "--url",
        "https://corvus.example.com",
        "auth",
        "set-token",
        "--bearer-token",
        "cvk_invalid space",
    ])
    .unwrap();
    let mut out = Vec::new();
    let err = run_cli(bad_cli, &mut out).await.unwrap_err();
    assert_eq!(err.exit_code(), mailctl::EXIT_USAGE_OR_VALIDATION);

    // Offline set-token overwrites corrupt stored credentials cleanly without invoking CorvusClient.
    let fix_cli = Cli::try_parse_from([
        "mailctl",
        "--credentials-file",
        creds_file.to_str().unwrap(),
        "--url",
        "https://corvus.example.com",
        "auth",
        "set-token",
        "--bearer-token",
        "cvk_valid_replacement",
    ])
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(run_cli(fix_cli, &mut out).await.unwrap(), EXIT_OK);
    let saved: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(saved["saved"], true);
}

#[tokio::test]
async fn mailctl_accounts_discover_and_cancel_if_replied_payloads() {
    let base_url = start_mock_server("cvk_secret_test").await;

    // 1. `mailctl accounts discover <email> --offline-only` sends offline_only=true.
    let cli_discover_offline = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "accounts",
        "discover",
        "alice@gmail.com",
        "--offline-only",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(
        run_cli(cli_discover_offline, &mut buf).await.unwrap(),
        EXIT_OK
    );
    let disc_offline: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(disc_offline["email"], "alice@gmail.com");
    assert_eq!(disc_offline["recommended_protocol"], "gmail_rest");
    assert_eq!(disc_offline["offline_only_seen"], true);

    // 2. `mailctl accounts discover <email>` defaults offline_only=false.
    let cli_discover_online = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "accounts",
        "discover",
        "bob@fastmail.com",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(
        run_cli(cli_discover_online, &mut buf).await.unwrap(),
        EXIT_OK
    );
    let disc_online: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(disc_online["email"], "bob@fastmail.com");
    assert_eq!(disc_online["recommended_protocol"], "jmap");
    assert_eq!(disc_online["offline_only_seen"], false);

    // 3. `mailctl mail send --cancel-if-replied` sets cancel_if_replied=true (omitted otherwise).
    let cli_send_default = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "mail",
        "send",
        "--account",
        "acc_1",
        "--to",
        "bob@example.com",
        "--subject",
        "Default",
        "--body",
        "Hello",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_send_default, &mut buf).await.unwrap(), EXIT_OK);
    let send_default: Value = serde_json::from_slice(&buf).unwrap();
    assert!(send_default["cancel_if_replied_seen"].is_null());

    let cli_send_cancel = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "mail",
        "send",
        "--account",
        "acc_1",
        "--to",
        "bob@example.com",
        "--subject",
        "Follow-up",
        "--body",
        "Ping",
        "--cancel-if-replied",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_send_cancel, &mut buf).await.unwrap(), EXIT_OK);
    let send_cancel: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(send_cancel["cancel_if_replied_seen"], true);

    // 4. `mailctl mail reply --cancel-if-replied` sets cancel_if_replied=true (omitted otherwise).
    let cli_reply_default = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "mail",
        "reply",
        "--account",
        "acc_1",
        "msg_1",
        "--body",
        "Thanks!",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_reply_default, &mut buf).await.unwrap(), EXIT_OK);
    let reply_default: Value = serde_json::from_slice(&buf).unwrap();
    assert!(reply_default["cancel_if_replied_seen"].is_null());

    let cli_reply_cancel = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "mail",
        "reply",
        "--account",
        "acc_1",
        "msg_1",
        "--body",
        "Nudge",
        "--reply-all",
        "--idempotency-key",
        "idem-reply-1",
        "--cancel-if-replied",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_reply_cancel, &mut buf).await.unwrap(), EXIT_OK);
    let reply_cancel: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(reply_cancel["reply_all"], true);
    assert_eq!(reply_cancel["idempotency_key_seen"], "idem-reply-1");
    assert_eq!(reply_cancel["cancel_if_replied_seen"], true);

    // 5. `mailctl mail draft send --cancel-if-replied` sets cancel_if_replied=true (omitted otherwise).
    let cli_draft_default = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "mail",
        "draft",
        "send",
        "--account",
        "acc_1",
        "dft_1",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_draft_default, &mut buf).await.unwrap(), EXIT_OK);
    let draft_default: Value = serde_json::from_slice(&buf).unwrap();
    assert!(draft_default["cancel_if_replied_seen"].is_null());

    let cli_draft_cancel = Cli::try_parse_from([
        "mailctl",
        "--url",
        &base_url,
        "--token",
        "cvk_secret_test",
        "mail",
        "draft",
        "send",
        "--account",
        "acc_1",
        "dft_1",
        "--idempotency-key",
        "idem-draft-1",
        "--cancel-if-replied",
    ])
    .unwrap();
    let mut buf = Vec::new();
    assert_eq!(run_cli(cli_draft_cancel, &mut buf).await.unwrap(), EXIT_OK);
    let draft_cancel: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(draft_cancel["idempotency_key_seen"], "idem-draft-1");
    assert_eq!(draft_cancel["cancel_if_replied_seen"], true);
}
