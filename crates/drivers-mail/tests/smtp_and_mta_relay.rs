#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use core_model::{AccountId, EmailAddress};
use drivers_mail::{
    DelegatedMailboxAuthMode, DirectHttpTransport, HttpMtaConfig, HttpMtaProvider, HttpMtaRelay,
    ImapAuth, ImapEndpointConfig, ImapSmtpMailDriver, SmtpAuth, SmtpConfig, SmtpMtaRelay,
    TransportSecurity, dot_stuff_rfc5322,
};
use engine::{
    AccountDrivers, CorvusEngine, DriverError, DriverRegistry, MailDriver, MtaRelayDriver,
    SendMailOutcome, SendMailRequest, SendOptions, SentCopyPolicy,
};
use storage_core::AutomationState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::common::mock_imap::{MockImapServer, MockImapState};
use crate::common::mock_smtp::{MockSmtpServer, SmtpFaultMode};
use crate::common::{
    InMemoryStorage, direct_connector, make_ctx, make_human_principal, make_runtime,
    mint_verified_outbound, sample_raw_mime_payload, seed_account,
};

#[test]
fn dot_stuffing_escapes_leading_dots_and_normalizes_crlf() {
    let raw = b"Header: 1\n\n.leading dot\r\n..two dots\nnormal line";
    let stuffed = dot_stuff_rfc5322(raw);
    assert_eq!(
        std::str::from_utf8(&stuffed).unwrap(),
        "Header: 1\r\n\r\n..leading dot\r\n...two dots\r\nnormal line\r\n"
    );
}

#[tokio::test]
async fn smtp_mta_relay_pipelining_dsn_auth_and_dot_stuffing() {
    let server = MockSmtpServer::start(
        vec![
            "AUTH PLAIN LOGIN XOAUTH2".to_owned(),
            "SIZE 10485760".to_owned(),
            "8BITMIME".to_owned(),
            "SMTPUTF8".to_owned(),
            "DSN".to_owned(),
            "PIPELINING".to_owned(),
        ],
        SmtpFaultMode::None,
    )
    .await;

    let mut cfg = SmtpConfig {
        host: "127.0.0.1".to_owned(),
        port: server.port,
        security: TransportSecurity::Plaintext,
        auth: SmtpAuth::XOAuth2 {
            username: "alice@org.com".to_owned(),
            access_token: "tok_smtp_1".to_owned(),
        },
        shared_mailbox: Some("alerts@org.com".to_owned()),
        delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
        ehlo_domain: "corvus.test".to_owned(),
        request_dsn: true,
        io_timeout_ms: 5_000,
    };

    let relay = SmtpMtaRelay::with_connector(cfg.clone(), direct_connector());
    let storage = InMemoryStorage::new().into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = make_ctx(account_id);

    relay.test_connection(&ctx).await.unwrap();

    let witness = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload(
            "Dot test",
            ".line starting with dot\r\ncafé",
            SentCopyPolicy::None,
        ),
    )
    .await;
    let res = relay.send_raw(&ctx, witness).await.unwrap();
    assert_eq!(res.remote_submission_id.as_deref(), Some("QUEUE98765"));

    {
        let st = server.state.lock().unwrap();
        assert_eq!(
            st.decoded_auth_payloads[0],
            "user=alerts@org.com\x01auth=Bearer tok_smtp_1\x01\x01"
        );
        assert!(st.mail_from[0].contains("RET=HDRS"));
        assert!(st.mail_from[0].contains("BODY=8BITMIME"));
        assert!(st.mail_from[0].contains("SMTPUTF8"));
        assert!(st.rcpt_to[0].contains("NOTIFY=FAILURE,DELAY"));
        assert!(st.received_bodies[0].contains("..line starting with dot\r\n"));
    }

    // Verify AUTH LOGIN and AUTH PLAIN paths as well
    cfg.auth = SmtpAuth::Login {
        username: "bob".to_owned(),
        password: "pw".to_owned(),
    };
    SmtpMtaRelay::with_connector(cfg.clone(), direct_connector())
        .test_connection(&ctx)
        .await
        .unwrap();

    cfg.auth = SmtpAuth::Plain {
        username: "carol".to_owned(),
        password: "pw2".to_owned(),
    };
    SmtpMtaRelay::with_connector(cfg, direct_connector())
        .test_connection(&ctx)
        .await
        .unwrap();
}

#[tokio::test]
async fn smtp_crash_safe_data_dot_sent_fence_distinguishes_mid_data_vs_post_dot() {
    let storage = InMemoryStorage::new().into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = make_ctx(account_id);

    // 1. Mid-DATA drop BEFORE `.\r\n` -> Transport error (safe to retry, NOT AmbiguousSend!)
    let mid_server = MockSmtpServer::start(vec![], SmtpFaultMode::DropMidData).await;
    let mid_relay = SmtpMtaRelay::with_connector(
        SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: mid_server.port,
            security: TransportSecurity::Plaintext,
            auth: SmtpAuth::None,
            shared_mailbox: None,
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "corvus.test".to_owned(),
            request_dsn: false,
            io_timeout_ms: 5_000,
        },
        direct_connector(),
    );
    // Exceed kernel loopback TCP send+recv buffers so the server's mid-DATA RST
    // deterministically fails Phase 1 (`data_dot_sent == false`) before `.\r\n`.
    let large_body = "A".repeat(4 * 1024 * 1024);
    let w_mid = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("Mid-DATA crash", &large_body, SentCopyPolicy::None),
    )
    .await;
    let err_mid = mid_relay.send_raw(&ctx, w_mid).await.unwrap_err();
    assert!(
        !matches!(err_mid, DriverError::AmbiguousSend { .. }),
        "mid-DATA crash before '.' must NOT be AmbiguousSend, got: {err_mid:?}"
    );

    // 2. Post-`.` drop AFTER `.\r\n` before `250` -> STRICTLY DriverError::AmbiguousSend!
    let post_dot_server = MockSmtpServer::start(vec![], SmtpFaultMode::DropAfterDot).await;
    let post_dot_relay = SmtpMtaRelay::with_connector(
        SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: post_dot_server.port,
            security: TransportSecurity::Plaintext,
            auth: SmtpAuth::None,
            shared_mailbox: None,
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "corvus.test".to_owned(),
            request_dsn: false,
            io_timeout_ms: 5_000,
        },
        direct_connector(),
    );
    let w_post = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("Post-dot crash", "Hello world", SentCopyPolicy::None),
    )
    .await;
    let err_post = post_dot_relay.send_raw(&ctx, w_post).await.unwrap_err();
    assert!(
        matches!(err_post, DriverError::AmbiguousSend { .. }),
        "post-'.' crash MUST return AmbiguousSend, got: {err_post:?}"
    );

    // 3. Explicit 550 rejection AFTER `.\r\n` -> definitive rejection (NOT AmbiguousSend!)
    let reject_server = MockSmtpServer::start(vec![], SmtpFaultMode::RejectAfterDot(550)).await;
    let reject_relay = SmtpMtaRelay::with_connector(
        SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: reject_server.port,
            security: TransportSecurity::Plaintext,
            auth: SmtpAuth::None,
            shared_mailbox: None,
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "corvus.test".to_owned(),
            request_dsn: false,
            io_timeout_ms: 5_000,
        },
        direct_connector(),
    );
    let w_rej = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("Rejected", "Spammy", SentCopyPolicy::None),
    )
    .await;
    let err_rej = reject_relay.send_raw(&ctx, w_rej).await.unwrap_err();
    assert!(
        matches!(err_rej, DriverError::Rejected { .. }),
        "expected DriverError::Rejected for SMTP 550, got {err_rej:?}"
    );
    assert!(!err_rej.is_retryable());

    // 4. End-to-end CorvusEngine + ScopedMail -> post-dot crash transitions to MaybeSent!
    let imap_server = MockImapServer::start(MockImapState::default()).await;
    let engine_storage = InMemoryStorage::new().into_bundle();
    let drivers = Arc::new(DriverRegistry::new());
    let engine = CorvusEngine::new(engine_storage.clone(), Arc::clone(&drivers), make_runtime());
    let eng_acc = AccountId::new_v7();
    let _ = seed_account(&engine_storage, eng_acc).await;
    let principal = make_human_principal(eng_acc);
    engine_storage
        .accounts
        .upsert_principal(&principal)
        .await
        .unwrap();

    let driver = Arc::new(ImapSmtpMailDriver::with_connector(
        ImapEndpointConfig {
            host: "127.0.0.1".to_owned(),
            port: imap_server.port,
            security: TransportSecurity::Plaintext,
            auth: ImapAuth::Password {
                username: "u".to_owned(),
                password: "p".to_owned(),
            },
            shared_mailbox: None,
            delegated_auth_mode: None,
            io_timeout_ms: 5_000,
            quirk_override: None,
        },
        Some(SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: post_dot_server.port,
            security: TransportSecurity::Plaintext,
            auth: SmtpAuth::None,
            shared_mailbox: None,
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "corvus.test".to_owned(),
            request_dsn: false,
            io_timeout_ms: 5_000,
        }),
        direct_connector(),
    ));
    drivers.register_account(
        eng_acc,
        AccountDrivers {
            mail: Some(driver as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );

    let scoped = engine.scope(&principal).mail(eng_acc).await.unwrap();
    let outcome = scoped
        .send_message(SendMailRequest {
            from: Some(EmailAddress::new("alice@example.com")),
            to: vec![EmailAddress::new("bob@example.com")],
            subject: "End-to-end MaybeSent".to_owned(),
            body_markdown: "Never double-send".to_owned(),
            options: SendOptions {
                undo_send_secs: Some(0),
                idempotency_key: Some("idem_maybe_sent_test".to_owned()),
                ..SendOptions::default()
            },
            ..SendMailRequest::default()
        })
        .await
        .unwrap();

    match outcome {
        SendMailOutcome::MaybeSent { automation_id, .. } => {
            let job = engine_storage
                .workflows
                .get_automation(&automation_id)
                .await
                .unwrap()
                .expect("MaybeSent automation parked");
            assert_eq!(job.state, AutomationState::MaybeSent);
        }
        other => panic!("expected SendMailOutcome::MaybeSent, got {other:?}"),
    }
}

async fn start_mock_http_relay_server(
    status: u16,
    extra_header: Option<&'static str>,
    response_body: &'static str,
) -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&recorded);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let rec = Arc::clone(&rec_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                if let Ok(n) = socket.read(&mut buf).await
                    && n > 0
                {
                    rec.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
                let hdr = extra_header.map(|h| format!("{h}\r\n")).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n{hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            });
        }
    });

    (port, recorded, handle)
}

#[tokio::test]
async fn http_mta_relay_supports_resend_postmark_mailgun_ses_and_ssrf_defense() {
    let storage = InMemoryStorage::new().into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = make_ctx(account_id);
    let direct_http = Arc::new(DirectHttpTransport::new());

    // 1. Resend, Postmark, Mailgun, SES-compatible happy paths
    let (port, recorded, handle) =
        start_mock_http_relay_server(200, None, r#"{"id":"sub_http_42"}"#).await;

    for (provider, expected_path, expected_hdr) in [
        (
            HttpMtaProvider::Resend,
            "POST /emails HTTP/1.1",
            "authorization: Bearer key_123",
        ),
        (
            HttpMtaProvider::Postmark,
            "POST /email HTTP/1.1",
            "x-postmark-server-token: key_123",
        ),
        (
            HttpMtaProvider::Mailgun,
            "POST /v3/mg.example.com/messages.mime HTTP/1.1",
            "authorization: Basic ",
        ),
        (
            HttpMtaProvider::SesCompatible,
            "POST /v2/email/outbound-emails HTTP/1.1",
            "authorization: Bearer key_123",
        ),
    ] {
        let relay = HttpMtaRelay::with_transport(
            HttpMtaConfig {
                provider,
                base_url: format!("http://127.0.0.1:{port}"),
                api_key: "key_123".to_owned(),
                domain: Some("mg.example.com".to_owned()),
            },
            direct_http.clone(),
        );
        relay.test_connection(&ctx).await.unwrap();
        let w = mint_verified_outbound(
            &storage,
            account_id,
            sample_raw_mime_payload("HTTP Relay", "Transactional body", SentCopyPolicy::None),
        )
        .await;
        let res = relay.send_raw(&ctx, w).await.unwrap();
        assert_eq!(res.remote_submission_id.as_deref(), Some("sub_http_42"));

        let last_req = recorded.lock().unwrap().last().unwrap().clone();
        assert!(
            last_req.contains(expected_path),
            "{provider:?} expected path '{expected_path}' in:\n{last_req}"
        );
        assert!(
            last_req
                .to_ascii_lowercase()
                .contains(&expected_hdr.to_ascii_lowercase()),
            "{provider:?} expected header '{expected_hdr}' in:\n{last_req}"
        );
    }
    handle.abort();

    // 2. Rate-limit 429 with Retry-After header
    let (rl_port, _, rl_handle) =
        start_mock_http_relay_server(429, Some("Retry-After: 45"), r#"{"error":"slow down"}"#)
            .await;
    let rl_relay = HttpMtaRelay::with_transport(
        HttpMtaConfig {
            provider: HttpMtaProvider::Resend,
            base_url: format!("http://127.0.0.1:{rl_port}"),
            api_key: "key_123".to_owned(),
            domain: None,
        },
        direct_http,
    );
    let w_rl = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("Rate limited", "Hi", SentCopyPolicy::None),
    )
    .await;
    let rl_err = rl_relay.send_raw(&ctx, w_rl).await.unwrap_err();
    assert_eq!(
        rl_err,
        DriverError::RateLimited {
            detail: "HTTP MTA relay rate limited (429): {\"error\":\"slow down\"}".to_owned(),
            retry_after_secs: Some(45),
        }
    );
    rl_handle.abort();

    // 3. Default production HttpMtaRelay::new uses EndpointRuntime SSRF-safe HTTP client
    //    and MUST block loopback URLs!
    let ssrf_relay = HttpMtaRelay::new(HttpMtaConfig {
        provider: HttpMtaProvider::Resend,
        base_url: "http://127.0.0.1:8080".to_owned(),
        api_key: "key_123".to_owned(),
        domain: None,
    });
    let ssrf_err = ssrf_relay.test_connection(&ctx).await.unwrap_err();
    assert!(
        matches!(ssrf_err, DriverError::InvalidInput { ref detail } if detail.contains("SSRF")),
        "expected SSRF rejection, got: {ssrf_err:?}"
    );
}

#[tokio::test]
async fn http_mta_relay_5xx_maps_to_ambiguous_send_and_oversized_4xx_is_not_ambiguous() {
    let storage = InMemoryStorage::new().into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = make_ctx(account_id);
    let direct_http = Arc::new(DirectHttpTransport::new());

    // 1. HTTP 502 on POST (send_raw) MUST map to AmbiguousSend with api_key redacted,
    //    while HTTP 502 on GET (test_connection) maps to Transient with api_key redacted.
    let secret = "sk_relay_secret_5xx_999";
    let body_502 = format!("upstream gateway error for key={secret}");
    let listener_502 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_502 = listener_502.local_addr().unwrap().port();
    let srv_502 = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener_502.accept().await else {
                break;
            };
            let body = body_502.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            });
        }
    });

    let relay_502 = HttpMtaRelay::with_transport(
        HttpMtaConfig {
            provider: HttpMtaProvider::Resend,
            base_url: format!("http://127.0.0.1:{port_502}"),
            api_key: secret.to_owned(),
            domain: None,
        },
        direct_http.clone(),
    );
    let w_502 = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("5xx Send", "Body", SentCopyPolicy::None),
    )
    .await;
    let send_err = relay_502.send_raw(&ctx, w_502).await.unwrap_err();
    match &send_err {
        DriverError::AmbiguousSend { reason } => {
            assert!(reason.contains("502"), "expected 502 in reason: {reason}");
            assert!(
                !reason.contains(secret),
                "secret leaked in reason: {reason}"
            );
            assert!(
                reason.contains("[REDACTED]"),
                "expected redaction marker in reason: {reason}"
            );
        }
        other => panic!("expected AmbiguousSend on HTTP 502 send_raw, got {other:?}"),
    }

    let health_err = relay_502.test_connection(&ctx).await.unwrap_err();
    match &health_err {
        DriverError::Transient { detail } => {
            assert!(detail.contains("502"), "expected 502 in detail: {detail}");
            assert!(
                !detail.contains(secret),
                "secret leaked in detail: {detail}"
            );
            assert!(
                detail.contains("[REDACTED]"),
                "expected redaction marker in detail: {detail}"
            );
        }
        other => panic!("expected Transient on HTTP 502 test_connection, got {other:?}"),
    }
    srv_502.abort();

    // 2. Oversized 422 response (>1 MiB, exceeding MAX_HTTP_RELAY_RESPONSE_BYTES) MUST NOT
    //    be misclassified as AmbiguousSend; it must return InvalidInput with diagnostic prefix.
    let listener_422 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_422 = listener_422.local_addr().unwrap().port();
    let srv_422 = tokio::spawn(async move {
        let Ok((mut socket, _)) = listener_422.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 16 * 1024];
        let _ = socket.read(&mut buf).await;
        let prefix = "invalid recipient address: ";
        let total_len = prefix.len() + 1_200_000;
        let header = format!(
            "HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: text/plain\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n{prefix}"
        );
        let _ = socket.write_all(header.as_bytes()).await;
        let chunk = vec![b'x'; 64 * 1024];
        let mut remaining = 1_200_000;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            if socket.write_all(&chunk[..n]).await.is_err() {
                break;
            }
            remaining -= n;
        }
    });

    let relay_422 = HttpMtaRelay::with_transport(
        HttpMtaConfig {
            provider: HttpMtaProvider::Resend,
            base_url: format!("http://127.0.0.1:{port_422}"),
            api_key: "key_123".to_owned(),
            domain: None,
        },
        direct_http,
    );
    let w_422 = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("Oversized 422", "Body", SentCopyPolicy::None),
    )
    .await;
    let err_422 = relay_422.send_raw(&ctx, w_422).await.unwrap_err();
    match err_422 {
        DriverError::InvalidInput { detail } => {
            assert!(
                detail.contains("422") && detail.contains("invalid recipient address"),
                "expected 422 diagnostic prefix, got: {detail}"
            );
        }
        other => {
            panic!("oversized 422 MUST map to InvalidInput (not AmbiguousSend), got {other:?}")
        }
    }
    srv_422.abort();

    // 3. Whitespace/CRLF API keys must fail with AuthRequired across all providers,
    //    and invalid request headers in DirectHttpTransport must fail with InvalidInput (never AmbiguousSend).
    let transport = DirectHttpTransport::new();
    for provider in [
        HttpMtaProvider::Resend,
        HttpMtaProvider::Postmark,
        HttpMtaProvider::Mailgun,
        HttpMtaProvider::SesCompatible,
    ] {
        for bad_key in ["", "key with space", "key\r\nX-Evil: 1", "key\0nul"] {
            let relay = HttpMtaRelay::with_transport(
                HttpMtaConfig {
                    provider,
                    base_url: "http://127.0.0.1:1".to_owned(),
                    api_key: bad_key.to_owned(),
                    domain: Some("example.com".to_owned()),
                },
                Arc::new(transport.clone()),
            );
            let err = relay.test_connection(&ctx).await.unwrap_err();
            assert!(
                matches!(err, DriverError::AuthRequired { .. }),
                "expected AuthRequired for {provider:?} key {bad_key:?}, got {err:?}"
            );
        }
    }

    let mut bad_headers = std::collections::BTreeMap::new();
    bad_headers.insert(
        "Authorization".to_owned(),
        "Bearer tok\r\nEvil: 1".to_owned(),
    );
    let bad_req = drivers_mail::HttpRelayRequest {
        method: reqwest::Method::POST,
        url: url::Url::parse("http://127.0.0.1:1/emails").unwrap(),
        headers: bad_headers,
        content_type: "application/json".to_owned(),
        body: b"{}".to_vec(),
    };
    let build_err = drivers_mail::HttpRelayTransport::execute(&transport, &ctx, bad_req)
        .await
        .unwrap_err();
    assert!(
        matches!(build_err, DriverError::InvalidInput { .. }),
        "invalid header must return InvalidInput, never AmbiguousSend; got {build_err:?}"
    );
}
