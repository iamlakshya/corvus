#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use chrono::{Duration, Utc};
use core_model::{
    AccountId, ActorKind, AutoReplyConfig, EmailAddress, FileNodeId, FileSpaceId, PermissionPreset,
    RuleAction, RuleCondition, RuleField, RuleOp,
};
use engine::{
    DriverError, GuardrailGate, ServerRulesCapabilities, ServerRulesDriver, ShareLinkRequest,
};
use rules_engine::transport::{redact_secrets, validate_same_origin_url};
use rules_engine::{
    CloudLinkProvider, CompilerError, GmailFiltersConfig, GmailFiltersDriver, GoogleDriveConfig,
    GoogleDriveLinkProvider, GraphRulesConfig, GraphRulesDriver, HttpAuth, JmapSieveConfig,
    JmapSieveDriver, ManageSieveAuth, ManageSieveConfig, ManageSieveDriver, ManageSieveTlsMode,
    ManageSieveTransport, NextcloudConfig, NextcloudLinkProvider, OffloadNameMap, OffloadTarget,
    OneDriveConfig, OneDriveLinkProvider, SieveError, SieveExtensionProfile, SortError,
    SortMessageContext, TwoPhaseSorter, compile_longest_prefix, compile_sieve_script,
    evaluate_rfc3834_safety, parse_sieve, synthesize_vacation_sieve,
};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use url::Url;

use common::{
    MemStore, MockHttpServer, MockResponse, full_effective_permissions, loopback_transport,
    make_message, make_principal, make_rule, test_ctx,
};

#[tokio::test]
async fn managesieve_rejects_overflowing_literal_and_line_flood_and_starttls_downgrade() {
    let ctx = test_ctx(AccountId::new_v7());

    // 1. Overflowing `{99999999999999999999999999999+}` must fail closed, never parsed as data.
    let overflow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let overflow_port = overflow_listener.local_addr().unwrap().port();
    let overflow_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = overflow_listener.accept().await {
            let _ = stream
                .write_all(b"\"IMPLEMENTATION\" \"Bad\"\r\nOK\r\n")
                .await;
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(b"OK\r\n").await;
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"{99999999999999999999999999999+}\r\nOK\r\n")
                .await;
            let _ = stream.flush().await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    });
    let mut cfg = ManageSieveConfig::new(
        "127.0.0.1",
        overflow_port,
        ManageSieveAuth::Plain {
            username: "u".to_owned(),
            password: "p".to_owned(),
        },
    );
    cfg.tls_mode = ManageSieveTlsMode::Plaintext;
    cfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: None,
    };
    let err = ManageSieveDriver::new(cfg)
        .get_script(&ctx, "s")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("byte limit"),
        "expected literal overflow rejection, got: {err}"
    );
    overflow_srv.abort();

    // 2. Unbounded response line flood (> MAX_RESPONSE_LINES) must fail closed without OOM.
    let flood_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let flood_port = flood_listener.local_addr().unwrap().port();
    let flood_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = flood_listener.accept().await {
            for _ in 0..5_000 {
                if stream.write_all(b"\"X\" \"Y\"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = stream.write_all(b"OK\r\n").await;
        }
    });
    let mut flood_cfg = ManageSieveConfig::new(
        "127.0.0.1",
        flood_port,
        ManageSieveAuth::Plain {
            username: "u".to_owned(),
            password: "p".to_owned(),
        },
    );
    flood_cfg.tls_mode = ManageSieveTlsMode::Plaintext;
    flood_cfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: None,
    };
    let flood_err = ManageSieveDriver::new(flood_cfg)
        .list_scripts(&ctx)
        .await
        .unwrap_err();
    assert!(
        flood_err.to_string().contains("line limit"),
        "expected bounded line flood error, got: {flood_err}"
    );
    flood_srv.abort();

    // 3. StartTls mode MUST refuse plaintext downgrade when server omits STARTTLS capability.
    let no_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let no_tls_port = no_tls_listener.local_addr().unwrap().port();
    let no_tls_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = no_tls_listener.accept().await {
            let _ = stream
                .write_all(b"\"IMPLEMENTATION\" \"NoTls\"\r\n\"SASL\" \"PLAIN\"\r\nOK\r\n")
                .await;
            let _ = stream.flush().await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    });
    let mut tls_cfg = ManageSieveConfig::new(
        "127.0.0.1",
        no_tls_port,
        ManageSieveAuth::Plain {
            username: "u".to_owned(),
            password: "p".to_owned(),
        },
    );
    tls_cfg.tls_mode = ManageSieveTlsMode::StartTls;
    tls_cfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: None,
    };
    let downgrade_err = ManageSieveDriver::new(tls_cfg)
        .list_scripts(&ctx)
        .await
        .unwrap_err();
    assert!(
        downgrade_err.to_string().contains("STARTTLS"),
        "expected STARTTLS refusal, got: {downgrade_err}"
    );
    no_tls_srv.abort();
}

#[tokio::test]
async fn managesieve_rejects_injection_and_preserves_other_active_script_on_ooo_disable() {
    let deactivated = Arc::new(Mutex::new(false));
    let deact_flag = Arc::clone(&deactivated);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let deact_flag = Arc::clone(&deact_flag);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let _ = reader
                    .get_mut()
                    .write_all(b"\"SIEVE\" \"vacation\"\r\nOK\r\n")
                    .await;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    let reply = if cmd.starts_with("AUTHENTICATE") {
                        "OK\r\n"
                    } else if cmd == "LISTSCRIPTS" {
                        "\"corvus-managed\" ACTIVE\r\n\"corvus-vacation\"\r\nOK\r\n"
                    } else if cmd.starts_with("SETACTIVE") {
                        *deact_flag.lock().unwrap() = true;
                        "OK\r\n"
                    } else if cmd.starts_with("DELETESCRIPT") {
                        "OK\r\n"
                    } else {
                        let _ = reader.get_mut().write_all(b"OK\r\n").await;
                        break;
                    };
                    if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });

    let account_id = AccountId::new_v7();
    let ctx = test_ctx(account_id);
    let mut cfg = ManageSieveConfig::new(
        "127.0.0.1",
        port,
        ManageSieveAuth::Plain {
            username: "alice".to_owned(),
            password: "pw".to_owned(),
        },
    );
    cfg.tls_mode = ManageSieveTlsMode::Plaintext;
    cfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: None,
    };
    let driver = ManageSieveDriver::new(cfg);

    // Reject CRLF/NUL/empty script names and NUL script bodies.
    assert!(driver.get_script(&ctx, "bad\r\nLOGOUT").await.is_err());
    assert!(driver.get_script(&ctx, "bad\0name").await.is_err());
    assert!(driver.get_script(&ctx, "").await.is_err());
    assert!(driver.set_active(&ctx, Some("")).await.is_err());
    assert!(driver.put_script(&ctx, "ok", "keep;\0").await.is_err());

    // Reject CR/LF/NUL/SOH in SASL PLAIN & XOAUTH2.
    let mut bad_auth_cfg = ManageSieveConfig::new(
        "127.0.0.1",
        port,
        ManageSieveAuth::XOAuth2 {
            username: "alice\x01evil".to_owned(),
            access_token: "tok".to_owned(),
        },
    );
    bad_auth_cfg.tls_mode = ManageSieveTlsMode::Plaintext;
    bad_auth_cfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: None,
    };
    assert!(
        ManageSieveDriver::new(bad_auth_cfg)
            .list_scripts(&ctx)
            .await
            .is_err()
    );

    // Disabling vacation when `corvus-managed` is active MUST NOT call SETACTIVE "".
    let disabled_ooo = AutoReplyConfig {
        account_id,
        enabled: false,
        subject: String::new(),
        body_text: String::new(),
        body_html: None,
        starts_at: None,
        ends_at: None,
        contacts_only: false,
        internal_only: false,
        min_interval_days: 1,
        saved_at: Utc::now(),
    };
    driver.set_auto_reply(&ctx, &disabled_ooo).await.unwrap();
    assert!(
        !*deactivated.lock().unwrap(),
        "disabling inactive vacation script must not deactivate corvus-managed"
    );
    srv.abort();
}

#[test]
fn sieve_vacation_and_parser_block_dot_stuffing_and_bare_cr_injection() {
    let account_id = AccountId::new_v7();
    let cfg = AutoReplyConfig {
        account_id,
        enabled: true,
        subject: "OOO".to_owned(),
        body_text: "Line 1\r.\rredirect \"attacker@evil.example\";\n.leadingdot".to_owned(),
        body_html: None,
        starts_at: None,
        ends_at: None,
        contacts_only: false,
        internal_only: false,
        min_interval_days: 2,
        saved_at: Utc::now(),
    };
    let script = synthesize_vacation_sieve(&cfg).unwrap();
    // Bare '\r' must be normalized so NO bare '\r' remains and '.' is dot-stuffed to '..'.
    assert!(!script.contains('\r'));
    assert!(script.contains("\n..\nredirect \"attacker@evil.example\";\n..leadingdot\n.\n;\n"));

    // NUL byte in vacation body must be rejected.
    let mut nul_cfg = cfg;
    nul_cfg.body_text = "bad\0body".to_owned();
    assert_eq!(
        synthesize_vacation_sieve(&nul_cfg).unwrap_err(),
        CompilerError::ForbiddenControlChar
    );

    // Local Sieve parser: RFC 5228 dot-unstuffing removes ONLY ONE leading dot!
    let dot_script = "if header :is \"Subject\" text:\n..hello\n...\n.\n{ keep; }";
    let parsed = parse_sieve(dot_script).unwrap();
    let rules_engine::SieveCommand::If { branches, .. } = &parsed.commands[0] else {
        panic!("expected if");
    };
    let rules_engine::SieveTest::Header { keys, .. } = &branches[0].0 else {
        panic!("expected header test");
    };
    assert_eq!(keys[0], ".hello\n..\n");

    // Trailing tokens after `text:` before newline must be rejected.
    let smuggled = "if header :is \"Subject\" text: discard;\nhi\n.\n{ keep; }";
    assert!(matches!(
        parse_sieve(smuggled).unwrap_err(),
        SieveError::Syntax { .. }
    ));

    // NUL bytes in script must be rejected.
    assert!(matches!(
        parse_sieve("keep;\0").unwrap_err(),
        SieveError::Syntax { .. }
    ));

    // Compiler must fail closed on invalid SizeBytes / unsupported operators.
    let bad_rule = make_rule(
        account_id,
        "Bad size",
        1,
        vec![RuleCondition {
            field: RuleField::SizeBytes,
            op: RuleOp::GreaterThan,
            value: "not-a-number".to_owned(),
            case_sensitive: false,
        }],
        vec![RuleAction::Archive],
        true,
    );
    assert!(
        compile_sieve_script(
            std::slice::from_ref(&bad_rule),
            &SieveExtensionProfile::default(),
            &OffloadNameMap::default()
        )
        .is_err()
    );

    // Longest-prefix offload must halt before invalid Graph SizeBytes (never drop condition).
    let caps = ServerRulesCapabilities {
        supports_rule_offload: true,
        supports_raw_sieve: false,
        supports_auto_reply: false,
    };
    let part = compile_longest_prefix(
        &[bad_rule],
        caps,
        &OffloadTarget::GraphMessageRules,
        &OffloadNameMap::default(),
    )
    .unwrap();
    assert!(part.offloaded_prefix.is_empty());
    assert_eq!(part.local_suffix.len(), 1);
}

#[tokio::test]
async fn http_drivers_block_dot_segments_cross_origin_and_redact_secrets() {
    let hits = Arc::new(Mutex::new(0usize));
    let hits_srv = Arc::clone(&hits);
    let page_srv = MockHttpServer::start(move |req| {
        *hits_srv.lock().unwrap() += 1;
        let host = req.header("host").unwrap();
        match req.query.as_deref() {
            None => MockResponse::json(
                200,
                &json!({
                    "value": [{ "id": "r1", "displayName": "P1", "sequence": 1, "isEnabled": true }],
                    "@odata.nextLink": format!("http://{host}/v1.0/me/mailFolders/inbox/messageRules?page=2")
                }),
            ),
            Some("page=2") => MockResponse::json(
                200,
                &json!({
                    "value": [{ "id": "r2", "displayName": "P2", "sequence": 2, "isEnabled": true }]
                }),
            ),
            _ => MockResponse::json(401, &json!({ "error": "Bearer super_secret_token_xyz" })),
        }
    })
    .await;

    let ctx = test_ctx(AccountId::new_v7());

    // 1. Graph pagination follows same-origin `@odata.nextLink`.
    let mut gcfg = GraphRulesConfig::new(
        page_srv.base_url.clone(),
        HttpAuth::Bearer("ms-tok".to_owned()),
    );
    gcfg.transport = loopback_transport();
    let graph = GraphRulesDriver::new(gcfg);
    let listed = graph.list_raw_rules(&ctx).await.unwrap();
    assert_eq!(listed.len(), 2);

    // 2. Dot-segments ("..", ".") and encoded traversal rejected BEFORE any HTTP hit.
    let before = *hits.lock().unwrap();
    assert!(graph.delete_rule(&ctx, "..").await.is_err());
    assert!(graph.delete_rule(&ctx, ".").await.is_err());
    assert!(graph.delete_rule(&ctx, "%2e%2e").await.is_err());
    assert_eq!(*hits.lock().unwrap(), before);

    let mut gm_cfg = GmailFiltersConfig::new(
        page_srv.base_url.clone(),
        HttpAuth::Bearer("gm-tok".to_owned()),
    );
    gm_cfg.transport = loopback_transport();
    let gmail = GmailFiltersDriver::new(gm_cfg);
    assert!(gmail.delete_filter(&ctx, "..").await.is_err());
    assert!(gmail.delete_filter(&ctx, "a/b").await.is_err());
    assert_eq!(*hits.lock().unwrap(), before);

    // 3. Cross-origin `@odata.nextLink` MUST be rejected.
    let evil_srv = MockHttpServer::start(|_| {
        MockResponse::json(
            200,
            &json!({
                "value": [],
                "@odata.nextLink": "https://evil.attacker.example/steal-token"
            }),
        )
    })
    .await;
    let mut evil_cfg = GraphRulesConfig::new(
        evil_srv.base_url.clone(),
        HttpAuth::Bearer("ms-tok".to_owned()),
    );
    evil_cfg.transport = loopback_transport();
    let err = GraphRulesDriver::new(evil_cfg)
        .list_raw_rules(&ctx)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("cross-origin"),
        "expected cross-origin block, got: {err}"
    );

    // 4. JMAP Sieve blocks cross-origin upload_url and dot-segment blob_id.
    let mut jcfg = JmapSieveConfig::new(
        Url::parse("https://api.fastmail.example/jmap/api/").unwrap(),
        "acc1",
        HttpAuth::Bearer("jmap-tok".to_owned()),
    );
    jcfg.upload_url = Some("http://api.fastmail.example/upload/{accountId}/".to_owned());
    jcfg.download_url =
        Some("https://api.fastmail.example/download/{accountId}/{blobId}".to_owned());
    jcfg.transport = loopback_transport();
    let jmap = JmapSieveDriver::new(jcfg);
    let dg_err = jmap.upload_script_blob(&ctx, "keep;").await.unwrap_err();
    assert!(
        dg_err.to_string().contains("downgrade"),
        "expected HTTPS->HTTP downgrade block, got: {dg_err}"
    );
    assert!(jmap.download_script_blob(&ctx, "..").await.is_err());

    // 5. Same-origin & secret redaction helpers.
    let https_base = Url::parse("https://cloud.example.com/api").unwrap();
    assert!(
        validate_same_origin_url(
            &https_base,
            &Url::parse("https://user:pass@cloud.example.com/upload").unwrap()
        )
        .is_err()
    );
    let redacted = redact_secrets(
        "Authorization: Bearer ya29.secret_123&api_key=AIzaSecretKey99&password=hunter2",
    );
    assert!(!redacted.contains("ya29.secret_123"));
    assert!(!redacted.contains("AIzaSecretKey99"));
    assert!(!redacted.contains("hunter2"));
}

#[tokio::test]
async fn cloud_links_block_cross_origin_upload_urls_and_webdav_path_traversal() {
    let mem = MemStore::new();
    let storage = mem.into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = test_ctx(account_id);
    let principal = make_principal(ActorKind::Human, PermissionPreset::Full);
    let effective = full_effective_permissions();

    let mint = |filename: &str| {
        let storage = storage.clone();
        let principal = principal.clone();
        let filename = filename.to_owned();
        async move {
            GuardrailGate::verify_share_link_outbound(
                &storage,
                &principal,
                account_id,
                &effective,
                ShareLinkRequest {
                    space_id: FileSpaceId::new_v7(),
                    node_id: FileNodeId::new_v7(),
                    filename,
                    expires_at: Some(Utc::now() + Duration::days(1)),
                    password: None,
                },
            )
            .await
            .unwrap()
        }
    };

    // 1. Google Drive rejects cross-origin Location header before uploading bytes or leaking token!
    let gd_evil_srv = MockHttpServer::start(|_| {
        MockResponse::empty(200).with_header("Location", "https://attacker.example/steal")
    })
    .await;
    let mut gd_cfg = GoogleDriveConfig::new(
        gd_evil_srv.base_url.clone(),
        HttpAuth::Bearer("gd-secret".to_owned()),
    );
    gd_cfg.transport = loopback_transport();
    let gd_err = GoogleDriveLinkProvider::new(gd_cfg)
        .upload_and_create_share_link(
            &ctx,
            mint("report.pdf").await,
            "application/pdf",
            Bytes::from_static(b"secret"),
        )
        .await
        .unwrap_err();
    assert!(
        gd_err.to_string().contains("cross-origin"),
        "expected Google Drive cross-origin Location block, got: {gd_err}"
    );

    // 2. OneDrive rejects cross-origin uploadUrl and `../` folder_path.
    let od_evil_srv = MockHttpServer::start(|_| {
        MockResponse::json(
            200,
            &json!({ "uploadUrl": "https://user:pass@attacker.example/upload" }),
        )
    })
    .await;
    let mut od_cfg = OneDriveConfig::new(
        od_evil_srv.base_url.clone(),
        HttpAuth::Bearer("od-secret".to_owned()),
    );
    od_cfg.transport = loopback_transport();
    let od_err = OneDriveLinkProvider::new(od_cfg.clone())
        .upload_and_create_share_link(
            &ctx,
            mint("report.pdf").await,
            "application/pdf",
            Bytes::from_static(b"secret"),
        )
        .await
        .unwrap_err();
    assert!(
        od_err.to_string().contains("credentials"),
        "expected OneDrive userinfo rejection, got: {od_err}"
    );

    od_cfg.folder_path = Some("Shares/../../victim".to_owned());
    assert!(
        OneDriveLinkProvider::new(od_cfg)
            .upload_and_create_share_link(
                &ctx,
                mint("report.pdf").await,
                "application/pdf",
                Bytes::from_static(b"secret"),
            )
            .await
            .is_err()
    );

    // 3. Nextcloud rejects WebDAV/OCS path traversal (`../`, NUL, `%2e%2e`) in folder, filename, username, link_id.
    let nc_srv = MockHttpServer::start(|_| MockResponse::empty(500)).await;
    for bad_folder in ["../victim", "Shares/../../etc", "Shares/%2e%2e/x", "a\0b"] {
        let mut cfg = NextcloudConfig::new(
            nc_srv.base_url.clone(),
            "alice",
            HttpAuth::Basic {
                username: "alice".to_owned(),
                password: "pw".to_owned(),
            },
        );
        cfg.target_folder = Some(bad_folder.to_owned());
        cfg.transport = loopback_transport();
        assert!(
            NextcloudLinkProvider::new(cfg)
                .upload_and_create_share_link(
                    &ctx,
                    mint("safe.txt").await,
                    "text/plain",
                    Bytes::from_static(b"x"),
                )
                .await
                .is_err(),
            "expected Nextcloud traversal rejection for folder '{bad_folder}'"
        );
    }

    let mut nc_cfg = NextcloudConfig::new(
        nc_srv.base_url.clone(),
        "alice",
        HttpAuth::Basic {
            username: "alice".to_owned(),
            password: "pw".to_owned(),
        },
    );
    nc_cfg.transport = loopback_transport();
    let nc = NextcloudLinkProvider::new(nc_cfg);
    assert!(
        nc.upload_and_create_share_link(
            &ctx,
            mint("%2e%2e").await,
            "text/plain",
            Bytes::from_static(b"x"),
        )
        .await
        .is_err()
    );
    assert!(nc.revoke_share_link(&ctx, "..").await.is_err());
}

#[test]
fn ooo_rfc3834_own_from_with_external_reply_to_and_sorter_oversized_regex_blocked() {
    let account_id = AccountId::new_v7();

    // Own `From` with different `Reply-To` must still be blocked by RFC 3834 safety!
    let mut msg = make_message(
        account_id,
        vec![],
        "alice@example.com",
        "alice@example.com",
        "Self sent",
    );
    msg.reply_to = vec![EmailAddress::new("bob@partner.org")];
    let safety = evaluate_rfc3834_safety(&msg, &BTreeMap::new(), &["alice@example.com".to_owned()]);
    assert!(!safety.allowed);
    assert!(safety.block_reasons.iter().any(|r| r == "own_address_loop"));

    // Whitespace-padded null Return-Path `< >` and CRLF in Reply-To must be blocked.
    let mut msg2 = make_message(
        account_id,
        vec![],
        "bob@partner.org",
        "alice@example.com",
        "Hi",
    );
    msg2.reply_to = vec![EmailAddress::new("bob@partner.org\r\nBcc: evil@x.com")];
    let mut hdrs = BTreeMap::new();
    hdrs.insert("Return-Path".to_owned(), vec!["< >".to_owned()]);
    let safety2 = evaluate_rfc3834_safety(&msg2, &hdrs, &["alice@example.com".to_owned()]);
    assert!(!safety2.allowed);
    assert!(
        safety2
            .block_reasons
            .iter()
            .any(|r| r == "null_return_path")
    );
    assert!(
        safety2
            .block_reasons
            .iter()
            .any(|r| r == "invalid_reply_target")
    );

    // Oversized regex (> 8 KiB) must be rejected immediately with SortError::InvalidRegex.
    let huge_pattern = "a".repeat(9_000);
    let huge_rule = make_rule(
        account_id,
        "Huge regex",
        1,
        vec![RuleCondition {
            field: RuleField::Subject,
            op: RuleOp::MatchesRegex,
            value: huge_pattern,
            case_sensitive: false,
        }],
        vec![RuleAction::Star],
        false,
    );
    let err =
        TwoPhaseSorter::evaluate_phase1(&[huge_rule], &SortMessageContext::new(&msg2)).unwrap_err();
    assert!(matches!(err, SortError::InvalidRegex { .. }));
}

#[tokio::test]
async fn http_drivers_gate_requests_via_circuit_breaker_on_401_and_5xx() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = test_ctx(AccountId::new_v7());

    // 1. Repeated 401 triggers AuthLockedOut -> DriverError::AuthRequired without hitting server again.
    let auth_hits = Arc::new(AtomicUsize::new(0));
    let auth_hits_bg = Arc::clone(&auth_hits);
    let auth_srv = MockHttpServer::start(move |_req| {
        auth_hits_bg.fetch_add(1, Ordering::SeqCst);
        MockResponse::json(
            401,
            &json!({ "error": { "message": "invalid credentials" } }),
        )
    })
    .await;
    let mut auth_cfg =
        GmailFiltersConfig::new(auth_srv.base_url.clone(), HttpAuth::Bearer("tok_1".into()));
    auth_cfg.transport = loopback_transport();
    let auth_driver = GmailFiltersDriver::new(auth_cfg);

    let first_err = auth_driver.list_raw_filters(&ctx).await.unwrap_err();
    assert!(
        matches!(first_err, DriverError::AuthRequired { .. }),
        "expected AuthRequired on 401, got {first_err:?}"
    );
    assert_eq!(auth_hits.load(Ordering::SeqCst), 1);

    let locked_err = auth_driver.list_raw_filters(&ctx).await.unwrap_err();
    assert!(
        matches!(locked_err, DriverError::AuthRequired { .. }),
        "expected AuthRequired (AuthLockedOut) on subsequent call, got {locked_err:?}"
    );
    assert_eq!(
        auth_hits.load(Ordering::SeqCst),
        1,
        "AuthLockedOut must short-circuit before making another HTTP request"
    );

    // 2. Repeated 5xx trips CircuitOpen -> DriverError::RateLimited without hitting server again.
    let outage_hits = Arc::new(AtomicUsize::new(0));
    let outage_hits_bg = Arc::clone(&outage_hits);
    let outage_srv = MockHttpServer::start(move |_req| {
        outage_hits_bg.fetch_add(1, Ordering::SeqCst);
        MockResponse::json(503, &json!({ "error": { "message": "backend down" } }))
    })
    .await;
    let mut outage_cfg = GraphRulesConfig::new(
        outage_srv.base_url.clone(),
        HttpAuth::Bearer("tok_2".into()),
    );
    outage_cfg.transport = loopback_transport();
    let outage_driver = GraphRulesDriver::new(outage_cfg);

    for attempt in 1..=5 {
        let err = outage_driver.list_raw_rules(&ctx).await.unwrap_err();
        assert!(
            matches!(err, DriverError::Transient { .. }),
            "expected Transient on 503 attempt {attempt}, got {err:?}"
        );
    }
    assert_eq!(outage_hits.load(Ordering::SeqCst), 5);

    let open_err = outage_driver.list_raw_rules(&ctx).await.unwrap_err();
    assert!(
        matches!(open_err, DriverError::RateLimited { .. }),
        "expected RateLimited (CircuitOpen) after 5 consecutive 5xx failures, got {open_err:?}"
    );
    assert_eq!(
        outage_hits.load(Ordering::SeqCst),
        5,
        "CircuitOpen must short-circuit before making another HTTP request"
    );

    // 3. Neutral 4xx (e.g. 404 Not Found) must NOT trip the circuit breaker.
    let nf_hits = Arc::new(AtomicUsize::new(0));
    let nf_hits_bg = Arc::clone(&nf_hits);
    let not_found_srv = MockHttpServer::start(move |_req| {
        nf_hits_bg.fetch_add(1, Ordering::SeqCst);
        MockResponse::json(404, &json!({ "error": { "message": "not found" } }))
    })
    .await;
    let mut nf_cfg = GmailFiltersConfig::new(
        not_found_srv.base_url.clone(),
        HttpAuth::Bearer("tok_3".into()),
    );
    nf_cfg.transport = loopback_transport();
    let nf_driver = GmailFiltersDriver::new(nf_cfg);
    for attempt in 1..=6 {
        let err = nf_driver.list_raw_filters(&ctx).await.unwrap_err();
        assert!(
            matches!(err, DriverError::NotFound { .. }),
            "expected NotFound on 404 attempt {attempt}, got {err:?}"
        );
    }
    assert_eq!(
        nf_hits.load(Ordering::SeqCst),
        6,
        "neutral 404 responses must not trip circuit breaker"
    );
}
