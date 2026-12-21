#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AccountId, ActorKind, ContentFraming, E2eePolicy, EffectivePermissions, GuardrailConfig,
    Keyword, MessageId, PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId,
    ResourceScope, SearchExpr, SearchFilterField, SearchMode, SearchQueryAst, SendMode,
};
use drivers_mail::imap::bodystructure::parse_bodystructure;
use drivers_mail::imap::parse::{
    parse_list_line, validate_imap_flag, validate_imap_part_id, validate_imap_store_action,
    validate_imap_uid_set,
};
use drivers_mail::{
    DelegatedMailboxAuthMode, DetectedQuirkProfile, DirectHttpTransport, HttpMtaConfig,
    HttpMtaProvider, HttpMtaRelay, HttpRelayRequest, ImapAuth, ImapEndpointConfig,
    ImapMessageLocator, ImapMessageSink, ImapSession, ImapSmtpMailDriver, LineStream,
    LocalArchiveDriver, MailStream, Pop3Auth, Pop3Config, Pop3MailDriver, ServerVendor, SmtpAuth,
    SmtpClient, SmtpConfig, SmtpMtaRelay, SyncedImapMessage, TransportSecurity,
    build_delegated_xoauth2_initial_response, compile_imap_search,
};
use engine::{
    DriverError, DriverResult, GuardrailGate, MailDriver, MailOutboundVerifyInput, MessageMutation,
    MtaRelayDriver, OutboundDecision, OutboundSubmission, RawMimePayload, SentCopyPolicy,
    VerifiedOutbound,
};
use storage_core::{LocatorKind, StorageBundle};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::common::mock_imap::{MockImapMessage, MockImapServer, MockImapState};
use crate::common::mock_smtp::{MockSmtpServer, SmtpFaultMode};
use crate::common::{
    InMemoryStorage, direct_connector, make_ctx, sample_raw_mime_payload, seed_account,
};

async fn mint_ai_agent_verified_outbound(
    storage: &StorageBundle,
    account_id: AccountId,
    payload: RawMimePayload,
) -> VerifiedOutbound<RawMimePayload> {
    let _ = seed_account(storage, account_id).await;
    let now = Utc::now();
    let agent = Principal {
        id: PrincipalId::new_v7(),
        name: "test-ai-agent".to_owned(),
        actor_kind: ActorKind::AiAgent,
        token_hash: "hash_agent".to_owned(),
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        scope: ResourceScope {
            allowed_accounts: Some(BTreeSet::from([account_id])),
            ..ResourceScope::default()
        },
        send_mode: SendMode::Autonomous,
        guardrails: GuardrailConfig::default(),
        e2ee_policy: E2eePolicy::DecryptIfConfigured,
        content_framing: ContentFraming::StructuredJson,
        expires_at: None,
        revoked: false,
        created_at: now,
        updated_at: now,
    };
    storage.accounts.upsert_principal(&agent).await.unwrap();
    let effective = EffectivePermissions::intersect(
        &PolicyLayer::from_preset(PermissionPreset::Full),
        &PolicyLayer::from_preset(PermissionPreset::Full),
        PermissionSet::all(),
        &agent.policy,
    );
    let decision = GuardrailGate::verify_mail_outbound(
        storage,
        &agent,
        &effective,
        MailOutboundVerifyInput {
            account_id,
            submission: OutboundSubmission {
                raw_mime: payload,
                draft_id: None,
                idempotency_key: Some(format!("idem_agent_{}", uuid::Uuid::now_v7())),
                payload_sha256: String::new(),
                undo_send_secs: 0,
                send_at: None,
            },
            reply_target_safety: None,
            override_auto_reply_block: false,
        },
    )
    .await
    .expect("AI agent GuardrailGate verification should succeed");

    let witness = match decision {
        OutboundDecision::Verified(w) => GuardrailGate::into_raw_mime_witness(w),
        other => panic!("expected OutboundDecision::Verified, got {other:?}"),
    };
    assert!(
        witness.stamp_auto_submitted(),
        "AI agent witness must require RFC 3834 Auto-Submitted stamping"
    );
    witness
}

#[tokio::test]
async fn line_stream_enforces_strict_line_and_literal_bounds() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // Send a single chunk containing a 64-byte line terminated by \r\n.
        let oversized = format!("{}\r\n", "X".repeat(64));
        sock.write_all(oversized.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = LineStream::new(MailStream::Plain(tcp), Duration::from_secs(2));

    // Single-chunk line > max_len MUST be rejected even though `\n` is already buffered.
    let err = stream.read_line(32).await.unwrap_err();
    assert!(matches!(err, DriverError::Transport { ref detail } if detail.contains("maximum")));

    // Literal larger than max_len MUST be rejected BEFORE allocating memory.
    let lit_err = stream
        .read_exact_bytes_bounded(10_000_000_000, 1024)
        .await
        .unwrap_err();
    assert!(
        matches!(lit_err, DriverError::Transport { ref detail } if detail.contains("exceeds maximum"))
    );

    server.await.unwrap();
}

#[test]
fn xoauth2_and_imap_protocol_injection_defenses_block_all_vectors() {
    // Trailing CR/LF on shared_mailbox must NOT be silently stripped by trim().
    for bad_shared in ["billing@org.com\r\n", "\r\n", "billing@org.com\0extra"] {
        let err = build_delegated_xoauth2_initial_response(
            "alice@org.com",
            Some(bad_shared),
            "tok_123",
            DelegatedMailboxAuthMode::ExchangeSharedUser,
        );
        assert!(
            matches!(err, Err(DriverError::AuthRequired { .. })),
            "expected AuthRequired for shared_mailbox={bad_shared:?}, got {err:?}"
        );
    }

    // NUL byte in delegate_user or access_token must be rejected.
    assert!(matches!(
        build_delegated_xoauth2_initial_response(
            "alice\0@org.com",
            None,
            "tok_123",
            DelegatedMailboxAuthMode::ExchangeSharedUser,
        ),
        Err(DriverError::AuthRequired { .. })
    ));
    assert!(matches!(
        build_delegated_xoauth2_initial_response(
            "alice@org.com",
            None,
            "tok\x00123",
            DelegatedMailboxAuthMode::AuthzidDelegation,
        ),
        Err(DriverError::AuthRequired { .. })
    ));

    // IMAP flag, UID set, store action, and MIME part_id validators.
    assert!(validate_imap_flag("\\Seen").is_ok());
    assert!(validate_imap_flag("$Forwarded").is_ok());
    assert!(validate_imap_flag("\\Seen)\r\nC999 DELETE \"INBOX\"").is_err());
    assert!(validate_imap_flag("bad flag").is_err());
    assert!(validate_imap_flag("a\\b").is_err());

    assert!(validate_imap_uid_set("1,3:5,9:*").is_ok());
    assert!(validate_imap_uid_set("0").is_err());
    assert!(validate_imap_uid_set("1\r\nC99 LOGOUT").is_err());
    assert!(validate_imap_uid_set("1:2, ").is_err());

    assert!(validate_imap_store_action("+FLAGS.SILENT").is_ok());
    assert!(validate_imap_store_action("+FLAGS.SILENT (\\Deleted)\r\n").is_err());

    assert!(validate_imap_part_id("1.2").is_ok());
    assert!(validate_imap_part_id("2.1.MIME").is_ok());
    assert!(validate_imap_part_id("1..2").is_err());
    assert!(validate_imap_part_id(".1").is_err());
    assert!(validate_imap_part_id("1.").is_err());
    assert!(validate_imap_part_id("FOO").is_err());

    // IMAP search rejects trailing CR/LF in raw_query and leading backslash in KEYWORD.
    let profile = DetectedQuirkProfile::for_vendor(ServerVendor::Dovecot);
    let bad_raw = SearchQueryAst {
        raw_query: "invoice\r\n".to_owned(),
        mode: SearchMode::Server,
        expr: None,
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 10,
        cursor: None,
    };
    assert!(compile_imap_search(&bad_raw, &profile).is_err());

    let bad_label = SearchQueryAst {
        raw_query: String::new(),
        mode: SearchMode::Server,
        expr: Some(SearchExpr::Filter {
            field: SearchFilterField::Label,
            value: "\\Seen".to_owned(),
        }),
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 10,
        cursor: None,
    };
    assert!(compile_imap_search(&bad_label, &profile).is_err());

    // Escaped multi-byte UTF-8 inside quoted strings must NEVER panic on char boundaries.
    let bs_utf8 = r#"("TEXT" "PLAIN" ("NAME" "a\éb.txt") NIL NIL "7BIT" 10 1 NIL NIL NIL)"#;
    let parsed_bs = parse_bodystructure(bs_utf8).expect("UTF-8 escaped BODYSTRUCTURE parses");
    assert_eq!(parsed_bs.filename.as_deref(), Some("aéb.txt"));

    let list_utf8 = "* LIST (\\HasNoChildren) \"/\" \"Dossier\\é\"";
    let parsed_list = parse_list_line(list_utf8).expect("UTF-8 escaped LIST parses");
    assert_eq!(parsed_list.name, "Dossieré");

    // Deeply nested BODYSTRUCTURE (> 64 levels) fails safely without stack overflow.
    let deep = format!("{}{}", "(".repeat(80), ")".repeat(80));
    assert!(parse_bodystructure(&deep).is_none());

    // Locator with `::` inside mailbox name and `<mailbox>/<uidvalidity>:<uid>` both round-trip; uid=0 is rejected.
    let loc = ImapMessageLocator::parse("Work::2026::1001::42").unwrap();
    assert_eq!(loc.mailbox, "Work::2026");
    assert_eq!(loc.uid_validity, 1001);
    assert_eq!(loc.uid, 42);
    assert_eq!(ImapMessageLocator::parse(&loc.to_remote_id()).unwrap(), loc);
    let slash_loc = ImapMessageLocator::parse("Work/2026/1001:42").unwrap();
    assert_eq!(slash_loc.mailbox, "Work/2026");
    assert_eq!(slash_loc.uid_validity, 1001);
    assert_eq!(slash_loc.uid, 42);
    assert_eq!(slash_loc.to_composite_slash_id(), "Work/2026/1001:42");
    assert_eq!(
        ImapMessageLocator::parse(&slash_loc.to_composite_slash_id()).unwrap(),
        slash_loc
    );
    assert!(ImapMessageLocator::parse("INBOX::1001::0").is_err());
    assert!(ImapMessageLocator::parse("INBOX/1001:0").is_err());
}

#[tokio::test]
async fn imap_rejects_flag_injection_preauth_downgrade_and_uidvalidity_mismatch() {
    let ctx = make_ctx(AccountId::new_v7());

    // 1. Plaintext * PREAUTH greeting MUST be rejected when TransportSecurity::StartTls is required.
    let preauth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let preauth_port = preauth_listener.local_addr().unwrap().port();
    let preauth_srv = tokio::spawn(async move {
        let (mut sock, _) = preauth_listener.accept().await.unwrap();
        sock.write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] Hijacked\r\n")
            .await
            .unwrap();
        sock.flush().await.unwrap();
    });
    let preauth_cfg = ImapEndpointConfig {
        host: "127.0.0.1".to_owned(),
        port: preauth_port,
        security: TransportSecurity::StartTls,
        auth: ImapAuth::Password {
            username: "u".to_owned(),
            password: "p".to_owned(),
        },
        shared_mailbox: None,
        delegated_auth_mode: None,
        io_timeout_ms: 2_000,
        quirk_override: None,
    };
    let preauth_err = ImapSession::connect(&preauth_cfg, direct_connector().as_ref(), &ctx)
        .await
        .err()
        .expect("plaintext PREAUTH under StartTls must fail");
    assert!(preauth_err.to_string().contains("PREAUTH"));
    preauth_srv.await.unwrap();

    // 2. Custom keyword injection rejected before hitting wire, AND UIDVALIDITY change
    //    notifies sink to purge stale UIDs and blocks stale-epoch purge_message!
    let mut state = MockImapState::default();
    state
        .mailboxes
        .get_mut("INBOX")
        .unwrap()
        .messages
        .push(MockImapMessage {
            uid: 10,
            modseq: 1,
            flags: vec![],
            raw_mime: b"Subject: One\r\n\r\nBody\r\n".to_vec(),
            bodystructure: None,
            parts: Default::default(),
            gm_msgid: None,
            gm_thrid: None,
        });
    let server = MockImapServer::start(state).await;

    #[derive(Default)]
    struct VanishRecorder(Mutex<Vec<(String, u32, Vec<u32>)>>);
    #[async_trait]
    impl ImapMessageSink for VanishRecorder {
        async fn on_message_synced(&self, _msg: SyncedImapMessage) -> DriverResult<()> {
            Ok(())
        }
        async fn on_messages_vanished(
            &self,
            mailbox: &str,
            uid_validity: u32,
            uids: &[u32],
        ) -> DriverResult<()> {
            self.0
                .lock()
                .unwrap()
                .push((mailbox.to_owned(), uid_validity, uids.to_vec()));
            Ok(())
        }
    }

    let sink = Arc::new(VanishRecorder::default());
    let driver = ImapSmtpMailDriver::with_connector(
        ImapEndpointConfig {
            host: "127.0.0.1".to_owned(),
            port: server.port,
            security: TransportSecurity::Plaintext,
            auth: ImapAuth::Password {
                username: "alice".to_owned(),
                password: "pw".to_owned(),
            },
            shared_mailbox: None,
            delegated_auth_mode: None,
            io_timeout_ms: 5_000,
            quirk_override: None,
        },
        None,
        direct_connector(),
    )
    .with_sink(Arc::clone(&sink) as Arc<dyn ImapMessageSink>);

    // Flag injection must fail with InvalidInput.
    let inj_err = driver
        .mutate_message(
            &ctx,
            "INBOX::1001::10",
            &MessageMutation {
                add_keywords: vec![Keyword::Custom(
                    "\\Seen)\r\nC999 DELETE \"INBOX\"".to_owned(),
                )],
                ..MessageMutation::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(inj_err, DriverError::InvalidInput { .. }));

    // Initial sync records UID 10 under UIDVALIDITY 1001.
    let batch1 = driver.sync_delta(&ctx, None).await.unwrap();
    assert_eq!(batch1.upserted_count, 1);

    // Server rotates UIDVALIDITY 1001 -> 2002 with a brand-new message UID 1.
    {
        let mut st = server.state.lock().unwrap();
        let inbox = st.mailboxes.get_mut("INBOX").unwrap();
        inbox.uid_validity = 2002;
        inbox.messages.clear();
        inbox.messages.push(MockImapMessage {
            uid: 1,
            modseq: 2,
            flags: vec![],
            raw_mime: b"Subject: Fresh\r\n\r\nNew epoch\r\n".to_vec(),
            bodystructure: None,
            parts: Default::default(),
            gm_msgid: None,
            gm_thrid: None,
        });
    }

    // Stale-epoch purge_message MUST fail closed with CursorExpired!
    let stale_err = driver
        .purge_message(&ctx, "INBOX::1001::1")
        .await
        .unwrap_err();
    assert!(
        matches!(stale_err, DriverError::CursorExpired { .. }),
        "expected DriverError::CursorExpired on UIDVALIDITY mismatch, got {stale_err:?}"
    );
    assert!(!stale_err.is_retryable());

    // Delta sync MUST notify sink of vanished UID 10 from old epoch 1001 and resync UID 1!
    let batch2 = driver
        .sync_delta(&ctx, batch1.next_checkpoint.as_deref())
        .await
        .unwrap();
    assert_eq!(batch2.deleted_count, 1);
    assert_eq!(batch2.upserted_count, 1);
    assert_eq!(
        sink.0.lock().unwrap().as_slice(),
        &[("INBOX".to_owned(), 1001, vec![10])]
    );
}

#[tokio::test]
async fn smtp_blocks_ehlo_authzid_and_envelope_injection() {
    let server = MockSmtpServer::start(vec!["AUTH PLAIN".to_owned()], SmtpFaultMode::None).await;
    let storage = InMemoryStorage::new().into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = make_ctx(account_id);

    // 1. EHLO CRLF injection rejected.
    let bad_ehlo = SmtpClient::with_connector(
        SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: server.port,
            security: TransportSecurity::Plaintext,
            auth: SmtpAuth::None,
            shared_mailbox: None,
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "evil.com\r\nRSET".to_owned(),
            request_dsn: false,
            io_timeout_ms: 2_000,
        },
        direct_connector(),
    );
    assert!(matches!(
        bad_ehlo.test_connection(&ctx).await,
        Err(DriverError::InvalidInput { .. })
    ));

    // 2. AUTH PLAIN authzid (shared_mailbox) NUL byte injection rejected.
    let bad_authzid = SmtpClient::with_connector(
        SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: server.port,
            security: TransportSecurity::Plaintext,
            auth: SmtpAuth::Plain {
                username: "alice".to_owned(),
                password: "pw".to_owned(),
            },
            shared_mailbox: Some("shared\0injected".to_owned()),
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "corvus.test".to_owned(),
            request_dsn: false,
            io_timeout_ms: 2_000,
        },
        direct_connector(),
    );
    assert!(matches!(
        bad_authzid.test_connection(&ctx).await,
        Err(DriverError::AuthRequired { .. })
    ));

    // 3. Envelope `MAIL FROM` whitespace / ESMTP parameter injection rejected at SMTP layer.
    let relay = SmtpMtaRelay::with_connector(
        SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: server.port,
            security: TransportSecurity::Plaintext,
            auth: SmtpAuth::None,
            shared_mailbox: None,
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "corvus.test".to_owned(),
            request_dsn: false,
            io_timeout_ms: 2_000,
        },
        direct_connector(),
    );
    let mut payload = sample_raw_mime_payload("Test", "Hi", SentCopyPolicy::None);
    payload.from.address = "alice@example.com RET=FULL".to_owned();
    let witness = mint_ai_agent_verified_outbound(&storage, account_id, payload).await;
    assert!(matches!(
        relay.send_raw(&ctx, witness).await,
        Err(DriverError::InvalidInput { .. })
    ));

    // 4. Valid AI-agent outbound via SmtpMtaRelay transmits Auto-Submitted: auto-generated.
    let ok_witness = mint_ai_agent_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("Agent SMTP", "Automated body", SentCopyPolicy::None),
    )
    .await;
    relay.send_raw(&ctx, ok_witness).await.unwrap();
    let sent_body = server.state.lock().unwrap().received_bodies[0].clone();
    assert!(
        sent_body.contains("Auto-Submitted: auto-generated\r\n"),
        "SmtpMtaRelay MUST transmit Auto-Submitted: auto-generated:\n{sent_body}"
    );
}

#[tokio::test]
async fn auto_submitted_stamping_http_ambiguous_send_and_secret_redaction() {
    let storage = InMemoryStorage::new().into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = make_ctx(account_id);

    // 1. Capture HTTP bodies across all 4 providers for an AI Agent witness ->
    //    ALL 4 MUST transmit Auto-Submitted: auto-generated!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_clone = Arc::clone(&captured);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    cap.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
                let body = r#"{"id":"auto_1"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let direct_http = Arc::new(DirectHttpTransport::new());
    for provider in [
        HttpMtaProvider::Resend,
        HttpMtaProvider::Postmark,
        HttpMtaProvider::Mailgun,
        HttpMtaProvider::SesCompatible,
    ] {
        let relay = HttpMtaRelay::with_transport(
            HttpMtaConfig {
                provider,
                base_url: format!("http://127.0.0.1:{port}"),
                api_key: "super_secret_key_xyz".to_owned(),
                domain: Some("mg.example.com".to_owned()),
            },
            direct_http.clone(),
        );
        let witness = mint_ai_agent_verified_outbound(
            &storage,
            account_id,
            sample_raw_mime_payload("Agent Auto", "Hello from AI", SentCopyPolicy::None),
        )
        .await;
        relay.send_raw(&ctx, witness).await.unwrap();

        let last_req = captured.lock().unwrap().last().unwrap().clone();
        match provider {
            HttpMtaProvider::Resend | HttpMtaProvider::Postmark => {
                assert!(
                    last_req.contains("Auto-Submitted") && last_req.contains("auto-generated"),
                    "{provider:?} MUST stamp Auto-Submitted: auto-generated in JSON headers:\n{last_req}"
                );
            }
            HttpMtaProvider::Mailgun | HttpMtaProvider::SesCompatible => {
                let body_json = last_req.split("\r\n\r\n").nth(1).unwrap();
                let val: serde_json::Value = serde_json::from_str(body_json).unwrap();
                let b64 = val
                    .get("raw_mime_base64")
                    .or_else(|| val.pointer("/Content/Raw/Data"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap();
                let decoded = String::from_utf8(BASE64_STANDARD.decode(b64).unwrap()).unwrap();
                assert!(
                    decoded.contains("Auto-Submitted: auto-generated"),
                    "{provider:?} raw MIME MUST contain Auto-Submitted: auto-generated"
                );
            }
        }
    }
    srv.abort();

    // 2. Secret redaction & Mailgun domain path traversal defense.
    let err_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let err_port = err_listener.local_addr().unwrap().port();
    let secret = "sk_live_never_leak_999";
    let basic = BASE64_STANDARD.encode(format!("api:{secret}"));
    let basic_for_srv = basic.clone();
    let err_srv = tokio::spawn(async move {
        let (mut sock, _) = err_listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        let body = format!("Unauthorized token={secret} basic={basic_for_srv}");
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });
    let leak_relay = HttpMtaRelay::with_transport(
        HttpMtaConfig {
            provider: HttpMtaProvider::Resend,
            base_url: format!("http://127.0.0.1:{err_port}"),
            api_key: secret.to_owned(),
            domain: None,
        },
        direct_http.clone(),
    );
    let auth_err = leak_relay.test_connection(&ctx).await.unwrap_err();
    let err_text = auth_err.to_string();
    assert!(!err_text.contains(secret), "API key leaked: {err_text}");
    assert!(!err_text.contains(&basic), "Basic auth leaked: {err_text}");
    assert!(err_text.contains("[REDACTED]"));
    err_srv.await.unwrap();

    // Mailgun path traversal domain rejected.
    let bad_mg = HttpMtaRelay::with_transport(
        HttpMtaConfig {
            provider: HttpMtaProvider::Mailgun,
            base_url: "https://api.mailgun.net".to_owned(),
            api_key: "key_1".to_owned(),
            domain: Some("../../evil?x=1".to_owned()),
        },
        direct_http,
    );
    let w_mg = mint_ai_agent_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("MG", "Body", SentCopyPolicy::None),
    )
    .await;
    assert!(matches!(
        bad_mg.send_raw(&ctx, w_mg).await,
        Err(DriverError::InvalidInput { .. })
    ));

    // 3. Post-dispatch timeout/drop on HTTP POST MUST map to AmbiguousSend, while GET maps to Transient!
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_port = stall_listener.local_addr().unwrap().port();
    let stall_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = stall_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                // Hold connection open past client timeout without replying.
                tokio::time::sleep(Duration::from_secs(2)).await;
            });
        }
    });
    let short_http = Arc::new(DirectHttpTransport::with_timeout(Duration::from_millis(
        120,
    )));
    let stall_relay = HttpMtaRelay::with_transport(
        HttpMtaConfig {
            provider: HttpMtaProvider::Resend,
            base_url: format!("http://127.0.0.1:{stall_port}"),
            api_key: "key_123".to_owned(),
            domain: None,
        },
        short_http,
    );
    let w_stall = mint_ai_agent_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload("Stall", "Body", SentCopyPolicy::None),
    )
    .await;
    let post_err = stall_relay.send_raw(&ctx, w_stall).await.unwrap_err();
    assert!(
        matches!(post_err, DriverError::AmbiguousSend { .. }),
        "post-dispatch HTTP POST timeout MUST return AmbiguousSend, got {post_err:?}"
    );
    let get_err = stall_relay.test_connection(&ctx).await.unwrap_err();
    assert!(
        matches!(get_err, DriverError::Transient { .. }),
        "idempotent GET timeout should return Transient, got {get_err:?}"
    );
    stall_srv.abort();
}

#[tokio::test]
async fn pop3_xoauth2_error_challenge_returns_auth_required() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"+OK ready\r\n").await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await.unwrap();
        // Send non-empty XOAUTH2 error challenge; expect empty CRLF ack before -ERR.
        sock.write_all(b"+ eyJzdGF0dXMiOiI0MDEifQ==\r\n")
            .await
            .unwrap();
        let n = sock.read(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            b"\r\n",
            "client must send empty CRLF on error challenge"
        );
        sock.write_all(b"-ERR invalid token\r\n").await.unwrap();
    });

    let driver = Pop3MailDriver::with_connector(
        Pop3Config {
            host: "127.0.0.1".to_owned(),
            port,
            security: TransportSecurity::Plaintext,
            auth: Pop3Auth::XOAuth2 {
                username: "alice@example.com".to_owned(),
                access_token: "expired_tok".to_owned(),
            },
            delete_after_fetch: false,
            top_preview_lines: None,
            batch_limit: 10,
            io_timeout_ms: 2_000,
        },
        None,
        direct_connector(),
    );
    let err = driver
        .sync_containers(&make_ctx(AccountId::new_v7()))
        .await
        .unwrap_err();
    assert!(matches!(err, DriverError::AuthRequired { .. }));
    srv.await.unwrap();
}

#[tokio::test]
async fn local_archive_enforces_account_isolation_and_decrements_all_cas_refs() {
    let storage = InMemoryStorage::new().into_bundle();
    let acc_a = AccountId::new_v7();
    let acc_b = AccountId::new_v7();
    let ctx_a = make_ctx(acc_a);
    let ctx_b = make_ctx(acc_b);

    let driver_a =
        LocalArchiveDriver::new(acc_a, Arc::clone(&storage.mail), Arc::clone(&storage.blobs));
    let driver_b =
        LocalArchiveDriver::new(acc_b, Arc::clone(&storage.mail), Arc::clone(&storage.blobs));

    let raw = Bytes::from_static(
        b"From: a@example.com\r\n\
          To: b@example.com\r\n\
          Subject: Confidential\r\n\
          MIME-Version: 1.0\r\n\
          Content-Type: multipart/mixed; boundary=\"B1\"\r\n\r\n\
          --B1\r\nContent-Type: text/plain\r\n\r\nSecret body\r\n\
          --B1\r\nContent-Type: text/plain; name=\"doc.txt\"\r\n\
          Content-Disposition: attachment; filename=\"doc.txt\"\r\n\r\nTOP-SECRET-ATT\r\n\
          --B1--\r\n",
    );

    let msg_id_a = driver_a
        .append_raw_message(&ctx_a, "Archive", raw, &[])
        .await
        .unwrap();
    let draft_a = driver_a
        .upsert_draft(
            &ctx_a,
            None,
            Bytes::from_static(b"Subject: Private\r\n\r\nX"),
        )
        .await
        .unwrap();

    // Find raw MIME and attachment SHA-256 hashes from Account A's records.
    let parsed_mid: MessageId = msg_id_a.strip_prefix("local:").unwrap().parse().unwrap();
    let msg_loc = storage
        .mail
        .get_locator_by_entity(acc_a, LocatorKind::Message, &parsed_mid.to_string())
        .await
        .unwrap()
        .unwrap();
    let raw_sha = msg_loc.secondary_key.unwrap();
    let att_sha = storage
        .mail
        .list_attachments_for_message(parsed_mid)
        .await
        .unwrap()[0]
        .blob_sha256
        .clone()
        .unwrap();
    let draft_sha = draft_a.etag_or_modseq.clone().unwrap();

    // 1. Account B CANNOT read Account A's blob via `cas:<sha256>` OR `local:<id>`!
    assert!(matches!(
        driver_b
            .fetch_raw_message(&ctx_b, &format!("cas:{raw_sha}"))
            .await,
        Err(DriverError::NotFound { .. })
    ));
    assert!(matches!(
        driver_b.fetch_raw_message(&ctx_b, &msg_id_a).await,
        Err(DriverError::NotFound { .. })
    ));

    // 2. Account B CANNOT overwrite or delete Account A's draft!
    assert!(matches!(
        driver_b
            .upsert_draft(
                &ctx_b,
                Some(&draft_a.remote_id),
                Bytes::from_static(b"Hijack")
            )
            .await,
        Err(DriverError::NotFound { .. })
    ));
    assert!(matches!(
        driver_b.delete_draft(&ctx_b, &draft_a.remote_id).await,
        Err(DriverError::NotFound { .. })
    ));

    // 3. Mismatched ctx.account_id is rejected on Account A's driver.
    assert!(matches!(
        driver_a.sync_containers(&ctx_b).await,
        Err(DriverError::NotFound { .. })
    ));

    // 4. Purging message decrements CAS ref counts for BOTH raw MIME and attachment blobs!
    driver_a.purge_message(&ctx_a, &msg_id_a).await.unwrap();
    assert_eq!(
        storage
            .blobs
            .stat(&raw_sha)
            .await
            .unwrap()
            .unwrap()
            .ref_count,
        0
    );
    assert_eq!(
        storage
            .blobs
            .stat(&att_sha)
            .await
            .unwrap()
            .unwrap()
            .ref_count,
        0
    );

    // 5. Deleting draft decrements draft CAS ref count!
    driver_a
        .delete_draft(&ctx_a, &draft_a.remote_id)
        .await
        .unwrap();
    assert_eq!(
        storage
            .blobs
            .stat(&draft_sha)
            .await
            .unwrap()
            .unwrap()
            .ref_count,
        0
    );
}

#[test]
fn auth_and_relay_debug_impls_redact_secrets() {
    let imap_pw = ImapAuth::Password {
        username: "imap-user@example.com".to_owned(),
        password: "imap-super-secret-password".to_owned(),
    };
    let imap_pw_dbg = format!("{imap_pw:?}");
    assert!(imap_pw_dbg.contains("imap-user@example.com"));
    assert!(imap_pw_dbg.contains("[REDACTED]"));
    assert!(!imap_pw_dbg.contains("imap-super-secret-password"));

    let imap_oauth = ImapAuth::XOAuth2 {
        username: "imap-oauth@example.com".to_owned(),
        access_token: "imap-secret-bearer-token".to_owned(),
    };
    let imap_oauth_dbg = format!("{imap_oauth:?}");
    assert!(imap_oauth_dbg.contains("imap-oauth@example.com"));
    assert!(imap_oauth_dbg.contains("[REDACTED]"));
    assert!(!imap_oauth_dbg.contains("imap-secret-bearer-token"));

    let pop3_pw = Pop3Auth::UserPass {
        username: "pop3-user@example.com".to_owned(),
        password: "pop3-super-secret-password".to_owned(),
    };
    let pop3_pw_dbg = format!("{pop3_pw:?}");
    assert!(pop3_pw_dbg.contains("pop3-user@example.com"));
    assert!(pop3_pw_dbg.contains("[REDACTED]"));
    assert!(!pop3_pw_dbg.contains("pop3-super-secret-password"));

    let pop3_oauth = Pop3Auth::XOAuth2 {
        username: "pop3-oauth@example.com".to_owned(),
        access_token: "pop3-secret-bearer-token".to_owned(),
    };
    let pop3_oauth_dbg = format!("{pop3_oauth:?}");
    assert!(pop3_oauth_dbg.contains("pop3-oauth@example.com"));
    assert!(pop3_oauth_dbg.contains("[REDACTED]"));
    assert!(!pop3_oauth_dbg.contains("pop3-secret-bearer-token"));

    assert_eq!(format!("{:?}", SmtpAuth::None), "None");

    let smtp_plain = SmtpAuth::Plain {
        username: "smtp-plain@example.com".to_owned(),
        password: "smtp-plain-secret-password".to_owned(),
    };
    let smtp_plain_dbg = format!("{smtp_plain:?}");
    assert!(smtp_plain_dbg.contains("smtp-plain@example.com"));
    assert!(smtp_plain_dbg.contains("[REDACTED]"));
    assert!(!smtp_plain_dbg.contains("smtp-plain-secret-password"));

    let smtp_login = SmtpAuth::Login {
        username: "smtp-login@example.com".to_owned(),
        password: "smtp-login-secret-password".to_owned(),
    };
    let smtp_login_dbg = format!("{smtp_login:?}");
    assert!(smtp_login_dbg.contains("smtp-login@example.com"));
    assert!(smtp_login_dbg.contains("[REDACTED]"));
    assert!(!smtp_login_dbg.contains("smtp-login-secret-password"));

    let smtp_oauth = SmtpAuth::XOAuth2 {
        username: "smtp-oauth@example.com".to_owned(),
        access_token: "smtp-secret-bearer-token".to_owned(),
    };
    let smtp_oauth_dbg = format!("{smtp_oauth:?}");
    assert!(smtp_oauth_dbg.contains("smtp-oauth@example.com"));
    assert!(smtp_oauth_dbg.contains("[REDACTED]"));
    assert!(!smtp_oauth_dbg.contains("smtp-secret-bearer-token"));

    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".to_owned(),
        "Bearer resend-secret-1".to_owned(),
    );
    headers.insert(
        "X-Postmark-Server-Token".to_owned(),
        "pm-server-secret-2".to_owned(),
    );
    headers.insert("X-API-Key".to_owned(), "x-api-secret-3".to_owned());
    headers.insert("Api-Key".to_owned(), "api-key-secret-4".to_owned());
    headers.insert(
        "PROXY-AUTHORIZATION".to_owned(),
        "Basic proxy-secret-5".to_owned(),
    );
    headers.insert("X-Request-Id".to_owned(), "req-safe-visible".to_owned());

    let req = HttpRelayRequest {
        method: reqwest::Method::POST,
        url: url::Url::parse("https://api.example.com/emails").unwrap(),
        headers,
        content_type: "application/json".to_owned(),
        body: b"{\"secret_body\":true}".to_vec(),
    };
    let req_dbg = format!("{req:?}");
    for secret in [
        "resend-secret-1",
        "pm-server-secret-2",
        "x-api-secret-3",
        "api-key-secret-4",
        "proxy-secret-5",
    ] {
        assert!(
            !req_dbg.contains(secret),
            "HttpRelayRequest Debug leaked sensitive header secret '{secret}': {req_dbg}"
        );
    }
    assert!(req_dbg.contains("[REDACTED]"));
    assert!(req_dbg.contains("X-Request-Id"));
    assert!(req_dbg.contains("req-safe-visible"));
}
