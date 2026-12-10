#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use core_model::{
    AccountId, SearchExpr, SearchFilterField, SearchMode, SearchQueryAst, StandardContainerRole,
};
use drivers_mail::imap::bodystructure::parse_bodystructure;
use drivers_mail::{
    DelegatedMailboxAuthMode, DetectedQuirkProfile, ImapAuth, ImapEndpointConfig, ImapSession,
    Pop3Auth, Pop3Config, Pop3MailDriver, QuirkDetector, ServerSentCopyPolicy, ServerVendor,
    SmtpAuth, SmtpClient, SmtpConfig, TransportSecurity, build_delegated_xoauth2_initial_response,
    compile_imap_search, resolve_container_role,
};
use engine::{DriverError, MailDriver};
use mime_context::mime_plan::MimePlan;

use crate::common::mock_imap::{MockImapServer, MockImapState};
use crate::common::mock_pop3::MockPop3Server;
use crate::common::mock_smtp::{MockSmtpServer, SmtpFaultMode};
use crate::common::{direct_connector, make_ctx};

#[test]
fn quirk_detector_identifies_all_major_server_vendors() {
    let empty_id = BTreeMap::new();

    // Exchange Online / M365
    let ex_caps: BTreeSet<String> = [
        "IMAP4rev1",
        "MOVE",
        "UIDPLUS",
        "IDLE",
        "AUTH=XOAUTH2",
        "SASL-IR",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    let ex = QuirkDetector::detect(
        "* OK The Microsoft Exchange IMAP4 service is ready.",
        &empty_id,
        &ex_caps,
        Some("outlook.office365.com"),
    );
    assert_eq!(ex.vendor, ServerVendor::ExchangeOnline);
    assert_eq!(
        ex.sent_copy_policy,
        ServerSentCopyPolicy::ImplicitServerCopy
    );
    assert_eq!(
        ex.delegated_auth_mode,
        DelegatedMailboxAuthMode::ExchangeSharedUser
    );
    assert!(ex.supports_move);
    assert!(ex.supports_uidplus);
    assert!(ex.supports_xoauth2);

    // Gmail IMAP
    let gm_caps: BTreeSet<String> = [
        "IMAP4rev1",
        "X-GM-EXT-1",
        "CONDSTORE",
        "MOVE",
        "UIDPLUS",
        "SPECIAL-USE",
        "UTF8=ACCEPT",
        "AUTH=XOAUTH2",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    let gm = QuirkDetector::detect(
        "* OK Gimap ready for requests from 1.2.3.4",
        &empty_id,
        &gm_caps,
        Some("imap.gmail.com"),
    );
    assert_eq!(gm.vendor, ServerVendor::Gmail);
    assert_eq!(
        gm.sent_copy_policy,
        ServerSentCopyPolicy::ImplicitServerCopy
    );
    assert!(gm.supports_gmail_extensions);
    assert!(gm.supports_condstore);
    assert!(!gm.supports_qresync);

    // Proton Mail Bridge
    let proton_caps: BTreeSet<String> = ["IMAP4rev1", "MOVE", "UIDPLUS", "IDLE", "CONDSTORE"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    let proton = QuirkDetector::detect(
        "* OK ProtonMail Bridge IMAP ready",
        &empty_id,
        &proton_caps,
        Some("127.0.0.1"),
    );
    assert_eq!(proton.vendor, ServerVendor::ProtonMailBridge);
    assert_eq!(
        proton.sent_copy_policy,
        ServerSentCopyPolicy::ImplicitServerCopy
    );
    // Safety override disables QRESYNC/CONDSTORE on Proton Bridge.
    assert!(!proton.supports_condstore);
    assert!(!proton.supports_qresync);

    // Dovecot
    let dovecot_caps: BTreeSet<String> = ["IMAP4rev2", "CONDSTORE", "QRESYNC", "LIST-STATUS"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    let dovecot = QuirkDetector::detect(
        "* OK Dovecot ready.",
        &empty_id,
        &dovecot_caps,
        Some("mail.example.org"),
    );
    assert_eq!(dovecot.vendor, ServerVendor::Dovecot);
    assert_eq!(dovecot.sent_copy_policy, ServerSentCopyPolicy::ClientAppend);
    assert!(dovecot.supports_imap4rev2);
    assert!(dovecot.supports_qresync);
    assert!(dovecot.supports_list_status);
    assert!(dovecot.supports_move);

    // Fastmail / Cyrus
    let mut cyrus_id = BTreeMap::new();
    cyrus_id.insert("name".to_owned(), "Cyrus IMAPD".to_owned());
    let cyrus = QuirkDetector::detect(
        "* OK Cyrus IMAP server ready",
        &cyrus_id,
        &dovecot_caps,
        Some("imap.fastmail.com"),
    );
    assert_eq!(cyrus.vendor, ServerVendor::FastmailCyrus);
    assert_eq!(cyrus.sent_copy_policy, ServerSentCopyPolicy::ClientAppend);

    // Generic minimal RFC 3501 server
    let generic_caps: BTreeSet<String> = ["IMAP4rev1"].into_iter().map(ToOwned::to_owned).collect();
    let generic = QuirkDetector::detect("* OK Ready", &empty_id, &generic_caps, None);
    assert_eq!(generic.vendor, ServerVendor::Generic);
    assert_eq!(generic.sent_copy_policy, ServerSentCopyPolicy::ClientAppend);
    assert!(!generic.supports_move);
    assert!(!generic.supports_qresync);
}

#[test]
fn m365_delegated_shared_mailbox_xoauth2_formatting_and_injection_defense() {
    // Exchange Online format: user=<shared@org.com>\x01auth=Bearer <token>\x01\x01
    let ex_b64 = build_delegated_xoauth2_initial_response(
        "alice@org.com",
        Some("support@org.com"),
        "tok_delegate_123",
        DelegatedMailboxAuthMode::ExchangeSharedUser,
    )
    .unwrap();
    let ex_raw = String::from_utf8(BASE64_STANDARD.decode(ex_b64).unwrap()).unwrap();
    assert_eq!(
        ex_raw,
        "user=support@org.com\x01auth=Bearer tok_delegate_123\x01\x01"
    );

    // Authzid delegation format
    let az_b64 = build_delegated_xoauth2_initial_response(
        "alice@org.com",
        Some("support@org.com"),
        "tok_delegate_123",
        DelegatedMailboxAuthMode::AuthzidDelegation,
    )
    .unwrap();
    let az_raw = String::from_utf8(BASE64_STANDARD.decode(az_b64).unwrap()).unwrap();
    assert_eq!(
        az_raw,
        "user=alice@org.com\x01authzid=support@org.com\x01auth=Bearer tok_delegate_123\x01\x01"
    );

    // Injection defense rejects CR/LF/SOH
    let injected = build_delegated_xoauth2_initial_response(
        "alice@org.com",
        Some("support@org.com\r\nLOGOUT"),
        "tok_123",
        DelegatedMailboxAuthMode::ExchangeSharedUser,
    );
    assert!(matches!(injected, Err(DriverError::AuthRequired { .. })));
}

#[test]
fn bodystructure_integrates_with_mime_plan_selective_fetching() {
    // Multipart/mixed containing multipart/alternative (1.1 text/plain, 1.2 text/html)
    // plus a large 12 MiB PDF attachment at section 2.
    let raw_bs = r#"(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "QUOTED-PRINTABLE" 256 10 NIL NIL NIL)("TEXT" "HTML" ("CHARSET" "UTF-8") NIL NIL "QUOTED-PRINTABLE" 1024 25 NIL NIL NIL) "ALTERNATIVE")("APPLICATION" "PDF" ("NAME" "report.pdf") NIL NIL "BASE64" 12582912 NIL ("ATTACHMENT" ("FILENAME" "report.pdf")) NIL) "MIXED""#;
    let wrapped = format!("({raw_bs})");
    let root = parse_bodystructure(&wrapped).expect("valid multipart BODYSTRUCTURE");
    assert_eq!(root.mime_type, "multipart/mixed");
    assert_eq!(root.children.len(), 2);

    let plan = MimePlan::from_body_structure(&root, 5 * 1024 * 1024);
    assert!(!plan.whole_body);
    assert_eq!(plan.fetch_sections.len(), 2);
    assert_eq!(plan.deferred_attachments.len(), 1);
    assert_eq!(plan.deferred_attachments[0].section_id, "2");

    let fetch_items = plan.imap_fetch_items();
    assert!(fetch_items.iter().any(|i| i == "BODY.PEEK[1.1]"));
    assert!(fetch_items.iter().any(|i| i == "BODY.PEEK[1.2]"));
    assert!(!fetch_items.iter().any(|i| i == "BODY.PEEK[2]"));
}

#[test]
fn special_use_and_localized_folder_role_resolution() {
    assert_eq!(
        resolve_container_role(&["\\Sent".to_owned()], "CustomOutbox"),
        Some(StandardContainerRole::Sent)
    );
    assert_eq!(
        resolve_container_role(&[], "Gesendete Elemente"),
        Some(StandardContainerRole::Sent)
    );
    assert_eq!(
        resolve_container_role(&[], "Brouillons"),
        Some(StandardContainerRole::Drafts)
    );
    assert_eq!(
        resolve_container_role(&[], "Papelera"),
        Some(StandardContainerRole::Trash)
    );
    assert_eq!(
        resolve_container_role(&[], "[Gmail]/All Mail"),
        Some(StandardContainerRole::All)
    );
    assert_eq!(
        resolve_container_role(&[], "迷惑メール"),
        Some(StandardContainerRole::Junk)
    );
}

#[test]
fn imap_search_compiler_handles_boolean_filters_utf8_and_gmail_raw() {
    let query = SearchQueryAst {
        raw_query: String::new(),
        mode: SearchMode::Server,
        expr: Some(SearchExpr::And {
            children: vec![
                SearchExpr::Filter {
                    field: SearchFilterField::From,
                    value: "alice@example.com".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::IsUnread,
                    value: "true".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::After,
                    value: "2026-01-15".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::LargerThan,
                    value: "2MB".to_owned(),
                },
                SearchExpr::Or {
                    children: vec![
                        SearchExpr::Term {
                            value: "résumé".to_owned(),
                        },
                        SearchExpr::Filter {
                            field: SearchFilterField::Subject,
                            value: "Invoice".to_owned(),
                        },
                    ],
                },
            ],
        }),
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 25,
        cursor: None,
    };

    let compiled = compile_imap_search(
        &query,
        &DetectedQuirkProfile::for_vendor(ServerVendor::Dovecot),
    )
    .unwrap();
    assert!(compiled.requires_utf8_charset);
    assert!(compiled.criteria.contains("FROM \"alice@example.com\""));
    assert!(compiled.criteria.contains("UNSEEN"));
    assert!(compiled.criteria.contains("SINCE 15-Jan-2026"));
    assert!(compiled.criteria.contains("LARGER 2097152"));
    assert!(
        compiled
            .criteria
            .contains("OR (TEXT \"résumé\") (SUBJECT \"Invoice\")")
    );

    // Gmail raw query shortcut
    let raw_q = SearchQueryAst {
        raw_query: "has:attachment from:bob".to_owned(),
        mode: SearchMode::Server,
        expr: None,
        account_ids: Vec::new(),
        profile_id: None,
        include_spam_trash: false,
        limit: 10,
        cursor: None,
    };
    let gm_compiled = compile_imap_search(
        &raw_q,
        &DetectedQuirkProfile::for_vendor(ServerVendor::Gmail),
    )
    .unwrap();
    assert_eq!(gm_compiled.criteria, "X-GM-RAW \"has:attachment from:bob\"");
}

#[tokio::test]
async fn cve_2021_3618_pre_starttls_injection_guard_blocks_imap_smtp_and_pop3() {
    let ctx = make_ctx(AccountId::new_v7());
    let connector = direct_connector();

    // 1. IMAP STARTTLS with coalesced trailing plaintext injection
    let imap_server = MockImapServer::start(MockImapState {
        greeting: "* OK [CAPABILITY IMAP4rev1 STARTTLS] Ready".to_owned(),
        capabilities: vec!["IMAP4rev1".to_owned(), "STARTTLS".to_owned()],
        inject_starttls_trailing: true,
        ..MockImapState::default()
    })
    .await;
    let imap_cfg = ImapEndpointConfig {
        host: "127.0.0.1".to_owned(),
        port: imap_server.port,
        security: TransportSecurity::StartTls,
        auth: ImapAuth::Password {
            username: "u".to_owned(),
            password: "p".to_owned(),
        },
        shared_mailbox: None,
        delegated_auth_mode: None,
        io_timeout_ms: 5_000,
        quirk_override: None,
    };
    let imap_err = ImapSession::connect(&imap_cfg, connector.as_ref(), &ctx)
        .await
        .err()
        .expect("IMAP STARTTLS injection must fail closed");
    assert!(
        imap_err
            .to_string()
            .contains("pre-STARTTLS command injection"),
        "unexpected IMAP error: {imap_err}"
    );

    // 2. SMTP STARTTLS with coalesced trailing plaintext injection
    let smtp_server = MockSmtpServer::start(
        vec!["STARTTLS".to_owned()],
        SmtpFaultMode::InjectStarttlsTrailing,
    )
    .await;
    let smtp_client = SmtpClient::with_connector(
        SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: smtp_server.port,
            security: TransportSecurity::StartTls,
            auth: SmtpAuth::None,
            shared_mailbox: None,
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "corvus.test".to_owned(),
            request_dsn: false,
            io_timeout_ms: 5_000,
        },
        connector.clone(),
    );
    let smtp_err = smtp_client
        .test_connection(&ctx)
        .await
        .expect_err("SMTP STARTTLS injection must fail closed");
    assert!(
        smtp_err
            .to_string()
            .contains("pre-STARTTLS command injection"),
        "unexpected SMTP error: {smtp_err}"
    );

    // 3. POP3 STLS with coalesced trailing plaintext injection
    let pop3_server = MockPop3Server::start(Vec::new(), true).await;
    let pop3_driver = Pop3MailDriver::with_connector(
        Pop3Config {
            host: "127.0.0.1".to_owned(),
            port: pop3_server.port,
            security: TransportSecurity::StartTls,
            auth: Pop3Auth::UserPass {
                username: "u".to_owned(),
                password: "p".to_owned(),
            },
            delete_after_fetch: false,
            top_preview_lines: None,
            batch_limit: 10,
            io_timeout_ms: 5_000,
        },
        None,
        connector,
    );
    let pop3_err = pop3_driver
        .sync_containers(&ctx)
        .await
        .expect_err("POP3 STLS injection must fail closed");
    assert!(
        pop3_err
            .to_string()
            .contains("pre-STARTTLS command injection"),
        "unexpected POP3 error: {pop3_err}"
    );
}
