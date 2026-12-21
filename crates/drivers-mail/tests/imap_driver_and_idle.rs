#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use core_model::{
    AccountId, Keyword, SearchExpr, SearchFilterField, SearchMode, SearchQueryAst,
    StandardContainerRole,
};
use drivers_mail::{
    DelegatedMailboxAuthMode, IdleConfig, IdleEvent, ImapAuth, ImapEndpointConfig, ImapMessageSink,
    ImapSmtpMailDriver, ServerSentCopyPolicy, SmtpAuth, SmtpConfig, SyncedImapMessage,
    TransportSecurity,
};
use engine::{
    ContainerCreateInput, ContainerUpdateInput, DriverCtx, DriverResult, MailDriver,
    MessageMutation, SentCopyPolicy,
};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::common::mock_imap::{MockImapMessage, MockImapServer, MockImapState};
use crate::common::mock_smtp::{MockSmtpServer, SmtpFaultMode};
use crate::common::{
    InMemoryStorage, direct_connector, make_ctx, make_runtime, mint_verified_outbound,
    sample_raw_mime_payload,
};

#[derive(Default)]
struct RecordingSink {
    synced: Mutex<Vec<SyncedImapMessage>>,
    vanished: Mutex<Vec<(String, Vec<u32>)>>,
}

#[async_trait]
impl ImapMessageSink for RecordingSink {
    async fn on_message_synced(&self, msg: SyncedImapMessage) -> DriverResult<()> {
        self.synced.lock().unwrap().push(msg);
        Ok(())
    }

    async fn on_messages_vanished(
        &self,
        mailbox: &str,
        _uid_validity: u32,
        uids: &[u32],
    ) -> DriverResult<()> {
        self.vanished
            .lock()
            .unwrap()
            .push((mailbox.to_owned(), uids.to_vec()));
        Ok(())
    }
}

fn plain_imap_config(port: u16, auth: ImapAuth) -> ImapEndpointConfig {
    ImapEndpointConfig {
        host: "127.0.0.1".to_owned(),
        port,
        security: TransportSecurity::Plaintext,
        auth,
        shared_mailbox: None,
        delegated_auth_mode: None,
        io_timeout_ms: 5_000,
        quirk_override: None,
    }
}

#[tokio::test]
async fn imap4rev2_containers_qresync_selective_mime_plan_and_mutations() {
    let mut state = MockImapState::default();
    let mut parts = BTreeMap::new();
    parts.insert(
        "HEADER.FIELDS (FROM SENDER TO CC BCC REPLY-TO SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES CONTENT-TYPE CONTENT-TRANSFER-ENCODING CONTENT-DISPOSITION RETURN-PATH AUTHENTICATION-RESULTS ARC-AUTHENTICATION-RESULTS DKIM-SIGNATURE LIST-ID LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTO-SUBMITTED X-AUTO-RESPONSE-SUPPRESS PRECEDENCE DISPOSITION-NOTIFICATION-TO IMPORTANCE X-PRIORITY)".to_owned(),
        b"From: bob@example.com\r\nSubject: Quarterly\r\n\r\n".to_vec(),
    );
    parts.insert("1.1".to_owned(), b"Hello plain body".to_vec());
    parts.insert(
        "1.1.MIME".to_owned(),
        b"Content-Type: text/plain\r\n\r\n".to_vec(),
    );
    parts.insert("2".to_owned(), b"%PDF-1.7-BIG-ATTACHMENT".to_vec());

    let bs = r#"(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 16 1 NIL NIL NIL) "ALTERNATIVE")("APPLICATION" "PDF" ("NAME" "huge.pdf") NIL NIL "BASE64" 9000000 NIL ("ATTACHMENT" ("FILENAME" "huge.pdf")) NIL) "MIXED""#;
    state
        .mailboxes
        .get_mut("INBOX")
        .unwrap()
        .messages
        .push(MockImapMessage {
            uid: 10,
            modseq: 50,
            flags: vec![],
            raw_mime: b"From: bob@example.com\r\nSubject: Quarterly\r\n\r\nHello plain body\r\n"
                .to_vec(),
            bodystructure: Some(format!("({bs})")),
            parts,
            gm_msgid: None,
            gm_thrid: None,
        });
    state.mailboxes.get_mut("INBOX").unwrap().next_uid = 11;

    let server = MockImapServer::start(state).await;
    let sink = Arc::new(RecordingSink::default());
    let driver = ImapSmtpMailDriver::with_connector(
        plain_imap_config(
            server.port,
            ImapAuth::Password {
                username: "alice".to_owned(),
                password: "secret".to_owned(),
            },
        ),
        None,
        direct_connector(),
    )
    .with_sink(Arc::clone(&sink) as Arc<dyn ImapMessageSink>);

    let ctx = make_ctx(AccountId::new_v7());

    // 1. Containers via LIST-STATUS + SPECIAL-USE
    let containers = driver.sync_containers(&ctx).await.unwrap();
    let inbox = containers.iter().find(|c| c.full_path == "INBOX").unwrap();
    assert_eq!(inbox.role, Some(StandardContainerRole::Inbox));
    assert_eq!(inbox.total_messages, 1);
    assert_eq!(inbox.unread_messages, 1);

    let created = driver
        .create_container(
            &ctx,
            &ContainerCreateInput {
                name: "Projects".to_owned(),
                parent_remote_id: None,
                role: None,
                color: Some("#336699".to_owned()),
            },
        )
        .await
        .unwrap();
    assert_eq!(created.full_path, "Projects");

    let renamed = driver
        .update_container(
            &ctx,
            "Projects",
            &ContainerUpdateInput {
                name: Some("WorkProjects".to_owned()),
                ..ContainerUpdateInput::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(renamed.full_path, "WorkProjects");
    driver.delete_container(&ctx, "WorkProjects").await.unwrap();

    // 2. Initial sync_delta uses selective MimePlan fetch (does NOT fetch 9 MiB PDF section 2!)
    let batch1 = driver.sync_delta(&ctx, None).await.unwrap();
    assert_eq!(batch1.upserted_count, 1);
    assert_eq!(batch1.deleted_count, 0);
    {
        let synced = sink.synced.lock().unwrap();
        assert_eq!(synced.len(), 1);
        let plan = synced[0].mime_plan.as_ref().expect("MimePlan present");
        assert_eq!(plan.deferred_attachments.len(), 1);
        assert_eq!(plan.deferred_attachments[0].section_id, "2");
        assert!(!synced[0].sections.contains_key("2"));
        assert_eq!(
            synced[0].sections.get("1.1").map(Bytes::as_ref),
            Some(b"Hello plain body".as_slice())
        );
    }

    // 3. Lazy attachment streaming fetches section 2 on demand
    let mut att_stream = driver
        .fetch_attachment_stream(&ctx, "INBOX::1001::10", "2")
        .await
        .unwrap();
    let mut att_bytes = Vec::new();
    att_stream.read_to_end(&mut att_bytes).await.unwrap();
    assert_eq!(att_bytes, b"%PDF-1.7-BIG-ATTACHMENT");

    // 4. QRESYNC delta sync: inject VANISHED (EARLIER) UID 10 and a new UID 11
    {
        let mut st = server.state.lock().unwrap();
        let mbx = st.mailboxes.get_mut("INBOX").unwrap();
        mbx.messages.clear();
        mbx.vanished_uids.push(10);
        mbx.highest_modseq = 60;
        mbx.messages.push(MockImapMessage {
            uid: 11,
            modseq: 60,
            flags: vec!["\\Seen".to_owned()],
            raw_mime: b"From: carol@example.com\r\nSubject: Second\r\n\r\nHi\r\n".to_vec(),
            bodystructure: None,
            parts: BTreeMap::new(),
            gm_msgid: None,
            gm_thrid: None,
        });
        mbx.next_uid = 12;
    }

    let batch2 = driver
        .sync_delta(&ctx, batch1.next_checkpoint.as_deref())
        .await
        .unwrap();
    assert_eq!(batch2.deleted_count, 1);
    assert_eq!(batch2.upserted_count, 1);
    assert_eq!(
        sink.vanished.lock().unwrap()[0],
        ("INBOX".to_owned(), vec![10])
    );

    // 5. Mutate (flag + UID MOVE to Archive) + Draft upsert/delete + Server search
    driver
        .mutate_message(
            &ctx,
            "INBOX::1001::11",
            &MessageMutation {
                add_remote_containers: vec!["Archive".to_owned()],
                remove_remote_containers: vec!["INBOX".to_owned()],
                add_keywords: vec![Keyword::Flagged],
                remove_keywords: Vec::new(),
            },
        )
        .await
        .unwrap();
    {
        let st = server.state.lock().unwrap();
        assert!(
            st.commands
                .iter()
                .any(|c| c.contains("UID MOVE 11 \"Archive\""))
        );
        assert_eq!(st.mailboxes["INBOX"].messages.len(), 0);
        assert_eq!(st.mailboxes["Archive"].messages.len(), 1);
    }

    let draft1 = driver
        .upsert_draft(
            &ctx,
            None,
            Bytes::from_static(b"Subject: Draft 1\r\n\r\nWIP"),
        )
        .await
        .unwrap();
    let draft2 = driver
        .upsert_draft(
            &ctx,
            Some(&draft1.remote_id),
            Bytes::from_static(b"Subject: Draft 2\r\n\r\nUpdated"),
        )
        .await
        .unwrap();
    assert_ne!(draft1.remote_id, draft2.remote_id);
    assert_eq!(
        server.state.lock().unwrap().mailboxes["Drafts"]
            .messages
            .len(),
        1
    );
    driver.delete_draft(&ctx, &draft2.remote_id).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().mailboxes["Drafts"]
            .messages
            .len(),
        0
    );

    let found = driver
        .server_search(
            &ctx,
            &SearchQueryAst {
                raw_query: String::new(),
                mode: SearchMode::Server,
                expr: Some(SearchExpr::Filter {
                    field: SearchFilterField::Container,
                    value: "Archive".to_owned(),
                }),
                account_ids: Vec::new(),
                profile_id: None,
                include_spam_trash: false,
                limit: 10,
                cursor: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
}

#[tokio::test]
async fn imap_rev1_fallback_uses_copy_store_expunge_and_m365_shared_mailbox_xoauth2() {
    let mut state = MockImapState {
        greeting: "* OK The Microsoft Exchange IMAP4 service is ready.".to_owned(),
        capabilities: vec![
            "IMAP4rev1".to_owned(),
            "AUTH=XOAUTH2".to_owned(),
            "SASL-IR".to_owned(),
            "UIDPLUS".to_owned(),
        ],
        id_response: None,
        ..MockImapState::default()
    };
    state
        .mailboxes
        .get_mut("INBOX")
        .unwrap()
        .messages
        .push(MockImapMessage {
            uid: 42,
            modseq: 1,
            flags: Vec::new(),
            raw_mime: b"Subject: Shared\r\n\r\nHello shared inbox\r\n".to_vec(),
            bodystructure: None,
            parts: BTreeMap::new(),
            gm_msgid: None,
            gm_thrid: None,
        });

    let server = MockImapServer::start(state).await;
    let mut cfg = plain_imap_config(
        server.port,
        ImapAuth::XOAuth2 {
            username: "alice@contoso.com".to_owned(),
            access_token: "eyJ_delegate_access_token".to_owned(),
        },
    );
    cfg.shared_mailbox = Some("billing@contoso.com".to_owned());
    cfg.delegated_auth_mode = Some(DelegatedMailboxAuthMode::ExchangeSharedUser);

    let driver = ImapSmtpMailDriver::with_connector(cfg, None, direct_connector());
    let ctx = make_ctx(AccountId::new_v7());

    // Fetch triggers Exchange Online quirk detection & delegated shared mailbox XOAUTH2!
    let raw = driver
        .fetch_raw_message(&ctx, "INBOX::1001::42")
        .await
        .unwrap();
    assert!(
        std::str::from_utf8(&raw)
            .unwrap()
            .contains("Hello shared inbox")
    );

    assert!(driver.capabilities().quirks.delegated_shared_mailbox);
    assert!(driver.capabilities().submission_auto_files_sent);
    assert_eq!(
        driver.detected_quirks().sent_copy_policy,
        ServerSentCopyPolicy::ImplicitServerCopy
    );
    assert_eq!(
        server.state.lock().unwrap().decoded_xoauth2[0],
        "user=billing@contoso.com\x01auth=Bearer eyJ_delegate_access_token\x01\x01"
    );

    // Move without MOVE capability falls back to UID COPY + UID STORE (\Deleted) + UID EXPUNGE!
    driver
        .mutate_message(
            &ctx,
            "INBOX::1001::42",
            &MessageMutation {
                add_remote_containers: vec!["Archive".to_owned()],
                remove_remote_containers: vec!["INBOX".to_owned()],
                add_keywords: Vec::new(),
                remove_keywords: Vec::new(),
            },
        )
        .await
        .unwrap();
    let cmds = server.state.lock().unwrap().commands.clone();
    assert!(cmds.iter().any(|c| c.contains("UID COPY 42 \"Archive\"")));
    assert!(
        cmds.iter()
            .any(|c| c.contains("UID STORE 42 +FLAGS.SILENT (\\Deleted)"))
    );
    assert!(cmds.iter().any(|c| c.contains("UID EXPUNGE 42")));
}

#[tokio::test]
async fn imap_idle_push_wakeup_and_periodic_renewal() {
    let server = MockImapServer::start(MockImapState::default()).await;
    let driver = Arc::new(ImapSmtpMailDriver::with_connector(
        plain_imap_config(
            server.port,
            ImapAuth::Password {
                username: "alice".to_owned(),
                password: "secret".to_owned(),
            },
        ),
        None,
        direct_connector(),
    ));

    let cancel = CancellationToken::new();
    let ctx = DriverCtx::with_cancel(AccountId::new_v7(), make_runtime(), cancel.clone());
    let (tx, mut rx) = mpsc::channel(16);

    let driver_clone = Arc::clone(&driver);
    let task = tokio::spawn(async move {
        driver_clone
            .watch_idle(
                &ctx,
                "INBOX",
                IdleConfig {
                    renewal_interval: Duration::from_millis(80),
                },
                tx,
            )
            .await
    });

    // Wait briefly for IDLE to start, then push unsolicited EXISTS from mock server.
    tokio::time::sleep(Duration::from_millis(25)).await;
    let _ = server.idle_push_tx.send("* 5 EXISTS".to_owned());

    let mut saw_exists = false;
    let mut saw_renewed = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !(saw_exists && saw_renewed) {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await {
            if ev == IdleEvent::Exists(5) {
                saw_exists = true;
            } else if ev == IdleEvent::Renewed {
                saw_renewed = true;
            }
        }
    }

    cancel.cancel();
    task.await.unwrap().unwrap();
    assert!(saw_exists, "expected live * 5 EXISTS IDLE wakeup");
    assert!(saw_renewed, "expected periodic DONE -> IDLE renewal");
}

#[tokio::test]
async fn imap_smtp_send_raw_respects_client_append_vs_implicit_server_copy() {
    let smtp_server = MockSmtpServer::start(
        vec!["PIPELINING".to_owned(), "SIZE 10485760".to_owned()],
        SmtpFaultMode::None,
    )
    .await;
    let smtp_cfg = SmtpConfig {
        host: "127.0.0.1".to_owned(),
        port: smtp_server.port,
        security: TransportSecurity::Plaintext,
        auth: SmtpAuth::None,
        shared_mailbox: None,
        delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
        ehlo_domain: "corvus.test".to_owned(),
        request_dsn: false,
        io_timeout_ms: 5_000,
    };

    let storage = InMemoryStorage::new().into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = make_ctx(account_id);

    // 1. Dovecot (ClientAppend) -> driver MUST append transmitted MIME to Sent
    let dovecot_imap = MockImapServer::start(MockImapState::default()).await;
    let dovecot_driver = ImapSmtpMailDriver::with_connector(
        plain_imap_config(
            dovecot_imap.port,
            ImapAuth::Password {
                username: "alice".to_owned(),
                password: "pw".to_owned(),
            },
        ),
        Some(smtp_cfg.clone()),
        direct_connector(),
    );
    let _ = dovecot_driver.sync_containers(&ctx).await.unwrap();
    let w1 = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload(
            "Client Append Test",
            "Hello Dovecot",
            SentCopyPolicy::AppendToSent,
        ),
    )
    .await;
    let res1 = dovecot_driver.send_raw(&ctx, w1).await.unwrap();
    assert!(res1.sent_copy_filed);
    assert_eq!(
        dovecot_imap.state.lock().unwrap().mailboxes["Sent"]
            .messages
            .len(),
        1
    );

    // 2. Gmail/Exchange (ImplicitServerCopy) -> driver MUST NOT duplicate-append to Sent
    let gmail_imap = MockImapServer::start(MockImapState {
        greeting: "* OK Gimap ready".to_owned(),
        capabilities: vec!["IMAP4rev1".to_owned(), "X-GM-EXT-1".to_owned()],
        id_response: None,
        ..MockImapState::default()
    })
    .await;
    let gmail_driver = ImapSmtpMailDriver::with_connector(
        plain_imap_config(
            gmail_imap.port,
            ImapAuth::Password {
                username: "alice".to_owned(),
                password: "pw".to_owned(),
            },
        ),
        Some(smtp_cfg),
        direct_connector(),
    );
    let _ = gmail_driver.sync_containers(&ctx).await.unwrap();
    let w2 = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload(
            "Implicit Copy Test",
            "Hello Gmail",
            SentCopyPolicy::AppendToSent,
        ),
    )
    .await;
    let res2 = gmail_driver.send_raw(&ctx, w2).await.unwrap();
    assert!(res2.sent_copy_filed);
    assert_eq!(
        gmail_imap.state.lock().unwrap().mailboxes["Sent"]
            .messages
            .len(),
        0,
        "ImplicitServerCopy must not duplicate-APPEND to Sent"
    );
}

#[tokio::test]
async fn imap_refuses_bare_expunge_when_move_and_uidplus_are_unavailable() {
    let mut state = MockImapState {
        greeting: "* OK Minimal RFC 3501 server ready".to_owned(),
        capabilities: vec!["IMAP4rev1".to_owned()],
        id_response: None,
        ..MockImapState::default()
    };
    state
        .mailboxes
        .get_mut("INBOX")
        .unwrap()
        .messages
        .push(MockImapMessage {
            uid: 77,
            modseq: 1,
            flags: vec!["\\Seen".to_owned()],
            raw_mime: b"Subject: Protected\r\n\r\nDo not bare-expunge unrelated mail\r\n".to_vec(),
            bodystructure: None,
            parts: BTreeMap::new(),
            gm_msgid: None,
            gm_thrid: None,
        });

    let server = MockImapServer::start(state).await;
    let driver = ImapSmtpMailDriver::with_connector(
        plain_imap_config(
            server.port,
            ImapAuth::Password {
                username: "alice".to_owned(),
                password: "secret".to_owned(),
            },
        ),
        None,
        direct_connector(),
    );
    let ctx = make_ctx(AccountId::new_v7());

    // 1. Move (remove INBOX + add Archive) MUST return DriverError::Rejected without COPY/STORE/EXPUNGE.
    let move_err = driver
        .mutate_message(
            &ctx,
            "INBOX/1001:77",
            &MessageMutation {
                add_remote_containers: vec!["Archive".to_owned()],
                remove_remote_containers: vec!["INBOX".to_owned()],
                add_keywords: Vec::new(),
                remove_keywords: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(move_err, engine::DriverError::Rejected { .. }),
        "expected DriverError::Rejected when MOVE and UIDPLUS are absent, got {move_err:?}"
    );
    assert!(!move_err.is_retryable());

    // 2. purge_message MUST also return DriverError::Rejected without flagging \Deleted or EXPUNGE.
    let purge_err = driver
        .purge_message(&ctx, "INBOX::1001::77")
        .await
        .unwrap_err();
    assert!(
        matches!(purge_err, engine::DriverError::Rejected { .. }),
        "expected DriverError::Rejected on purge without UIDPLUS, got {purge_err:?}"
    );
    assert!(!purge_err.is_retryable());

    // Verify zero bare EXPUNGE, zero UID COPY, and zero \Deleted flags were transmitted!
    let st = server.state.lock().unwrap();
    assert!(
        !st.commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains("EXPUNGE")),
        "bare EXPUNGE must never be issued: {:?}",
        st.commands
    );
    assert!(
        !st.commands
            .iter()
            .any(|c| c.to_ascii_uppercase().contains("COPY")),
        "partial UID COPY must not run before rejecting move: {:?}",
        st.commands
    );
    assert!(
        !st.mailboxes["INBOX"].messages[0]
            .flags
            .iter()
            .any(|f| f.eq_ignore_ascii_case("\\Deleted")),
        "message must not be left flagged \\Deleted after rejection"
    );
}
