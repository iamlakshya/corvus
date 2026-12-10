#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use core_model::{AccountId, StandardContainerRole};
use drivers_mail::{
    DelegatedMailboxAuthMode, Pop3Auth, Pop3Config, Pop3FetchedMessage, Pop3MailDriver,
    Pop3MessageSink, SmtpAuth, SmtpConfig, TransportSecurity,
};
use engine::{DriverError, DriverResult, MailDriver, SentCopyPolicy};

use crate::common::mock_pop3::{MockPop3Message, MockPop3Server};
use crate::common::mock_smtp::{MockSmtpServer, SmtpFaultMode};
use crate::common::{
    InMemoryStorage, direct_connector, make_ctx, mint_verified_outbound, sample_raw_mime_payload,
};

struct RecordingPop3Sink {
    fail_on_uidl: Option<String>,
    committed: Mutex<Vec<Pop3FetchedMessage>>,
}

#[async_trait]
impl Pop3MessageSink for RecordingPop3Sink {
    async fn commit_message(&self, message: Pop3FetchedMessage) -> DriverResult<()> {
        if self.fail_on_uidl.as_deref() == Some(message.uidl.as_str()) {
            return Err(DriverError::Transient {
                detail: format!("simulated durable commit crash on {}", message.uidl),
            });
        }
        self.committed.lock().unwrap().push(message);
        Ok(())
    }
}

fn sample_pop3_messages() -> Vec<MockPop3Message> {
    vec![
        MockPop3Message {
            uidl: "uidl-001".to_owned(),
            raw_mime:
                "From: a@example.com\r\nSubject: First\r\n\r\nLine 1\r\n.Dot line\r\nLine 3\r\n"
                    .to_owned(),
        },
        MockPop3Message {
            uidl: "uidl-002".to_owned(),
            raw_mime: "From: b@example.com\r\nSubject: Second\r\n\r\nBody 2\r\n".to_owned(),
        },
        MockPop3Message {
            uidl: "uidl-003".to_owned(),
            raw_mime: "From: c@example.com\r\nSubject: Third\r\n\r\nBody 3\r\n".to_owned(),
        },
    ]
}

#[tokio::test]
async fn pop3_uidl_incremental_sync_top_preview_retr_xoauth2_and_paired_smtp() {
    let server = MockPop3Server::start(sample_pop3_messages(), false).await;
    let smtp = MockSmtpServer::start(vec![], SmtpFaultMode::None).await;

    let sink = Arc::new(RecordingPop3Sink {
        fail_on_uidl: None,
        committed: Mutex::new(Vec::new()),
    });

    let driver = Pop3MailDriver::with_connector(
        Pop3Config {
            host: "127.0.0.1".to_owned(),
            port: server.port,
            security: TransportSecurity::Plaintext,
            auth: Pop3Auth::XOAuth2 {
                username: "alice@example.com".to_owned(),
                access_token: "pop3_token_1".to_owned(),
            },
            delete_after_fetch: false,
            top_preview_lines: Some(1),
            batch_limit: 2,
            io_timeout_ms: 5_000,
        },
        Some(SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: smtp.port,
            security: TransportSecurity::Plaintext,
            auth: SmtpAuth::None,
            shared_mailbox: None,
            delegated_auth_mode: DelegatedMailboxAuthMode::ExchangeSharedUser,
            ehlo_domain: "corvus.test".to_owned(),
            request_dsn: false,
            io_timeout_ms: 5_000,
        }),
        direct_connector(),
    )
    .with_sink(Arc::clone(&sink) as Arc<dyn Pop3MessageSink>);

    let account_id = AccountId::new_v7();
    let ctx = make_ctx(account_id);

    // 1. Containers -> single INBOX with STAT count = 3
    let containers = driver.sync_containers(&ctx).await.unwrap();
    assert_eq!(containers.len(), 1);
    assert_eq!(containers[0].role, Some(StandardContainerRole::Inbox));
    assert_eq!(containers[0].total_messages, 3);
    assert_eq!(
        server.state.lock().unwrap().decoded_xoauth2[0],
        "user=alice@example.com\x01auth=Bearer pop3_token_1\x01\x01"
    );

    // 2. Batch 1 fetches first 2 UIDLs using TOP preview
    let batch1 = driver.sync_delta(&ctx, None).await.unwrap();
    assert_eq!(batch1.upserted_count, 2);
    assert_eq!(batch1.deleted_count, 0);
    assert!(batch1.has_more);
    assert_eq!(server.state.lock().unwrap().top_commands_seen.len(), 2);

    // 3. Batch 2 fetches remaining 3rd UIDL and marks caught up
    let batch2 = driver
        .sync_delta(&ctx, batch1.next_checkpoint.as_deref())
        .await
        .unwrap();
    assert_eq!(batch2.upserted_count, 1);
    assert!(!batch2.has_more);
    assert_eq!(sink.committed.lock().unwrap().len(), 3);

    // 4. Full RETR fetch unstuffs dot-stuffed lines (`..Dot line` -> `.Dot line`)
    let full = driver.fetch_raw_message(&ctx, "uidl-001").await.unwrap();
    let full_str = std::str::from_utf8(&full).unwrap();
    assert!(full_str.contains("\r\n.Dot line\r\n"));
    assert!(full_str.contains("Line 3"));

    // 5. Paired SMTP send via VerifiedOutbound witness
    let storage = InMemoryStorage::new().into_bundle();
    let witness = mint_verified_outbound(
        &storage,
        account_id,
        sample_raw_mime_payload(
            "POP3 Paired Send",
            "Outbound via SMTP",
            SentCopyPolicy::None,
        ),
    )
    .await;
    let send_res = driver.send_raw(&ctx, witness).await.unwrap();
    assert_eq!(send_res.remote_submission_id.as_deref(), Some("QUEUE98765"));

    // 6. Explicit purge_message deletes specific UIDL on server
    driver.purge_message(&ctx, "uidl-002").await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().deleted_uidls_committed,
        vec!["uidl-002".to_owned()]
    );
}

#[tokio::test]
async fn pop3_crash_safe_pre_quit_fence_never_deletes_on_commit_failure() {
    let server = MockPop3Server::start(sample_pop3_messages(), false).await;
    let ctx = make_ctx(AccountId::new_v7());

    // 1. Failing sink aborts on uidl-002 -> MUST NOT issue any DELE or QUIT!
    let failing_sink = Arc::new(RecordingPop3Sink {
        fail_on_uidl: Some("uidl-002".to_owned()),
        committed: Mutex::new(Vec::new()),
    });
    let failing_driver = Pop3MailDriver::with_connector(
        Pop3Config {
            host: "127.0.0.1".to_owned(),
            port: server.port,
            security: TransportSecurity::Plaintext,
            auth: Pop3Auth::UserPass {
                username: "alice".to_owned(),
                password: "pw".to_owned(),
            },
            delete_after_fetch: true,
            top_preview_lines: None,
            batch_limit: 10,
            io_timeout_ms: 5_000,
        },
        None,
        direct_connector(),
    )
    .with_sink(Arc::clone(&failing_sink) as Arc<dyn Pop3MessageSink>);

    let err = failing_driver.sync_delta(&ctx, None).await.unwrap_err();
    assert!(matches!(err, DriverError::Transient { .. }));
    {
        let st = server.state.lock().unwrap();
        assert!(
            st.dele_commands_seen.is_empty(),
            "crash-safe pre-QUIT fence must not emit DELE before durable commit succeeds"
        );
        assert_eq!(st.quit_commands_seen, 0);
        assert!(st.deleted_uidls_committed.is_empty());
        assert_eq!(
            st.messages.len(),
            3,
            "all 3 messages must remain intact on server"
        );
    }

    // 2. Healthy sink commits all 3 messages -> NOW DELE + QUIT finalize deletion cleanly!
    let ok_sink = Arc::new(RecordingPop3Sink {
        fail_on_uidl: None,
        committed: Mutex::new(Vec::new()),
    });
    let ok_driver = Pop3MailDriver::with_connector(
        Pop3Config {
            host: "127.0.0.1".to_owned(),
            port: server.port,
            security: TransportSecurity::Plaintext,
            auth: Pop3Auth::UserPass {
                username: "alice".to_owned(),
                password: "pw".to_owned(),
            },
            delete_after_fetch: true,
            top_preview_lines: None,
            batch_limit: 10,
            io_timeout_ms: 5_000,
        },
        None,
        direct_connector(),
    )
    .with_sink(Arc::clone(&ok_sink) as Arc<dyn Pop3MessageSink>);

    let batch = ok_driver.sync_delta(&ctx, None).await.unwrap();
    assert_eq!(batch.upserted_count, 3);
    assert_eq!(batch.deleted_count, 3);
    assert_eq!(ok_sink.committed.lock().unwrap().len(), 3);
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.dele_commands_seen, vec![1, 2, 3]);
        assert_eq!(st.quit_commands_seen, 1);
        assert_eq!(st.messages.len(), 0);
    }
}
