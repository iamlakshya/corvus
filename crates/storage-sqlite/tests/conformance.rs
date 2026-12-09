#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::Arc;

use blob_cas::{KeyringVault, LocalPosixCas, ObjectStoreCas};
use chrono::Utc;
use core_model::{
    AccountId, EventSeqId, MessageId, ResourceDomain, SearchExpr, SearchMode, SearchQueryAst,
};
use object_store::memory::InMemory;
use serde_json::json;
use storage_core::{NewOutboxEvent, SecretAad, SecretPurpose, SecretVaultStore};
use storage_sqlite::{SqliteStorage, VaultAdapter};
use tempfile::tempdir;

fn make_test_vault() -> Arc<KeyringVault> {
    let mut retired = HashMap::new();
    retired.insert("k1".to_owned(), [0x11u8; 32]);
    Arc::new(
        KeyringVault::from_raw_keys("k2", [0x22u8; 32], retired).expect("valid test keyring vault"),
    )
}

#[tokio::test]
async fn full_conformance_suite_passes_against_in_memory_sqlite() {
    let vault = make_test_vault();
    let cas = Arc::new(ObjectStoreCas::new(Arc::new(InMemory::new())));
    let bundle = SqliteStorage::open("sqlite::memory:", vault, cas)
        .await
        .expect("open in-memory sqlite storage");

    storage_conformance::run_full_conformance_suite(&bundle).await;
}

#[tokio::test]
async fn full_conformance_suite_passes_against_tempdir_wal_sqlite() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("corvus.db");
    let db_str = db_path.to_str().expect("utf8 path");
    let cas = Arc::new(
        LocalPosixCas::open(dir.path().join("blobs"))
            .await
            .expect("open LocalPosixCas"),
    );
    let vault = make_test_vault();

    let handle = SqliteStorage::open_handle(db_str)
        .await
        .expect("open file-backed sqlite handle");

    // Verify WAL & foreign_keys PRAGMAs are active on file-backed DB.
    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(handle.pool())
        .await
        .expect("query journal_mode");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    let fk_enabled: i32 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(handle.pool())
        .await
        .expect("query foreign_keys");
    assert_eq!(fk_enabled, 1);

    let bundle = handle.into_bundle(vault, cas);
    storage_conformance::run_full_conformance_suite(&bundle).await;
}

#[tokio::test]
async fn vault_adapter_rotates_retired_k1_envelope_to_active_k2() {
    let v1 = Arc::new(
        KeyringVault::from_raw_keys("k1", [0x11u8; 32], HashMap::new()).expect("k1 vault"),
    );
    let adapter_v1 = VaultAdapter::new(v1);

    let aad = SecretAad {
        account_id: Some(AccountId::new_v7()),
        purpose: SecretPurpose::OAuthToken,
        key_name: "imap_refresh".to_owned(),
    };
    let sealed_k1 = adapter_v1
        .seal(&aad, b"oauth-refresh-token-xyz")
        .await
        .expect("seal under k1");
    assert_eq!(sealed_k1.key_id, "k1");

    let adapter_v2 = VaultAdapter::new(make_test_vault());
    assert_eq!(adapter_v2.active_key_id(), "k2");

    // Can still unseal k1 directly during zero-downtime rollout
    let pt = adapter_v2
        .unseal(&aad, &sealed_k1)
        .await
        .expect("unseal k1 with v2 vault");
    assert_eq!(pt, b"oauth-refresh-token-xyz");

    // Rotating re-seals under k2
    let rotated = adapter_v2
        .rotate(&aad, &sealed_k1)
        .await
        .expect("rotate k1 -> k2");
    assert_eq!(rotated.key_id, "k2");
    assert!(rotated.ciphertext.starts_with("enc:v1:k2:"));
    assert_eq!(
        adapter_v2
            .unseal(&aad, &rotated)
            .await
            .expect("unseal rotated k2"),
        b"oauth-refresh-token-xyz"
    );
}

#[tokio::test]
async fn sqlite_emits_in_process_wakeup_and_outbox_notifications_and_handles_special_fts_chars() {
    let vault = make_test_vault();
    let cas = Arc::new(ObjectStoreCas::new(Arc::new(InMemory::new())));
    let handle = SqliteStorage::open_handle("sqlite::memory:")
        .await
        .expect("open handle");
    let mut sync_rx = handle.subscribe_sync_wakeups();
    let mut outbox_rx = handle.subscribe_outbox_events();
    let bundle = handle.into_bundle(vault, cas);

    let acc = AccountId::new_v7();
    let seq = bundle
        .workflows
        .bump_wakeup_seq(acc, ResourceDomain::Mail)
        .await
        .expect("bump_wakeup_seq");
    assert_eq!(seq, 1);
    assert_eq!(
        sync_rx.try_recv().expect("sync wakeup broadcast"),
        (acc, ResourceDomain::Mail)
    );

    let evt = bundle
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "mail.synced".to_owned(),
            schema_version: "v1".to_owned(),
            account_id: Some(acc),
            resource_kind: "account".to_owned(),
            resource_id: acc.to_string(),
            payload_json: json!({"delta": 3}),
            occurred_at: Utc::now(),
        })
        .await
        .expect("append_event");
    assert_eq!(outbox_rx.try_recv().expect("outbox seq broadcast"), evt.seq);

    // Special FTS5 punctuation characters in query MUST NOT cause FTS5 syntax errors.
    let msg_id = MessageId::new_v7();
    bundle
        .search
        .index_message_lexical(
            acc,
            msg_id,
            "C++ build: error-42 \"quoted\"",
            "Failed compiling foo-bar.rs with token NOT AND OR",
            "dev-ops@sub.example.com",
        )
        .await
        .expect("index special chars");

    let hits = bundle
        .search
        .search_lexical(
            &SearchQueryAst {
                raw_query: "C++ error-42 \"quoted\"".to_owned(),
                mode: SearchMode::Local,
                expr: Some(SearchExpr::And {
                    children: vec![
                        SearchExpr::Term {
                            value: "error-42".to_owned(),
                        },
                        SearchExpr::Not {
                            child: Box::new(SearchExpr::Term {
                                value: "unrelated-token".to_owned(),
                            }),
                        },
                    ],
                }),
                account_ids: vec![acc],
                profile_id: None,
                include_spam_trash: false,
                limit: 10,
                cursor: None,
            },
            10,
        )
        .await
        .expect("search special chars");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].message_id, msg_id);
}
