#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use blob_cas::{KeyringVault, LocalPosixCas, ObjectStoreCas};
use chrono::{Duration, TimeZone, Utc};
use core_model::{
    AccountId, AccountStatus, ActorKind, AddressBook, AddressBookId, ConnectedAccount,
    ContentFraming, E2eePolicy, EventSeqId, FileNode, FileNodeId, FileNodeKind, FileSpace,
    FileSpaceId, FileSpaceKind, GuardrailConfig, Keyword, Message, MessageId, MessageSignals,
    PermissionSet, PolicyLayer, Principal, PrincipalId, Profile, ProfileId, ResourceDomain,
    ResourceScope, SavedContact, SearchExpr, SearchFilterField, SearchMode, SearchQueryAst,
    SendMode, ThreadId,
};
use object_store::memory::InMemory;
use serde_json::json;
use storage_core::{
    AccountAndPrincipalStore, AutomationKind, AutomationState, NewOutboxEvent, QueryEmbedding,
    RrfConfig, ScheduledAutomation, SecretAad, SecretPurpose, SecretVaultStore,
};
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
async fn an_in_memory_database_survives_a_lost_connection() {
    let storage = SqliteStorage::open_handle(":memory:").await.unwrap();
    let connection = storage.pool().acquire().await.unwrap();
    connection.close().await.unwrap();
    storage.list_profiles().await.unwrap();
}

/// Accounts and tokens written before version 0.2 name the capabilities of agent mail.
#[tokio::test]
async fn accounts_and_principals_that_name_agent_mail_can_still_be_read() {
    const OLD: &str = "MAIL_READ | AGENT_MAIL_READ | AGENT_MAIL_ADMIN";
    let storage = SqliteStorage::open_handle(":memory:").await.unwrap();
    let now = Utc::now();
    let account = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Old".to_owned(),
        primary_email: "old@example.com".to_owned(),
        provider_hint: None,
        status: AccountStatus::Active,
        policy: PolicyLayer::default(),
        grant_ceiling: PermissionSet::all(),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    storage.upsert_account(&account).await.unwrap();
    let principal = Principal {
        id: PrincipalId::new_v7(),
        name: "old".to_owned(),
        actor_kind: ActorKind::AiAgent,
        policy: PolicyLayer::default(),
        scope: ResourceScope::default(),
        send_mode: SendMode::Disabled,
        e2ee_policy: E2eePolicy::WithholdEncrypted,
        content_framing: ContentFraming::UntrustedSpotlighting,
        guardrails: GuardrailConfig::default(),
        token_hash: "sha256:old".to_owned(),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    storage.upsert_principal(&principal).await.unwrap();
    for (table, field) in [
        ("connected_accounts", "grant_ceiling"),
        ("principals", "policy.forbid"),
    ] {
        let update =
            format!("UPDATE {table} SET payload_json = json_set(payload_json, '$.{field}', ?1)");
        let update = sqlx::query(sqlx::AssertSqlSafe(update)).bind(OLD);
        assert_eq!(
            update
                .execute(storage.pool())
                .await
                .unwrap()
                .rows_affected(),
            1
        );
    }

    let account = storage.get_account(account.id).await.unwrap().unwrap();
    assert_eq!(account.grant_ceiling, PermissionSet::MAIL_READ);
    let principal = storage.get_principal(principal.id).await.unwrap().unwrap();
    assert_eq!(principal.policy.forbid, PermissionSet::MAIL_READ);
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

    // Punctuation in FTS5 queries must be escaped rather than causing syntax errors.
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

#[tokio::test]
async fn search_enforces_empty_profile_isolation_nul_safety_and_negated_filters() {
    let vault = make_test_vault();
    let cas = Arc::new(ObjectStoreCas::new(Arc::new(InMemory::new())));
    let bundle = SqliteStorage::open("sqlite::memory:", vault, cas)
        .await
        .expect("open sqlite");

    let acc = AccountId::new_v7();
    let empty_profile = ProfileId::new_v7();
    let t0 = Utc.timestamp_opt(1_735_100_000, 0).single().expect("ts");
    bundle
        .accounts
        .upsert_profile(&Profile {
            id: empty_profile,
            name: "Empty Profile".to_owned(),
            color: None,
            account_ids: Vec::new(),
            is_default: false,
            created_at: t0,
            updated_at: t0,
        })
        .await
        .expect("upsert empty profile");

    let msg_starred_att = MessageId::new_v7();
    let msg_plain = MessageId::new_v7();
    let make_msg = |id: MessageId, received_at, has_att: bool, starred: bool| Message {
        id,
        account_id: acc,
        thread_id: ThreadId::new_v7(),
        version: 1,
        container_ids: Vec::new(),
        keywords: if starred {
            vec![Keyword::Flagged]
        } else {
            Vec::new()
        },
        rfc_message_id: None,
        in_reply_to: Vec::new(),
        references: Vec::new(),
        subject: Some("Alpha report".to_owned()),
        normalized_subject: "alpha report".to_owned(),
        from: Vec::new(),
        sender: None,
        to: Vec::new(),
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        sent_at: Some(received_at),
        received_at,
        size_bytes: 512,
        snippet: None,
        has_attachments: has_att,
        signals: MessageSignals::default(),
    };
    let m1 = make_msg(
        msg_starred_att,
        t0 + Duration::milliseconds(500),
        true,
        true,
    );
    let m2 = make_msg(msg_plain, t0 - Duration::seconds(10), false, false);
    bundle.mail.upsert_message(&m1).await.expect("upsert m1");
    bundle.mail.upsert_message(&m2).await.expect("upsert m2");
    for mid in [msg_starred_att, msg_plain] {
        bundle
            .search
            .index_message_lexical(acc, mid, "Alpha report", "quarterly metrics", "ops@ex.com")
            .await
            .expect("index lexical");
        bundle
            .search
            .upsert_message_embedding(acc, mid, "m1", &[1.0, 0.0])
            .await
            .expect("upsert embedding");
    }

    // Empty profile must return zero lexical and hybrid hits.
    let empty_profile_query = SearchQueryAst {
        raw_query: "alpha".to_owned(),
        mode: SearchMode::Hybrid,
        expr: Some(SearchExpr::Term {
            value: "alpha".to_owned(),
        }),
        account_ids: Vec::new(),
        profile_id: Some(empty_profile),
        include_spam_trash: false,
        limit: 10,
        cursor: None,
    };
    assert!(
        bundle
            .search
            .search_lexical(&empty_profile_query, 10)
            .await
            .expect("empty profile lexical")
            .is_empty()
    );
    assert!(
        bundle
            .search
            .search_hybrid(
                &empty_profile_query,
                Some(QueryEmbedding {
                    model_id: "m1",
                    vector: &[1.0, 0.0],
                }),
                &RrfConfig::default(),
                10,
            )
            .await
            .expect("empty profile hybrid")
            .is_empty()
    );

    // Negated HasAttachment + IsStarred=false + RFC3339 Before without fractional nanos + NUL byte safety.
    let filter_query = SearchQueryAst {
        raw_query: "\0".to_owned(),
        mode: SearchMode::Local,
        expr: Some(SearchExpr::And {
            children: vec![
                SearchExpr::Term {
                    value: "alpha\0".to_owned(),
                },
                SearchExpr::Not {
                    child: Box::new(SearchExpr::Filter {
                        field: SearchFilterField::HasAttachment,
                        value: "true".to_owned(),
                    }),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::IsStarred,
                    value: "false".to_owned(),
                },
                SearchExpr::Filter {
                    field: SearchFilterField::Before,
                    value: t0.to_rfc3339(), // whole-second RFC3339 (no nanos)
                },
            ],
        }),
        account_ids: vec![acc],
        profile_id: None,
        include_spam_trash: false,
        limit: 10,
        cursor: None,
    };
    let filtered = bundle
        .search
        .search_lexical(&filter_query, 10)
        .await
        .expect("negated and timestamp-normalized lexical");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].message_id, msg_plain);
}

#[tokio::test]
async fn like_searches_escape_sql_wildcards_literally() {
    let vault = make_test_vault();
    let cas = Arc::new(ObjectStoreCas::new(Arc::new(InMemory::new())));
    let bundle = SqliteStorage::open("sqlite::memory:", vault, cas)
        .await
        .expect("open sqlite");

    let acc = AccountId::new_v7();
    let t0 = Utc.timestamp_opt(1_735_100_000, 0).single().expect("ts");

    let book_id = AddressBookId::new_v7();
    bundle
        .contacts
        .upsert_address_book(&AddressBook {
            id: book_id,
            account_id: acc,
            name: "Book".to_owned(),
            description: None,
            read_only: false,
            is_primary: true,
            sync_enabled: true,
            created_at: t0,
            updated_at: t0,
        })
        .await
        .expect("upsert book");

    let literal_contact = SavedContact {
        id: core_model::ContactId::new_v7(),
        address_book_id: book_id,
        account_id: acc,
        uid: "u1".to_owned(),
        full_name: "100%_exact".to_owned(),
        given_name: None,
        family_name: None,
        nickname: None,
        organization: None,
        title: None,
        notes: None,
        values: Vec::new(),
        groups: Vec::new(),
        photo_blob_sha256: None,
        etag: None,
        has_conflict: false,
        created_at: t0,
        updated_at: t0,
    };
    let decoy_contact = SavedContact {
        id: core_model::ContactId::new_v7(),
        uid: "u2".to_owned(),
        full_name: "100Xexact".to_owned(),
        ..literal_contact.clone()
    };
    bundle
        .contacts
        .upsert_contact(&literal_contact)
        .await
        .expect("upsert literal");
    bundle
        .contacts
        .upsert_contact(&decoy_contact)
        .await
        .expect("upsert decoy");

    let matched = bundle
        .contacts
        .search_contacts(&[acc], "100%_", 10)
        .await
        .expect("search literal wildcard");
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].id, literal_contact.id);

    let space_id = FileSpaceId::new_v7();
    bundle
        .files
        .upsert_file_space(&FileSpace {
            id: space_id,
            account_id: acc,
            name: "Drive".to_owned(),
            kind: FileSpaceKind::WebDav,
            root_path: "/".to_owned(),
            quota_used_bytes: None,
            quota_total_bytes: None,
            read_only: false,
            created_at: t0,
            updated_at: t0,
        })
        .await
        .expect("upsert space");

    let literal_file = FileNode {
        id: FileNodeId::new_v7(),
        space_id,
        account_id: acc,
        parent_id: None,
        name: "q4_50%.csv".to_owned(),
        full_path: "/q4_50%.csv".to_owned(),
        kind: FileNodeKind::File,
        mime_type: None,
        size_bytes: 10,
        blob_sha256: None,
        etag: None,
        locked_by: None,
        lock_expires_at: None,
        modified_at: t0,
        created_at: t0,
    };
    let decoy_file = FileNode {
        id: FileNodeId::new_v7(),
        name: "q4X5000.csv".to_owned(),
        full_path: "/q4X5000.csv".to_owned(),
        ..literal_file.clone()
    };
    bundle
        .files
        .upsert_file_node(&literal_file)
        .await
        .expect("upsert literal file");
    bundle
        .files
        .upsert_file_node(&decoy_file)
        .await
        .expect("upsert decoy file");

    let matched_files = bundle
        .files
        .search_file_nodes(&[acc], "q4_50%", 10)
        .await
        .expect("search literal file");
    assert_eq!(matched_files.len(), 1);
    assert_eq!(matched_files[0].id, literal_file.id);
}

#[tokio::test]
async fn wal_concurrent_automation_claims_and_pre_lease_wakeups_are_race_free() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("concurrent.db");
    let cas = Arc::new(ObjectStoreCas::new(Arc::new(InMemory::new())));
    let bundle = Arc::new(
        SqliteStorage::open(db_path.to_str().expect("utf8"), make_test_vault(), cas)
            .await
            .expect("open wal sqlite"),
    );

    let acc = AccountId::new_v7();
    let t0 = Utc.timestamp_opt(1_735_200_000, 0).single().expect("ts");

    // Wakeup bumped before first lease acquire is preserved; unheld ack is rejected.
    assert_eq!(
        bundle
            .workflows
            .bump_wakeup_seq(acc, ResourceDomain::Calendar)
            .await
            .expect("pre-lease wakeup"),
        1
    );
    assert!(
        !bundle
            .workflows
            .ack_wakeup_seq(acc, ResourceDomain::Calendar, 0, 1)
            .await
            .expect("ack epoch 0 rejected")
    );
    let lease = bundle
        .workflows
        .acquire_sync_lease(acc, ResourceDomain::Calendar, "w1", t0, 30)
        .await
        .expect("acquire after pre-lease wakeup")
        .expect("lease granted");
    assert_eq!(lease.lease_epoch, 1);
    assert_eq!(lease.pending_wakeup_seq, 1);
    assert!(
        bundle
            .workflows
            .release_sync_lease(acc, ResourceDomain::Calendar, "w1", 1)
            .await
            .expect("release lease")
    );
    assert!(
        !bundle
            .workflows
            .ack_wakeup_seq(acc, ResourceDomain::Calendar, 1, 1)
            .await
            .expect("ack after release rejected")
    );

    // Enqueue 24 due automations and race 8 concurrent workers on a multi-conn WAL pool.
    for i in 0..24 {
        bundle
            .workflows
            .enqueue_automation(&ScheduledAutomation {
                id: format!("aut_race_{i:02}"),
                account_id: acc,
                kind: AutomationKind::UnsnoozeThread,
                state: AutomationState::Pending,
                run_at: t0,
                payload_json: json!({"i": i}),
                attempt: 0,
                max_attempts: 3,
                claim_token: None,
                claim_expires_at: None,
                last_error: None,
                created_at: t0,
                updated_at: t0,
            })
            .await
            .expect("enqueue race job");
    }

    let mut handles = Vec::new();
    for w in 0..8 {
        let b = bundle.clone();
        handles.push(tokio::spawn(async move {
            let worker = format!("worker-{w}");
            let mut ids = Vec::new();
            loop {
                let batch = b
                    .workflows
                    .claim_due_automations(&worker, t0 + Duration::seconds(1), 60, 3)
                    .await
                    .expect("claim_due_automations must not fail with SQLITE_BUSY");
                if batch.is_empty() {
                    break;
                }
                ids.extend(batch.into_iter().map(|j| j.id));
            }
            ids
        }));
    }

    let mut seen = HashSet::new();
    for h in handles {
        for id in h.await.expect("join worker") {
            assert!(seen.insert(id), "duplicate automation claim detected");
        }
    }
    assert_eq!(seen.len(), 24);
}

#[tokio::test]
async fn search_entries_written_before_the_rowid_lookup_can_still_be_replaced_and_deleted() {
    let dir = tempdir().expect("create tempdir");
    let path = dir.path().join("corvus.db");
    let path = path.to_str().expect("utf8 path");
    let (acc, replaced, deleted) = (
        AccountId::new_v7(),
        MessageId::new_v7(),
        MessageId::new_v7(),
    );

    // Put the database back to how version 3 left it, with two messages indexed.
    let old = SqliteStorage::open_handle(path).await.expect("create");
    for sql in [
        "DROP TABLE message_fts_rows",
        "DELETE FROM _sqlx_migrations WHERE version = 4",
    ] {
        sqlx::query(sql).execute(old.pool()).await.expect("undo v4");
    }
    for id in [replaced, deleted] {
        sqlx::query(
            "INSERT INTO messages_fts (message_id, account_id, subject, body_text, participants_text)
             VALUES (?1, ?2, 'Old subject', '', '')",
        )
        .bind(id.to_string())
        .bind(acc.to_string())
        .execute(old.pool())
        .await
        .expect("index as version 3 did");
    }
    old.pool().close().await;

    let handle = SqliteStorage::open_handle(path).await.expect("upgrade");
    let cas = Arc::new(ObjectStoreCas::new(Arc::new(InMemory::new())));
    let bundle = handle.clone().into_bundle(make_test_vault(), cas);
    let search = &bundle.search;
    search
        .index_message_lexical(acc, replaced, "New subject", "", "")
        .await
        .expect("replace entry");
    search
        .remove_message_index(deleted)
        .await
        .expect("delete entry");

    let subjects: Vec<String> = sqlx::query_scalar("SELECT subject FROM messages_fts")
        .fetch_all(handle.pool())
        .await
        .expect("read index");
    assert_eq!(subjects, ["New subject"]);
}
