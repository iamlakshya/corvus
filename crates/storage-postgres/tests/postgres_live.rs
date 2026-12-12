#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Live PostgreSQL 17 / Neon Serverless end-to-end integration test.
//!
//! Run with:
//! `TEST_POSTGRES_URL=postgres://user:pass@localhost:5432/corvus_test cargo nextest run -p storage-postgres -- --ignored`

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use blob_cas::{KeyringVault, ObjectStoreCas};
use bytes::Bytes;
use chrono::{SubsecRound, Utc};
use core_model::{
    AccountId, AccountStatus, AddressBook, AddressBookId, Calendar, CalendarEvent, CalendarId,
    ConnectedAccount, ContactId, ContactValueKind, ContactValueLine, Container, ContainerId,
    ContainerKind, Draft, DraftId, EditedFields, EmailAddress, EventId, EventStatus,
    EventTransparency, FileNode, FileNodeId, FileNodeKind, FileSpace, FileSpaceId, FileSpaceKind,
    Keyword, Message, MessageBody, MessageId, MessageSignals, PermissionSet, PolicyLayer,
    PrincipalId, ResourceDomain, SavedContact, SearchExpr, SearchMode, SearchQueryAst,
    StandardContainerRole, ThreadId, WebhookId,
};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use storage_core::{
    AutomationKind, AutomationState, NewOutboxEvent, QueryEmbedding, RrfConfig,
    ScheduledAutomation, SecretAad, SecretPurpose, WebhookDelivery, WebhookDeliveryOutcome,
    WebhookDeliveryState, WebhookPayloadMode, WebhookSubscription,
};
use storage_postgres::{DEFAULT_MAX_BLOB_BYTES, PostgresConfig, PostgresStorage};

fn test_database_url() -> Option<String> {
    std::env::var("TEST_POSTGRES_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
}

struct EphemeralPgGuard {
    admin_pool: PgPool,
    db_name: String,
}

impl EphemeralPgGuard {
    async fn cleanup(self, test_pool: PgPool) {
        test_pool.close().await;
        let drop_sql = format!("DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)", self.db_name);
        let _ = sqlx::query(sqlx::AssertSqlSafe(drop_sql))
            .execute(&self.admin_pool)
            .await;
        self.admin_pool.close().await;
    }
}

async fn connect_isolated_postgres(
    database_url: &str,
    vault: Arc<KeyringVault>,
    cas: Arc<ObjectStoreCas>,
) -> (PostgresStorage, Option<EphemeralPgGuard>) {
    if let Ok(base_opts) = PgConnectOptions::from_str(database_url)
        && let Ok(admin_pool) = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(base_opts.clone())
            .await
    {
        let db_name = format!("corvus_it_{}", uuid::Uuid::now_v7().simple());
        let create_sql = format!("CREATE DATABASE \"{db_name}\"");
        if sqlx::query(sqlx::AssertSqlSafe(create_sql))
            .execute(&admin_pool)
            .await
            .is_ok()
        {
            let test_pool = PgPoolOptions::new()
                .max_connections(8)
                .connect_with(base_opts.database(&db_name))
                .await
                .expect("connect to ephemeral postgres test database");
            let storage =
                PostgresStorage::from_pool(test_pool, vault, cas, true, DEFAULT_MAX_BLOB_BYTES)
                    .await
                    .expect("migrate ephemeral postgres test database");
            return (
                storage,
                Some(EphemeralPgGuard {
                    admin_pool,
                    db_name,
                }),
            );
        }
        admin_pool.close().await;
    }

    let storage =
        PostgresStorage::connect_with_config(database_url, vault, cas, PostgresConfig::default())
            .await
            .expect("connect and migrate postgres");
    (storage, None)
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 17 / Neon database via TEST_POSTGRES_URL"]
async fn postgres_end_to_end_all_ten_ports_skip_locked_and_listen_notify() {
    let Some(database_url) = test_database_url() else {
        return;
    };

    let vault = Arc::new(
        KeyringVault::from_raw_keys("k1", [0x42u8; 32], HashMap::new())
            .expect("vault construction"),
    );
    let cas = Arc::new(ObjectStoreCas::in_memory());

    let (storage, guard) = connect_isolated_postgres(&database_url, vault, cas).await;
    let pool = storage.pool().clone();

    // 1. Subscribe to LISTEN corvus_events before appending an outbox event.
    let mut listener = storage
        .subscribe_outbox_notifications()
        .await
        .expect("listen corvus_events");

    let bundle = storage.into_storage_bundle();
    // PostgreSQL TIMESTAMPTZ stores microsecond precision (6 fractional digits).
    let now = Utc::now().trunc_subsecs(6);

    // 2. AccountAndPrincipalStore health + account roundtrip
    let health = bundle.accounts.health_check().await.expect("health_check");
    assert!(health.healthy);
    assert_eq!(health.backend_name, "postgres");
    assert!(health.capabilities.cross_process_notify);
    assert!(health.capabilities.multi_writer_leases);

    let acc_id = AccountId::new_v7();
    let account = ConnectedAccount {
        id: acc_id,
        display_name: "Neon Test Account".to_owned(),
        primary_email: "alice@example.com".to_owned(),
        provider_hint: Some("fastmail".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::default(),
        grant_ceiling: PermissionSet::all(),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    bundle
        .accounts
        .upsert_account(&account)
        .await
        .expect("upsert_account");
    assert_eq!(
        bundle
            .accounts
            .get_account(acc_id)
            .await
            .expect("get_account"),
        Some(account)
    );

    // 3. MailStore: container, message, LZ4 body, draft CAS ownership
    let inbox_id = ContainerId::new_v7();
    bundle
        .mail
        .upsert_container(&Container {
            id: inbox_id,
            account_id: acc_id,
            parent_id: None,
            name: "Inbox".to_owned(),
            full_path: "INBOX".to_owned(),
            kind: ContainerKind::Folder,
            role: Some(StandardContainerRole::Inbox),
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: None,
            total_messages: 1,
            unread_messages: 1,
        })
        .await
        .expect("upsert_container");

    let msg_id = MessageId::new_v7();
    let thread_id = ThreadId::new_v7();
    bundle
        .mail
        .upsert_message(&Message {
            id: msg_id,
            account_id: acc_id,
            thread_id,
            version: 1,
            container_ids: vec![inbox_id],
            keywords: vec![Keyword::Flagged],
            rfc_message_id: Some("<pg-test-1@example.com>".to_owned()),
            in_reply_to: Vec::new(),
            references: Vec::new(),
            subject: Some("Quarterly Postgres Benchmark".to_owned()),
            normalized_subject: "quarterly postgres benchmark".to_owned(),
            from: vec![EmailAddress::with_name("Alice", "alice@example.com")],
            sender: None,
            to: vec![EmailAddress::new("bob@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            sent_at: Some(now),
            received_at: now,
            size_bytes: 2048,
            snippet: Some("pgvector HNSW and lz4 bodies".to_owned()),
            has_attachments: false,
            signals: MessageSignals::default(),
        })
        .await
        .expect("upsert_message");

    bundle
        .mail
        .upsert_message_body(&MessageBody {
            message_id: msg_id,
            latest_markdown: "PostgreSQL 17 LZ4 body compression works seamlessly.".to_owned(),
            latest_text: "PostgreSQL 17 LZ4 body compression works seamlessly.".to_owned(),
            segments: Vec::new(),
            sanitized_html: None,
            raw_text: None,
            clean_fallback_used: false,
            projection_version: 1,
        })
        .await
        .expect("upsert_message_body");
    assert!(
        bundle
            .mail
            .get_message_body(msg_id)
            .await
            .expect("get_message_body")
            .is_some()
    );

    let draft_id = DraftId::new_v7();
    let owner_a = PrincipalId::new_v7();
    let owner_b = PrincipalId::new_v7();
    bundle
        .mail
        .upsert_draft(&Draft {
            id: draft_id,
            account_id: acc_id,
            thread_id: Some(thread_id),
            in_reply_to_message_id: Some(msg_id),
            owner_principal: Some(owner_a),
            version: 1,
            from: None,
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: "Re: Benchmark".to_owned(),
            body_markdown: "Looks fast!".to_owned(),
            body_html: None,
            attachment_ids: Vec::new(),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert_draft");
    assert!(
        !bundle
            .mail
            .compare_and_swap_draft_owner(draft_id, Some(owner_b), None)
            .await
            .expect("cas mismatch")
    );
    assert!(
        bundle
            .mail
            .compare_and_swap_draft_owner(draft_id, Some(owner_a), Some(owner_b))
            .await
            .expect("cas match")
    );

    // 4. SearchAndVectorStore: tsvector + pg_trgm + pgvector + RRF fusion
    bundle
        .search
        .index_message_lexical(
            acc_id,
            msg_id,
            "Quarterly Postgres Benchmark",
            "PostgreSQL 17 LZ4 body compression works seamlessly with pgvector HNSW.",
            "alice@example.com bob@example.com",
        )
        .await
        .expect("index_message_lexical");
    bundle
        .search
        .upsert_message_embedding(acc_id, msg_id, "test-model-3d", &[0.9, 0.1, 0.0])
        .await
        .expect("upsert_message_embedding");

    let hybrid = bundle
        .search
        .search_hybrid(
            &SearchQueryAst {
                raw_query: "Postgres Benchmark".to_owned(),
                mode: SearchMode::Hybrid,
                expr: Some(SearchExpr::Term {
                    value: "Benchmark".to_owned(),
                }),
                account_ids: vec![acc_id],
                profile_id: None,
                include_spam_trash: false,
                limit: 10,
                cursor: None,
            },
            Some(QueryEmbedding {
                model_id: "test-model-3d",
                vector: &[0.95, 0.05, 0.0],
            }),
            &RrfConfig::default(),
            10,
        )
        .await
        .expect("search_hybrid");
    assert!(hybrid.iter().any(|h| h.message_id == msg_id));

    // 5. CalendarStore, ContactsStore, FilesStore smoke checks
    let cal_id = CalendarId::new_v7();
    bundle
        .calendar
        .upsert_calendar(&Calendar {
            id: cal_id,
            account_id: acc_id,
            name: "Primary".to_owned(),
            description: None,
            color: None,
            timezone: Some("UTC".to_owned()),
            read_only: false,
            is_primary: true,
            sync_enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert_calendar");
    bundle
        .calendar
        .upsert_event(&CalendarEvent {
            id: EventId::new_v7(),
            calendar_id: cal_id,
            account_id: acc_id,
            series_uid: "uid-1".to_owned(),
            recurrence_id: None,
            rrule: None,
            summary: "Postgres Sync".to_owned(),
            description: None,
            location: None,
            join_url: None,
            starts_at: now,
            ends_at: now + chrono::Duration::hours(1),
            all_day: false,
            timezone: Some("UTC".to_owned()),
            status: EventStatus::Confirmed,
            transparency: EventTransparency::Opaque,
            organizer: None,
            attendees: Vec::new(),
            edited_fields: EditedFields::SUMMARY,
            sequence: 1,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert_event");

    let abk_id = AddressBookId::new_v7();
    bundle
        .contacts
        .upsert_address_book(&AddressBook {
            id: abk_id,
            account_id: acc_id,
            name: "Personal".to_owned(),
            description: None,
            read_only: false,
            is_primary: true,
            sync_enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert_address_book");
    bundle
        .contacts
        .upsert_contact(&SavedContact {
            id: ContactId::new_v7(),
            address_book_id: abk_id,
            account_id: acc_id,
            uid: "vcard-1".to_owned(),
            full_name: "Bob Builder".to_owned(),
            given_name: Some("Bob".to_owned()),
            family_name: Some("Builder".to_owned()),
            nickname: None,
            organization: Some("Corvus".to_owned()),
            title: None,
            notes: None,
            values: vec![ContactValueLine {
                kind: ContactValueKind::Email,
                label: Some("work".to_owned()),
                value: "bob@example.com".to_owned(),
                is_primary: true,
            }],
            groups: Vec::new(),
            photo_blob_sha256: None,
            etag: Some("etag-1".to_owned()),
            has_conflict: false,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert_contact");
    let learned = bundle
        .contacts
        .record_learned_interaction(acc_id, "bob@example.com", Some("Bob"), true, now)
        .await
        .expect("record_learned_interaction");
    assert_eq!(learned.send_count, 1);

    let spc_id = FileSpaceId::new_v7();
    bundle
        .files
        .upsert_file_space(&FileSpace {
            id: spc_id,
            account_id: acc_id,
            name: "Drive".to_owned(),
            kind: FileSpaceKind::WebDav,
            root_path: "/".to_owned(),
            quota_used_bytes: None,
            quota_total_bytes: None,
            read_only: false,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert_file_space");
    bundle
        .files
        .upsert_file_node(&FileNode {
            id: FileNodeId::new_v7(),
            space_id: spc_id,
            account_id: acc_id,
            parent_id: None,
            name: "report.pdf".to_owned(),
            full_path: "/report.pdf".to_owned(),
            kind: FileNodeKind::File,
            mime_type: Some("application/pdf".to_owned()),
            size_bytes: 1024,
            blob_sha256: None,
            etag: None,
            locked_by: None,
            lock_expires_at: None,
            modified_at: now,
            created_at: now,
        })
        .await
        .expect("upsert_file_node");

    // 6. WorkflowAndLeaseStore: SyncLease wakeup preservation + SKIP LOCKED automation claim
    let lease = bundle
        .workflows
        .acquire_sync_lease(acc_id, ResourceDomain::Mail, "worker-1", now, 60)
        .await
        .expect("acquire_sync_lease")
        .expect("should acquire");
    let seq = bundle
        .workflows
        .bump_wakeup_seq(acc_id, ResourceDomain::Mail)
        .await
        .expect("bump_wakeup_seq");
    assert_eq!(seq, 1);
    assert!(
        bundle
            .workflows
            .release_sync_lease(acc_id, ResourceDomain::Mail, "worker-1", lease.lease_epoch)
            .await
            .expect("release_sync_lease")
    );
    let lease2 = bundle
        .workflows
        .acquire_sync_lease(acc_id, ResourceDomain::Mail, "worker-2", now, 60)
        .await
        .expect("re-acquire")
        .expect("should re-acquire");
    assert_eq!(lease2.pending_wakeup_seq, 1);
    assert!(lease2.has_pending_wakeup());

    let job_id = format!("job_{}", uuid::Uuid::now_v7());
    bundle
        .workflows
        .enqueue_automation(&ScheduledAutomation {
            id: job_id.clone(),
            account_id: acc_id,
            kind: AutomationKind::SendMessage,
            state: AutomationState::Pending,
            run_at: now - chrono::Duration::seconds(5),
            payload_json: serde_json::json!({ "msg": msg_id.to_string() }),
            attempt: 0,
            max_attempts: 3,
            claim_token: None,
            claim_expires_at: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("enqueue_automation");

    let claimed = bundle
        .workflows
        .claim_due_automations("worker-1", now, 30, 10)
        .await
        .expect("claim_due_automations");
    let our_job = claimed
        .into_iter()
        .find(|j| j.id == job_id)
        .expect("job claimed");
    let token = our_job.claim_token.expect("claim_token");
    assert!(
        !bundle
            .workflows
            .complete_automation(&job_id, "wrong-token")
            .await
            .expect("wrong token rejected")
    );
    assert!(
        bundle
            .workflows
            .complete_automation(&job_id, &token)
            .await
            .expect("complete_automation")
    );

    // 7. EventOutboxStore: append_event + LISTEN/NOTIFY wakeup + SKIP LOCKED webhook delivery
    let outbox_evt = bundle
        .outbox
        .append_event(&NewOutboxEvent {
            id: core_model::EventSeqId::new_v7(),
            event_type: "message.received".to_owned(),
            schema_version: "1".to_owned(),
            account_id: Some(acc_id),
            resource_kind: "message".to_owned(),
            resource_id: msg_id.to_string(),
            payload_json: serde_json::json!({ "ok": true }),
            occurred_at: now,
        })
        .await
        .expect("append_event");

    let expected_event_id = outbox_evt.id.to_string();
    let notif = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = listener
                .next_notification()
                .await
                .expect("valid notification");
            if n.id == expected_event_id {
                return n;
            }
        }
    })
    .await
    .expect("timeout waiting for NOTIFY corvus_events");
    assert_eq!(notif.seq, outbox_evt.seq);
    assert_eq!(notif.event_type, "message.received");

    let wh_id = WebhookId::new_v7();
    bundle
        .outbox
        .upsert_webhook(&WebhookSubscription {
            id: wh_id,
            url: "https://example.com/hook".to_owned(),
            secret_ref: "enc:v1:k1:...".to_owned(),
            previous_secret_ref: None,
            event_types: vec!["message.received".to_owned()],
            account_ids: vec![acc_id],
            payload_mode: WebhookPayloadMode::Thin,
            filter_expr: None,
            enabled: true,
            consecutive_failures: 0,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert_webhook");

    let del_id = format!("del_{}", uuid::Uuid::now_v7());
    bundle
        .outbox
        .enqueue_webhook_delivery(&WebhookDelivery {
            id: del_id.clone(),
            webhook_id: wh_id,
            event_seq: outbox_evt.seq,
            attempt: 0,
            state: WebhookDeliveryState::Pending,
            claim_token: None,
            claim_expires_at: None,
            http_status: None,
            error_message: None,
            next_attempt_at: Some(now - chrono::Duration::seconds(1)),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("enqueue_webhook_delivery");

    let claimed_del = bundle
        .outbox
        .claim_due_webhook_deliveries("hook-worker-1", now, 30, 10)
        .await
        .expect("claim_due_webhook_deliveries");
    let our_del = claimed_del
        .into_iter()
        .find(|d| d.id == del_id)
        .expect("delivery claimed");
    let del_token = our_del.claim_token.expect("delivery claim_token");
    assert!(
        bundle
            .outbox
            .record_webhook_delivery_result(
                &del_id,
                &del_token,
                &WebhookDeliveryOutcome {
                    state: WebhookDeliveryState::Succeeded,
                    http_status: Some(200),
                    error_message: None,
                    next_attempt_at: None,
                    updated_at: now,
                },
            )
            .await
            .expect("record_webhook_delivery_result")
    );

    // 8. SecretVaultStore & BlobCasStore
    let aad = SecretAad {
        account_id: Some(acc_id),
        purpose: SecretPurpose::OAuthToken,
        key_name: "access".to_owned(),
    };
    let sealed = bundle.vault.seal(&aad, b"tok-123").await.expect("seal");
    assert_eq!(
        bundle.vault.unseal(&aad, &sealed).await.expect("unseal"),
        b"tok-123"
    );

    let cas_payload = Bytes::from(format!("hello postgres cas {}", uuid::Uuid::now_v7()));
    let meta = bundle
        .blobs
        .put_bytes(cas_payload.clone())
        .await
        .expect("put_bytes");
    assert_eq!(meta.ref_count, 1);
    assert_eq!(
        bundle
            .blobs
            .get_bytes(&meta.sha256)
            .await
            .expect("get_bytes"),
        Some(cas_payload)
    );
    assert_eq!(
        bundle
            .blobs
            .decrement_ref(&meta.sha256)
            .await
            .expect("decrement_ref"),
        0
    );
    let swept = bundle
        .blobs
        .sweep_unreferenced(Utc::now() + chrono::Duration::hours(1), 100)
        .await
        .expect("sweep_unreferenced");
    assert!(swept >= 1);

    drop(listener);
    drop(bundle);
    if let Some(guard) = guard {
        guard.cleanup(pool).await;
    }
}

#[tokio::test]
#[ignore = "requires live PostgreSQL 17 / Neon database via TEST_POSTGRES_URL"]
async fn postgres_passes_shared_storage_conformance_suite() {
    let Some(database_url) = test_database_url() else {
        return;
    };

    let vault = Arc::new(
        KeyringVault::from_raw_keys("k1", [0x55u8; 32], HashMap::new())
            .expect("vault construction"),
    );
    let cas = Arc::new(ObjectStoreCas::in_memory());

    let (storage, guard) = connect_isolated_postgres(&database_url, vault, cas).await;
    let pool = storage.pool().clone();
    let bundle = storage.into_storage_bundle();
    storage_conformance::run_full_conformance_suite(&bundle).await;

    drop(bundle);
    if let Some(guard) = guard {
        guard.cleanup(pool).await;
    }
}
