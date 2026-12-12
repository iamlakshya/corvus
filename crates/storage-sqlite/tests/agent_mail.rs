#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::Arc;

use blob_cas::{KeyringVault, ObjectStoreCas};
use chrono::{DateTime, Duration, TimeZone, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentMailbox,
    AgentMailboxId, AgentMailboxStatus, AgentMessage, AgentMessageId, AgentMessageKind,
    AgentMessagePart, AgentMessagePriority, AgentRuntimeKind, AgentTaskId, AgentThreadId,
    PrincipalId, SenderContextSnapshot,
};
use object_store::memory::InMemory;
use serde_json::json;
use storage_core::{AgentInboxFilter, AgentMailboxFilter, StorageBundle, StorageError};
use storage_sqlite::{SCHEMA_VERSION, SqliteStorage};

async fn open_test_bundle() -> (SqliteStorage, StorageBundle) {
    let vault = Arc::new(
        KeyringVault::from_raw_keys("k1", [0x11u8; 32], HashMap::new()).expect("test vault"),
    );
    let cas = Arc::new(ObjectStoreCas::new(Arc::new(InMemory::new())));
    let handle = SqliteStorage::open_handle("sqlite::memory:")
        .await
        .expect("open in-memory sqlite");
    let bundle = handle.into_bundle(vault, cas);
    (handle, bundle)
}

fn base_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap()
}

fn make_mailbox(
    handle: &str,
    runtime: AgentRuntimeKind,
    session_id: &str,
    owner: PrincipalId,
    now: DateTime<Utc>,
) -> AgentMailbox {
    AgentMailbox {
        id: AgentMailboxId::new_v7(),
        handle: handle.to_owned(),
        display_name: format!("Agent {handle}"),
        owner_principal_id: owner,
        runtime,
        session_id: session_id.to_owned(),
        machine_id: Some("mbp-1".to_owned()),
        workspace_root: Some("/workspace/corvus".to_owned()),
        git_repo: Some("corvus".to_owned()),
        git_branch: Some("main".to_owned()),
        swarm_id: Some("swarm-alpha".to_owned()),
        parent_mailbox_id: None,
        role: Some("implementer".to_owned()),
        capabilities: vec!["rust".to_owned(), "sqlite".to_owned()],
        tags: vec!["wave1".to_owned()],
        status: AgentMailboxStatus::Active,
        lease_generation: 1,
        last_heartbeat_at: now,
        heartbeat_ttl_secs: 60,
        transcript_path: None,
        metadata: json!({"tier": "worker"}),
        created_at: now,
        updated_at: now,
        archived_at: None,
    }
}

fn make_message(
    sender: &AgentMailbox,
    thread_id: AgentThreadId,
    recipients: Vec<AgentMailboxId>,
    now: DateTime<Utc>,
) -> AgentMessage {
    AgentMessage {
        id: AgentMessageId::new_v7(),
        thread_id,
        sender_mailbox_id: sender.id,
        sender_handle: sender.handle.clone(),
        sender_context: SenderContextSnapshot::from_mailbox(sender),
        channel_id: None,
        to_mailbox_ids: recipients,
        cc_mailbox_ids: Vec::new(),
        kind: AgentMessageKind::Request,
        priority: AgentMessagePriority::Normal,
        subject: Some("Status check".to_owned()),
        parts: vec![AgentMessagePart::Text {
            text: "Please report progress.".to_owned(),
            media_type: Some("text/plain".to_owned()),
        }],
        in_reply_to: None,
        task_id: None,
        correlation_id: None,
        idempotency_key: None,
        requires_ack: false,
        ack_deadline_at: None,
        expires_at: None,
        metadata: json!({}),
        created_at: now,
    }
}

fn make_delivery(
    msg: &AgentMessage,
    recipient: AgentMailboxId,
    state: AgentDeliveryState,
    now: DateTime<Utc>,
) -> AgentDelivery {
    AgentDelivery {
        id: AgentDeliveryId::new_v7(),
        message_id: msg.id,
        thread_id: msg.thread_id,
        recipient_mailbox_id: recipient,
        state,
        delivered_at: matches!(
            state,
            AgentDeliveryState::Delivered
                | AgentDeliveryState::Read
                | AgentDeliveryState::Acked
                | AgentDeliveryState::Nacked
        )
        .then_some(now),
        read_at: matches!(
            state,
            AgentDeliveryState::Read | AgentDeliveryState::Acked | AgentDeliveryState::Nacked
        )
        .then_some(now),
        acked_at: (state == AgentDeliveryState::Acked).then_some(now),
        nack_reason: (state == AgentDeliveryState::Nacked).then_some("blocked".to_owned()),
        expires_at: msg.expires_at,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn schema_version_is_3_and_mailbox_crud_and_filters_work() {
    let (_handle, bundle) = open_test_bundle().await;
    let health = bundle.accounts.health_check().await.expect("health check");
    assert_eq!(SCHEMA_VERSION, 3);
    assert_eq!(health.schema_version, 3);

    let store = &bundle.agent_mail;
    let now = base_time();
    let owner_a = PrincipalId::new_v7();
    let owner_b = PrincipalId::new_v7();

    let lead = make_mailbox("lead", AgentRuntimeKind::Codex, "sess-lead", owner_a, now);
    store.upsert_mailbox(&lead).await.expect("upsert lead");

    let mut worker = make_mailbox(
        "worker-1",
        AgentRuntimeKind::Claude,
        "sess-w1",
        owner_b,
        now + Duration::seconds(10),
    );
    worker.parent_mailbox_id = Some(lead.id);
    worker.role = Some("reviewer".to_owned());
    worker.git_repo = Some("other-repo".to_owned());
    worker.git_branch = Some("feat/agent-mail".to_owned());
    worker.capabilities = vec!["review".to_owned(), "rust".to_owned()];
    worker.tags = vec!["wave2".to_owned()];
    worker.swarm_id = Some("swarm-beta".to_owned());
    store.upsert_mailbox(&worker).await.expect("upsert worker");

    let mut archived = make_mailbox(
        "retired",
        AgentRuntimeKind::Agy,
        "sess-old",
        owner_a,
        now - Duration::hours(1),
    );
    archived.status = AgentMailboxStatus::Archived;
    archived.archived_at = Some(now);
    store
        .upsert_mailbox(&archived)
        .await
        .expect("upsert archived");

    // Lookups by id, handle, and (runtime, session_id)
    assert_eq!(
        store.get_mailbox(lead.id).await.expect("get"),
        Some(lead.clone())
    );
    assert_eq!(
        store
            .get_mailbox_by_handle("worker-1")
            .await
            .expect("by handle"),
        Some(worker.clone())
    );
    assert_eq!(
        store
            .get_mailbox_by_session(AgentRuntimeKind::Claude, "sess-w1")
            .await
            .expect("by session"),
        Some(worker.clone())
    );
    assert_eq!(
        store
            .get_mailbox_by_session(AgentRuntimeKind::Codex, "sess-w1")
            .await
            .expect("wrong runtime"),
        None
    );

    // Handle uniqueness conflict
    let dup_handle = make_mailbox("lead", AgentRuntimeKind::Custom, "sess-other", owner_a, now);
    assert!(matches!(
        store.upsert_mailbox(&dup_handle).await,
        Err(StorageError::Conflict { .. })
    ));

    // (runtime, session_id) uniqueness conflict
    let dup_session = make_mailbox(
        "unique-handle",
        AgentRuntimeKind::Codex,
        "sess-lead",
        owner_a,
        now,
    );
    assert!(matches!(
        store.upsert_mailbox(&dup_session).await,
        Err(StorageError::Conflict { .. })
    ));

    // Default filter excludes archived
    let active_list = store
        .list_mailboxes(&AgentMailboxFilter::default())
        .await
        .expect("list default");
    assert_eq!(active_list.len(), 2);

    // include_archived returns all 3
    let all_list = store
        .list_mailboxes(&AgentMailboxFilter {
            include_archived: true,
            ..Default::default()
        })
        .await
        .expect("list all");
    assert_eq!(all_list.len(), 3);

    // Rich attribute filtering
    let filtered = store
        .list_mailboxes(&AgentMailboxFilter {
            swarm_id: Some("swarm-beta".to_owned()),
            runtime: Some(AgentRuntimeKind::Claude),
            status: Some(AgentMailboxStatus::Active),
            owner_principal_id: Some(owner_b),
            parent_mailbox_id: Some(lead.id),
            role: Some("reviewer".to_owned()),
            capability: Some("review".to_owned()),
            tag: Some("wave2".to_owned()),
            git_repo: Some("other-repo".to_owned()),
            git_branch: Some("feat/agent-mail".to_owned()),
            include_archived: false,
            limit: 10,
        })
        .await
        .expect("filtered");
    assert_eq!(filtered, vec![worker.clone()]);

    // Explicit status = Archived works even when include_archived is false
    let only_archived = store
        .list_mailboxes(&AgentMailboxFilter {
            status: Some(AgentMailboxStatus::Archived),
            ..Default::default()
        })
        .await
        .expect("only archived");
    assert_eq!(only_archived, vec![archived]);
}

#[tokio::test]
async fn mailbox_status_transitions_and_stale_heartbeat_expiry_keep_payload_consistent() {
    let (handle, bundle) = open_test_bundle().await;
    let store = &bundle.agent_mail;
    let now = base_time();
    let owner = PrincipalId::new_v7();

    let fresh = make_mailbox("fresh", AgentRuntimeKind::Codex, "s-fresh", owner, now);
    let mut stale = make_mailbox("stale", AgentRuntimeKind::Codex, "s-stale", owner, now);
    stale.last_heartbeat_at = now - Duration::seconds(90); // > ttl (60), <= 2*ttl (120) -> Stale
    let mut offline = make_mailbox("offline", AgentRuntimeKind::Codex, "s-offline", owner, now);
    offline.last_heartbeat_at = now - Duration::seconds(121); // > 2*ttl (120) -> Offline

    store.upsert_mailbox(&fresh).await.unwrap();
    store.upsert_mailbox(&stale).await.unwrap();
    store.upsert_mailbox(&offline).await.unwrap();

    // Missing ID transition returns false
    assert!(
        !store
            .transition_mailbox_status(AgentMailboxId::new_v7(), AgentMailboxStatus::Dormant, now)
            .await
            .unwrap()
    );

    // P1-1: Expire stale heartbeats should expire ONLY `offline` (> 2*ttl), preserving `stale` (1.5x TTL).
    let expired = store.expire_stale_heartbeats(now).await.unwrap();
    assert_eq!(expired, 1);

    let offline_after = store.get_mailbox(offline.id).await.unwrap().unwrap();
    assert_eq!(offline_after.status, AgentMailboxStatus::Dormant);
    assert_eq!(offline_after.updated_at, now);

    // Verify indexed column matches payload_json
    let db_status: String = sqlx::query_scalar("SELECT status FROM agent_mailboxes WHERE id = ?1")
        .bind(offline.id.to_string())
        .fetch_one(handle.pool())
        .await
        .unwrap();
    assert_eq!(db_status, "dormant");

    // Stale (1.5x TTL) remains Active in grace window; fresh stays Active.
    let stale_after = store.get_mailbox(stale.id).await.unwrap().unwrap();
    assert_eq!(stale_after.status, AgentMailboxStatus::Active);
    assert_eq!(
        stale_after.liveness_at(now),
        core_model::AgentLivenessState::Stale
    );
    assert_eq!(
        store.get_mailbox(fresh.id).await.unwrap().unwrap().status,
        AgentMailboxStatus::Active
    );

    // P1-2: Explicit transition to Archived sets archived_at, and Archived is strictly terminal!
    let t2 = now + Duration::minutes(5);
    assert!(
        store
            .transition_mailbox_status(fresh.id, AgentMailboxStatus::Archived, t2)
            .await
            .unwrap()
    );
    let fresh_arch = store.get_mailbox(fresh.id).await.unwrap().unwrap();
    assert_eq!(fresh_arch.status, AgentMailboxStatus::Archived);
    assert_eq!(fresh_arch.archived_at, Some(t2));
    assert_eq!(fresh_arch.updated_at, t2);

    let t3 = now + Duration::minutes(10);
    assert!(
        !store
            .transition_mailbox_status(fresh.id, AgentMailboxStatus::Active, t3)
            .await
            .unwrap()
    );
    let fresh_still_arch = store.get_mailbox(fresh.id).await.unwrap().unwrap();
    assert_eq!(fresh_still_arch.status, AgentMailboxStatus::Archived);
    assert_eq!(fresh_still_arch.archived_at, Some(t2));
    assert_eq!(fresh_still_arch.updated_at, t2);

    // Attempting to resurrect via upsert_mailbox fails with PreconditionFailed.
    let mut attempted = fresh_still_arch.clone();
    attempted.status = AgentMailboxStatus::Active;
    attempted.archived_at = None;
    attempted.updated_at = t3;
    assert!(matches!(
        store.upsert_mailbox(&attempted).await,
        Err(StorageError::PreconditionFailed { .. })
    ));
    assert_eq!(
        store.get_mailbox(fresh.id).await.unwrap().unwrap(),
        fresh_still_arch
    );
}

#[tokio::test]
async fn channels_synchronize_agent_channel_members_across_upserts_and_mutations() {
    let (handle, bundle) = open_test_bundle().await;
    let store = &bundle.agent_mail;
    let now = base_time();
    let owner = PrincipalId::new_v7();

    let m1 = make_mailbox("m1", AgentRuntimeKind::Codex, "s1", owner, now);
    let m2 = make_mailbox("m2", AgentRuntimeKind::Claude, "s2", owner, now);
    let m3 = make_mailbox("m3", AgentRuntimeKind::Agy, "s3", owner, now);
    store.upsert_mailbox(&m1).await.unwrap();
    store.upsert_mailbox(&m2).await.unwrap();
    store.upsert_mailbox(&m3).await.unwrap();

    let mut ch = AgentChannel {
        id: AgentChannelId::new_v7(),
        slug: "eng-wave1".to_owned(),
        name: "Engineering Wave 1".to_owned(),
        description: Some("Core sync channel".to_owned()),
        swarm_id: Some("swarm-1".to_owned()),
        member_mailbox_ids: vec![m1.id, m2.id, m1.id], // intentional duplicate
        archived: false,
        created_by: owner,
        created_at: now,
        updated_at: now,
    };
    store.upsert_channel(&ch).await.unwrap();

    let loaded = store.get_channel(ch.id).await.unwrap().unwrap();
    assert_eq!(loaded.member_mailbox_ids.len(), 2);
    assert!(loaded.member_mailbox_ids.contains(&m1.id));
    assert!(loaded.member_mailbox_ids.contains(&m2.id));

    let by_slug = store
        .get_channel_by_slug("eng-wave1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_slug, loaded);

    // Adding an existing member returns false
    assert!(
        !store
            .add_channel_member(ch.id, m1.id, now + Duration::seconds(5))
            .await
            .unwrap()
    );
    // Adding a new member returns true and updates channel members
    let t_join = now + Duration::seconds(10);
    assert!(
        store
            .add_channel_member(ch.id, m3.id, t_join)
            .await
            .unwrap()
    );
    // P1-12: Adding an unknown mailbox fails with InvalidInput (FK violation, matching Postgres 23503)
    assert!(matches!(
        store
            .add_channel_member(ch.id, AgentMailboxId::new_v7(), t_join)
            .await,
        Err(StorageError::InvalidInput { .. })
    ));
    // Adding to an unknown channel returns false
    assert!(
        !store
            .add_channel_member(AgentChannelId::new_v7(), m1.id, t_join)
            .await
            .unwrap()
    );

    let listed = store.list_channels(Some("swarm-1")).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].member_mailbox_ids.len(), 3);
    assert_eq!(listed[0].updated_at, t_join);
    assert!(
        store
            .list_channels(Some("other-swarm"))
            .await
            .unwrap()
            .is_empty()
    );

    // Remove m2
    let t_rem = now + Duration::seconds(20);
    assert!(
        store
            .remove_channel_member(ch.id, m2.id, t_rem)
            .await
            .unwrap()
    );
    assert!(
        !store
            .remove_channel_member(ch.id, m2.id, t_rem)
            .await
            .unwrap()
    );

    let after_rem = store.get_channel(ch.id).await.unwrap().unwrap();
    assert_eq!(after_rem.member_mailbox_ids.len(), 2);
    assert!(!after_rem.member_mailbox_ids.contains(&m2.id));

    // Upsert with narrowed member list removes stale rows from agent_channel_members
    ch.member_mailbox_ids = vec![m3.id];
    ch.updated_at = now + Duration::seconds(30);
    store.upsert_channel(&ch).await.unwrap();

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agent_channel_members WHERE channel_id = ?1")
            .bind(ch.id.to_string())
            .fetch_one(handle.pool())
            .await
            .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        store
            .get_channel(ch.id)
            .await
            .unwrap()
            .unwrap()
            .member_mailbox_ids,
        vec![m3.id]
    );
}

#[tokio::test]
async fn messages_deliveries_inbox_filtering_expiry_and_summary_work_end_to_end() {
    let (handle, bundle) = open_test_bundle().await;
    let store = &bundle.agent_mail;
    let now = base_time();
    let owner = PrincipalId::new_v7();

    let sender = make_mailbox("coord", AgentRuntimeKind::Codex, "s-coord", owner, now);
    let r1 = make_mailbox("worker-a", AgentRuntimeKind::Claude, "s-wa", owner, now);
    let r2 = make_mailbox("worker-b", AgentRuntimeKind::Agy, "s-wb", owner, now);
    store.upsert_mailbox(&sender).await.unwrap();
    store.upsert_mailbox(&r1).await.unwrap();
    store.upsert_mailbox(&r2).await.unwrap();

    let ch = AgentChannel {
        id: AgentChannelId::new_v7(),
        slug: "alerts".to_owned(),
        name: "Alerts".to_owned(),
        description: None,
        swarm_id: None,
        member_mailbox_ids: vec![r1.id, r2.id],
        archived: false,
        created_by: owner,
        created_at: now,
        updated_at: now,
    };
    store.upsert_channel(&ch).await.unwrap();

    let thread_1 = AgentThreadId::new_v7();
    let task_1 = AgentTaskId::new_v7();

    // Msg 1: interrupt, requires_ack, overdue ack deadline, idempotency key
    let mut msg1 = make_message(&sender, thread_1, vec![r1.id, r2.id], now);
    msg1.channel_id = Some(ch.id);
    msg1.task_id = Some(task_1);
    msg1.kind = AgentMessageKind::Handoff;
    msg1.priority = AgentMessagePriority::Interrupt;
    msg1.requires_ack = true;
    msg1.ack_deadline_at = Some(now + Duration::minutes(5));
    msg1.idempotency_key = Some("idem-1".to_owned());
    let d1_r1 = make_delivery(&msg1, r1.id, AgentDeliveryState::Queued, now);
    let d1_r2 = make_delivery(&msg1, r2.id, AgentDeliveryState::Delivered, now);
    store
        .insert_message_with_deliveries(&msg1, &[d1_r1.clone(), d1_r2.clone()])
        .await
        .unwrap();

    // Duplicate idempotency key for same sender -> Conflict
    let mut dup_msg = make_message(&sender, thread_1, vec![r1.id], now + Duration::seconds(1));
    dup_msg.idempotency_key = Some("idem-1".to_owned());
    assert!(matches!(
        store.insert_message_with_deliveries(&dup_msg, &[]).await,
        Err(StorageError::Conflict { .. })
    ));

    // Idempotency lookup
    assert_eq!(
        store
            .find_message_by_idempotency(sender.id, "idem-1")
            .await
            .unwrap(),
        Some(msg1.clone())
    );
    assert_eq!(
        store
            .find_message_by_idempotency(r1.id, "idem-1")
            .await
            .unwrap(),
        None
    );

    // Atomicity check: invalid recipient FK fails with InvalidInput and rolls back message insert too
    let bad_msg = make_message(&sender, thread_1, vec![AgentMailboxId::new_v7()], now);
    let bad_del = make_delivery(
        &bad_msg,
        AgentMailboxId::new_v7(),
        AgentDeliveryState::Queued,
        now,
    );
    assert!(matches!(
        store
            .insert_message_with_deliveries(&bad_msg, &[bad_del])
            .await,
        Err(StorageError::InvalidInput { .. })
    ));
    assert_eq!(store.get_message(bad_msg.id).await.unwrap(), None);

    // Msg 2: High priority, requires_ack, NOT overdue, expires at now + 2m
    let t2 = now + Duration::seconds(30);
    let mut msg2 = make_message(&sender, thread_1, vec![r1.id], t2);
    msg2.task_id = Some(task_1);
    msg2.kind = AgentMessageKind::Question;
    msg2.priority = AgentMessagePriority::High;
    msg2.requires_ack = true;
    msg2.ack_deadline_at = Some(now + Duration::minutes(30));
    msg2.expires_at = Some(now + Duration::minutes(2));
    let mut d2_r1 = make_delivery(&msg2, r1.id, AgentDeliveryState::Read, t2);
    d2_r1.expires_at = msg2.expires_at;
    store
        .insert_message_with_deliveries(&msg2, std::slice::from_ref(&d2_r1))
        .await
        .unwrap();

    // Msg 3: Low priority, expires at now + 2m, already Acked -> should NOT expire
    let t3 = now + Duration::seconds(45);
    let mut msg3 = make_message(&sender, AgentThreadId::new_v7(), vec![r1.id], t3);
    msg3.kind = AgentMessageKind::Status;
    msg3.priority = AgentMessagePriority::Low;
    msg3.expires_at = Some(now + Duration::minutes(2));
    let d3_r1 = make_delivery(&msg3, r1.id, AgentDeliveryState::Acked, t3);
    store
        .insert_message_with_deliveries(&msg3, std::slice::from_ref(&d3_r1))
        .await
        .unwrap();

    // Msg 4: Normal priority, Queued, expires at now + 2m -> SHOULD expire
    let t4 = now + Duration::seconds(50);
    let mut msg4 = make_message(&sender, AgentThreadId::new_v7(), vec![r1.id], t4);
    msg4.kind = AgentMessageKind::Chat;
    msg4.priority = AgentMessagePriority::Normal;
    msg4.expires_at = Some(now + Duration::minutes(2));
    let d4_r1 = make_delivery(&msg4, r1.id, AgentDeliveryState::Queued, t4);
    store
        .insert_message_with_deliveries(&msg4, std::slice::from_ref(&d4_r1))
        .await
        .unwrap();

    // Thread & task & delivery listings
    assert_eq!(
        store
            .list_thread_messages(thread_1, 10)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(store.list_task_messages(task_1, 10).await.unwrap().len(), 2);
    assert_eq!(
        store
            .list_deliveries_for_message(msg1.id)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        store.get_delivery(d1_r1.id).await.unwrap(),
        Some(d1_r1.clone())
    );

    // Summary at now + 1m (before msg2/msg4 expire at now + 2m):
    // - d1_r1: Queued, Interrupt, requires_ack=true, ack_deadline=now+5m (not yet overdue)
    // - d2_r1: Read, High, requires_ack=true, ack_deadline=now+30m (pending, not overdue)
    // - d3_r1: Acked, Low, requires_ack=false
    // - d4_r1: Queued, Normal, requires_ack=false
    let before_exp = now + Duration::minutes(1);
    let (unread_b, pending_b, overdue_b, interrupts_b, recent_b) =
        store.summarize_inbox(r1.id, before_exp, 1).await.unwrap();
    assert_eq!((unread_b, pending_b, overdue_b, interrupts_b), (2, 2, 0, 1));
    assert_eq!(recent_b.len(), 1);
    assert_eq!(recent_b[0].delivery.id, d4_r1.id);

    // P1-4: Summary at now + 10m (BEFORE running expiry sweeper):
    // d2_r1 and d4_r1 have expires_at = now + 2m <= eval_now, so they MUST already be excluded!
    let eval_now = now + Duration::minutes(10);
    let (unread, pending_ack, overdue_ack, interrupts, recent_unread) =
        store.summarize_inbox(r1.id, eval_now, 5).await.unwrap();
    assert_eq!(unread, 1); // only d1_r1 (d4_r1 already expired)
    assert_eq!(pending_ack, 1); // only d1_r1 (d2_r1 already expired)
    assert_eq!(overdue_ack, 1); // d1_r1
    assert_eq!(interrupts, 1); // d1_r1
    assert_eq!(recent_unread.len(), 1);
    assert_eq!(recent_unread[0].delivery.id, d1_r1.id);

    // Expire stale deliveries at now + 10m: d2_r1 (Read) and d4_r1 (Queued) expire;
    // d3_r1 (Acked) and d1_r1 (no expires_at) do not expire.
    let expired_count = store.expire_stale_deliveries(eval_now).await.unwrap();
    assert_eq!(expired_count, 2);

    let d4_after = store.get_delivery(d4_r1.id).await.unwrap().unwrap();
    assert_eq!(d4_after.state, AgentDeliveryState::Expired);
    assert_eq!(d4_after.updated_at, eval_now);
    let db_state: String = sqlx::query_scalar("SELECT state FROM agent_deliveries WHERE id = ?1")
        .bind(d4_r1.id.to_string())
        .fetch_one(handle.pool())
        .await
        .unwrap();
    assert_eq!(db_state, "expired");

    assert_eq!(
        store.get_delivery(d3_r1.id).await.unwrap().unwrap().state,
        AgentDeliveryState::Acked
    );

    // Inbox filtering tests
    let mut filter = AgentInboxFilter::for_mailbox(r1.id);
    filter.include_expired = false;
    filter.now = Some(eval_now);
    let non_expired = store.list_inbox(&filter).await.unwrap();
    assert_eq!(non_expired.len(), 2); // d1_r1 and d3_r1

    filter.include_expired = true;
    assert_eq!(store.list_inbox(&filter).await.unwrap().len(), 4);

    let mut targeted = AgentInboxFilter::for_mailbox(r1.id);
    targeted.now = Some(eval_now);
    targeted.unread_only = true;
    targeted.requires_ack_only = true;
    targeted.channel_id = Some(ch.id);
    targeted.thread_id = Some(thread_1);
    targeted.task_id = Some(task_1);
    targeted.min_priority = Some(AgentMessagePriority::High);
    targeted.kind = Some(AgentMessageKind::Handoff);
    let items = store.list_inbox(&targeted).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].delivery.id, d1_r1.id);
    assert_eq!(items[0].message.id, msg1.id);

    // Update delivery state -> Acked
    let mut d1_acked = d1_r1.clone();
    d1_acked.state = AgentDeliveryState::Acked;
    d1_acked.acked_at = Some(eval_now);
    d1_acked.updated_at = eval_now;
    store.update_delivery_state(&d1_acked).await.unwrap();

    // Update unknown delivery -> NotFound
    let mut missing = d1_acked.clone();
    missing.id = AgentDeliveryId::new_v7();
    assert!(matches!(
        store.update_delivery_state(&missing).await,
        Err(StorageError::NotFound {
            entity: "agent_delivery",
            ..
        })
    ));

    // After acking d1_r1 and expiring d2_r1 + d4_r1, all r1 counters drop to 0
    let (unread, pending_ack, overdue_ack, interrupts, recent_unread) =
        store.summarize_inbox(r1.id, eval_now, 5).await.unwrap();
    assert_eq!((unread, pending_ack, overdue_ack, interrupts), (0, 0, 0, 0));
    assert!(recent_unread.is_empty());
}

#[tokio::test]
async fn sqlite_channels_handle_over_1000_members_and_channels_without_bind_limit_errors() {
    let (_handle, bundle) = open_test_bundle().await;
    let store = &bundle.agent_mail;
    let now = base_time();
    let owner = PrincipalId::new_v7();

    // Seed 1,050 mailboxes (> SQLite's historical 999 bind-parameter limit) and enroll all in one channel.
    let mut member_ids = Vec::with_capacity(1_050);
    for i in 0..1_050 {
        let m = make_mailbox(
            &format!("bulk-mbx-{i}"),
            AgentRuntimeKind::Codex,
            &format!("bulk-sess-{i}"),
            owner,
            now,
        );
        store.upsert_mailbox(&m).await.unwrap();
        member_ids.push(m.id);
    }

    let mut ch = AgentChannel {
        id: AgentChannelId::new_v7(),
        slug: "bulk-channel".to_owned(),
        name: "Bulk Channel".to_owned(),
        description: None,
        swarm_id: Some("bulk-swarm".to_owned()),
        member_mailbox_ids: member_ids.clone(),
        archived: false,
        created_by: owner,
        created_at: now,
        updated_at: now,
    };
    store.upsert_channel(&ch).await.unwrap();
    let loaded = store.get_channel(ch.id).await.unwrap().unwrap();
    assert_eq!(loaded.member_mailbox_ids.len(), 1_050);

    // Narrow to 1,010 members (still > 999) so NOT IN json_each path handles > 999 items cleanly.
    ch.member_mailbox_ids = member_ids[..1_010].to_vec();
    store.upsert_channel(&ch).await.unwrap();
    assert_eq!(
        store
            .get_channel(ch.id)
            .await
            .unwrap()
            .unwrap()
            .member_mailbox_ids
            .len(),
        1_010
    );

    // Also create 1,010 channels so list_channels IN json_each path handles > 999 channels cleanly.
    for i in 0..1_010 {
        let extra = AgentChannel {
            id: AgentChannelId::new_v7(),
            slug: format!("bulk-ch-{i}"),
            name: format!("Bulk Ch {i}"),
            description: None,
            swarm_id: Some("many-channels".to_owned()),
            member_mailbox_ids: vec![member_ids[0]],
            archived: false,
            created_by: owner,
            created_at: now,
            updated_at: now,
        };
        store.upsert_channel(&extra).await.unwrap();
    }
    let all_many = store.list_channels(Some("many-channels")).await.unwrap();
    assert_eq!(all_many.len(), 1_010);
    assert!(all_many.iter().all(|c| c.member_mailbox_ids.len() == 1));
}
