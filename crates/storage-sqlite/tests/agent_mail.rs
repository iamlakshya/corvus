#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

//! SQLite-specific Agent Mail persistence tests: schema version, indexed column vs.
//! `payload_json` parity, and `>1000` `json_each` bindings beyond SQLite's historical
//! 999 bind-parameter ceiling. Portable contract tests live in `storage-conformance`.

use std::collections::HashMap;
use std::sync::Arc;

use blob_cas::{KeyringVault, ObjectStoreCas};
use chrono::{DateTime, Duration, TimeZone, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentMailbox,
    AgentMailboxId, AgentMailboxStatus, AgentMessage, AgentMessageId, AgentMessageKind,
    AgentMessagePart, AgentMessagePriority, AgentRuntimeKind, AgentThreadId, PrincipalId,
    SenderContextSnapshot,
};
use object_store::memory::InMemory;
use serde_json::json;
use storage_core::StorageBundle;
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
        capabilities: vec!["rust".to_owned()],
        tags: vec!["backend".to_owned()],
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

#[tokio::test]
async fn schema_version_is_3_and_indexed_columns_stay_in_parity_with_payload_json() {
    let (handle, bundle) = open_test_bundle().await;
    let health = bundle.accounts.health_check().await.expect("health check");
    assert_eq!(SCHEMA_VERSION, 3);
    assert_eq!(health.schema_version, 3);

    let store = &bundle.agent_mail;
    let now = base_time();
    let owner = PrincipalId::new_v7();

    let mut offline = make_mailbox("offline", AgentRuntimeKind::Codex, "s-off", owner, now);
    offline.last_heartbeat_at = now - Duration::seconds(121);
    let peer = make_mailbox("peer", AgentRuntimeKind::Claude, "s-peer", owner, now);
    store.upsert_mailbox(&offline).await.unwrap();
    store.upsert_mailbox(&peer).await.unwrap();

    // Expire offline mailbox and verify SQLite indexed column matches deserialized payload_json.
    assert_eq!(store.expire_stale_heartbeats(now).await.unwrap(), 1);
    assert_eq!(
        store.get_mailbox(offline.id).await.unwrap().unwrap().status,
        AgentMailboxStatus::Dormant
    );
    let db_status: String = sqlx::query_scalar("SELECT status FROM agent_mailboxes WHERE id = ?1")
        .bind(offline.id.to_string())
        .fetch_one(handle.pool())
        .await
        .unwrap();
    assert_eq!(db_status, "dormant");

    // Narrow channel membership via upsert_channel and verify agent_channel_members row count.
    let mut ch = AgentChannel {
        id: AgentChannelId::new_v7(),
        slug: "parity-ch".to_owned(),
        name: "Parity".to_owned(),
        description: None,
        swarm_id: None,
        member_mailbox_ids: vec![offline.id, peer.id, offline.id],
        archived: false,
        created_by: owner,
        created_at: now,
        updated_at: now,
    };
    store.upsert_channel(&ch).await.unwrap();
    ch.member_mailbox_ids = vec![peer.id];
    ch.updated_at = now + Duration::seconds(10);
    store.upsert_channel(&ch).await.unwrap();
    let member_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agent_channel_members WHERE channel_id = ?1")
            .bind(ch.id.to_string())
            .fetch_one(handle.pool())
            .await
            .unwrap();
    assert_eq!(member_rows, 1);

    // Expire delivery and verify indexed `state` column stays in parity with `payload_json`.
    let mut msg = make_message(&peer, AgentThreadId::new_v7(), vec![offline.id], now);
    msg.expires_at = Some(now + Duration::minutes(2));
    let delivery = AgentDelivery {
        id: AgentDeliveryId::new_v7(),
        message_id: msg.id,
        thread_id: msg.thread_id,
        recipient_mailbox_id: offline.id,
        state: AgentDeliveryState::Queued,
        delivered_at: None,
        read_at: None,
        acked_at: None,
        nack_reason: None,
        expires_at: msg.expires_at,
        created_at: now,
        updated_at: now,
    };
    store
        .insert_message_with_deliveries(&msg, std::slice::from_ref(&delivery))
        .await
        .unwrap();

    let eval_now = now + Duration::minutes(5);
    assert_eq!(store.expire_stale_deliveries(eval_now).await.unwrap(), 1);
    assert_eq!(
        store
            .get_delivery(delivery.id)
            .await
            .unwrap()
            .unwrap()
            .state,
        AgentDeliveryState::Expired
    );
    let db_state: String = sqlx::query_scalar("SELECT state FROM agent_deliveries WHERE id = ?1")
        .bind(delivery.id.to_string())
        .fetch_one(handle.pool())
        .await
        .unwrap();
    assert_eq!(db_state, "expired");
}

#[tokio::test]
async fn sqlite_json_each_paths_handle_over_1000_bindings_without_limit_errors() {
    let (_handle, bundle) = open_test_bundle().await;
    let store = &bundle.agent_mail;
    let now = base_time();
    let owner = PrincipalId::new_v7();

    // Seed 1,050 mailboxes (> SQLite's historical 999 bind-parameter limit).
    let mut member_ids = Vec::with_capacity(1_050);
    let mut first_mbx = None;
    for i in 0..1_050 {
        let m = make_mailbox(
            &format!("bulk-mbx-{i}"),
            AgentRuntimeKind::Codex,
            &format!("bulk-sess-{i}"),
            owner,
            now,
        );
        store.upsert_mailbox(&m).await.unwrap();
        if first_mbx.is_none() {
            first_mbx = Some(m.clone());
        }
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
    assert_eq!(
        store
            .get_channel(ch.id)
            .await
            .unwrap()
            .unwrap()
            .member_mailbox_ids
            .len(),
        1_050
    );

    // Narrow to 1,010 members (still > 999) so NOT IN / INSERT json_each paths stay clean.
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

    // Create 1,010 channels so list_channels IN json_each handles > 999 channels cleanly.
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
    let many = store.list_channels(Some("many-channels")).await.unwrap();
    assert_eq!(many.len(), 1_010);
    assert!(
        many.iter()
            .all(|c| c.member_mailbox_ids == vec![member_ids[0]])
    );

    // Query > 1,000 message IDs via batch list_deliveries_for_messages (json_each path).
    let sender = first_mbx.unwrap();
    let msg = make_message(&sender, AgentThreadId::new_v7(), vec![member_ids[1]], now);
    let del = AgentDelivery {
        id: AgentDeliveryId::new_v7(),
        message_id: msg.id,
        thread_id: msg.thread_id,
        recipient_mailbox_id: member_ids[1],
        state: AgentDeliveryState::Queued,
        delivered_at: None,
        read_at: None,
        acked_at: None,
        nack_reason: None,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    store
        .insert_message_with_deliveries(&msg, std::slice::from_ref(&del))
        .await
        .unwrap();
    let mut query_ids: Vec<AgentMessageId> = (0..1_005).map(|_| AgentMessageId::new_v7()).collect();
    query_ids.push(msg.id);
    let fetched = store
        .list_deliveries_for_messages(&query_ids)
        .await
        .unwrap();
    assert_eq!(fetched, vec![del]);
}
