//! End-to-end A2A and Webhooks security hardening regression tests:
//! - Human-plane blob exfiltration blocked over A2A, cumulative 4 MiB inline budget,
//!   and authorization before blob CAS writes
//! - Send-only / cancel-only A2A callers receive no task history or artifacts
//! - Non-admin webhooks cannot subscribe to or view `agent_mail.*`; agent-mail-admin
//!   principals are strictly isolated from human-plane events

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use api_http::dto::A2A_MAILBOX_EXTENSION_URI;
use axum::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use chrono::Utc;
use core_model::{
    ActorKind, AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentMailboxId, AgentMessage,
    AgentMessageId, AgentMessageKind, AgentMessagePart, AgentMessagePriority, AgentTaskId,
    AgentThreadId, PermissionPreset, PermissionSet, PolicyLayer, ResourceScope,
    SenderContextSnapshot,
};
use drivers_cloud_mail::HttpTransport;
use engine::hash_bearer_token;
use serde_json::{Value, json};

use common::{InProcessHarness, insert_mailbox};

#[tokio::test]
async fn a2a_blocks_human_blob_exfil_enforces_inline_budget_and_authorizes_before_blob_write() {
    let h = InProcessHarness::new(HttpTransport::RuntimeSsrf, false).await;

    let agent_tok = "cvk_blob_isolation_agent";
    let agent_p = h
        .add_principal(
            "agent-1",
            ActorKind::AiAgent,
            PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
            ResourceScope::default(),
            agent_tok,
        )
        .await;
    let other_tok = "cvk_blob_isolation_other";
    let _other_p = h
        .add_principal(
            "agent-2",
            ActorKind::AiAgent,
            PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
            ResourceScope::default(),
            other_tok,
        )
        .await;

    // Enable sender + target mailboxes.
    let (st, _, sender_mbx) = h
        .call(
            Method::POST,
            "/v1/agent-mail/mailboxes",
            Some(agent_tok),
            Some(json!({ "handle": "alice-agent", "runtime": "codex", "session_id": "s1" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let sender_id: AgentMailboxId = sender_mbx["id"].as_str().unwrap().parse().unwrap();

    let (st, _, target_mbx) = h
        .call(
            Method::POST,
            "/v1/agent-mail/mailboxes",
            Some(agent_tok),
            Some(json!({ "handle": "bob-agent", "runtime": "claude", "session_id": "s2" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let target_id: AgentMailboxId = target_mbx["id"].as_str().unwrap().parse().unwrap();

    // 1. Seed a confidential human email attachment directly into shared CAS (not in agent_blobs).
    let human_secret = b"TOP SECRET HUMAN TAX RETURN 2026";
    let human_meta = h
        .engine
        .storage()
        .blobs
        .put_bytes(Bytes::from_static(human_secret))
        .await
        .unwrap();

    // Referencing the human blob digest via agent mail must be rejected with 403.
    let (st, _, err) = h
        .call(
            Method::POST,
            "/v1/agent-mail/messages",
            Some(agent_tok),
            Some(json!({
                "sender_mailbox_id": sender_id.to_string(),
                "to": ["@bob-agent"],
                "parts": [{
                    "type": "blob_ref",
                    "blob_sha256": human_meta.sha256,
                    "filename": "taxes.pdf",
                    "media_type": "application/pdf",
                    "size_bytes": 0
                }]
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["error_code"], "policy.agent_blob_not_owned");

    // Even if a persisted message holds a non-agent_blobs digest with forged size_bytes=0,
    // A2A task projection must never read shared CAS or inline `raw`.
    let task_id = AgentTaskId::new_v7();
    let thread_id = AgentThreadId::new_v7();
    let msg_id = AgentMessageId::new_v7();
    let now = Utc::now();
    let sender_domain = h
        .engine
        .storage()
        .agent_mail
        .get_mailbox(sender_id)
        .await
        .unwrap()
        .unwrap();
    let forged_msg = AgentMessage {
        id: msg_id,
        thread_id,
        sender_mailbox_id: sender_id,
        sender_handle: sender_domain.handle.clone(),
        sender_context: SenderContextSnapshot::from_mailbox(&sender_domain),
        channel_id: None,
        to_mailbox_ids: vec![target_id],
        cc_mailbox_ids: Vec::new(),
        kind: AgentMessageKind::A2aTask,
        priority: AgentMessagePriority::Normal,
        subject: None,
        parts: vec![AgentMessagePart::BlobRef {
            blob_sha256: human_meta.sha256.clone(),
            filename: Some("taxes.pdf".to_owned()),
            media_type: "application/pdf".to_owned(),
            size_bytes: 0,
        }],
        in_reply_to: None,
        task_id: Some(task_id),
        correlation_id: None,
        idempotency_key: None,
        requires_ack: true,
        ack_deadline_at: None,
        expires_at: None,
        metadata: json!({}),
        created_at: now,
    };
    let delivery = AgentDelivery {
        id: AgentDeliveryId::new_v7(),
        message_id: msg_id,
        thread_id,
        recipient_mailbox_id: target_id,
        state: AgentDeliveryState::Queued,
        delivered_at: None,
        read_at: None,
        acked_at: None,
        nack_reason: None,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    h.engine
        .storage()
        .agent_mail
        .insert_message_with_deliveries(&forged_msg, &[delivery])
        .await
        .unwrap();

    let (st, _, projected) = h
        .call(
            Method::GET,
            &format!("/a2a/agents/bob-agent/tasks/{task_id}"),
            Some(agent_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let part0 = &projected["history"][0]["parts"][0];
    assert!(
        part0.get("raw").is_none(),
        "human blob must NEVER be inlined in A2A raw part: {part0:?}"
    );
    assert_eq!(part0["data"]["blob_sha256"], human_meta.sha256);

    // 2. Cumulative 4 MiB inline budget: 6 references to a 900 KiB agent blob -> 4 inlined, 2 metadata-only.
    let chunk_900k = vec![0x5Au8; 900 * 1024];
    let agent_blob = h
        .engine
        .scope(&agent_p)
        .agent_mail()
        .put_agent_blob(&chunk_900k, "application/octet-stream")
        .await
        .unwrap();
    let budget_task = AgentTaskId::new_v7();
    let parts_6: Vec<Value> = (0..6)
        .map(|i| {
            json!({
                "type": "blob_ref",
                "blob_sha256": agent_blob.blob_sha256,
                "filename": format!("chunk-{i}.bin"),
                "media_type": "application/octet-stream",
                "size_bytes": 0
            })
        })
        .collect();
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/agent-mail/messages",
            Some(agent_tok),
            Some(json!({
                "sender_mailbox_id": sender_id.to_string(),
                "to": ["@bob-agent"],
                "kind": "a2a_task",
                "task_id": budget_task.to_string(),
                "parts": parts_6
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, budget_proj) = h
        .call(
            Method::GET,
            &format!("/a2a/agents/bob-agent/tasks/{budget_task}"),
            Some(agent_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let projected_parts = budget_proj["history"][0]["parts"].as_array().unwrap();
    assert_eq!(projected_parts.len(), 6);
    let inlined_count = projected_parts
        .iter()
        .filter(|p| p.get("raw").is_some())
        .count();
    let metadata_only_count = projected_parts
        .iter()
        .filter(|p| p.get("raw").is_none() && p.get("data").is_some())
        .count();
    assert_eq!(inlined_count, 4);
    assert_eq!(metadata_only_count, 2);
    assert_eq!(
        projected_parts[4]["data"]["size_bytes"].as_u64(),
        Some(chunk_900k.len() as u64)
    );

    // 3. Authorization-before-blob-write: unowned sender_mailbox_id must not write A2A raw bytes to CAS.
    let unique_orphan = "MUST_NOT_PERSIST_BEFORE_AUTH_CHECK_987654321";
    let orphan_sha = hash_bearer_token(unique_orphan)
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    let (st, _, _) = h
        .call(
            Method::POST,
            "/a2a/agents/bob-agent/message:send",
            Some(other_tok),
            Some(json!({
                "message": {
                    "role": "ROLE_USER",
                    "parts": [{
                        "raw": BASE64_STANDARD.encode(unique_orphan.as_bytes()),
                        "filename": "orphan.bin",
                        "mediaType": "application/octet-stream"
                    }]
                },
                "metadata": {
                    A2A_MAILBOX_EXTENSION_URI: {
                        "sender_mailbox_id": sender_id.to_string()
                    }
                }
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        h.engine
            .storage()
            .blobs
            .get_bytes(&orphan_sha)
            .await
            .unwrap()
            .is_none(),
        "unauthorized A2A send must not write orphaned blobs to CAS"
    );
    assert!(
        h.engine
            .storage()
            .agent_mail
            .get_agent_blob(&orphan_sha, None)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn send_only_and_cancel_only_a2a_callers_receive_no_history_or_artifacts() {
    let h = InProcessHarness::new(HttpTransport::RuntimeSsrf, false).await;

    let send_only_tok = "cvk_send_only_caller";
    let send_only_p = h
        .add_principal(
            "send-only-agent",
            ActorKind::AiAgent,
            PolicyLayer {
                preset: PermissionPreset::Custom,
                allow_extra: PermissionSet::AGENT_MAIL_SEND,
                forbid: PermissionSet::empty(),
            },
            ResourceScope::default(),
            send_only_tok,
        )
        .await;

    let (st, _, target_mbx) = h
        .call(
            Method::POST,
            "/v1/agent-mail/mailboxes",
            Some(&h.admin_token),
            Some(json!({ "handle": "worker-x", "runtime": "claude", "session_id": "s-worker-x" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let target_id: AgentMailboxId = target_mbx["id"].as_str().unwrap().parse().unwrap();
    let sender_id = insert_mailbox(&h.engine, send_only_p.id, "send-only-mbx").await;

    // Send-only caller submits A2A task -> 200 OK with empty history and no artifacts.
    let (st, _, sent_task) = h
        .call(
            Method::POST,
            "/a2a/agents/worker-x/message:send",
            Some(send_only_tok),
            Some(json!({
                "message": {
                    "role": "ROLE_USER",
                    "parts": [{ "text": "do work" }]
                },
                "metadata": {
                    A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": sender_id.to_string() }
                }
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let task_id = sent_task["id"].as_str().unwrap().to_owned();
    assert_eq!(sent_task["status"]["state"], "TASK_STATE_SUBMITTED");
    assert!(sent_task["history"].as_array().unwrap().is_empty());
    assert!(sent_task.get("artifacts").is_none());

    // Worker replies with a Response artifact on that task.
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/agent-mail/messages",
            Some(&h.admin_token),
            Some(json!({
                "sender_mailbox_id": target_id.to_string(),
                "to": ["@send-only-mbx"],
                "kind": "response",
                "task_id": task_id,
                "parts": [{ "type": "text", "text": "SECRET WORKER RESPONSE" }]
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Send-only caller cancels the task -> 200 OK TASK_STATE_CANCELED, still zero history/artifacts.
    let (st, _, canceled) = h
        .call(
            Method::POST,
            &format!("/a2a/agents/worker-x/tasks/{task_id}:cancel"),
            Some(send_only_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(canceled["status"]["state"], "TASK_STATE_CANCELED");
    assert!(canceled["history"].as_array().unwrap().is_empty());
    assert!(canceled.get("artifacts").is_none());

    // Admin (with AGENT_MAIL_READ) sees full history and artifacts.
    let (st, _, full_task) = h
        .call(
            Method::GET,
            &format!("/a2a/agents/worker-x/tasks/{task_id}"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(full_task["history"].as_array().unwrap().len(), 3);
    assert_eq!(full_task["artifacts"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn webhooks_enforce_agent_mail_admin_and_human_plane_isolation() {
    let h = InProcessHarness::new(HttpTransport::RuntimeSsrf, false).await;

    let std_tok = "cvk_webhook_standard_human";
    let _std_p = h
        .add_principal(
            "human-standard",
            ActorKind::Human,
            PolicyLayer::from_preset(PermissionPreset::Standard),
            ResourceScope::default(),
            std_tok,
        )
        .await;

    let agent_admin_tok = "cvk_webhook_agent_admin";
    let _agent_admin_p = h
        .add_principal(
            "agent-webhook-admin",
            ActorKind::AiAgent,
            PolicyLayer {
                preset: PermissionPreset::Custom,
                allow_extra: PermissionSet::AGENT_MAIL_ADMIN | PermissionSet::WEBHOOKS_MANAGE,
                forbid: PermissionSet::empty(),
            },
            ResourceScope {
                allowed_accounts: Some(Default::default()),
                ..ResourceScope::default()
            },
            agent_admin_tok,
        )
        .await;

    // 1. Standard human principal (lacks agent_mail:admin) cannot create agent_mail.* webhook.
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/webhooks",
            Some(std_tok),
            Some(json!({
                "url": "https://hooks.example.com/agent",
                "event_types": ["agent_mail.*"],
                "account_ids": []
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Standard human principal can create human-plane webhook, but cannot patch it to agent_mail.*.
    let (st, _, human_wh) = h
        .call(
            Method::POST,
            "/v1/webhooks",
            Some(std_tok),
            Some(json!({
                "url": "https://hooks.example.com/human",
                "event_types": ["message.*"],
                "account_ids": []
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let human_wh_id = human_wh["webhook"]["id"].as_str().unwrap().to_owned();

    let (st, _, _) = h
        .call(
            Method::PATCH,
            &format!("/v1/webhooks/{human_wh_id}"),
            Some(std_tok),
            Some(json!({ "event_types": ["agent_mail.message.sent"] })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Agent-mail-admin principal can create pure agent_mail.* webhook, cannot subscribe to human events.
    for bad_events in [json!([]), json!(["*"]), json!(["message.*"])] {
        let (st, _, _) = h
            .call(
                Method::POST,
                "/v1/webhooks",
                Some(agent_admin_tok),
                Some(json!({
                    "url": "https://hooks.example.com/denied",
                    "event_types": bad_events,
                    "account_ids": []
                })),
                &[],
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    let (st, _, agent_wh) = h
        .call(
            Method::POST,
            "/v1/webhooks",
            Some(agent_admin_tok),
            Some(json!({
                "url": "https://hooks.example.com/agent-only",
                "event_types": ["agent_mail.*"],
                "account_ids": []
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let agent_wh_id = agent_wh["webhook"]["id"].as_str().unwrap().to_owned();

    // 3. Cross-plane visibility isolation: standard human cannot see agent_wh; agent_admin cannot see human_wh.
    let (st, _, std_list) = h
        .call(Method::GET, "/v1/webhooks", Some(std_tok), None, &[])
        .await;
    assert_eq!(st, StatusCode::OK);
    let std_ids: Vec<&str> = std_list
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert!(std_ids.contains(&human_wh_id.as_str()));
    assert!(!std_ids.contains(&agent_wh_id.as_str()));

    let (st, _, _) = h
        .call(
            Method::DELETE,
            &format!("/v1/webhooks/{agent_wh_id}"),
            Some(std_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, agent_list) = h
        .call(
            Method::GET,
            "/v1/webhooks",
            Some(agent_admin_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let agent_ids: Vec<&str> = agent_list
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert!(agent_ids.contains(&agent_wh_id.as_str()));
    assert!(!agent_ids.contains(&human_wh_id.as_str()));
}
