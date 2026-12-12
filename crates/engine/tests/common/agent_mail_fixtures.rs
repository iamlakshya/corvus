#![allow(clippy::expect_used, clippy::unwrap_used)]
#![allow(dead_code)]

//! Shared Agent Mail test fixtures used across engine integration test targets.

use chrono::{Duration, Utc};
use core_model::{
    ActorKind, AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentMailbox, AgentMailboxId,
    AgentMessage, AgentMessageId, AgentMessageKind, AgentMessagePart, AgentMessagePriority,
    AgentRuntimeKind, AgentThreadId, CorvusError, PermissionPreset, Principal, SendMode,
    SenderContextSnapshot,
};
use engine::{CorvusEngine, EnableMailboxInput, ScopedWorkspace, SendAgentMessageInput};
use serde_json::json;

use super::make_principal;

pub fn blob_part(sha: &str, filename: Option<&str>, media_type: &str) -> Vec<AgentMessagePart> {
    vec![AgentMessagePart::BlobRef {
        blob_sha256: sha.to_owned(),
        filename: filename.map(str::to_owned),
        media_type: media_type.to_owned(),
        size_bytes: 0,
    }]
}

pub fn text_part(text: &str) -> Vec<AgentMessagePart> {
    vec![AgentMessagePart::Text {
        text: text.to_owned(),
        media_type: Some("text/plain".to_owned()),
    }]
}

pub fn agent_principal(name: &str) -> Principal {
    make_principal(
        name,
        ActorKind::AiAgent,
        PermissionPreset::AgentMailOnly,
        SendMode::Disabled,
    )
}

pub async fn enable_mbx(
    ws: &ScopedWorkspace,
    handle: &str,
    runtime: AgentRuntimeKind,
    session_id: &str,
) -> AgentMailbox {
    ws.agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: handle.to_owned(),
            runtime,
            session_id: session_id.to_owned(),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap()
}

pub async fn seed_unswept_expired_delivery(
    engine: &CorvusEngine,
    sender: &AgentMailbox,
    recipient_id: AgentMailboxId,
) -> AgentDelivery {
    let now = Utc::now();
    let msg_id = AgentMessageId::new_v7();
    let thread_id = AgentThreadId::new_v7();
    let msg = AgentMessage {
        id: msg_id,
        thread_id,
        sender_mailbox_id: sender.id,
        sender_handle: sender.handle.clone(),
        sender_context: SenderContextSnapshot::from_mailbox(sender),
        channel_id: None,
        to_mailbox_ids: vec![recipient_id],
        cc_mailbox_ids: vec![],
        kind: AgentMessageKind::Request,
        priority: AgentMessagePriority::High,
        subject: Some("Unswept".to_owned()),
        parts: text_part("expired"),
        in_reply_to: None,
        task_id: None,
        correlation_id: None,
        idempotency_key: None,
        requires_ack: true,
        ack_deadline_at: None,
        expires_at: Some(now - Duration::seconds(10)),
        metadata: json!({}),
        created_at: now - Duration::seconds(60),
    };
    let del = AgentDelivery {
        id: AgentDeliveryId::new_v7(),
        message_id: msg_id,
        thread_id,
        recipient_mailbox_id: recipient_id,
        state: AgentDeliveryState::Queued,
        delivered_at: None,
        read_at: None,
        acked_at: None,
        nack_reason: None,
        expires_at: Some(now - Duration::seconds(10)),
        created_at: now - Duration::seconds(60),
        updated_at: now - Duration::seconds(60),
    };
    engine
        .storage()
        .agent_mail
        .insert_message_with_deliveries(&msg, std::slice::from_ref(&del))
        .await
        .unwrap();
    del
}

pub async fn fetch_delivery(engine: &CorvusEngine, id: AgentDeliveryId) -> AgentDelivery {
    engine
        .storage()
        .agent_mail
        .get_delivery(id)
        .await
        .unwrap()
        .unwrap()
}

pub fn assert_validation<T: std::fmt::Debug>(res: Result<T, CorvusError>, expected: &str) {
    let err = res.unwrap_err();
    assert!(
        matches!(err, CorvusError::Validation { ref code, .. } if code == expected),
        "expected Validation({expected}), got {err:?}"
    );
}

pub fn assert_policy_denied<T: std::fmt::Debug>(res: Result<T, CorvusError>, expected: &str) {
    let err = res.unwrap_err();
    assert!(
        matches!(err, CorvusError::PolicyDenied { ref code, .. } if code == expected),
        "expected PolicyDenied({expected}), got {err:?}"
    );
}

pub fn base_send_input(sender: AgentMailboxId, to: Vec<String>) -> SendAgentMessageInput {
    SendAgentMessageInput {
        sender_mailbox_id: sender,
        to,
        cc: vec![],
        channel_id: None,
        channel_slug: None,
        thread_id: None,
        in_reply_to: None,
        kind: AgentMessageKind::Chat,
        priority: AgentMessagePriority::Normal,
        subject: Some("Test".to_owned()),
        parts: text_part("hello"),
        task_id: None,
        correlation_id: None,
        idempotency_key: None,
        requires_ack: false,
        ack_deadline_at: None,
        expires_at: None,
        metadata: json!({}),
    }
}
