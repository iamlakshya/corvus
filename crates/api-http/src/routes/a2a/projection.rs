//! A2A v1.0 task state machine and task status/history/artifact projection.

use std::collections::HashSet;
use std::str::FromStr;

use chrono::Utc;
use core_model::{
    AgentDelivery, AgentDeliveryState, AgentMailbox, AgentMessage, AgentMessageId,
    AgentMessageKind, AgentTaskId,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::parts::{MAX_TOTAL_INLINE_A2A_BYTES, translate_native_part_to_a2a};
use crate::dto::{
    A2A_MAILBOX_EXTENSION_URI, A2aArtifactDto, A2aMessageDto, A2aPartDto, A2aTaskDto,
    A2aTaskStatusDto,
};
use crate::problem::ApiError;
use crate::state::AppState;

/// Typed Google A2A v1.0 task lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum A2aTaskState {
    Submitted,
    Working,
    Completed,
    Failed,
    Canceled,
    InputRequired,
    Rejected,
}

impl A2aTaskState {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Submitted => "TASK_STATE_SUBMITTED",
            Self::Working => "TASK_STATE_WORKING",
            Self::Completed => "TASK_STATE_COMPLETED",
            Self::Failed => "TASK_STATE_FAILED",
            Self::Canceled => "TASK_STATE_CANCELED",
            Self::InputRequired => "TASK_STATE_INPUT_REQUIRED",
            Self::Rejected => "TASK_STATE_REJECTED",
        }
    }

    pub(super) const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Canceled)
    }
}

impl FromStr for A2aTaskState {
    type Err = ApiError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "TASK_STATE_SUBMITTED" | "SUBMITTED" => Ok(Self::Submitted),
            "TASK_STATE_WORKING" | "WORKING" => Ok(Self::Working),
            "TASK_STATE_COMPLETED" | "COMPLETED" => Ok(Self::Completed),
            "TASK_STATE_FAILED" | "FAILED" => Ok(Self::Failed),
            "TASK_STATE_CANCELED" | "CANCELED" | "CANCELLED" => Ok(Self::Canceled),
            "TASK_STATE_INPUT_REQUIRED" | "INPUT_REQUIRED" => Ok(Self::InputRequired),
            "TASK_STATE_REJECTED" | "REJECTED" => Ok(Self::Rejected),
            other => Err(ApiError::bad_request(
                "a2a.invalid_task_status",
                format!(
                    "unknown A2A task status '{other}'; expected one of TASK_STATE_SUBMITTED, TASK_STATE_WORKING, TASK_STATE_COMPLETED, TASK_STATE_FAILED, TASK_STATE_CANCELED, TASK_STATE_INPUT_REQUIRED, TASK_STATE_REJECTED"
                ),
            )),
        }
    }
}

/// Lightweight synchronous status projection for a task (zero storage or CAS I/O).
pub(super) struct ProjectedTaskStatus {
    pub context_id: String,
    pub state: A2aTaskState,
    pub status: A2aTaskStatusDto,
}

pub(super) fn parse_a2a_task_id(raw: &str) -> Result<AgentTaskId, ApiError> {
    let trimmed = raw.trim();
    if let Ok(id) = trimmed.parse::<AgentTaskId>() {
        return Ok(id);
    }
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return Ok(AgentTaskId::from_uuid(uuid));
    }
    Err(ApiError::bad_request(
        "a2a.invalid_task_id",
        format!("invalid A2A task ID '{trimmed}'; expected 'atk_<uuid>' or UUID"),
    ))
}

pub(super) fn is_task_canceled(messages: &[AgentMessage]) -> bool {
    messages.iter().any(|m| {
        m.kind == AgentMessageKind::System
            && m.metadata.get("a2a_action").and_then(Value::as_str) == Some("cancel")
    })
}

pub(super) async fn project_a2a_task(
    state: &AppState,
    target: &AgentMailbox,
    task_id: AgentTaskId,
    messages: &[AgentMessage],
    deliveries: &[AgentDelivery],
    include_history_and_artifacts: bool,
) -> A2aTaskDto {
    let mut inline_budget = MAX_TOTAL_INLINE_A2A_BYTES;
    project_a2a_task_with_budget(
        state,
        target,
        task_id,
        messages,
        deliveries,
        include_history_and_artifacts,
        &mut inline_budget,
    )
    .await
}

pub(super) async fn project_a2a_task_with_budget(
    state: &AppState,
    target: &AgentMailbox,
    task_id: AgentTaskId,
    messages: &[AgentMessage],
    deliveries: &[AgentDelivery],
    include_history_and_artifacts: bool,
    inline_budget: &mut usize,
) -> A2aTaskDto {
    let projected = project_a2a_task_status(
        target,
        task_id,
        messages,
        deliveries,
        include_history_and_artifacts,
    );

    let mut history = Vec::new();
    let mut artifacts = Vec::new();
    if include_history_and_artifacts {
        history.reserve(messages.len());
        for msg in messages {
            let mut parts = Vec::with_capacity(msg.parts.len());
            for p in &msg.parts {
                parts.push(translate_native_part_to_a2a(state, p, inline_budget).await);
            }
            let role = if msg.sender_mailbox_id == target.id {
                "ROLE_AGENT".to_owned()
            } else {
                msg.metadata
                    .get("a2a_role")
                    .and_then(Value::as_str)
                    .unwrap_or("ROLE_USER")
                    .to_owned()
            };
            let metadata = match &msg.metadata {
                Value::Object(obj) if !obj.is_empty() => Some(msg.metadata.clone()),
                _ => None,
            };
            if (msg.kind == AgentMessageKind::Artifact || msg.kind == AgentMessageKind::Response)
                && msg.sender_mailbox_id == target.id
            {
                artifacts.push(A2aArtifactDto {
                    artifact_id: msg.id.to_string(),
                    name: msg.subject.clone(),
                    description: None,
                    parts: parts.clone(),
                    metadata: metadata.clone(),
                });
            }
            history.push(A2aMessageDto {
                message_id: Some(msg.id.to_string()),
                role,
                parts,
                context_id: Some(msg.thread_id.to_string()),
                task_id: Some(task_id.to_string()),
                metadata,
            });
        }
    }

    let extension_meta = if include_history_and_artifacts {
        let delivery_ids: Vec<String> = deliveries.iter().map(|d| d.id.to_string()).collect();
        json!({
            "target_handle": target.handle,
            "target_mailbox_id": target.id.to_string(),
            "delivery_ids": delivery_ids,
        })
    } else {
        json!({
            "target_handle": target.handle,
            "target_mailbox_id": target.id.to_string(),
        })
    };

    A2aTaskDto {
        id: task_id.to_string(),
        context_id: projected.context_id,
        status: projected.status,
        history,
        artifacts,
        metadata: Some(json!({
            A2A_MAILBOX_EXTENSION_URI: extension_meta,
        })),
    }
}

pub(super) fn project_a2a_task_status(
    target: &AgentMailbox,
    task_id: AgentTaskId,
    messages: &[AgentMessage],
    deliveries: &[AgentDelivery],
    include_status_message: bool,
) -> ProjectedTaskStatus {
    let context_id = messages
        .first()
        .map_or_else(|| task_id.to_string(), |m| m.thread_id.to_string());

    let target_deliveries: Vec<&AgentDelivery> = deliveries
        .iter()
        .filter(|d| d.recipient_mailbox_id == target.id)
        .collect();

    let (state, raw_status_msg) = derive_a2a_task_state(target, messages, &target_deliveries);
    let latest_ts = messages
        .iter()
        .map(|m| m.created_at)
        .chain(deliveries.iter().map(|d| d.updated_at))
        .max()
        .unwrap_or_else(Utc::now);

    let status = A2aTaskStatusDto {
        state: state.as_str().to_owned(),
        message: include_status_message.then_some(raw_status_msg).flatten(),
        timestamp: Some(latest_ts),
    };
    ProjectedTaskStatus {
        context_id,
        state,
        status,
    }
}

pub(super) fn derive_a2a_task_state(
    target: &AgentMailbox,
    messages: &[AgentMessage],
    target_deliveries: &[&AgentDelivery],
) -> (A2aTaskState, Option<A2aMessageDto>) {
    if is_task_canceled(messages) {
        return (A2aTaskState::Canceled, None);
    }

    // Derive multi-turn state strictly from the latest non-system inbound turn so sending a
    // follow-up A2aTask/Request transitions cleanly back to Submitted/Working instead of
    // remaining stuck on a previous turn's Response, Acked, or Nacked state.
    let latest_turn_start = messages
        .iter()
        .rposition(|m| {
            m.sender_mailbox_id != target.id
                && matches!(
                    m.kind,
                    AgentMessageKind::A2aTask | AgentMessageKind::Request
                )
        })
        .unwrap_or(0);
    let turn_messages = &messages[latest_turn_start..];
    let turn_msg_ids: HashSet<AgentMessageId> = turn_messages.iter().map(|m| m.id).collect();
    let turn_target_deliveries: Vec<&AgentDelivery> = target_deliveries
        .iter()
        .copied()
        .filter(|d| turn_msg_ids.contains(&d.message_id))
        .collect();

    if let Some(nacked) = turn_target_deliveries
        .iter()
        .find(|d| d.state == AgentDeliveryState::Nacked)
    {
        let status_msg = nacked.nack_reason.as_ref().map(|reason| A2aMessageDto {
            message_id: None,
            role: "ROLE_AGENT".to_owned(),
            parts: vec![A2aPartDto {
                text: Some(reason.clone()),
                media_type: Some("text/plain".to_owned()),
                ..A2aPartDto::default()
            }],
            context_id: Some(nacked.thread_id.to_string()),
            task_id: None,
            metadata: None,
        });
        return (A2aTaskState::Failed, status_msg);
    }

    // Require `m.sender_mailbox_id == target.id` for both Response and Artifact so callers
    // cannot forge task completion from the sender side.
    let has_target_completion = turn_messages.iter().any(|m| {
        m.sender_mailbox_id == target.id
            && matches!(
                m.kind,
                AgentMessageKind::Response | AgentMessageKind::Artifact
            )
    });
    let has_acked = turn_target_deliveries
        .iter()
        .any(|d| d.state == AgentDeliveryState::Acked);
    if has_target_completion || has_acked {
        return (A2aTaskState::Completed, None);
    }

    if !turn_target_deliveries.is_empty()
        && turn_target_deliveries
            .iter()
            .all(|d| d.state == AgentDeliveryState::Expired)
    {
        return (A2aTaskState::Failed, None);
    }

    let is_working = turn_target_deliveries.iter().any(|d| {
        matches!(
            d.state,
            AgentDeliveryState::Delivered | AgentDeliveryState::Read
        )
    }) || turn_messages
        .iter()
        .any(|m| m.sender_mailbox_id == target.id && m.kind == AgentMessageKind::Status);
    if is_working {
        return (A2aTaskState::Working, None);
    }

    (A2aTaskState::Submitted, None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core_model::{
        AgentDeliveryId, AgentMailboxId, AgentMailboxStatus, AgentMessageId, AgentMessagePart,
        AgentMessagePriority, AgentRuntimeKind, AgentThreadId, PrincipalId, SenderContextSnapshot,
    };

    use super::*;

    fn sample_mailbox(handle: &str) -> AgentMailbox {
        let now = Utc::now();
        AgentMailbox {
            id: AgentMailboxId::new_v7(),
            handle: handle.to_owned(),
            display_name: "Reviewer Bot".to_owned(),
            owner_principal_id: PrincipalId::new_v7(),
            runtime: AgentRuntimeKind::Claude,
            session_id: "sess-rev".to_owned(),
            machine_id: None,
            workspace_root: None,
            git_repo: None,
            git_branch: None,
            swarm_id: Some("swarm-1".to_owned()),
            parent_mailbox_id: None,
            role: Some("reviewer".to_owned()),
            capabilities: vec!["rust-review".to_owned(), "security-audit".to_owned()],
            tags: vec!["review".to_owned()],
            status: AgentMailboxStatus::Active,
            lease_generation: 1,
            last_heartbeat_at: now,
            heartbeat_ttl_secs: 300,
            transcript_path: None,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            archived_at: None,
        }
    }

    fn sample_message(
        sender: &AgentMailbox,
        target: &AgentMailbox,
        thread_id: AgentThreadId,
        task_id: AgentTaskId,
        kind: AgentMessageKind,
        metadata: Value,
    ) -> AgentMessage {
        AgentMessage {
            id: AgentMessageId::new_v7(),
            thread_id,
            sender_mailbox_id: sender.id,
            sender_handle: sender.handle.clone(),
            sender_context: SenderContextSnapshot::from_mailbox(sender),
            channel_id: None,
            to_mailbox_ids: vec![target.id],
            cc_mailbox_ids: Vec::new(),
            kind,
            priority: AgentMessagePriority::Normal,
            subject: None,
            parts: vec![AgentMessagePart::Text {
                text: "hello".to_owned(),
                media_type: Some("text/plain".to_owned()),
            }],
            in_reply_to: None,
            task_id: Some(task_id),
            correlation_id: None,
            idempotency_key: None,
            requires_ack: true,
            ack_deadline_at: None,
            expires_at: None,
            metadata,
            created_at: Utc::now(),
        }
    }

    fn sample_delivery(
        msg: &AgentMessage,
        recipient: AgentMailboxId,
        state: AgentDeliveryState,
        nack_reason: Option<&str>,
    ) -> AgentDelivery {
        let now = Utc::now();
        AgentDelivery {
            id: AgentDeliveryId::new_v7(),
            message_id: msg.id,
            thread_id: msg.thread_id,
            recipient_mailbox_id: recipient,
            state,
            delivered_at: None,
            read_at: None,
            acked_at: None,
            nack_reason: nack_reason.map(ToOwned::to_owned),
            expires_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn derive_a2a_task_state_covers_all_lifecycle_transitions() {
        let sender = sample_mailbox("coder-1");
        let target = sample_mailbox("reviewer-1");
        let tid = AgentThreadId::new_v7();
        let task_id = AgentTaskId::new_v7();

        let req = sample_message(
            &sender,
            &target,
            tid,
            task_id,
            AgentMessageKind::A2aTask,
            json!({}),
        );

        let d_queued = sample_delivery(&req, target.id, AgentDeliveryState::Queued, None);
        assert_eq!(
            derive_a2a_task_state(&target, std::slice::from_ref(&req), &[&d_queued]).0,
            A2aTaskState::Submitted
        );

        let d_delivered = sample_delivery(&req, target.id, AgentDeliveryState::Delivered, None);
        assert_eq!(
            derive_a2a_task_state(&target, std::slice::from_ref(&req), &[&d_delivered]).0,
            A2aTaskState::Working
        );

        let d_acked = sample_delivery(&req, target.id, AgentDeliveryState::Acked, None);
        assert_eq!(
            derive_a2a_task_state(&target, std::slice::from_ref(&req), &[&d_acked]).0,
            A2aTaskState::Completed
        );

        let resp = sample_message(
            &target,
            &sender,
            tid,
            task_id,
            AgentMessageKind::Response,
            json!({}),
        );
        assert_eq!(
            derive_a2a_task_state(&target, &[req.clone(), resp], &[&d_delivered]).0,
            A2aTaskState::Completed
        );

        let d_nacked =
            sample_delivery(&req, target.id, AgentDeliveryState::Nacked, Some("blocked"));
        let (failed_state, failed_msg) =
            derive_a2a_task_state(&target, std::slice::from_ref(&req), &[&d_nacked]);
        assert_eq!(failed_state, A2aTaskState::Failed);
        assert_eq!(
            failed_msg.unwrap().parts[0].text.as_deref(),
            Some("blocked")
        );

        let cancel = sample_message(
            &sender,
            &target,
            tid,
            task_id,
            AgentMessageKind::System,
            json!({ "a2a_action": "cancel" }),
        );
        assert_eq!(
            derive_a2a_task_state(&target, &[req, cancel], &[&d_acked]).0,
            A2aTaskState::Canceled
        );
    }

    #[test]
    fn derive_a2a_task_state_blocks_sender_response_forgery_and_tracks_multi_turn() {
        let sender = sample_mailbox("coder-1");
        let target = sample_mailbox("reviewer-1");
        let tid = AgentThreadId::new_v7();
        let task_id = AgentTaskId::new_v7();

        let turn1_req = sample_message(
            &sender,
            &target,
            tid,
            task_id,
            AgentMessageKind::A2aTask,
            json!({}),
        );
        let turn1_queued = sample_delivery(&turn1_req, target.id, AgentDeliveryState::Queued, None);

        // Sender-side Response forgery MUST NOT mark the task completed.
        let forged_resp = sample_message(
            &sender,
            &target,
            tid,
            task_id,
            AgentMessageKind::Response,
            json!({}),
        );
        assert_eq!(
            derive_a2a_task_state(&target, &[turn1_req.clone(), forged_resp], &[&turn1_queued]).0,
            A2aTaskState::Submitted
        );

        // Target's own Response completes Turn 1.
        let turn1_resp = sample_message(
            &target,
            &sender,
            tid,
            task_id,
            AgentMessageKind::Response,
            json!({}),
        );
        let turn1_acked = sample_delivery(&turn1_req, target.id, AgentDeliveryState::Acked, None);
        assert_eq!(
            derive_a2a_task_state(
                &target,
                &[turn1_req.clone(), turn1_resp.clone()],
                &[&turn1_acked],
            )
            .0,
            A2aTaskState::Completed
        );

        // Follow-up Turn 2 inbound A2aTask transitions back to Submitted -> Working -> Completed.
        let turn2_req = sample_message(
            &sender,
            &target,
            tid,
            task_id,
            AgentMessageKind::A2aTask,
            json!({}),
        );
        let turn2_queued = sample_delivery(&turn2_req, target.id, AgentDeliveryState::Queued, None);
        assert_eq!(
            derive_a2a_task_state(
                &target,
                &[turn1_req.clone(), turn1_resp.clone(), turn2_req.clone()],
                &[&turn1_acked, &turn2_queued],
            )
            .0,
            A2aTaskState::Submitted
        );

        let turn2_delivered =
            sample_delivery(&turn2_req, target.id, AgentDeliveryState::Delivered, None);
        assert_eq!(
            derive_a2a_task_state(
                &target,
                &[turn1_req.clone(), turn1_resp.clone(), turn2_req.clone()],
                &[&turn1_acked, &turn2_delivered],
            )
            .0,
            A2aTaskState::Working
        );

        let turn2_resp = sample_message(
            &target,
            &sender,
            tid,
            task_id,
            AgentMessageKind::Response,
            json!({}),
        );
        assert_eq!(
            derive_a2a_task_state(
                &target,
                &[turn1_req, turn1_resp, turn2_req, turn2_resp],
                &[&turn1_acked, &turn2_delivered],
            )
            .0,
            A2aTaskState::Completed
        );
    }

    #[test]
    fn parse_a2a_task_id_and_task_state_validate_all_variants() {
        let id = AgentTaskId::new_v7();
        assert_eq!(parse_a2a_task_id(&id.to_string()).unwrap(), id);
        assert_eq!(parse_a2a_task_id(&id.as_uuid().to_string()).unwrap(), id);
        assert!(parse_a2a_task_id("not-a-task").is_err());

        assert_eq!(
            "submitted".parse::<A2aTaskState>().unwrap(),
            A2aTaskState::Submitted
        );
        assert_eq!(
            "TASK_STATE_INPUT_REQUIRED".parse::<A2aTaskState>().unwrap(),
            A2aTaskState::InputRequired
        );
        assert_eq!(
            "rejected".parse::<A2aTaskState>().unwrap(),
            A2aTaskState::Rejected
        );
        let err = "bogus".parse::<A2aTaskState>().unwrap_err();
        assert!(err.problem.detail.contains("TASK_STATE_INPUT_REQUIRED"));
        assert!(err.problem.detail.contains("TASK_STATE_REJECTED"));
    }
}
