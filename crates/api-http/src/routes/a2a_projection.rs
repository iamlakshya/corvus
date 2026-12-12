//! Projection and translation helpers for the Google A2A v1.0 gateway:
//! Agent Card construction, A2A <-> native part translation, and task state derivation.

use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use core_model::{
    AgentDelivery, AgentDeliveryState, AgentMailbox, AgentMessage, AgentMessageId,
    AgentMessageKind, AgentMessagePart, AgentTaskId, AgentThreadId,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::AuthContext;
use crate::dto::{
    A2A_MAILBOX_EXTENSION_URI, A2aAgentCapabilitiesDto, A2aAgentCardDto, A2aAgentExtensionDto,
    A2aAgentInterfaceDto, A2aAgentSkillDto, A2aArtifactDto, A2aMessageDto, A2aPartDto,
    A2aSecuritySchemeDto, A2aTaskDto, A2aTaskStatusDto, agent_liveness_to_str,
};
use crate::problem::ApiError;
use crate::state::AppState;

pub(super) const A2A_PROTOCOL_BINDING: &str = "HTTP+JSON";
pub(super) const A2A_PROTOCOL_VERSION: &str = "1.0";
pub(super) const A2A_HUB_VERSION: &str = "0.1.0";
pub(super) const MAX_INLINE_A2A_BLOB_BYTES: usize = 1024 * 1024;
pub(super) const MAX_TOTAL_INLINE_A2A_BYTES: usize = 4 * 1024 * 1024;

pub(super) fn default_modes() -> Vec<String> {
    vec!["text/plain".to_owned(), "application/json".to_owned()]
}

pub(super) fn default_security_schemes() -> BTreeMap<String, A2aSecuritySchemeDto> {
    let mut schemes = BTreeMap::new();
    schemes.insert(
        "bearer_auth".to_owned(),
        A2aSecuritySchemeDto {
            scheme_type: "http".to_owned(),
            scheme: Some("bearer".to_owned()),
            bearer_format: Some("cvk_<hex>".to_owned()),
            description: Some(
                "Scoped Corvus Principal Bearer token (Authorization: Bearer cvk_...)".to_owned(),
            ),
        },
    );
    schemes
}

pub(super) fn project_mailbox_agent_card(mailbox: &AgentMailbox) -> A2aAgentCardDto {
    let liveness = agent_liveness_to_str(mailbox.liveness_at(Utc::now()));
    let mut base_tags = mailbox.tags.clone();
    base_tags.push(mailbox.runtime.as_str().to_owned());
    if let Some(ref role) = mailbox.role {
        base_tags.push(role.clone());
    }

    let skills = if mailbox.capabilities.is_empty() {
        vec![A2aAgentSkillDto {
            id: mailbox.handle.clone(),
            name: mailbox.display_name.clone(),
            description: mailbox.role.as_deref().map_or_else(
                || format!("Corvus agent mailbox '@{}'", mailbox.handle),
                |r| format!("Corvus agent mailbox '@{}' (role: {r})", mailbox.handle),
            ),
            tags: base_tags,
            input_modes: default_modes(),
            output_modes: default_modes(),
        }]
    } else {
        mailbox
            .capabilities
            .iter()
            .map(|cap| {
                let mut tags = base_tags.clone();
                tags.push(cap.clone());
                A2aAgentSkillDto {
                    id: cap.clone(),
                    name: cap.clone(),
                    description: format!("Capability '{cap}' provided by @{}", mailbox.handle),
                    tags,
                    input_modes: default_modes(),
                    output_modes: default_modes(),
                }
            })
            .collect()
    };

    let description = match mailbox.role.as_deref() {
        Some(role) => format!(
            "Corvus agent mailbox '@{}' (role: {role}, runtime: {}, status: {})",
            mailbox.handle,
            mailbox.runtime.as_str(),
            mailbox.status.as_str()
        ),
        None => format!(
            "Corvus agent mailbox '@{}' (runtime: {}, status: {})",
            mailbox.handle,
            mailbox.runtime.as_str(),
            mailbox.status.as_str()
        ),
    };

    A2aAgentCardDto {
        name: mailbox.display_name.clone(),
        description,
        version: A2A_HUB_VERSION.to_owned(),
        supported_interfaces: vec![A2aAgentInterfaceDto {
            url: format!("/a2a/agents/{}", mailbox.handle),
            protocol_binding: A2A_PROTOCOL_BINDING.to_owned(),
            protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
        }],
        capabilities: A2aAgentCapabilitiesDto {
            streaming: true,
            push_notifications: true,
            state_transition_history: true,
            extensions: vec![A2aAgentExtensionDto {
                uri: A2A_MAILBOX_EXTENSION_URI.to_owned(),
                description: Some(
                    "Corvus Agent Mail mailbox metadata, status, and runtime attributes".to_owned(),
                ),
                required: false,
                params: Some(json!({
                    "mailbox_id": mailbox.id.to_string(),
                    "handle": mailbox.handle,
                    "status": mailbox.status.as_str(),
                    "liveness": liveness,
                    "runtime": mailbox.runtime.as_str(),
                    "role": mailbox.role,
                    "swarm_id": mailbox.swarm_id,
                })),
            }],
        },
        default_input_modes: default_modes(),
        default_output_modes: default_modes(),
        security_schemes: default_security_schemes(),
        skills,
    }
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

enum ValidatedA2aPart {
    Text {
        text: String,
        media_type: Option<String>,
    },
    Data {
        data: Value,
        media_type: Option<String>,
    },
    Raw {
        bytes: Vec<u8>,
        filename: Option<String>,
        media_type: String,
    },
    Url {
        url: String,
        filename: Option<String>,
        media_type: Option<String>,
    },
}

pub(super) async fn translate_a2a_parts_to_native(
    auth: &AuthContext,
    parts: &[A2aPartDto],
) -> Result<Vec<AgentMessagePart>, ApiError> {
    if parts.len() > engine::agent_mail::MAX_MESSAGE_PARTS {
        return Err(ApiError::bad_request(
            "agent_message.too_many_parts",
            format!(
                "A2A message has {} parts, exceeding maximum of {}",
                parts.len(),
                engine::agent_mail::MAX_MESSAGE_PARTS
            ),
        ));
    }

    // Validate every part and decode all base64 payloads before writing any bytes to CAS
    // so a malformed later part never leaves orphaned blobs behind.
    let mut validated = Vec::with_capacity(parts.len());
    for part in parts {
        let variant_count = usize::from(part.text.is_some())
            + usize::from(part.data.is_some())
            + usize::from(part.raw.is_some())
            + usize::from(part.url.is_some());
        if variant_count != 1 {
            return Err(ApiError::bad_request(
                "a2a.invalid_part",
                "each A2A part must specify exactly one of 'text', 'data', 'raw', or 'url'",
            ));
        }

        if let Some(ref text) = part.text {
            validated.push(ValidatedA2aPart::Text {
                text: text.clone(),
                media_type: part.media_type.clone(),
            });
        } else if let Some(ref data) = part.data {
            validated.push(ValidatedA2aPart::Data {
                data: data.clone(),
                media_type: part.media_type.clone(),
            });
        } else if let Some(ref raw_b64) = part.raw {
            let decoded = STANDARD.decode(raw_b64.trim()).map_err(|err| {
                ApiError::bad_request(
                    "a2a.invalid_base64",
                    format!("invalid base64 payload in A2A raw part: {err}"),
                )
            })?;
            validated.push(ValidatedA2aPart::Raw {
                bytes: decoded,
                filename: part.filename.clone(),
                media_type: part
                    .media_type
                    .clone()
                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
            });
        } else if let Some(ref url) = part.url {
            validated.push(ValidatedA2aPart::Url {
                url: url.clone(),
                filename: part.filename.clone(),
                media_type: part.media_type.clone(),
            });
        }
    }

    let mut out = Vec::with_capacity(validated.len());
    for part in validated {
        match part {
            ValidatedA2aPart::Text { text, media_type } => {
                out.push(AgentMessagePart::Text { text, media_type });
            }
            ValidatedA2aPart::Data { data, media_type } => {
                out.push(AgentMessagePart::Data { data, media_type });
            }
            ValidatedA2aPart::Raw {
                bytes,
                filename,
                media_type,
            } => {
                let record = auth
                    .workspace
                    .agent_mail()
                    .put_agent_blob(&bytes, &media_type)
                    .await?;
                out.push(AgentMessagePart::BlobRef {
                    blob_sha256: record.blob_sha256,
                    filename,
                    media_type: record.media_type,
                    size_bytes: record.size_bytes,
                });
            }
            ValidatedA2aPart::Url {
                url,
                filename,
                media_type,
            } => {
                out.push(AgentMessagePart::Url {
                    url,
                    filename,
                    media_type,
                });
            }
        }
    }
    Ok(out)
}

async fn translate_native_part_to_a2a(
    state: &AppState,
    part: &AgentMessagePart,
    remaining_inline_budget: &mut usize,
) -> A2aPartDto {
    match part {
        AgentMessagePart::Text { text, media_type } => A2aPartDto {
            text: Some(text.clone()),
            media_type: media_type.clone(),
            ..A2aPartDto::default()
        },
        AgentMessagePart::Data { data, media_type } => A2aPartDto {
            data: Some(data.clone()),
            media_type: media_type.clone(),
            ..A2aPartDto::default()
        },
        AgentMessagePart::Url {
            url,
            filename,
            media_type,
        } => A2aPartDto {
            url: Some(url.clone()),
            filename: filename.clone(),
            media_type: media_type.clone(),
            ..A2aPartDto::default()
        },
        AgentMessagePart::BlobRef {
            blob_sha256,
            filename,
            media_type,
            size_bytes,
        } => {
            // P0-1: Strictly consult the isolated `agent_blobs` registry and NEVER trust
            // caller-supplied `BlobRef.size_bytes` or read human-plane blobs from shared CAS.
            let agent_blob = state
                .engine
                .storage()
                .agent_mail
                .get_agent_blob(blob_sha256, None)
                .await
                .ok()
                .flatten();

            let Some(record) = agent_blob else {
                let blob_meta = json!({
                    "blob_sha256": blob_sha256,
                    "size_bytes": size_bytes,
                });
                return A2aPartDto {
                    data: Some(blob_meta),
                    filename: filename.clone(),
                    media_type: Some(media_type.clone()),
                    ..A2aPartDto::default()
                };
            };

            let authoritative_size = record.size_bytes;
            let blob_meta = json!({
                "blob_sha256": blob_sha256,
                "size_bytes": authoritative_size,
            });
            let within_limits = usize::try_from(authoritative_size)
                .is_ok_and(|n| n <= MAX_INLINE_A2A_BLOB_BYTES && n <= *remaining_inline_budget);

            let inline_raw = if within_limits {
                match state
                    .engine
                    .storage()
                    .blobs
                    .get_bytes(blob_sha256)
                    .await
                    .ok()
                    .flatten()
                {
                    Some(bytes)
                        if bytes.len() <= MAX_INLINE_A2A_BLOB_BYTES
                            && bytes.len() <= *remaining_inline_budget =>
                    {
                        *remaining_inline_budget =
                            remaining_inline_budget.saturating_sub(bytes.len());
                        Some(STANDARD.encode(bytes))
                    }
                    _ => None,
                }
            } else {
                None
            };

            if let Some(raw) = inline_raw {
                A2aPartDto {
                    raw: Some(raw),
                    filename: filename.clone(),
                    media_type: Some(media_type.clone()),
                    metadata: Some(blob_meta),
                    ..A2aPartDto::default()
                }
            } else {
                A2aPartDto {
                    data: Some(blob_meta),
                    filename: filename.clone(),
                    media_type: Some(media_type.clone()),
                    ..A2aPartDto::default()
                }
            }
        }
        AgentMessagePart::CodeRef {
            repo,
            branch,
            commit,
            path,
            start_line,
            end_line,
        } => A2aPartDto {
            data: Some(json!({
                "type": "code_ref",
                "repo": repo,
                "branch": branch,
                "commit": commit,
                "path": path,
                "start_line": start_line,
                "end_line": end_line,
            })),
            media_type: Some("application/json".to_owned()),
            ..A2aPartDto::default()
        },
    }
}

pub(super) fn is_task_canceled(messages: &[AgentMessage]) -> bool {
    messages.iter().any(|m| {
        m.kind == AgentMessageKind::System
            && m.metadata.get("a2a_action").and_then(Value::as_str) == Some("cancel")
    })
}

pub(super) fn is_terminal_a2a_state(state: &str) -> bool {
    matches!(
        state,
        "TASK_STATE_COMPLETED" | "TASK_STATE_FAILED" | "TASK_STATE_CANCELED"
    )
}

pub(super) fn parse_a2a_task_status_filter(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "TASK_STATE_SUBMITTED" | "SUBMITTED" => Ok("TASK_STATE_SUBMITTED"),
        "TASK_STATE_WORKING" | "WORKING" => Ok("TASK_STATE_WORKING"),
        "TASK_STATE_COMPLETED" | "COMPLETED" => Ok("TASK_STATE_COMPLETED"),
        "TASK_STATE_FAILED" | "FAILED" => Ok("TASK_STATE_FAILED"),
        "TASK_STATE_CANCELED" | "CANCELED" | "CANCELLED" => Ok("TASK_STATE_CANCELED"),
        "TASK_STATE_INPUT_REQUIRED" | "INPUT_REQUIRED" => Ok("TASK_STATE_INPUT_REQUIRED"),
        "TASK_STATE_REJECTED" | "REJECTED" => Ok("TASK_STATE_REJECTED"),
        other => Err(ApiError::bad_request(
            "a2a.invalid_task_status",
            format!(
                "unknown A2A task status '{other}'; expected one of TASK_STATE_SUBMITTED, TASK_STATE_WORKING, TASK_STATE_COMPLETED, TASK_STATE_FAILED, TASK_STATE_CANCELED"
            ),
        )),
    }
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
    let (context_id, status) =
        project_a2a_task_status(target, messages, deliveries, include_history_and_artifacts);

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
        context_id,
        status,
        history,
        artifacts,
        metadata: Some(json!({
            A2A_MAILBOX_EXTENSION_URI: extension_meta,
        })),
    }
}

pub(super) fn project_a2a_task_status(
    target: &AgentMailbox,
    messages: &[AgentMessage],
    deliveries: &[AgentDelivery],
    include_status_message: bool,
) -> (String, A2aTaskStatusDto) {
    let context_id = messages.first().map_or_else(
        || AgentThreadId::new_v7().to_string(),
        |m| m.thread_id.to_string(),
    );

    let target_deliveries: Vec<&AgentDelivery> = deliveries
        .iter()
        .filter(|d| d.recipient_mailbox_id == target.id)
        .collect();

    let (state_str, raw_status_msg) = derive_a2a_task_state(target, messages, &target_deliveries);
    let latest_ts = messages
        .iter()
        .map(|m| m.created_at)
        .chain(deliveries.iter().map(|d| d.updated_at))
        .max()
        .unwrap_or_else(Utc::now);

    let status = A2aTaskStatusDto {
        state: state_str.to_owned(),
        message: if include_status_message {
            raw_status_msg
        } else {
            None
        },
        timestamp: Some(latest_ts),
    };
    (context_id, status)
}

pub(super) fn derive_a2a_task_state(
    target: &AgentMailbox,
    messages: &[AgentMessage],
    target_deliveries: &[&AgentDelivery],
) -> (&'static str, Option<A2aMessageDto>) {
    if is_task_canceled(messages) {
        return ("TASK_STATE_CANCELED", None);
    }

    // P1-8: Derive multi-turn state strictly from the latest non-system inbound turn so
    // sending a follow-up A2aTask/Request transitions cleanly back to Submitted/Working
    // instead of remaining stuck on a previous turn's Response, Acked, or Nacked state.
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
        return ("TASK_STATE_FAILED", status_msg);
    }

    // Require `m.sender_mailbox_id == target.id` for both Response and Artifact so
    // callers cannot forge task completion from the sender side.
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
        return ("TASK_STATE_COMPLETED", None);
    }

    if !turn_target_deliveries.is_empty()
        && turn_target_deliveries
            .iter()
            .all(|d| d.state == AgentDeliveryState::Expired)
    {
        return ("TASK_STATE_FAILED", None);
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
        return ("TASK_STATE_WORKING", None);
    }

    ("TASK_STATE_SUBMITTED", None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core_model::{
        AgentDeliveryId, AgentMailboxId, AgentMailboxStatus, AgentMessageId, AgentMessagePriority,
        AgentRuntimeKind, PrincipalId, SenderContextSnapshot,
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
            tags: vec!["wave2".to_owned()],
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
    fn mailbox_card_projects_handle_skills_and_extension_metadata() {
        let mbx = sample_mailbox("reviewer-1");
        let card = project_mailbox_agent_card(&mbx);

        assert_eq!(card.name, "Reviewer Bot");
        assert_eq!(card.supported_interfaces.len(), 1);
        assert_eq!(card.supported_interfaces[0].url, "/a2a/agents/reviewer-1");
        assert_eq!(card.supported_interfaces[0].protocol_binding, "HTTP+JSON");
        assert_eq!(card.supported_interfaces[0].protocol_version, "1.0");
        assert_eq!(card.skills.len(), 2);
        assert_eq!(card.skills[0].id, "rust-review");
        assert_eq!(card.skills[1].id, "security-audit");
        assert_eq!(card.capabilities.extensions.len(), 1);
        assert_eq!(
            card.capabilities.extensions[0].uri,
            A2A_MAILBOX_EXTENSION_URI
        );
        let params = card.capabilities.extensions[0].params.as_ref().unwrap();
        assert_eq!(params["handle"], "reviewer-1");
        assert_eq!(params["runtime"], "claude");
        assert_eq!(params["status"], "active");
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
            "TASK_STATE_SUBMITTED"
        );

        let d_delivered = sample_delivery(&req, target.id, AgentDeliveryState::Delivered, None);
        assert_eq!(
            derive_a2a_task_state(&target, std::slice::from_ref(&req), &[&d_delivered]).0,
            "TASK_STATE_WORKING"
        );

        let d_acked = sample_delivery(&req, target.id, AgentDeliveryState::Acked, None);
        assert_eq!(
            derive_a2a_task_state(&target, std::slice::from_ref(&req), &[&d_acked]).0,
            "TASK_STATE_COMPLETED"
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
            "TASK_STATE_COMPLETED"
        );

        let d_nacked =
            sample_delivery(&req, target.id, AgentDeliveryState::Nacked, Some("blocked"));
        let (failed_state, failed_msg) =
            derive_a2a_task_state(&target, std::slice::from_ref(&req), &[&d_nacked]);
        assert_eq!(failed_state, "TASK_STATE_FAILED");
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
            "TASK_STATE_CANCELED"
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
            derive_a2a_task_state(&target, &[turn1_req.clone(), forged_resp], &[&turn1_queued],).0,
            "TASK_STATE_SUBMITTED"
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
            "TASK_STATE_COMPLETED"
        );

        // Follow-up Turn 2 inbound A2aTask transitions back to SUBMITTED -> WORKING -> COMPLETED.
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
            "TASK_STATE_SUBMITTED"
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
            "TASK_STATE_WORKING"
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
            "TASK_STATE_COMPLETED"
        );
    }

    #[test]
    fn parse_a2a_task_id_accepts_prefixed_and_raw_uuids() {
        let id = AgentTaskId::new_v7();
        assert_eq!(parse_a2a_task_id(&id.to_string()).unwrap(), id);
        assert_eq!(parse_a2a_task_id(&id.as_uuid().to_string()).unwrap(), id);
        assert!(parse_a2a_task_id("not-a-task").is_err());
    }
}
