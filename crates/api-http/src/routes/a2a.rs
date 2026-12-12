//! Google Agent2Agent (A2A) v1.0 HTTP+JSON interoperability gateway routes.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, State};
use chrono::Utc;
use core_model::{
    AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentMailbox, AgentMailboxId,
    AgentMailboxStatus, AgentMessage, AgentMessageId, AgentMessageKind, AgentMessagePart,
    AgentMessagePriority, AgentRuntimeKind, AgentTaskId, AgentThreadId, EventSeqId, PermissionSet,
    PolicyLayerKind, SenderContextSnapshot,
};
use engine::{EnableMailboxInput, SendAgentMessageInput};
use serde_json::{Map, Value, json};
use storage_core::{AgentMailboxFilter, NewOutboxEvent};

use super::a2a_projection::{
    A2A_HUB_VERSION, A2A_PROTOCOL_BINDING, A2A_PROTOCOL_VERSION, default_modes,
    default_security_schemes, is_task_canceled, parse_a2a_task_id, project_a2a_task,
    project_mailbox_agent_card, translate_a2a_parts_to_native,
};
use crate::auth::AuthContext;
use crate::dto::{
    A2A_MAILBOX_EXTENSION_URI, A2aAgentCapabilitiesDto, A2aAgentCardDto, A2aAgentExtensionDto,
    A2aAgentInterfaceDto, A2aAgentSkillDto, A2aSendMessageRequest, A2aTaskDto,
};
use crate::problem::{ApiError, parse_id};
use crate::state::AppState;

const A2A_TASK_MESSAGE_LIMIT: u32 = 200;
const CANCEL_PERMS: PermissionSet =
    PermissionSet::AGENT_MAIL_SEND.union(PermissionSet::AGENT_MAIL_MANAGE);

/// Unauthenticated A2A v1.0 discovery card for the Corvus Agent Mail Hub (`GET /.well-known/agent-card.json`).
#[utoipa::path(
    get,
    path = "/.well-known/agent-card.json",
    tag = "A2A",
    responses(
        (status = 200, description = "Corvus Agent Mail Hub A2A v1.0 discovery card", body = A2aAgentCardDto)
    )
)]
pub async fn hub_agent_card() -> Json<A2aAgentCardDto> {
    Json(A2aAgentCardDto {
        name: "Corvus Agent Mail Hub".to_owned(),
        description: "Self-hosted Corvus Agent Mail Hub exposing durable agent mailboxes over Google A2A v1.0 HTTP+JSON.".to_owned(),
        version: A2A_HUB_VERSION.to_owned(),
        supported_interfaces: vec![A2aAgentInterfaceDto {
            url: "/a2a".to_owned(),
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
                    "Corvus Agent Mail durable mailbox addressing, session resumption, and ack semantics"
                        .to_owned(),
                ),
                required: false,
                params: None,
            }],
        },
        default_input_modes: default_modes(),
        default_output_modes: default_modes(),
        security_schemes: default_security_schemes(),
        skills: vec![A2aAgentSkillDto {
            id: "corvus-agent-mail-hub".to_owned(),
            name: "Corvus Agent Mail Routing".to_owned(),
            description: "Discover per-agent A2A cards at /a2a/agents/{handle}/.well-known/agent-card.json and exchange durable async tasks.".to_owned(),
            tags: vec!["agent-mail".to_owned(), "a2a".to_owned(), "corvus".to_owned()],
            input_modes: default_modes(),
            output_modes: default_modes(),
        }],
    })
}

/// Authenticated per-mailbox A2A v1.0 Agent Card (`GET /a2a/agents/{handle}/.well-known/agent-card.json`).
#[utoipa::path(
    get,
    path = "/a2a/agents/{handle}/.well-known/agent-card.json",
    tag = "A2A",
    params(("handle" = String, Path, description = "Target agent mailbox handle")),
    responses(
        (status = 200, description = "Per-agent A2A v1.0 Agent Card", body = A2aAgentCardDto),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:discover or agent_mail:read capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Agent mailbox handle not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn agent_card(
    auth: AuthContext,
    Path(handle): Path<String>,
) -> Result<Json<A2aAgentCardDto>, ApiError> {
    let mailbox = auth
        .workspace
        .agent_mail()
        .get_mailbox_by_handle(&handle)
        .await?;
    Ok(Json(project_mailbox_agent_card(&mailbox)))
}

/// Submits an A2A v1.0 HTTP+JSON message to a target agent mailbox (`POST /a2a/agents/{handle}/message:send`).
#[utoipa::path(
    post,
    path = "/a2a/agents/{handle}/message:send",
    tag = "A2A",
    params(("handle" = String, Path, description = "Target agent mailbox handle")),
    request_body = A2aSendMessageRequest,
    responses(
        (status = 200, description = "A2A task created or updated", body = A2aTaskDto),
        (status = 400, description = "Invalid A2A message, part, or missing sender mailbox", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:send capability or sender mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Target agent mailbox not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Target agent mailbox is permanently archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn send_a2a_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(handle): Path<String>,
    Json(req): Json<A2aSendMessageRequest>,
) -> Result<Json<A2aTaskDto>, ApiError> {
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_SEND)?;

    if req.message.parts.is_empty() {
        return Err(ApiError::bad_request(
            "a2a.empty_parts",
            "A2A message must contain at least one content part",
        ));
    }

    let sender_mailbox_id = resolve_a2a_sender_mailbox(&auth, &state, &req).await?;
    let parts = translate_a2a_parts_to_native(&state, &req.message.parts).await?;
    let task_id = match req.message.task_id.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => parse_a2a_task_id(raw)?,
        _ => AgentTaskId::new_v7(),
    };
    let thread_id = req
        .message
        .context_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<AgentThreadId>().ok());

    let mut metadata_map = Map::new();
    if let Some(Value::Object(obj)) = req.metadata.clone() {
        metadata_map.extend(obj);
    }
    if let Some(Value::Object(obj)) = req.message.metadata.clone() {
        metadata_map.extend(obj);
    }
    metadata_map.insert(
        "a2a_role".to_owned(),
        Value::String(req.message.role.clone()),
    );
    if let Some(mid) = req
        .message
        .message_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        metadata_map.insert("a2a_message_id".to_owned(), Value::String(mid.to_owned()));
    }
    if let Some(cid) = req
        .message
        .context_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        metadata_map.insert("a2a_context_id".to_owned(), Value::String(cid.to_owned()));
    }

    let send_input = SendAgentMessageInput {
        sender_mailbox_id,
        to: vec![handle.clone()],
        cc: Vec::new(),
        channel_id: None,
        channel_slug: None,
        thread_id,
        in_reply_to: None,
        kind: AgentMessageKind::A2aTask,
        priority: AgentMessagePriority::Normal,
        subject: None,
        parts,
        task_id: Some(task_id),
        correlation_id: req.message.message_id.clone(),
        idempotency_key: None,
        requires_ack: true,
        ack_deadline_at: None,
        expires_at: None,
        metadata: Value::Object(metadata_map),
    };

    let sent = auth.workspace.agent_mail().send_message(send_input).await?;
    state.flush_outbox_events().await;

    let target = load_mailbox_by_handle(&state, &handle).await?;
    let messages = state
        .engine
        .storage()
        .agent_mail
        .list_task_messages(task_id, A2A_TASK_MESSAGE_LIMIT)
        .await?;
    let all_messages = if messages.is_empty() {
        vec![sent.message]
    } else {
        messages
    };
    let deliveries = load_deliveries_for_messages(&state, &all_messages).await?;

    let task = project_a2a_task(&state, &target, task_id, &all_messages, &deliveries).await;
    Ok(Json(task))
}

/// Retrieves the current status, history, and artifacts of an A2A v1.0 task (`GET /a2a/agents/{handle}/tasks/{task_id}`).
#[utoipa::path(
    get,
    path = "/a2a/agents/{handle}/tasks/{task_id}",
    tag = "A2A",
    params(
        ("handle" = String, Path, description = "Target agent mailbox handle"),
        ("task_id" = String, Path, description = "A2A task ID (atk_...)")
    ),
    responses(
        (status = 200, description = "A2A v1.0 task state and history", body = A2aTaskDto),
        (status = 400, description = "Invalid task ID", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:read capability or not a task participant", body = crate::problem::ProblemDetails),
        (status = 404, description = "Agent mailbox or task not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_a2a_task(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((handle, raw_task_id)): Path<(String, String)>,
) -> Result<Json<A2aTaskDto>, ApiError> {
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_READ)?;
    let target = auth
        .workspace
        .agent_mail()
        .get_mailbox_by_handle(&handle)
        .await?;
    let task_id = parse_a2a_task_id(&raw_task_id)?;

    let (messages, deliveries) =
        load_authorized_task(&auth, &state, &target, task_id, &raw_task_id).await?;
    let task = project_a2a_task(&state, &target, task_id, &messages, &deliveries).await;
    Ok(Json(task))
}

/// Cancels an active A2A v1.0 task by recording a system cancel message (`POST /a2a/agents/{handle}/tasks/{task_id}:cancel`).
#[utoipa::path(
    post,
    path = "/a2a/agents/{handle}/tasks/{task_id}:cancel",
    tag = "A2A",
    params(
        ("handle" = String, Path, description = "Target agent mailbox handle"),
        ("task_id" = String, Path, description = "A2A task ID (atk_...)")
    ),
    responses(
        (status = 200, description = "A2A task canceled", body = A2aTaskDto),
        (status = 400, description = "Invalid task ID", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:send/manage capability or not a task participant", body = crate::problem::ProblemDetails),
        (status = 404, description = "Agent mailbox or task not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Target agent mailbox is archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn cancel_a2a_task(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((handle, raw_segment)): Path<(String, String)>,
) -> Result<Json<A2aTaskDto>, ApiError> {
    let Some(raw_task_id) = raw_segment.strip_suffix(":cancel") else {
        return Err(ApiError::not_found(
            "a2a_action",
            format!("/a2a/agents/{handle}/tasks/{raw_segment}"),
        ));
    };
    auth.require_any_workspace_capability(CANCEL_PERMS, PermissionSet::AGENT_MAIL_SEND)?;
    let target = load_mailbox_by_handle(&state, &handle).await?;
    let task_id = parse_a2a_task_id(raw_task_id)?;

    let (messages, deliveries) =
        load_authorized_task(&auth, &state, &target, task_id, raw_task_id).await?;

    if is_task_canceled(&messages) {
        let task = project_a2a_task(&state, &target, task_id, &messages, &deliveries).await;
        return Ok(Json(task));
    }

    let first_msg = messages
        .first()
        .ok_or_else(|| ApiError::not_found("agent_task", raw_task_id))?;
    let thread_id = first_msg.thread_id;
    let sender_id = resolve_cancel_sender_mailbox(&auth, &state, &messages, &deliveries).await?;

    let eff = state.engine.instance_policy().resolve() & auth.principal.policy.resolve();
    let cancel_metadata = json!({
        "a2a_action": "cancel",
        "a2a_role": "ROLE_USER",
    });
    let cancel_parts = vec![AgentMessagePart::Text {
        text: format!("A2A task '{task_id}' canceled"),
        media_type: Some("text/plain".to_owned()),
    }];

    if eff.contains(PermissionSet::AGENT_MAIL_SEND) {
        let input = SendAgentMessageInput {
            sender_mailbox_id: sender_id,
            to: vec![target.handle.clone()],
            cc: Vec::new(),
            channel_id: None,
            channel_slug: None,
            thread_id: Some(thread_id),
            in_reply_to: Some(first_msg.id),
            kind: AgentMessageKind::System,
            priority: AgentMessagePriority::High,
            subject: Some("A2A Task Canceled".to_owned()),
            parts: cancel_parts,
            task_id: Some(task_id),
            correlation_id: None,
            idempotency_key: None,
            requires_ack: false,
            ack_deadline_at: None,
            expires_at: None,
            metadata: cancel_metadata,
        };
        let _ = auth.workspace.agent_mail().send_message(input).await?;
    } else {
        insert_managed_cancel_message(
            &state,
            sender_id,
            &target,
            thread_id,
            first_msg.id,
            task_id,
            cancel_parts,
            cancel_metadata,
        )
        .await?;
    }

    state.flush_outbox_events().await;

    let updated_messages = state
        .engine
        .storage()
        .agent_mail
        .list_task_messages(task_id, A2A_TASK_MESSAGE_LIMIT)
        .await?;
    let updated_deliveries = load_deliveries_for_messages(&state, &updated_messages).await?;
    let task = project_a2a_task(
        &state,
        &target,
        task_id,
        &updated_messages,
        &updated_deliveries,
    )
    .await;
    Ok(Json(task))
}

#[allow(clippy::too_many_arguments)]
async fn insert_managed_cancel_message(
    state: &AppState,
    sender_id: AgentMailboxId,
    target: &AgentMailbox,
    thread_id: AgentThreadId,
    in_reply_to: AgentMessageId,
    task_id: AgentTaskId,
    parts: Vec<AgentMessagePart>,
    metadata: Value,
) -> Result<(), ApiError> {
    if target.status == AgentMailboxStatus::Archived {
        return Err(ApiError::from(core_model::CorvusError::Gone {
            code: "agent_mailbox.archived".to_owned(),
            detail: format!(
                "agent mailbox '{}' ({}) is permanently archived",
                target.handle, target.id
            ),
        }));
    }
    let sender = state
        .engine
        .storage()
        .agent_mail
        .get_mailbox(sender_id)
        .await?
        .ok_or_else(|| ApiError::not_found("agent_mailbox", sender_id.to_string()))?;
    let now = Utc::now();
    let msg_id = AgentMessageId::new_v7();
    let cancel_msg = AgentMessage {
        id: msg_id,
        thread_id,
        sender_mailbox_id: sender.id,
        sender_handle: sender.handle.clone(),
        sender_context: SenderContextSnapshot::from_mailbox(&sender),
        channel_id: None,
        to_mailbox_ids: vec![target.id],
        cc_mailbox_ids: Vec::new(),
        kind: AgentMessageKind::System,
        priority: AgentMessagePriority::High,
        subject: Some("A2A Task Canceled".to_owned()),
        parts,
        in_reply_to: Some(in_reply_to),
        task_id: Some(task_id),
        correlation_id: None,
        idempotency_key: None,
        requires_ack: false,
        ack_deadline_at: None,
        expires_at: None,
        metadata,
        created_at: now,
    };
    let delivery = AgentDelivery {
        id: AgentDeliveryId::new_v7(),
        message_id: msg_id,
        thread_id,
        recipient_mailbox_id: target.id,
        state: AgentDeliveryState::Queued,
        delivered_at: None,
        read_at: None,
        acked_at: None,
        nack_reason: None,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    state
        .engine
        .storage()
        .agent_mail
        .insert_message_with_deliveries(&cancel_msg, &[delivery])
        .await?;
    let event = NewOutboxEvent {
        id: EventSeqId::new_v7(),
        event_type: "agent_mail.message.sent".to_owned(),
        schema_version: "v1".to_owned(),
        account_id: None,
        resource_kind: "agent_message".to_owned(),
        resource_id: msg_id.to_string(),
        payload_json: json!({
            "message_id": msg_id,
            "sender_mailbox_id": sender.id,
            "recipient_mailbox_ids": [target.id],
            "thread_id": thread_id,
            "kind": AgentMessageKind::System,
            "priority": AgentMessagePriority::High,
            "a2a_action": "cancel",
        }),
        occurred_at: now,
    };
    let _ = state.engine.storage().outbox.append_event(&event).await?;
    Ok(())
}

async fn load_mailbox_by_handle(
    state: &AppState,
    raw_handle: &str,
) -> Result<AgentMailbox, ApiError> {
    let normalized = raw_handle
        .trim()
        .strip_prefix('@')
        .unwrap_or(raw_handle.trim())
        .to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(ApiError::bad_request(
            "agent_mailbox.invalid_handle",
            "agent mailbox handle must not be empty",
        ));
    }
    state
        .engine
        .storage()
        .agent_mail
        .get_mailbox_by_handle(&normalized)
        .await?
        .ok_or_else(|| ApiError::not_found("agent_mailbox", normalized))
}

async fn resolve_a2a_sender_mailbox(
    auth: &AuthContext,
    state: &AppState,
    req: &A2aSendMessageRequest,
) -> Result<AgentMailboxId, ApiError> {
    let ext = req
        .metadata
        .as_ref()
        .and_then(|m| m.get(A2A_MAILBOX_EXTENSION_URI))
        .or_else(|| {
            req.message
                .metadata
                .as_ref()
                .and_then(|m| m.get(A2A_MAILBOX_EXTENSION_URI))
        });

    if let Some(raw_id) = ext
        .and_then(|v| v.get("sender_mailbox_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_id::<AgentMailboxId>(raw_id);
    }

    if let Some(raw_handle) = ext
        .and_then(|v| v.get("sender_handle"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let normalized = raw_handle
            .strip_prefix('@')
            .unwrap_or(raw_handle)
            .to_ascii_lowercase();
        let eff = state.engine.instance_policy().resolve() & auth.principal.policy.resolve();
        if let Some(existing) = state
            .engine
            .storage()
            .agent_mail
            .get_mailbox_by_handle(&normalized)
            .await?
            && (existing.owner_principal_id == auth.principal.id
                || eff.contains(PermissionSet::AGENT_MAIL_ADMIN))
        {
            return Ok(existing.id);
        }
        let created = auth
            .workspace
            .agent_mail()
            .enable_mailbox(EnableMailboxInput {
                handle: normalized.clone(),
                display_name: None,
                runtime: AgentRuntimeKind::A2aRemote,
                session_id: format!("a2a:{}:{normalized}", auth.principal.id),
                ..EnableMailboxInput::default()
            })
            .await?;
        return Ok(created.id);
    }

    let filter = AgentMailboxFilter {
        owner_principal_id: Some(auth.principal.id),
        status: Some(AgentMailboxStatus::Active),
        include_archived: false,
        limit: 1,
        ..AgentMailboxFilter::default()
    };
    let owned = state
        .engine
        .storage()
        .agent_mail
        .list_mailboxes(&filter)
        .await?;
    if let Some(first) = owned.into_iter().next() {
        return Ok(first.id);
    }

    Err(ApiError::bad_request(
        "a2a.missing_sender_mailbox",
        "caller principal has no active agent mailbox; enable a mailbox or supply sender_mailbox_id / sender_handle in Corvus extension metadata",
    ))
}

async fn load_deliveries_for_messages(
    state: &AppState,
    messages: &[AgentMessage],
) -> Result<Vec<AgentDelivery>, ApiError> {
    let mut all = Vec::new();
    for msg in messages {
        let rows = state
            .engine
            .storage()
            .agent_mail
            .list_deliveries_for_message(msg.id)
            .await?;
        all.extend(rows);
    }
    Ok(all)
}

async fn load_authorized_task(
    auth: &AuthContext,
    state: &AppState,
    target: &AgentMailbox,
    task_id: AgentTaskId,
    raw_task_id: &str,
) -> Result<(Vec<AgentMessage>, Vec<AgentDelivery>), ApiError> {
    let messages = state
        .engine
        .storage()
        .agent_mail
        .list_task_messages(task_id, A2A_TASK_MESSAGE_LIMIT)
        .await?;
    if messages.is_empty() {
        return Err(ApiError::not_found("agent_task", raw_task_id));
    }
    let deliveries = load_deliveries_for_messages(state, &messages).await?;

    let mut participants = HashSet::new();
    for msg in &messages {
        participants.insert(msg.sender_mailbox_id);
        participants.extend(msg.to_mailbox_ids.iter().copied());
        participants.extend(msg.cc_mailbox_ids.iter().copied());
    }
    for d in &deliveries {
        participants.insert(d.recipient_mailbox_id);
    }
    if !participants.contains(&target.id) {
        return Err(ApiError::not_found("agent_task", raw_task_id));
    }

    let eff = state.engine.instance_policy().resolve() & auth.principal.policy.resolve();
    if !eff.contains(PermissionSet::AGENT_MAIL_ADMIN) {
        let mut authorized = false;
        for &pid in &participants {
            if let Ok(Some(mbx)) = state.engine.storage().agent_mail.get_mailbox(pid).await
                && mbx.owner_principal_id == auth.principal.id
            {
                authorized = true;
                break;
            }
        }
        if !authorized {
            return Err(ApiError::forbidden(
                "policy.agent_task_not_participant",
                format!("caller does not own a participating mailbox in A2A task '{task_id}'"),
                Some(PolicyLayerKind::Principal),
                Some("agent_mail:admin".to_owned()),
            ));
        }
    }

    Ok((messages, deliveries))
}

async fn resolve_cancel_sender_mailbox(
    auth: &AuthContext,
    state: &AppState,
    messages: &[AgentMessage],
    deliveries: &[AgentDelivery],
) -> Result<AgentMailboxId, ApiError> {
    let mut participants = Vec::new();
    for msg in messages {
        participants.push(msg.sender_mailbox_id);
        participants.extend(msg.to_mailbox_ids.iter().copied());
    }
    for d in deliveries {
        participants.push(d.recipient_mailbox_id);
    }

    for pid in participants {
        if let Ok(Some(mbx)) = state.engine.storage().agent_mail.get_mailbox(pid).await
            && mbx.owner_principal_id == auth.principal.id
            && mbx.status != AgentMailboxStatus::Archived
        {
            return Ok(mbx.id);
        }
    }

    let eff = state.engine.instance_policy().resolve() & auth.principal.policy.resolve();
    if eff.contains(PermissionSet::AGENT_MAIL_ADMIN)
        && let Some(first) = messages.first()
    {
        return Ok(first.sender_mailbox_id);
    }

    let owned = state
        .engine
        .storage()
        .agent_mail
        .list_mailboxes(&AgentMailboxFilter {
            owner_principal_id: Some(auth.principal.id),
            status: Some(AgentMailboxStatus::Active),
            include_archived: false,
            limit: 1,
            ..AgentMailboxFilter::default()
        })
        .await?;
    if let Some(first) = owned.into_iter().next() {
        return Ok(first.id);
    }

    Err(ApiError::bad_request(
        "a2a.missing_sender_mailbox",
        "caller principal has no active agent mailbox to record task cancellation",
    ))
}
