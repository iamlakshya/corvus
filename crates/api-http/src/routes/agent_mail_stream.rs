//! Dedicated real-time Agent Mail SSE stream (`GET /v1/agent-mail/events/stream`).
//!
//! Strictly isolated to the `agent_mail.*` coordination plane: human mail events are never
//! emitted regardless of caller capabilities or query filters.

use std::collections::HashSet;
use std::convert::Infallible;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use chrono::Utc;
use core_model::{
    AgentChannelId, AgentMailboxId, PermissionSet, PolicyLayer, PolicyLayerKind, PrincipalId,
};
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::Value;
use storage_core::OutboxEvent;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::problem::{ApiError, parse_id};
use crate::sse_ws::{parse_last_event_id, send_sse_event};
use crate::sse_ws_scope::{agent_mail_event_visible, extract_event_mailbox_ids};
use crate::state::AppState;

const AGENT_MAIL_STREAM_CAPS: PermissionSet =
    PermissionSet::AGENT_MAIL_READ.union(PermissionSet::AGENT_MAIL_ADMIN);
const AGENT_MAIL_REPLAY_PAGE_SIZE: u32 = 256;
const AGENT_MAIL_SSE_CHANNEL_CAPACITY: usize = 256;

/// Query parameters accepted by `GET /v1/agent-mail/events/stream` (SSE).
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct AgentMailEventStreamQuery {
    /// Optional starting sequence cursor (overridden by `Last-Event-ID` header when present).
    pub after_seq: Option<u64>,
    /// Optional agent mailbox filter (`amx_...`); must be owned by caller unless holding `agent_mail:admin`.
    pub mailbox_id: Option<String>,
    /// Optional swarm identifier filter (`swarm_id`).
    pub swarm_id: Option<String>,
    /// Optional comma-separated list of `agent_mail.*` event types to include.
    pub event_types: Option<String>,
}

/// Real-time Server-Sent Events stream dedicated strictly to `agent_mail.*` coordination events
/// (`GET /v1/agent-mail/events/stream`).
#[utoipa::path(
    get,
    path = "/v1/agent-mail/events/stream",
    tag = "Agent Mail",
    params(AgentMailEventStreamQuery),
    responses(
        (status = 200, description = "Text/event-stream of authorized agent_mail.* outbox events", content_type = "text/event-stream"),
        (status = 400, description = "Invalid Last-Event-ID or query filter", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:read capability or requested mailbox_id not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Requested mailbox_id not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn agent_mail_events_sse(
    auth: AuthContext,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AgentMailEventStreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    auth.require_any_workspace_capability(AGENT_MAIL_STREAM_CAPS, PermissionSet::AGENT_MAIL_READ)?;
    let last_event_id = parse_last_event_id(&headers, query.after_seq)?;

    let eff = state.engine.instance_policy().resolve() & auth.principal.policy.resolve();
    let is_admin = eff.contains(PermissionSet::AGENT_MAIL_ADMIN);

    let mailbox_filter = if let Some(raw) = query
        .mailbox_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mbx_id: AgentMailboxId = parse_id(raw)?;
        let mbx = state
            .engine
            .storage()
            .agent_mail
            .get_mailbox(mbx_id)
            .await?
            .ok_or_else(|| ApiError::not_found("agent_mailbox", raw))?;
        if !is_admin && mbx.owner_principal_id != auth.principal.id {
            return Err(ApiError::forbidden(
                "policy.agent_mailbox_not_owned",
                format!(
                    "principal '{}' does not own agent mailbox '{}' ({})",
                    auth.principal.id, mbx.handle, mbx.id
                ),
                Some(PolicyLayerKind::Principal),
                Some("agent_mail:admin".to_owned()),
            ));
        }
        Some(mbx_id)
    } else {
        None
    };

    let swarm_filter = query
        .swarm_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let event_types: HashSet<String> = query
        .event_types
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(AGENT_MAIL_SSE_CHANNEL_CAPACITY);
    let keepalive_interval = state.config.sse_keepalive_interval;
    let poll_interval = state.config.stream_poll_interval;

    let mut cursor = AgentMailCursor {
        state,
        principal_id: auth.principal.id,
        principal_policy: auth.principal.policy,
        mailbox_filter,
        swarm_filter,
        event_types,
        last_sent_seq: last_event_id,
    };

    tokio::spawn(async move {
        let mut live_rx = cursor.state.events.subscribe();

        if !replay_agent_mail_batch(&mut cursor, &tx).await {
            return;
        }

        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = tx.closed() => break,
                recv = live_rx.recv() => {
                    match recv {
                        Ok(event) => {
                            if event.event_type.starts_with("agent_mail.")
                                && !cursor.refresh_principal().await
                            {
                                break;
                            }
                            if event.seq > cursor.last_sent_seq.saturating_add(1)
                                && !replay_agent_mail_batch(&mut cursor, &tx).await
                            {
                                break;
                            }
                            if let Some(ev) = cursor.accept_event(event).await
                                && !send_sse_event(&tx, &ev).await
                            {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            if !replay_agent_mail_batch(&mut cursor, &tx).await {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
                _ = ticker.tick() => {
                    if !replay_agent_mail_batch(&mut cursor, &tx).await {
                        break;
                    }
                }
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(rx)).keep_alive(
        KeepAlive::new()
            .interval(keepalive_interval)
            .text("keepalive"),
    ))
}

struct AgentMailCursor {
    state: AppState,
    principal_id: PrincipalId,
    principal_policy: PolicyLayer,
    mailbox_filter: Option<AgentMailboxId>,
    swarm_filter: Option<String>,
    event_types: HashSet<String>,
    last_sent_seq: u64,
}

impl AgentMailCursor {
    /// Re-validates the subscriber principal from storage, updating cached policy and
    /// returning `false` if the principal was deleted, revoked, expired, lost stream
    /// capabilities, or lost ownership of a requested `mailbox_filter`.
    async fn refresh_principal(&mut self) -> bool {
        let Ok(Some(principal)) = self
            .state
            .engine
            .storage()
            .accounts
            .get_principal(self.principal_id)
            .await
        else {
            return false;
        };
        if !principal.is_active(Utc::now()) {
            return false;
        }
        let eff = self.state.engine.instance_policy().resolve() & principal.policy.resolve();
        if !eff.intersects(AGENT_MAIL_STREAM_CAPS) {
            return false;
        }
        if let Some(mbx_id) = self.mailbox_filter
            && !eff.contains(PermissionSet::AGENT_MAIL_ADMIN)
        {
            let Ok(Some(mbx)) = self
                .state
                .engine
                .storage()
                .agent_mail
                .get_mailbox(mbx_id)
                .await
            else {
                return false;
            };
            if mbx.owner_principal_id != self.principal_id {
                return false;
            }
        }
        self.principal_policy = principal.policy;
        true
    }

    async fn accept_event(&mut self, event: OutboxEvent) -> Option<OutboxEvent> {
        if event.seq <= self.last_sent_seq {
            return None;
        }
        self.last_sent_seq = event.seq;

        // Hard plane-isolation barrier: never emit human-plane events on this endpoint.
        if !event.event_type.starts_with("agent_mail.") {
            return None;
        }
        if !self.event_types.is_empty() && !self.event_types.contains(&event.event_type) {
            return None;
        }
        if let Some(mbx_id) = self.mailbox_filter
            && !extract_event_mailbox_ids(&event.payload_json).contains(&mbx_id)
        {
            return None;
        }

        let eff = self.state.engine.instance_policy().resolve() & self.principal_policy.resolve();
        if !agent_mail_event_visible(&self.state, &event, self.principal_id, eff).await {
            return None;
        }

        if let Some(ref swarm_id) = self.swarm_filter
            && !event_matches_swarm(&self.state, &event, swarm_id).await
        {
            return None;
        }

        Some(event)
    }
}

async fn replay_agent_mail_batch(
    cursor: &mut AgentMailCursor,
    tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
) -> bool {
    loop {
        if !cursor.refresh_principal().await {
            return false;
        }
        let prev_seq = cursor.last_sent_seq;
        let Ok(events) = cursor
            .state
            .engine
            .storage()
            .outbox
            .list_events_after(cursor.last_sent_seq, AGENT_MAIL_REPLAY_PAGE_SIZE)
            .await
        else {
            return true;
        };
        let raw_count = events.len();
        for event in events {
            if let Some(ev) = cursor.accept_event(event).await
                && !send_sse_event(tx, &ev).await
            {
                return false;
            }
        }
        if raw_count < AGENT_MAIL_REPLAY_PAGE_SIZE as usize || cursor.last_sent_seq <= prev_seq {
            return true;
        }
    }
}

async fn event_matches_swarm(state: &AppState, event: &OutboxEvent, wanted_swarm: &str) -> bool {
    if let Some(swarm) = event.payload_json.get("swarm_id").and_then(Value::as_str) {
        return swarm == wanted_swarm;
    }

    let store = &state.engine.storage().agent_mail;
    for mbx_id in extract_event_mailbox_ids(&event.payload_json) {
        if let Ok(Some(mbx)) = store.get_mailbox(mbx_id).await
            && mbx.swarm_id.as_deref() == Some(wanted_swarm)
        {
            return true;
        }
    }

    if let Some(cid) = event
        .payload_json
        .get("channel_id")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<AgentChannelId>().ok())
        && let Ok(Some(chan)) = store.get_channel(cid).await
        && chan.swarm_id.as_deref() == Some(wanted_swarm)
    {
        return true;
    }

    false
}
