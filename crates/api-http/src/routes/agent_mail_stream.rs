//! Dedicated real-time Agent Mail SSE stream (`GET /v1/agent-mail/events/stream`).
//!
//! Strictly isolated to the `agent_mail.*` coordination plane: human mail events are never
//! emitted regardless of caller capabilities or query filters.

use std::collections::HashSet;
use std::convert::Infallible;
use std::ops::ControlFlow;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use core_model::{AgentChannelId, AgentMailboxId, PermissionSet, PrincipalId};
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::Value;
use storage_core::OutboxEvent;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::problem::{ApiError, parse_optional_id, trim_non_empty};
use crate::sse_ws_scope::{agent_mail_mailboxes_visible, extract_event_mailbox_ids};
use crate::state::AppState;
use crate::stream_util::{
    drain_outbox_after, parse_event_types_csv, parse_last_event_id, send_outbox_sse_event,
    verify_active_stream_principal,
};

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
    let mut cursor_seq = parse_last_event_id(&headers, query.after_seq)?;

    let mailbox_filter: Option<AgentMailboxId> = parse_optional_id(query.mailbox_id.as_deref())?;
    if let Some(mbx_id) = mailbox_filter {
        let _ = auth
            .workspace
            .agent_mail()
            .get_owned_mailbox(mbx_id, "agent_mail.events.stream")
            .await?;
    }

    let swarm_filter = trim_non_empty(query.swarm_id.as_deref()).map(ToOwned::to_owned);
    let event_types = parse_event_types_csv(query.event_types.as_deref());

    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(AGENT_MAIL_SSE_CHANNEL_CAPACITY);
    let keepalive_interval = state.config.sse_keepalive_interval;
    let poll_interval = state.config.stream_poll_interval;

    let stream = AgentMailStream {
        state,
        principal_id: auth.principal.id,
        mailbox_filter,
        swarm_filter,
        event_types,
    };

    tokio::spawn(async move {
        let mut live_rx = stream.state.events.subscribe();

        if stream.replay_outbox(&mut cursor_seq, &tx).await.is_break() {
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
                            if event.seq <= cursor_seq {
                                continue;
                            }
                            let eff = if event.event_type.starts_with("agent_mail.") {
                                let Some(eff) = stream.refresh_principal().await else {
                                    break;
                                };
                                Some(eff)
                            } else {
                                None
                            };
                            if event.seq > cursor_seq.saturating_add(1)
                                && stream.replay_outbox(&mut cursor_seq, &tx).await.is_break()
                            {
                                break;
                            }
                            if event.seq <= cursor_seq {
                                continue;
                            }
                            cursor_seq = event.seq;
                            if let Some(eff) = eff
                                && stream.matches_event(&event, eff).await
                                && !send_outbox_sse_event(&tx, &event).await
                            {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            if stream.replay_outbox(&mut cursor_seq, &tx).await.is_break() {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
                _ = ticker.tick() => {
                    if stream.replay_outbox(&mut cursor_seq, &tx).await.is_break() {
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

struct AgentMailStream {
    state: AppState,
    principal_id: PrincipalId,
    mailbox_filter: Option<AgentMailboxId>,
    swarm_filter: Option<String>,
    event_types: HashSet<String>,
}

impl AgentMailStream {
    /// Re-validates the subscriber principal from storage, returning its effective workspace
    /// capabilities or `None` if revoked, expired, lacking stream capabilities, or no longer
    /// owning the requested `mailbox_filter`.
    async fn refresh_principal(&self) -> Option<PermissionSet> {
        let (_principal, eff) =
            verify_active_stream_principal(&self.state, self.principal_id, AGENT_MAIL_STREAM_CAPS)
                .await?;
        if let Some(mbx_id) = self.mailbox_filter
            && !eff.contains(PermissionSet::AGENT_MAIL_ADMIN)
        {
            let mbx = self
                .state
                .engine
                .storage()
                .agent_mail
                .get_mailbox(mbx_id)
                .await
                .ok()??;
            if mbx.owner_principal_id != self.principal_id {
                return None;
            }
        }
        Some(eff)
    }

    async fn matches_event(&self, event: &OutboxEvent, eff: PermissionSet) -> bool {
        // Hard plane-isolation barrier: never emit human-plane events on this endpoint.
        if !event.event_type.starts_with("agent_mail.") {
            return false;
        }
        if !self.event_types.is_empty() && !self.event_types.contains(&event.event_type) {
            return false;
        }

        let mailbox_ids = extract_event_mailbox_ids(&event.payload_json);
        if let Some(mbx_id) = self.mailbox_filter
            && !mailbox_ids.contains(&mbx_id)
        {
            return false;
        }
        if !agent_mail_mailboxes_visible(&self.state, &mailbox_ids, self.principal_id, eff).await {
            return false;
        }
        if let Some(ref swarm_id) = self.swarm_filter
            && !event_matches_swarm(&self.state, event, &mailbox_ids, swarm_id).await
        {
            return false;
        }
        true
    }

    async fn replay_outbox(
        &self,
        cursor_seq: &mut u64,
        tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
    ) -> ControlFlow<()> {
        let Some(eff) = self.refresh_principal().await else {
            return ControlFlow::Break(());
        };
        let outbox = self.state.engine.storage().outbox.as_ref();
        drain_outbox_after(
            outbox,
            cursor_seq,
            AGENT_MAIL_REPLAY_PAGE_SIZE,
            |event| async move {
                if self.matches_event(&event, eff).await && !send_outbox_sse_event(tx, &event).await
                {
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(())
            },
        )
        .await
    }
}

async fn event_matches_swarm(
    state: &AppState,
    event: &OutboxEvent,
    mailbox_ids: &[AgentMailboxId],
    wanted_swarm: &str,
) -> bool {
    if let Some(swarm) = event.payload_json.get("swarm_id").and_then(Value::as_str) {
        return swarm == wanted_swarm;
    }

    let store = &state.engine.storage().agent_mail;
    for &mbx_id in mailbox_ids {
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
