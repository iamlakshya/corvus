//! Real-time Server-Sent Events (`GET /v1/events/stream`) with `Last-Event-ID` cursor replay
//! and authenticated bidirectional WebSocket streaming (`GET /v1/ws`), strictly filtered by
//! the caller's [`core_model::ResourceScope`].

use std::collections::HashSet;
use std::convert::Infallible;

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use chrono::Utc;
use core_model::{AccountId, PermissionSet, ResourceScope};
use futures::StreamExt;
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use storage_core::OutboxEvent;
use tokio::sync::broadcast::error::RecvError;
use tokio_stream::wrappers::UnboundedReceiverStream;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::dto::OutboxEventDto;
use crate::problem::{ApiError, parse_id};
use crate::state::AppState;

/// Query parameters accepted by `GET /v1/events/stream` (SSE).
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct EventStreamQuery {
    /// Optional starting sequence cursor (overridden by `Last-Event-ID` header when present).
    pub after_seq: Option<u64>,
    /// Optional single account filter (`acc_...`).
    pub account_id: Option<String>,
    /// Optional comma-separated list of event types to include (e.g. `message.sent,approval.requested`).
    pub event_types: Option<String>,
    /// Optional browser fallback token (extracted in `AuthContext` only on streaming routes).
    pub access_token: Option<String>,
}

/// Server-Sent Events stream replaying from `Last-Event-ID` / `after_seq` and tailing live
/// outbox events filtered by the caller's [`ResourceScope`].
#[utoipa::path(
    get,
    path = "/v1/events/stream",
    tag = "Events",
    params(EventStreamQuery),
    responses(
        (status = 200, description = "Text/event-stream of monotonic outbox events", content_type = "text/event-stream"),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing events:read capability", body = crate::problem::ProblemDetails),
    ),
    security(("bearer_auth" = []))
)]
pub async fn events_sse(
    auth: AuthContext,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventStreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    auth.require_workspace_capability(PermissionSet::EVENTS_READ)?;

    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .or(query.after_seq)
        .unwrap_or(0);

    let account_filter = match query.account_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let acc_id: AccountId = parse_id(raw)?;
            if !auth.principal.scope.is_account_visible(acc_id) {
                return Err(ApiError::not_found("account", raw));
            }
            Some(acc_id)
        }
        _ => None,
    };

    let type_filter: HashSet<String> = query
        .event_types
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<SseEvent, Infallible>>();
    let scope = auth.principal.scope.clone();
    let keepalive_interval = state.config.sse_keepalive_interval;
    let poll_interval = state.config.stream_poll_interval;

    tokio::spawn(async move {
        let mut live_rx = state.events.subscribe();
        let mut last_sent_seq = last_event_id;

        // 1. Replay durable events strictly after `last_event_id`.
        if !replay_sse_batch(
            &state,
            &scope,
            account_filter,
            &type_filter,
            &mut last_sent_seq,
            &tx,
        )
        .await
        {
            return;
        }

        // 2. Stream live broadcast events with periodic outbox catch-up fallback.
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = tx.closed() => break,
                recv = live_rx.recv() => {
                    match recv {
                        Ok(event) => {
                            if event.seq <= last_sent_seq {
                                continue;
                            }
                            if !event_visible_to_scope(&event, &scope) {
                                last_sent_seq = event.seq;
                                continue;
                            }
                            if matches_filters(&event, account_filter, &type_filter)
                                && !send_sse_event(&tx, &event)
                            {
                                break;
                            }
                            last_sent_seq = event.seq;
                        }
                        Err(RecvError::Lagged(_)) => {
                            if !replay_sse_batch(
                                &state,
                                &scope,
                                account_filter,
                                &type_filter,
                                &mut last_sent_seq,
                                &tx,
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
                _ = ticker.tick() => {
                    if !replay_sse_batch(
                        &state,
                        &scope,
                        account_filter,
                        &type_filter,
                        &mut last_sent_seq,
                        &tx,
                    )
                    .await
                    {
                        break;
                    }
                }
            }
        }
    });

    let stream = UnboundedReceiverStream::new(rx);
    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(keepalive_interval)
            .text("keepalive"),
    ))
}

async fn replay_sse_batch(
    state: &AppState,
    scope: &ResourceScope,
    account_filter: Option<AccountId>,
    type_filter: &HashSet<String>,
    last_sent_seq: &mut u64,
    tx: &tokio::sync::mpsc::UnboundedSender<Result<SseEvent, Infallible>>,
) -> bool {
    let Ok(events) = state
        .engine
        .storage()
        .outbox
        .list_events_after(*last_sent_seq, 256)
        .await
    else {
        return true;
    };
    for event in events {
        if event.seq <= *last_sent_seq {
            continue;
        }
        *last_sent_seq = event.seq;
        if !event_visible_to_scope(&event, scope) {
            continue;
        }
        if matches_filters(&event, account_filter, type_filter) && !send_sse_event(tx, &event) {
            return false;
        }
    }
    true
}

fn send_sse_event(
    tx: &tokio::sync::mpsc::UnboundedSender<Result<SseEvent, Infallible>>,
    event: &OutboxEvent,
) -> bool {
    let dto = OutboxEventDto::from(event.clone());
    let Ok(json) = serde_json::to_string(&dto) else {
        return true;
    };
    let sse = SseEvent::default()
        .id(event.seq.to_string())
        .event(event.event_type.clone())
        .data(json);
    tx.send(Ok(sse)).is_ok()
}

/// Client-to-server control frame accepted on `GET /v1/ws`.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsClientCommand {
    Subscribe {
        #[serde(default)]
        account_ids: Vec<String>,
        #[serde(default)]
        event_types: Vec<String>,
        #[serde(default)]
        after_seq: Option<u64>,
    },
    Unsubscribe {
        #[serde(default)]
        account_ids: Vec<String>,
        #[serde(default)]
        event_types: Vec<String>,
    },
    Ping,
}

/// Server-to-client frame emitted on `GET /v1/ws`.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerFrame {
    Subscribed {
        after_seq: u64,
        account_ids: Vec<String>,
        event_types: Vec<String>,
    },
    Event {
        event: OutboxEventDto,
    },
    Pong {
        timestamp: String,
    },
    Error {
        code: String,
        detail: String,
    },
}

/// Authenticated WebSocket bidirectional event subscription stream (`GET /v1/ws`).
#[utoipa::path(
    get,
    path = "/v1/ws",
    tag = "Events",
    responses(
        (status = 101, description = "WebSocket upgrade established"),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing events:read capability", body = crate::problem::ProblemDetails),
    ),
    security(("bearer_auth" = []))
)]
pub async fn events_ws(
    auth: AuthContext,
    State(state): State<AppState>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_workspace_capability(PermissionSet::EVENTS_READ)?;
    let scope = auth.principal.scope.clone();
    Ok(ws.on_upgrade(move |socket| handle_ws_connection(socket, state, scope)))
}

async fn handle_ws_connection(mut socket: WebSocket, state: AppState, scope: ResourceScope) {
    let mut live_rx = state.events.subscribe();
    let mut sub_accounts: HashSet<AccountId> = HashSet::new();
    let mut sub_types: HashSet<String> = HashSet::new();
    let mut subscribed = false;
    let mut last_sent_seq = state.events.high_water_seq();

    let now_instant = tokio::time::Instant::now();
    let mut heartbeat = tokio::time::interval_at(
        now_instant + state.config.ws_heartbeat_interval,
        state.config.ws_heartbeat_interval,
    );
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut poll = tokio::time::interval_at(
        now_instant + state.config.stream_poll_interval,
        state.config.stream_poll_interval,
    );
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(WsMessage::Text(text))) => {
                        match serde_json::from_str::<WsClientCommand>(&text) {
                            Ok(WsClientCommand::Ping) => {
                                let pong = WsServerFrame::Pong {
                                    timestamp: Utc::now().to_rfc3339(),
                                };
                                if !send_ws_frame(&mut socket, &pong).await {
                                    break;
                                }
                            }
                            Ok(WsClientCommand::Subscribe {
                                account_ids,
                                event_types,
                                after_seq,
                            }) => {
                                let mut parse_err = None;
                                for raw in account_ids {
                                    match raw.parse::<AccountId>() {
                                        Ok(id) if scope.is_account_visible(id) => {
                                            sub_accounts.insert(id);
                                        }
                                        Ok(_) => {
                                            parse_err = Some((
                                                "resource.not_found",
                                                format!("account '{raw}' is outside caller scope"),
                                            ));
                                            break;
                                        }
                                        Err(e) => {
                                            parse_err = Some(("request.invalid_id", e.to_string()));
                                            break;
                                        }
                                    }
                                }
                                if let Some((code, detail)) = parse_err {
                                    let frame = WsServerFrame::Error {
                                        code: code.to_owned(),
                                        detail,
                                    };
                                    if !send_ws_frame(&mut socket, &frame).await {
                                        break;
                                    }
                                    continue;
                                }
                                for et in event_types {
                                    if !et.trim().is_empty() {
                                        sub_types.insert(et.trim().to_owned());
                                    }
                                }
                                subscribed = true;
                                if let Some(seq) = after_seq {
                                    last_sent_seq = seq;
                                }
                                let ack = WsServerFrame::Subscribed {
                                    after_seq: last_sent_seq,
                                    account_ids: sub_accounts.iter().map(ToString::to_string).collect(),
                                    event_types: sub_types.iter().cloned().collect(),
                                };
                                if !send_ws_frame(&mut socket, &ack).await {
                                    break;
                                }
                                if !replay_ws_batch(
                                    &state,
                                    &scope,
                                    &sub_accounts,
                                    &sub_types,
                                    &mut last_sent_seq,
                                    &mut socket,
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            Ok(WsClientCommand::Unsubscribe {
                                account_ids,
                                event_types,
                            }) => {
                                if account_ids.is_empty() && event_types.is_empty() {
                                    sub_accounts.clear();
                                    sub_types.clear();
                                    subscribed = false;
                                } else {
                                    for raw in account_ids {
                                        if let Ok(id) = raw.parse::<AccountId>() {
                                            sub_accounts.remove(&id);
                                        }
                                    }
                                    for et in event_types {
                                        sub_types.remove(et.trim());
                                    }
                                }
                                let ack = WsServerFrame::Subscribed {
                                    after_seq: last_sent_seq,
                                    account_ids: sub_accounts.iter().map(ToString::to_string).collect(),
                                    event_types: sub_types.iter().cloned().collect(),
                                };
                                if !send_ws_frame(&mut socket, &ack).await {
                                    break;
                                }
                            }
                            Err(err) => {
                                let frame = WsServerFrame::Error {
                                    code: "ws.invalid_frame".to_owned(),
                                    detail: err.to_string(),
                                };
                                if !send_ws_frame(&mut socket, &frame).await {
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        if socket.send(WsMessage::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
            recv = live_rx.recv(), if subscribed => {
                match recv {
                    Ok(event) => {
                        if event.seq <= last_sent_seq {
                            continue;
                        }
                        last_sent_seq = event.seq;
                        if event_visible_to_scope(&event, &scope)
                            && ws_matches_filters(&event, &sub_accounts, &sub_types)
                        {
                            let frame = WsServerFrame::Event {
                                event: OutboxEventDto::from(event),
                            };
                            if !send_ws_frame(&mut socket, &frame).await {
                                break;
                            }
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        if !replay_ws_batch(
                            &state,
                            &scope,
                            &sub_accounts,
                            &sub_types,
                            &mut last_sent_seq,
                            &mut socket,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            _ = poll.tick(), if subscribed => {
                if !replay_ws_batch(
                    &state,
                    &scope,
                    &sub_accounts,
                    &sub_types,
                    &mut last_sent_seq,
                    &mut socket,
                )
                .await
                {
                    break;
                }
            }
            _ = heartbeat.tick() => {
                if socket.send(WsMessage::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn replay_ws_batch(
    state: &AppState,
    scope: &ResourceScope,
    sub_accounts: &HashSet<AccountId>,
    sub_types: &HashSet<String>,
    last_sent_seq: &mut u64,
    socket: &mut WebSocket,
) -> bool {
    let Ok(events) = state
        .engine
        .storage()
        .outbox
        .list_events_after(*last_sent_seq, 256)
        .await
    else {
        return true;
    };
    for event in events {
        if event.seq <= *last_sent_seq {
            continue;
        }
        *last_sent_seq = event.seq;
        if event_visible_to_scope(&event, scope)
            && ws_matches_filters(&event, sub_accounts, sub_types)
        {
            let frame = WsServerFrame::Event {
                event: OutboxEventDto::from(event),
            };
            if !send_ws_frame(socket, &frame).await {
                return false;
            }
        }
    }
    true
}

async fn send_ws_frame(socket: &mut WebSocket, frame: &WsServerFrame) -> bool {
    let Ok(json) = serde_json::to_string(frame) else {
        return true;
    };
    socket.send(WsMessage::Text(json.into())).await.is_ok()
}

fn event_visible_to_scope(event: &OutboxEvent, scope: &ResourceScope) -> bool {
    match event.account_id {
        Some(acc_id) => scope.is_account_visible(acc_id),
        None => scope.allowed_accounts.is_none() && scope.denied_accounts.is_empty(),
    }
}

fn matches_filters(
    event: &OutboxEvent,
    account_filter: Option<AccountId>,
    type_filter: &HashSet<String>,
) -> bool {
    if let Some(acc) = account_filter
        && event.account_id != Some(acc)
    {
        return false;
    }
    type_filter.is_empty() || type_filter.contains(&event.event_type)
}

fn ws_matches_filters(
    event: &OutboxEvent,
    sub_accounts: &HashSet<AccountId>,
    sub_types: &HashSet<String>,
) -> bool {
    if !sub_accounts.is_empty() {
        match event.account_id {
            Some(acc) if sub_accounts.contains(&acc) => {}
            _ => return false,
        }
    }
    sub_types.is_empty() || sub_types.contains(&event.event_type)
}
