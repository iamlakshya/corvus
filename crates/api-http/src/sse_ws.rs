//! Real-time Server-Sent Events (`GET /v1/events/stream`) with `Last-Event-ID` cursor replay
//! and authenticated bidirectional WebSocket streaming (`GET /v1/ws`), strictly filtered by
//! the caller's [`core_model::ResourceScope`] (account AND container scope) with bounded
//! backpressure and frame size caps.

use std::collections::{BTreeSet, HashSet};
use std::convert::Infallible;
use std::time::Duration;

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use chrono::Utc;
use core_model::{
    AccountId, ContainerId, ContainerKind, MessageId, PermissionSet, ResourceScope, ThreadId,
};
use futures::StreamExt;
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use storage_core::OutboxEvent;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::dto::OutboxEventDto;
use crate::problem::{ApiError, parse_id};
use crate::state::AppState;

/// Bounded per-replay outbox page size.
const REPLAY_PAGE_SIZE: u32 = 256;

/// Bounded per-SSE-connection channel capacity preventing slow subscribers from OOMing `corvusd`.
const SSE_CHANNEL_CAPACITY: usize = 256;

/// Maximum time to wait when flushing a frame to a slow SSE/WS client before disconnecting.
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum inbound WebSocket message & frame size (64 KiB; client control commands are tiny JSON).
const MAX_WS_MESSAGE_BYTES: usize = 64 * 1024;

/// Maximum outbound WebSocket write buffer size (512 KiB) for backpressure enforcement.
const MAX_WS_WRITE_BUFFER_BYTES: usize = 512 * 1024;

/// Maximum number of distinct accounts or event types tracked per WebSocket subscription.
const MAX_WS_SUBSCRIPTION_ITEMS: usize = 256;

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

/// Strictly parses an optional `Last-Event-ID` header, rejecting malformed values with `400`.
fn parse_last_event_id(headers: &HeaderMap, fallback: Option<u64>) -> Result<u64, ApiError> {
    let Some(raw_val) = headers.get("last-event-id") else {
        return Ok(fallback.unwrap_or(0));
    };
    let text = raw_val.to_str().map_err(|_| {
        ApiError::bad_request(
            "events.invalid_last_event_id",
            "Last-Event-ID header must be valid ASCII/UTF-8",
        )
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request(
            "events.invalid_last_event_id",
            "Last-Event-ID header must not be empty",
        ));
    }
    trimmed.parse::<u64>().map_err(|_| {
        ApiError::bad_request(
            "events.invalid_last_event_id",
            format!("Last-Event-ID '{trimmed}' must be an unsigned 64-bit integer"),
        )
    })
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
        (status = 400, description = "Invalid Last-Event-ID or query filter", body = crate::problem::ProblemDetails),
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
    let last_event_id = parse_last_event_id(&headers, query.after_seq)?;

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

    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(SSE_CHANNEL_CAPACITY);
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
                            last_sent_seq = event.seq;
                            if event_visible_to_scope(&state, &event, &scope).await
                                && matches_filters(&event, account_filter, &type_filter)
                                && !send_sse_event(&tx, &event).await
                            {
                                break;
                            }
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

    let stream = ReceiverStream::new(rx);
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
    tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
) -> bool {
    let visible = fetch_visible_events(state, scope, last_sent_seq).await;
    for event in visible {
        if matches_filters(&event, account_filter, type_filter) && !send_sse_event(tx, &event).await
        {
            return false;
        }
    }
    true
}

async fn send_sse_event(
    tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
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
    tokio::time::timeout(STREAM_SEND_TIMEOUT, tx.send(Ok(sse)))
        .await
        .is_ok_and(|res| res.is_ok())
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
    Ok(ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .max_write_buffer_size(MAX_WS_WRITE_BUFFER_BYTES)
        .on_upgrade(move |socket| handle_ws_connection(socket, state, scope)))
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
                                // Validate all account IDs & cardinality atomically before mutating state.
                                let mut validated_accounts = Vec::with_capacity(account_ids.len());
                                let mut parse_err = None;
                                for raw in account_ids {
                                    match raw.parse::<AccountId>() {
                                        Ok(id) if scope.is_account_visible(id) => {
                                            validated_accounts.push(id);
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
                                let validated_types: Vec<String> = event_types
                                    .into_iter()
                                    .map(|et| et.trim().to_owned())
                                    .filter(|et| !et.is_empty())
                                    .collect();
                                if parse_err.is_none()
                                    && (sub_accounts.len() + validated_accounts.len() > MAX_WS_SUBSCRIPTION_ITEMS
                                        || sub_types.len() + validated_types.len() > MAX_WS_SUBSCRIPTION_ITEMS)
                                {
                                    parse_err = Some((
                                        "ws.subscription_limit_exceeded",
                                        format!("maximum {MAX_WS_SUBSCRIPTION_ITEMS} subscription filters per connection"),
                                    ));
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
                                sub_accounts.extend(validated_accounts);
                                sub_types.extend(validated_types);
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
                        if !send_ws_raw(&mut socket, WsMessage::Pong(payload)).await {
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
                        if event_visible_to_scope(&state, &event, &scope).await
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
                if !send_ws_raw(&mut socket, WsMessage::Ping(Vec::new().into())).await {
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
    let visible = fetch_visible_events(state, scope, last_sent_seq).await;
    for event in visible {
        if ws_matches_filters(&event, sub_accounts, sub_types) {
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

/// Fetches a bounded page of outbox events strictly after `last_sent_seq`, advances
/// `last_sent_seq`, and returns only events permitted by `scope`.
async fn fetch_visible_events(
    state: &AppState,
    scope: &ResourceScope,
    last_sent_seq: &mut u64,
) -> Vec<OutboxEvent> {
    let Ok(events) = state
        .engine
        .storage()
        .outbox
        .list_events_after(*last_sent_seq, REPLAY_PAGE_SIZE)
        .await
    else {
        return Vec::new();
    };
    let mut visible = Vec::with_capacity(events.len());
    for event in events {
        if event.seq <= *last_sent_seq {
            continue;
        }
        *last_sent_seq = event.seq;
        if event_visible_to_scope(state, &event, scope).await {
            visible.push(event);
        }
    }
    visible
}

async fn send_ws_frame(socket: &mut WebSocket, frame: &WsServerFrame) -> bool {
    let Ok(json) = serde_json::to_string(frame) else {
        return true;
    };
    send_ws_raw(socket, WsMessage::Text(json.into())).await
}

async fn send_ws_raw(socket: &mut WebSocket, msg: WsMessage) -> bool {
    tokio::time::timeout(STREAM_SEND_TIMEOUT, socket.send(msg))
        .await
        .is_ok_and(|res| res.is_ok())
}

/// Evaluates BOTH account-level and container-level [`ResourceScope`] visibility for an
/// outbox event (used identically for replayed and live events). Fail-closed when container
/// restrictions are active and container membership cannot be verified as visible.
async fn event_visible_to_scope(
    state: &AppState,
    event: &OutboxEvent,
    scope: &ResourceScope,
) -> bool {
    let has_container_scope =
        scope.allowed_containers.is_some() || !scope.denied_containers.is_empty();

    let Some(acc_id) = event.account_id else {
        return scope.allowed_accounts.is_none()
            && scope.denied_accounts.is_empty()
            && !has_container_scope;
    };
    if !scope.is_account_visible(acc_id) {
        return false;
    }
    if !has_container_scope {
        return true;
    }

    let virtual_ids = load_virtual_container_ids(state, acc_id).await;

    // 1. Direct container resource event.
    if event.resource_kind == "container" {
        return event
            .resource_id
            .parse::<ContainerId>()
            .ok()
            .is_some_and(|cid| scope.is_container_visible(cid));
    }

    // 2. Explicit container hints in the event payload.
    if let Some(cid_str) = event
        .payload_json
        .get("container_id")
        .and_then(|v| v.as_str())
    {
        let Ok(cid) = cid_str.parse::<ContainerId>() else {
            return false;
        };
        if !scope.is_container_visible(cid) {
            return false;
        }
    }
    if let Some(arr) = event
        .payload_json
        .get("container_ids")
        .and_then(|v| v.as_array())
    {
        let mut cids = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(cid) = item.as_str().and_then(|s| s.parse::<ContainerId>().ok()) else {
                return false;
            };
            cids.push(cid);
        }
        if !cids.is_empty() && !scope.is_message_visible(&cids, &virtual_ids) {
            return false;
        }
    }

    // 3. Canonical message / thread container membership check (fail-closed if missing).
    let mail = &state.engine.storage().mail;
    match event.resource_kind.as_str() {
        "message" => {
            let Ok(msg_id) = event.resource_id.parse::<MessageId>() else {
                return false;
            };
            let Ok(Some(msg)) = mail.get_message(msg_id).await else {
                return false;
            };
            msg.account_id == acc_id && scope.is_message_visible(&msg.container_ids, &virtual_ids)
        }
        "thread" => {
            let Ok(thread_id) = event.resource_id.parse::<ThreadId>() else {
                return false;
            };
            let Ok(Some(thread)) = mail.get_thread(thread_id).await else {
                return false;
            };
            thread.account_id == acc_id
                && scope.is_message_visible(&thread.container_ids, &virtual_ids)
        }
        _ => {
            if let Some(msg_id) = event
                .payload_json
                .get("message_id")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<MessageId>().ok())
            {
                let Ok(Some(msg)) = mail.get_message(msg_id).await else {
                    return false;
                };
                return msg.account_id == acc_id
                    && scope.is_message_visible(&msg.container_ids, &virtual_ids);
            }
            if let Some(thread_id) = event
                .payload_json
                .get("thread_id")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<ThreadId>().ok())
            {
                let Ok(Some(thread)) = mail.get_thread(thread_id).await else {
                    return false;
                };
                return thread.account_id == acc_id
                    && scope.is_message_visible(&thread.container_ids, &virtual_ids);
            }
            true
        }
    }
}

async fn load_virtual_container_ids(
    state: &AppState,
    account_id: AccountId,
) -> BTreeSet<ContainerId> {
    state
        .engine
        .storage()
        .mail
        .list_containers(account_id)
        .await
        .map(|containers| {
            containers
                .into_iter()
                .filter(|c| c.kind == ContainerKind::Virtual)
                .map(|c| c.id)
                .collect()
        })
        .unwrap_or_default()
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
