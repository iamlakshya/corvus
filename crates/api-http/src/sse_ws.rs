//! Real-time Server-Sent Events (`GET /v1/events/stream`) with `Last-Event-ID` cursor replay
//! and authenticated bidirectional WebSocket streaming (`GET /v1/ws`), strictly filtered by
//! the caller's [`core_model::ResourceScope`] (account AND container scope) with bounded
//! backpressure and frame size caps.

use std::collections::HashSet;
use std::convert::Infallible;
use std::time::Duration;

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
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use utoipa::IntoParams;

use crate::auth::AuthContext;
use crate::dto::OutboxEventDto;
use crate::problem::{ApiError, parse_id};
use crate::sse_ws_scope::{StreamSubscriber, event_visible_to_subscriber};
use crate::state::AppState;

/// Capabilities permitting connection to the unified SSE / WebSocket event stream.
const STREAM_ACCESS_CAPS: PermissionSet = PermissionSet::EVENTS_READ
    .union(PermissionSet::AGENT_MAIL_READ)
    .union(PermissionSet::AGENT_MAIL_ADMIN);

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
#[derive(Default, Deserialize, IntoParams)]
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

impl std::fmt::Debug for EventStreamQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventStreamQuery")
            .field("after_seq", &self.after_seq)
            .field("account_id", &self.account_id)
            .field("event_types", &self.event_types)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Strictly parses an optional `Last-Event-ID` header, rejecting malformed values with `400`.
pub(crate) fn parse_last_event_id(
    headers: &HeaderMap,
    fallback: Option<u64>,
) -> Result<u64, ApiError> {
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
    auth.require_any_workspace_capability(STREAM_ACCESS_CAPS, PermissionSet::EVENTS_READ)?;
    let last_event_id = parse_last_event_id(&headers, query.after_seq)?;

    let mut accounts = HashSet::new();
    if let Some(raw) = query.account_id.as_deref()
        && !raw.trim().is_empty()
    {
        let acc_id: AccountId = parse_id(raw)?;
        if !auth.principal.scope.is_account_visible(acc_id) {
            return Err(ApiError::not_found("account", raw));
        }
        accounts.insert(acc_id);
    }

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

    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(SSE_CHANNEL_CAPACITY);
    let keepalive_interval = state.config.sse_keepalive_interval;
    let poll_interval = state.config.stream_poll_interval;
    let subscriber = StreamSubscriber {
        principal_id: auth.principal.id,
        principal_policy: auth.principal.policy.clone(),
        scope: auth.principal.scope.clone(),
    };
    let mut cursor = EventCursor {
        state,
        subscriber,
        filter: EventFilter {
            accounts,
            event_types,
        },
        last_sent_seq: last_event_id,
    };

    tokio::spawn(async move {
        let mut live_rx = cursor.state.events.subscribe();

        if !replay_sse_batch(&mut cursor, &tx).await {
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
                            if let Some(event) = cursor.accept_live(event).await
                                && !send_sse_event(&tx, &event).await
                            {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            if !replay_sse_batch(&mut cursor, &tx).await {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
                _ = ticker.tick() => {
                    if !replay_sse_batch(&mut cursor, &tx).await {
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
    cursor: &mut EventCursor,
    tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
) -> bool {
    for event in cursor.replay_batch().await {
        if !send_sse_event(tx, &event).await {
            return false;
        }
    }
    true
}

pub(crate) async fn send_sse_event(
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
    auth.require_any_workspace_capability(STREAM_ACCESS_CAPS, PermissionSet::EVENTS_READ)?;
    let subscriber = StreamSubscriber {
        principal_id: auth.principal.id,
        principal_policy: auth.principal.policy.clone(),
        scope: auth.principal.scope.clone(),
    };
    Ok(ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .max_write_buffer_size(MAX_WS_WRITE_BUFFER_BYTES)
        .on_upgrade(move |socket| handle_ws_connection(socket, state, subscriber)))
}

#[derive(Default)]
struct EventFilter {
    accounts: HashSet<AccountId>,
    event_types: HashSet<String>,
}

impl EventFilter {
    fn matches(&self, event: &OutboxEvent) -> bool {
        if !self.accounts.is_empty()
            && !event
                .account_id
                .is_some_and(|acc| self.accounts.contains(&acc))
        {
            return false;
        }
        self.event_types.is_empty() || self.event_types.contains(&event.event_type)
    }
}

struct EventCursor {
    state: AppState,
    subscriber: StreamSubscriber,
    filter: EventFilter,
    last_sent_seq: u64,
}

impl EventCursor {
    /// Advances `last_sent_seq` for a live broadcast event and returns it iff it matches
    /// the subscriber's filters and plane-isolated visibility rules.
    async fn accept_live(&mut self, event: OutboxEvent) -> Option<OutboxEvent> {
        if event.seq <= self.last_sent_seq {
            return None;
        }
        self.last_sent_seq = event.seq;
        if self.filter.matches(&event)
            && event_visible_to_subscriber(&self.state, &event, &self.subscriber).await
        {
            Some(event)
        } else {
            None
        }
    }

    /// Fetches a bounded page of outbox events strictly after `last_sent_seq`, advances
    /// `last_sent_seq`, and returns only events matching both `filter` and subscriber scope.
    async fn replay_batch(&mut self) -> Vec<OutboxEvent> {
        let Ok(events) = self
            .state
            .engine
            .storage()
            .outbox
            .list_events_after(self.last_sent_seq, REPLAY_PAGE_SIZE)
            .await
        else {
            return Vec::new();
        };
        let mut matched = Vec::with_capacity(events.len());
        for event in events {
            if let Some(ev) = self.accept_live(event).await {
                matched.push(ev);
            }
        }
        matched
    }
}

async fn handle_ws_connection(
    mut socket: WebSocket,
    state: AppState,
    subscriber: StreamSubscriber,
) {
    let mut live_rx = state.events.subscribe();
    let heartbeat_interval = state.config.ws_heartbeat_interval;
    let poll_interval = state.config.stream_poll_interval;
    let initial_seq = state.events.high_water_seq();
    let mut cursor = EventCursor {
        state,
        subscriber,
        filter: EventFilter::default(),
        last_sent_seq: initial_seq,
    };
    let mut subscribed = false;

    let now_instant = tokio::time::Instant::now();
    let mut heartbeat =
        tokio::time::interval_at(now_instant + heartbeat_interval, heartbeat_interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut poll = tokio::time::interval_at(now_instant + poll_interval, poll_interval);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(WsMessage::Text(text))) => {
                        if !handle_ws_text_command(&mut socket, &text, &mut cursor, &mut subscribed).await {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        if !send_ws_raw(&mut socket, WsMessage::Pong(payload)).await {
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
            }
            recv = live_rx.recv(), if subscribed => {
                match recv {
                    Ok(event) => {
                        if let Some(event) = cursor.accept_live(event).await {
                            let frame = WsServerFrame::Event {
                                event: OutboxEventDto::from(event),
                            };
                            if !send_ws_frame(&mut socket, &frame).await {
                                break;
                            }
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        if !replay_ws_batch(&mut cursor, &mut socket).await {
                            break;
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            _ = poll.tick(), if subscribed => {
                if !replay_ws_batch(&mut cursor, &mut socket).await {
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

async fn handle_ws_text_command(
    socket: &mut WebSocket,
    text: &str,
    cursor: &mut EventCursor,
    subscribed: &mut bool,
) -> bool {
    let cmd = match serde_json::from_str::<WsClientCommand>(text) {
        Ok(cmd) => cmd,
        Err(err) => return send_ws_error(socket, "ws.invalid_frame", err.to_string()).await,
    };

    match cmd {
        WsClientCommand::Ping => {
            let pong = WsServerFrame::Pong {
                timestamp: Utc::now().to_rfc3339(),
            };
            send_ws_frame(socket, &pong).await
        }
        WsClientCommand::Subscribe {
            account_ids,
            event_types,
            after_seq,
        } => {
            let validated_accounts = match parse_ws_accounts(&account_ids, &cursor.subscriber.scope)
            {
                Ok(ids) => ids,
                Err((code, detail)) => return send_ws_error(socket, code, detail).await,
            };
            let validated_types: Vec<String> = event_types
                .into_iter()
                .map(|et| et.trim().to_owned())
                .filter(|et| !et.is_empty())
                .collect();
            if cursor.filter.accounts.len() + validated_accounts.len() > MAX_WS_SUBSCRIPTION_ITEMS
                || cursor.filter.event_types.len() + validated_types.len()
                    > MAX_WS_SUBSCRIPTION_ITEMS
            {
                return send_ws_error(
                    socket,
                    "ws.subscription_limit_exceeded",
                    format!(
                        "maximum {MAX_WS_SUBSCRIPTION_ITEMS} subscription filters per connection"
                    ),
                )
                .await;
            }

            cursor.filter.accounts.extend(validated_accounts);
            cursor.filter.event_types.extend(validated_types);
            *subscribed = true;
            if let Some(seq) = after_seq {
                cursor.last_sent_seq = seq;
            }
            if !send_ws_subscribed_ack(socket, cursor).await {
                return false;
            }
            replay_ws_batch(cursor, socket).await
        }
        WsClientCommand::Unsubscribe {
            account_ids,
            event_types,
        } => {
            if account_ids.is_empty() && event_types.is_empty() {
                cursor.filter.accounts.clear();
                cursor.filter.event_types.clear();
                *subscribed = false;
            } else {
                for raw in account_ids {
                    if let Ok(id) = raw.parse::<AccountId>() {
                        cursor.filter.accounts.remove(&id);
                    }
                }
                for et in event_types {
                    cursor.filter.event_types.remove(et.trim());
                }
            }
            send_ws_subscribed_ack(socket, cursor).await
        }
    }
}

fn parse_ws_accounts(
    raw_ids: &[String],
    scope: &ResourceScope,
) -> Result<Vec<AccountId>, (&'static str, String)> {
    let mut validated = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        match raw.parse::<AccountId>() {
            Ok(id) if scope.is_account_visible(id) => validated.push(id),
            Ok(_) => {
                return Err((
                    "resource.not_found",
                    format!("account '{raw}' is outside caller scope"),
                ));
            }
            Err(err) => return Err(("request.invalid_id", err.to_string())),
        }
    }
    Ok(validated)
}

async fn send_ws_error(socket: &mut WebSocket, code: &str, detail: String) -> bool {
    let frame = WsServerFrame::Error {
        code: code.to_owned(),
        detail,
    };
    send_ws_frame(socket, &frame).await
}

async fn send_ws_subscribed_ack(socket: &mut WebSocket, cursor: &EventCursor) -> bool {
    let ack = WsServerFrame::Subscribed {
        after_seq: cursor.last_sent_seq,
        account_ids: cursor
            .filter
            .accounts
            .iter()
            .map(ToString::to_string)
            .collect(),
        event_types: cursor.filter.event_types.iter().cloned().collect(),
    };
    send_ws_frame(socket, &ack).await
}

async fn replay_ws_batch(cursor: &mut EventCursor, socket: &mut WebSocket) -> bool {
    for event in cursor.replay_batch().await {
        let frame = WsServerFrame::Event {
            event: OutboxEventDto::from(event),
        };
        if !send_ws_frame(socket, &frame).await {
            return false;
        }
    }
    true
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
