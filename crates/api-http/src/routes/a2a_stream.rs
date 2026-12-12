//! Google Agent2Agent (A2A) v1.0 SSE streaming endpoints (`message:stream` and `tasks/{task_id}:subscribe`).

use std::collections::HashSet;
use std::convert::Infallible;
use std::ops::ControlFlow;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use core_model::{AgentMailbox, AgentTaskId, PermissionSet, PrincipalId};
use futures::stream::Stream;
use serde_json::Value;
use storage_core::OutboxEvent;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use super::a2a::{
    A2A_TASK_MESSAGE_LIMIT, cancel_a2a_task_inner, ingest_a2a_message, load_authorized_task,
    load_deliveries_for_messages,
};
use super::a2a_projection::{
    is_terminal_a2a_state, parse_a2a_task_id, project_a2a_task, project_a2a_task_status,
};
use crate::auth::AuthContext;
use crate::dto::{
    A2aMessageDto, A2aSendMessageRequest, A2aStreamResponseDto, A2aTaskDto,
    A2aTaskStatusUpdateEventDto,
};
use crate::problem::ApiError;
use crate::state::AppState;

/// Bounded per-connection SSE buffer preventing slow A2A subscribers from accumulating unbounded memory.
const A2A_SSE_CHANNEL_CAPACITY: usize = 64;

/// Maximum time to wait when flushing an SSE frame to a slow A2A client before disconnecting.
const A2A_SSE_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounded outbox cursor batch size polled on fallback ticks before deciding whether to reload task state.
const A2A_OUTBOX_POLL_BATCH: u32 = 64;

/// Submits an A2A v1.0 message and streams task lifecycle updates over SSE (`POST /a2a/agents/{handle}/message:stream`).
#[utoipa::path(
    post,
    path = "/a2a/agents/{handle}/message:stream",
    tag = "A2A",
    params(("handle" = String, Path, description = "Target agent mailbox handle")),
    request_body = A2aSendMessageRequest,
    responses(
        (status = 200, description = "A2A v1.0 StreamResponse SSE stream (initial task followed by statusUpdate frames until terminal state)", content_type = "text/event-stream"),
        (status = 400, description = "Invalid A2A message, part, or missing sender mailbox", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:send capability or sender mailbox not owned", body = crate::problem::ProblemDetails),
        (status = 404, description = "Target agent mailbox not found", body = crate::problem::ProblemDetails),
        (status = 410, description = "Target agent mailbox is permanently archived", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn stream_a2a_message(
    auth: AuthContext,
    State(state): State<AppState>,
    Path(handle): Path<String>,
    Json(req): Json<A2aSendMessageRequest>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_SEND)?;
    let can_read = auth.has_workspace_capability(PermissionSet::AGENT_MAIL_READ);
    // Subscribe and capture outbox high-water cursor before ingesting so no concurrent
    // ack/nack/cancel can race past us.
    let live_rx = state.events.subscribe();
    let initial_outbox_seq = state.events.high_water_seq();
    let (target, task_id, initial_task, initial_threads) =
        ingest_a2a_message(&auth, &state, &handle, req).await?;
    Ok(spawn_task_sse_stream(TaskStreamInit {
        state,
        principal_id: auth.principal.id,
        target,
        task_id,
        initial_task,
        initial_threads,
        can_read,
        initial_outbox_seq,
        live_rx,
    }))
}

/// Subscribes to live A2A v1.0 task status updates over SSE (`POST /a2a/agents/{handle}/tasks/{task_id}:subscribe`).
#[utoipa::path(
    post,
    path = "/a2a/agents/{handle}/tasks/{task_id}:subscribe",
    tag = "A2A",
    params(
        ("handle" = String, Path, description = "Target agent mailbox handle"),
        ("task_id" = String, Path, description = "A2A task ID (atk_...)")
    ),
    responses(
        (status = 200, description = "A2A v1.0 StreamResponse SSE stream (initial task followed by statusUpdate frames until terminal state)", content_type = "text/event-stream"),
        (status = 400, description = "Invalid task ID", body = crate::problem::ProblemDetails),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:read capability or not a task participant", body = crate::problem::ProblemDetails),
        (status = 404, description = "Agent mailbox or task not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn subscribe_a2a_task(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((handle, raw_segment)): Path<(String, String)>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    let Some(raw_task_id) = raw_segment.strip_suffix(":subscribe") else {
        return Err(ApiError::not_found(
            "a2a_action",
            format!("/a2a/agents/{handle}/tasks/{raw_segment}"),
        ));
    };
    subscribe_a2a_task_inner(auth, state, handle, raw_task_id.to_owned()).await
}

/// Suffix-dispatched POST handler for `/a2a/agents/{handle}/tasks/{task_id}:cancel` and
/// `/a2a/agents/{handle}/tasks/{task_id}:subscribe` (Axum 0.8 `matchit` single-segment param rule).
pub async fn dispatch_a2a_task_action(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((handle, raw_segment)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    if let Some(raw_task_id) = raw_segment.strip_suffix(":cancel") {
        return cancel_a2a_task_inner(auth, state, handle, raw_task_id.to_owned())
            .await
            .map(IntoResponse::into_response);
    }
    if let Some(raw_task_id) = raw_segment.strip_suffix(":subscribe") {
        return subscribe_a2a_task_inner(auth, state, handle, raw_task_id.to_owned())
            .await
            .map(IntoResponse::into_response);
    }
    Err(ApiError::not_found(
        "a2a_action",
        format!("/a2a/agents/{handle}/tasks/{raw_segment}"),
    ))
}

async fn subscribe_a2a_task_inner(
    auth: AuthContext,
    state: AppState,
    handle: String,
    raw_task_id: String,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, ApiError> {
    auth.require_workspace_capability(PermissionSet::AGENT_MAIL_READ)?;
    let target = auth
        .workspace
        .agent_mail()
        .get_mailbox_by_handle(&handle)
        .await?;
    let task_id = parse_a2a_task_id(&raw_task_id)?;

    // Subscribe and capture outbox cursor before loading initial snapshot so concurrent
    // transitions are never missed.
    let live_rx = state.events.subscribe();
    let initial_outbox_seq = state.events.high_water_seq();
    let (messages, deliveries) =
        load_authorized_task(&auth, &state, &target, task_id, "agent_mail.task.subscribe").await?;
    let initial_threads: HashSet<String> =
        messages.iter().map(|m| m.thread_id.to_string()).collect();
    let initial_task =
        project_a2a_task(&state, &target, task_id, &messages, &deliveries, true).await;

    Ok(spawn_task_sse_stream(TaskStreamInit {
        state,
        principal_id: auth.principal.id,
        target,
        task_id,
        initial_task,
        initial_threads,
        can_read: true,
        initial_outbox_seq,
        live_rx,
    }))
}

struct TaskStreamInit {
    state: AppState,
    principal_id: PrincipalId,
    target: AgentMailbox,
    task_id: AgentTaskId,
    initial_task: A2aTaskDto,
    initial_threads: HashSet<String>,
    can_read: bool,
    initial_outbox_seq: u64,
    live_rx: broadcast::Receiver<OutboxEvent>,
}

struct TaskStreamTracker {
    state: AppState,
    principal_id: PrincipalId,
    target: AgentMailbox,
    task_id: AgentTaskId,
    task_id_str: String,
    known_threads: HashSet<String>,
    can_read: bool,
    last_outbox_seq: u64,
    last_state: String,
    last_status_msg: Option<A2aMessageDto>,
}

impl TaskStreamTracker {
    fn new(
        state: AppState,
        principal_id: PrincipalId,
        target: AgentMailbox,
        task_id: AgentTaskId,
        initial_task: &A2aTaskDto,
        mut known_threads: HashSet<String>,
        can_read: bool,
        initial_outbox_seq: u64,
    ) -> Self {
        known_threads.insert(initial_task.context_id.clone());
        for msg in &initial_task.history {
            if let Some(ref cid) = msg.context_id {
                known_threads.insert(cid.clone());
            }
        }
        Self {
            state,
            principal_id,
            target,
            task_id,
            task_id_str: task_id.to_string(),
            known_threads,
            can_read,
            last_outbox_seq: initial_outbox_seq,
            last_state: initial_task.status.state.clone(),
            last_status_msg: initial_task.status.message.clone(),
        }
    }

    async fn is_principal_active(&self) -> bool {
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
        if self.can_read {
            eff.contains(PermissionSet::AGENT_MAIL_READ)
        } else {
            eff.intersects(PermissionSet::AGENT_MAIL_SEND | PermissionSet::AGENT_MAIL_READ)
        }
    }

    fn matches_event(&self, event: &OutboxEvent) -> bool {
        if !event.event_type.starts_with("agent_mail.") {
            return false;
        }
        let payload = &event.payload_json;
        let matches_task = payload
            .get("task_id")
            .and_then(Value::as_str)
            .is_some_and(|id| id == self.task_id_str);
        let matches_thread = payload
            .get("thread_id")
            .and_then(Value::as_str)
            .is_some_and(|id| self.known_threads.contains(id));
        matches_task || matches_thread
    }

    fn observe_live_event(&mut self, event: &OutboxEvent) -> bool {
        if event.seq == self.last_outbox_seq.saturating_add(1) {
            self.last_outbox_seq = event.seq;
        }
        self.matches_event(event)
    }

    async fn advance_outbox_cursor_to_tail(&mut self) {
        loop {
            let prev_seq = self.last_outbox_seq;
            let Ok(events) = self
                .state
                .engine
                .storage()
                .outbox
                .list_events_after(self.last_outbox_seq, A2A_OUTBOX_POLL_BATCH)
                .await
            else {
                return;
            };
            let batch_len = events.len();
            for event in events {
                if event.seq > self.last_outbox_seq {
                    self.last_outbox_seq = event.seq;
                }
            }
            if batch_len < A2A_OUTBOX_POLL_BATCH as usize || self.last_outbox_seq <= prev_seq {
                return;
            }
        }
    }

    async fn poll_outbox(
        &mut self,
        tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
    ) -> ControlFlow<()> {
        if !self.is_principal_active().await {
            return ControlFlow::Break(());
        }
        let mut should_refresh = false;
        loop {
            let prev_seq = self.last_outbox_seq;
            let Ok(events) = self
                .state
                .engine
                .storage()
                .outbox
                .list_events_after(self.last_outbox_seq, A2A_OUTBOX_POLL_BATCH)
                .await
            else {
                return ControlFlow::Continue(());
            };
            let batch_len = events.len();
            for event in events {
                if event.seq > self.last_outbox_seq {
                    self.last_outbox_seq = event.seq;
                }
                if self.matches_event(&event) {
                    should_refresh = true;
                }
            }
            if batch_len < A2A_OUTBOX_POLL_BATCH as usize || self.last_outbox_seq <= prev_seq {
                break;
            }
        }
        if should_refresh {
            return self.refresh_and_emit(tx).await;
        }
        ControlFlow::Continue(())
    }

    async fn refresh_and_emit(
        &mut self,
        tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
    ) -> ControlFlow<()> {
        if !self.is_principal_active().await {
            return ControlFlow::Break(());
        }
        let Ok(messages) = self
            .state
            .engine
            .storage()
            .agent_mail
            .list_latest_task_messages(self.task_id, A2A_TASK_MESSAGE_LIMIT)
            .await
        else {
            return ControlFlow::Continue(());
        };
        if messages.is_empty() {
            return ControlFlow::Continue(());
        }
        for msg in &messages {
            self.known_threads.insert(msg.thread_id.to_string());
        }
        let Ok(deliveries) = load_deliveries_for_messages(&self.state, &messages).await else {
            return ControlFlow::Continue(());
        };
        let (context_id, status) =
            project_a2a_task_status(&self.target, &messages, &deliveries, self.can_read);

        if status.state == self.last_state && status.message == self.last_status_msg {
            return ControlFlow::Continue(());
        }

        let is_final = is_terminal_a2a_state(&status.state);
        self.last_state.clone_from(&status.state);
        self.last_status_msg.clone_from(&status.message);

        let frame = A2aStreamResponseDto {
            task: None,
            status_update: Some(A2aTaskStatusUpdateEventDto {
                task_id: self.task_id_str.clone(),
                context_id,
                status,
                is_final,
                metadata: None,
            }),
        };
        if !send_a2a_frame(tx, &frame).await || is_final {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

fn spawn_task_sse_stream(
    init: TaskStreamInit,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let keepalive_interval = init.state.config.sse_keepalive_interval;
    let poll_interval = init.state.config.stream_poll_interval;
    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(A2A_SSE_CHANNEL_CAPACITY);

    tokio::spawn(async move {
        let TaskStreamInit {
            state,
            principal_id,
            target,
            task_id,
            initial_task,
            initial_threads,
            can_read,
            initial_outbox_seq,
            mut live_rx,
        } = init;
        let already_terminal = is_terminal_a2a_state(&initial_task.status.state);
        let mut tracker = TaskStreamTracker::new(
            state,
            principal_id,
            target,
            task_id,
            &initial_task,
            initial_threads,
            can_read,
            initial_outbox_seq,
        );

        let initial_frame = A2aStreamResponseDto {
            task: Some(initial_task),
            status_update: None,
        };
        if !send_a2a_frame(&tx, &initial_frame).await || already_terminal {
            return;
        }

        let mut ticker =
            tokio::time::interval_at(tokio::time::Instant::now() + poll_interval, poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                _ = tx.closed() => break,
                recv = live_rx.recv() => {
                    match recv {
                        Ok(event) => {
                            if tracker.observe_live_event(&event)
                                && tracker.refresh_and_emit(&tx).await.is_break()
                            {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            tracker.advance_outbox_cursor_to_tail().await;
                            if tracker.refresh_and_emit(&tx).await.is_break() {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
                _ = ticker.tick() => {
                    if tracker.poll_outbox(&tx).await.is_break() {
                        break;
                    }
                }
            }
        }
    });

    Sse::new(ReceiverStream::new(rx)).keep_alive(
        KeepAlive::new()
            .interval(keepalive_interval)
            .text("keepalive"),
    )
}

async fn send_a2a_frame(
    tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
    frame: &A2aStreamResponseDto,
) -> bool {
    let Ok(json) = serde_json::to_string(frame) else {
        return true;
    };
    let sse = SseEvent::default().data(json);
    tokio::time::timeout(A2A_SSE_SEND_TIMEOUT, tx.send(Ok(sse)))
        .await
        .is_ok_and(|res| res.is_ok())
}
