//! Google Agent2Agent (A2A) v1.0 SSE streaming endpoints (`message:stream` and `tasks/{task_id}:subscribe`).

use std::collections::HashSet;
use std::convert::Infallible;
use std::ops::ControlFlow;

use axum::Json;
use axum::extract::{Path, State};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use core_model::{AgentMailbox, AgentMessageId, AgentTaskId, PermissionSet, PrincipalId};
use futures::stream::Stream;
use serde_json::Value;
use storage_core::OutboxEvent;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use super::projection::{
    A2aTaskState, parse_a2a_task_id, project_a2a_task, project_a2a_task_status,
};
use super::{A2A_TASK_MESSAGE_LIMIT, cancel_a2a_task, ingest_a2a_message};
use crate::auth::AuthContext;
use crate::dto::{
    A2aMessageDto, A2aSendMessageRequest, A2aStreamResponseDto, A2aTaskDto,
    A2aTaskStatusUpdateEventDto,
};
use crate::problem::ApiError;
use crate::state::AppState;
use crate::stream_util::{drain_outbox_after, send_sse_json, verify_active_stream_principal};

/// Bounded per-connection SSE buffer preventing slow A2A subscribers from accumulating unbounded memory.
const A2A_SSE_CHANNEL_CAPACITY: usize = 64;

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
    // Subscribe and capture outbox high-water cursor before ingesting so no concurrent
    // ack/nack/cancel can race past us.
    let live_rx = state.events.subscribe();
    let initial_outbox_seq = state.events.high_water_seq();
    let (target, task_id, initial_task, initial_threads) =
        ingest_a2a_message(&auth, &state, &handle, req).await?;

    let tracker = TaskStreamTracker::new(
        state,
        &auth,
        target,
        task_id,
        &initial_task,
        initial_threads,
        initial_outbox_seq,
    );
    Ok(spawn_task_sse_stream(tracker, initial_task, live_rx))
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
    let authorized = auth
        .workspace
        .agent_mail()
        .authorize_task(
            task_id,
            target.id,
            A2A_TASK_MESSAGE_LIMIT,
            "agent_mail.task.subscribe",
        )
        .await?;
    let initial_threads: HashSet<String> = authorized
        .messages
        .iter()
        .map(|m| m.thread_id.to_string())
        .collect();
    let initial_task = project_a2a_task(
        &state,
        &target,
        task_id,
        &authorized.messages,
        &authorized.deliveries,
        true,
    )
    .await;

    let tracker = TaskStreamTracker::new(
        state,
        &auth,
        target,
        task_id,
        &initial_task,
        initial_threads,
        initial_outbox_seq,
    );
    Ok(spawn_task_sse_stream(tracker, initial_task, live_rx))
}

/// Suffix-dispatched POST handler for `/a2a/agents/{handle}/tasks/{task_id}:cancel` and
/// `/a2a/agents/{handle}/tasks/{task_id}:subscribe` (Axum 0.8 `matchit` single-segment param rule).
pub async fn dispatch_a2a_task_action(
    auth: AuthContext,
    State(state): State<AppState>,
    Path((handle, raw_segment)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    if let Some(raw_task_id) = raw_segment.strip_suffix(":cancel") {
        return cancel_a2a_task(auth, state, handle, raw_task_id.to_owned())
            .await
            .map(IntoResponse::into_response);
    }
    if let Some(raw_task_id) = raw_segment.strip_suffix(":subscribe") {
        return subscribe_a2a_task(auth, state, handle, raw_task_id.to_owned())
            .await
            .map(IntoResponse::into_response);
    }
    Err(ApiError::not_found(
        "a2a_action",
        format!("/a2a/agents/{handle}/tasks/{raw_segment}"),
    ))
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
    last_state: A2aTaskState,
    last_status_msg: Option<A2aMessageDto>,
}

impl TaskStreamTracker {
    fn new(
        state: AppState,
        auth: &AuthContext,
        target: AgentMailbox,
        task_id: AgentTaskId,
        initial_task: &A2aTaskDto,
        mut known_threads: HashSet<String>,
        initial_outbox_seq: u64,
    ) -> Self {
        known_threads.insert(initial_task.context_id.clone());
        let last_state = initial_task
            .status
            .state
            .parse::<A2aTaskState>()
            .unwrap_or(A2aTaskState::Submitted);
        Self {
            state,
            principal_id: auth.principal.id,
            target,
            task_id,
            task_id_str: task_id.to_string(),
            known_threads,
            can_read: auth.has_workspace_capability(PermissionSet::AGENT_MAIL_READ),
            last_outbox_seq: initial_outbox_seq,
            last_state,
            last_status_msg: initial_task.status.message.clone(),
        }
    }

    async fn is_principal_active(&self) -> bool {
        let required = if self.can_read {
            PermissionSet::AGENT_MAIL_READ
        } else {
            PermissionSet::AGENT_MAIL_SEND | PermissionSet::AGENT_MAIL_READ
        };
        verify_active_stream_principal(&self.state, self.principal_id, required)
            .await
            .is_some()
    }

    fn observe_live_event(&mut self, event: &OutboxEvent) -> bool {
        if event.seq == self.last_outbox_seq.saturating_add(1) {
            self.last_outbox_seq = event.seq;
        }
        matches_task_event(&self.task_id_str, &self.known_threads, event)
    }

    async fn advance_outbox_cursor_to_tail(&mut self) {
        let _ = drain_outbox_after(
            self.state.engine.storage().outbox.as_ref(),
            &mut self.last_outbox_seq,
            A2A_OUTBOX_POLL_BATCH,
            |_| std::future::ready(ControlFlow::Continue(())),
        )
        .await;
    }

    async fn poll_outbox(
        &mut self,
        tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
    ) -> ControlFlow<()> {
        if !self.is_principal_active().await {
            return ControlFlow::Break(());
        }
        let mut should_refresh = false;
        let task_id_str = &self.task_id_str;
        let known_threads = &self.known_threads;
        let outbox = self.state.engine.storage().outbox.as_ref();
        let _ = drain_outbox_after(
            outbox,
            &mut self.last_outbox_seq,
            A2A_OUTBOX_POLL_BATCH,
            |event| {
                if matches_task_event(task_id_str, known_threads, &event) {
                    should_refresh = true;
                }
                std::future::ready(ControlFlow::Continue(()))
            },
        )
        .await;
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
        let store = &self.state.engine.storage().agent_mail;
        let Ok(messages) = store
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
        let msg_ids: Vec<AgentMessageId> = messages.iter().map(|m| m.id).collect();
        let Ok(deliveries) = store.list_deliveries_for_messages(&msg_ids).await else {
            return ControlFlow::Continue(());
        };
        let projected = project_a2a_task_status(
            &self.target,
            self.task_id,
            &messages,
            &deliveries,
            self.can_read,
        );

        if projected.state == self.last_state && projected.status.message == self.last_status_msg {
            return ControlFlow::Continue(());
        }

        let is_final = projected.state.is_terminal();
        self.last_state = projected.state;
        self.last_status_msg.clone_from(&projected.status.message);

        let frame = A2aStreamResponseDto {
            task: None,
            status_update: Some(A2aTaskStatusUpdateEventDto {
                task_id: self.task_id_str.clone(),
                context_id: projected.context_id,
                status: projected.status,
                is_final,
                metadata: None,
            }),
        };
        if !send_sse_json(tx, None, None, &frame).await || is_final {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }
}

fn matches_task_event(
    task_id_str: &str,
    known_threads: &HashSet<String>,
    event: &OutboxEvent,
) -> bool {
    if !event.event_type.starts_with("agent_mail.") {
        return false;
    }
    let payload = &event.payload_json;
    let matches_task = payload
        .get("task_id")
        .and_then(Value::as_str)
        .is_some_and(|id| id == task_id_str);
    let matches_thread = payload
        .get("thread_id")
        .and_then(Value::as_str)
        .is_some_and(|id| known_threads.contains(id));
    matches_task || matches_thread
}

fn spawn_task_sse_stream(
    mut tracker: TaskStreamTracker,
    initial_task: A2aTaskDto,
    mut live_rx: broadcast::Receiver<OutboxEvent>,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let keepalive_interval = tracker.state.config.sse_keepalive_interval;
    let poll_interval = tracker.state.config.stream_poll_interval;
    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(A2A_SSE_CHANNEL_CAPACITY);

    tokio::spawn(async move {
        let already_terminal = tracker.last_state.is_terminal();
        let initial_frame = A2aStreamResponseDto {
            task: Some(initial_task),
            status_update: None,
        };
        if !send_sse_json(&tx, None, None, &initial_frame).await || already_terminal {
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
