//! Shared SSE / WebSocket outbox-tailing, principal re-validation, header/query parsing,
//! and bounded JSON frame delivery utilities.

use std::collections::HashSet;
use std::convert::Infallible;
use std::ops::ControlFlow;
use std::time::Duration;

use axum::http::HeaderMap;
use axum::response::sse::Event as SseEvent;
use chrono::Utc;
use core_model::{PermissionSet, Principal, PrincipalId};
use serde::Serialize;
use storage_core::{EventOutboxStore, OutboxEvent};
use tokio::sync::mpsc;

use crate::dto::OutboxEventDto;
use crate::problem::ApiError;
use crate::state::AppState;

/// Maximum time to wait when flushing a frame to a slow SSE or WebSocket client before disconnecting.
pub(crate) const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(10);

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

/// Parses a comma-separated `event_types` query filter into a deduplicated set of trimmed strings.
#[must_use]
pub(crate) fn parse_event_types_csv(raw: Option<&str>) -> HashSet<String> {
    raw.map(|csv| {
        csv.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

/// Re-validates a streaming subscriber principal against live storage and L1 instance policy.
///
/// Returns `Some((principal, effective_caps))` iff the principal still exists, is active
/// (neither revoked nor expired), and `L1 ∩ L4` intersects `required_any_of`.
pub(crate) async fn verify_active_stream_principal(
    state: &AppState,
    principal_id: PrincipalId,
    required_any_of: PermissionSet,
) -> Option<(Principal, PermissionSet)> {
    let principal = state
        .engine
        .storage()
        .accounts
        .get_principal(principal_id)
        .await
        .ok()??;
    if !principal.is_active(Utc::now()) {
        return None;
    }
    let eff = state.engine.instance_policy().resolve() & principal.policy.resolve();
    eff.intersects(required_any_of).then_some((principal, eff))
}

/// Stateful cursor paginator draining committed outbox events strictly after `*cursor_seq`
/// in bounded pages of `page_size`, advancing `*cursor_seq` monotonically.
pub(crate) struct OutboxPager<'a> {
    outbox: &'a dyn EventOutboxStore,
    cursor_seq: &'a mut u64,
    page_size: u32,
    done: bool,
}

impl<'a> OutboxPager<'a> {
    pub(crate) fn new(
        outbox: &'a dyn EventOutboxStore,
        cursor_seq: &'a mut u64,
        page_size: u32,
    ) -> Self {
        Self {
            outbox,
            cursor_seq,
            page_size,
            done: false,
        }
    }

    /// Fetches the next page of fresh outbox events, returning `None` once caught up
    /// or after logging a transient storage read error so the next poll tick retries.
    pub(crate) async fn next_page(&mut self) -> Option<Vec<OutboxEvent>> {
        if self.done {
            return None;
        }
        let prev_seq = *self.cursor_seq;
        let events = match self
            .outbox
            .list_events_after(*self.cursor_seq, self.page_size)
            .await
        {
            Ok(events) => events,
            Err(err) => {
                tracing::warn!(%err, cursor_seq = *self.cursor_seq, "failed to poll outbox events");
                self.done = true;
                return None;
            }
        };
        let raw_len = events.len();
        let page_len = usize::try_from(self.page_size).unwrap_or(usize::MAX);
        let mut fresh = Vec::with_capacity(raw_len);
        for event in events {
            if event.seq > *self.cursor_seq {
                *self.cursor_seq = event.seq;
                fresh.push(event);
            }
        }
        if raw_len < page_len || *self.cursor_seq <= prev_seq {
            self.done = true;
        }
        (!fresh.is_empty()).then_some(fresh)
    }
}

/// Drains all committed outbox events strictly after `*cursor_seq` in bounded pages of `page_size`,
/// advancing `*cursor_seq` monotonically before invoking `on_event`.
///
/// Returns `ControlFlow::Break(())` immediately when `on_event` breaks (e.g. client disconnect
/// or principal revocation), or `ControlFlow::Continue(())` once caught up.
pub(crate) async fn drain_outbox_after<F, Fut>(
    outbox: &dyn EventOutboxStore,
    cursor_seq: &mut u64,
    page_size: u32,
    mut on_event: F,
) -> ControlFlow<()>
where
    F: FnMut(OutboxEvent) -> Fut,
    Fut: std::future::Future<Output = ControlFlow<()>> + Send,
{
    let mut pager = OutboxPager::new(outbox, cursor_seq, page_size);
    while let Some(events) = pager.next_page().await {
        for event in events {
            if on_event(event).await.is_break() {
                return ControlFlow::Break(());
            }
        }
    }
    ControlFlow::Continue(())
}

/// Serializes `payload` as JSON and sends it as an SSE frame with bounded backpressure timeout.
///
/// Logs a warning and returns `true` on serialization failure; returns `false` when the receiver
/// is closed or timed out.
pub(crate) async fn send_sse_json<T: Serialize>(
    tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
    id: Option<String>,
    event_type: Option<&str>,
    payload: &T,
) -> bool {
    let json = match serde_json::to_string(payload) {
        Ok(json) => json,
        Err(err) => {
            tracing::warn!(%err, ?event_type, "failed to serialize SSE payload");
            return true;
        }
    };
    let mut sse = SseEvent::default().data(json);
    if let Some(id) = id {
        sse = sse.id(id);
    }
    if let Some(et) = event_type {
        sse = sse.event(et);
    }
    tokio::time::timeout(STREAM_SEND_TIMEOUT, tx.send(Ok(sse)))
        .await
        .is_ok_and(|res| res.is_ok())
}

/// Convenience helper formatting an [`OutboxEvent`] as an [`OutboxEventDto`] SSE frame.
pub(crate) async fn send_outbox_sse_event(
    tx: &mpsc::Sender<Result<SseEvent, Infallible>>,
    event: &OutboxEvent,
) -> bool {
    let dto = OutboxEventDto::from(event.clone());
    send_sse_json(
        tx,
        Some(event.seq.to_string()),
        Some(&event.event_type),
        &dto,
    )
    .await
}
