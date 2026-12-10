//! RFC 8620 Section 7.3 `EventSource` SSE push stream with URI template expansion,
//! incremental chunk-safe SSE parser, `StateChange` wakeup emission, and automatic
//! exponential backoff + jitter reconnection carrying `Last-Event-ID`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use engine::{DriverCtx, DriverError, DriverResult};
use futures_util::StreamExt as _;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::client::JmapClient;
use crate::transport::validate_last_event_id_header;

/// Maximum buffered bytes for a single SSE line or event payload before rejecting (1 MiB).
const MAX_SSE_BUFFER_BYTES: usize = 1024 * 1024;

/// Maximum permitted byte length for an SSE `event:` type name.
const MAX_SSE_EVENT_NAME_BYTES: usize = 256;

/// Sanitizes an SSE `id:` value for safe transmission in HTTP `Last-Event-ID` headers,
/// returning `None` if it is empty, oversized, or contains CR/LF/NUL/control/non-ASCII bytes.
#[must_use]
pub fn sanitize_last_event_id(raw: &str) -> Option<String> {
    validate_last_event_id_header(raw)
        .ok()
        .map(|_| raw.to_owned())
}

/// RFC 8620 Section 7.3 `closeafter` parameter controlling connection lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloseAfter {
    /// Keep the SSE stream open indefinitely for live state-change notifications (`closeafter=no`).
    #[default]
    No,
    /// Server closes the connection immediately after emitting a single `state` event (`closeafter=state`).
    State,
}

impl CloseAfter {
    /// Returns the RFC 8620 wire query string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::State => "state",
        }
    }
}

/// Configuration for opening a [`JmapPushStream`] against a session's `eventSourceUrl`.
#[derive(Debug, Clone)]
pub struct EventSourceConfig {
    /// JMAP object type names to subscribe to (default: `["Email", "Mailbox", "EmailSubmission"]`).
    pub types: Vec<String>,
    /// RFC 8620 `closeafter` mode (`no` or `state`).
    pub close_after: CloseAfter,
    /// Heartbeat `ping` interval in seconds (`0` disables server pings; default `60`).
    pub ping_secs: u32,
    /// Initial reconnect backoff duration (default `1s`).
    pub initial_backoff: Duration,
    /// Maximum reconnect backoff ceiling (default `60s`).
    pub max_backoff: Duration,
    /// Optional cap on consecutive reconnect attempts (`None` = reconnect indefinitely until cancelled).
    pub max_reconnect_attempts: Option<usize>,
    /// Optional initial `Last-Event-ID` to resume from across restarts.
    pub last_event_id: Option<String>,
}

impl Default for EventSourceConfig {
    fn default() -> Self {
        Self {
            types: vec![
                "Email".to_owned(),
                "Mailbox".to_owned(),
                "EmailSubmission".to_owned(),
            ],
            close_after: CloseAfter::No,
            ping_secs: 60,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
            max_reconnect_attempts: None,
            last_event_id: None,
        }
    }
}

impl EventSourceConfig {
    /// Joins subscribed JMAP types into the comma-separated RFC 8620 `types` template variable.
    #[must_use]
    pub fn types_param(&self) -> String {
        if self.types.is_empty() {
            "*".to_owned()
        } else {
            self.types.join(",")
        }
    }
}

/// RFC 8620 Section 7.1 `StateChange` notification emitted over EventSource SSE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateChangeEvent {
    /// Optional SSE `id:` carried on the wire for `Last-Event-ID` resumption.
    #[serde(skip)]
    pub event_id: Option<String>,
    /// Always `"StateChange"` per RFC 8620 Section 7.1.
    #[serde(rename = "@type")]
    pub type_name: String,
    /// Map of `accountId -> (typeName -> newState)`.
    #[serde(default)]
    pub changed: BTreeMap<String, BTreeMap<String, String>>,
}

impl StateChangeEvent {
    /// Returns the new `Email` state for `account_id`, if changed.
    #[must_use]
    pub fn email_state(&self, account_id: &str) -> Option<&str> {
        self.changed
            .get(account_id)
            .and_then(|types| types.get("Email"))
            .map(String::as_str)
    }

    /// Returns the new `Mailbox` state for `account_id`, if changed.
    #[must_use]
    pub fn mailbox_state(&self, account_id: &str) -> Option<&str> {
        self.changed
            .get(account_id)
            .and_then(|types| types.get("Mailbox"))
            .map(String::as_str)
    }

    /// Returns the new `EmailSubmission` state for `account_id`, if changed.
    #[must_use]
    pub fn submission_state(&self, account_id: &str) -> Option<&str> {
        self.changed
            .get(account_id)
            .and_then(|types| types.get("EmailSubmission"))
            .map(String::as_str)
    }
}

/// Push event emitted by [`JmapPushStream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushEvent {
    /// RFC 8620 `event: state` carrying a parsed [`StateChangeEvent`].
    StateChange(StateChangeEvent),
    /// RFC 8620 `event: ping` keepalive frame.
    Ping { interval_secs: u32 },
}

/// Raw parsed Server-Sent Event frame emitted by [`SseParser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
    pub retry_ms: Option<u64>,
}

/// Incremental, chunk-boundary-safe WHATWG Server-Sent Events parser with strict O(1) memory
/// bounds and `Last-Event-ID` header-injection sanitization.
#[derive(Debug, Default)]
pub struct SseParser {
    line_buf: Vec<u8>,
    event_type: Option<String>,
    data_lines: Vec<String>,
    data_bytes: usize,
    pending_event_id: Option<Option<String>>,
    last_event_id: Option<String>,
    retry_ms: Option<u64>,
    pending_cr: bool,
    seen_first_line: bool,
}

impl SseParser {
    /// Constructs a new empty [`SseParser`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the most recent validated `Last-Event-ID` observed by this parser.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// Takes any server `retry:` hint observed since the last call.
    #[must_use]
    pub fn take_retry_ms(&mut self) -> Option<u64> {
        self.retry_ms.take()
    }

    /// Feeds an arbitrary chunk of bytes and returns all completed [`SseFrame`]s.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> DriverResult<Vec<SseFrame>> {
        let mut frames = Vec::new();
        for &byte in chunk {
            if self.pending_cr {
                self.pending_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }
            if byte == b'\r' {
                self.pending_cr = true;
                if let Some(frame) = self.finish_line()? {
                    frames.push(frame);
                }
            } else if byte == b'\n' {
                if let Some(frame) = self.finish_line()? {
                    frames.push(frame);
                }
            } else {
                if self.line_buf.len() >= MAX_SSE_BUFFER_BYTES {
                    return Err(DriverError::Transport {
                        detail: "SSE line exceeded maximum 1 MiB buffer limit".to_owned(),
                    });
                }
                self.line_buf.push(byte);
            }
        }
        Ok(frames)
    }

    /// Resets any incomplete trailing event at stream EOF per WHATWG SSE Section 9.2.6
    /// (events without a terminating blank line — including uncommitted `id:` buffers — are
    /// discarded so reconnects replay from the last completed event).
    pub fn finish_eof(&mut self) -> DriverResult<Option<SseFrame>> {
        self.line_buf.clear();
        self.event_type = None;
        self.data_lines.clear();
        self.data_bytes = 0;
        self.pending_event_id = None;
        self.pending_cr = false;
        Ok(None)
    }

    fn finish_line(&mut self) -> DriverResult<Option<SseFrame>> {
        let raw = std::mem::take(&mut self.line_buf);
        let line = String::from_utf8(raw).map_err(|err| DriverError::Transport {
            detail: format!("invalid UTF-8 in SSE stream: {err}"),
        })?;
        // Strip UTF-8 BOM only at the very start of the stream per WHATWG SSE.
        let line = if self.seen_first_line {
            line.as_str()
        } else {
            self.seen_first_line = true;
            line.strip_prefix('\u{feff}').unwrap_or(&line)
        };

        if line.is_empty() {
            return Ok(self.dispatch_frame());
        }
        if line.starts_with(':') {
            // Comment / heartbeat line; ignore.
            return Ok(None);
        }

        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "event" => {
                if raw_val.len() > MAX_SSE_EVENT_NAME_BYTES {
                    return Err(DriverError::Transport {
                        detail: "SSE event type name exceeded maximum length".to_owned(),
                    });
                }
                self.event_type = Some(raw_val.to_owned());
            }
            "data" => {
                // Count +1 byte per line for the joined '\n' delimiter so empty `data:` floods
                // cannot OOM `data_lines` or trigger O(N^2) scans.
                let next_bytes = self
                    .data_bytes
                    .saturating_add(raw_val.len())
                    .saturating_add(1);
                if next_bytes > MAX_SSE_BUFFER_BYTES {
                    return Err(DriverError::Transport {
                        detail: "SSE event data exceeded maximum 1 MiB limit".to_owned(),
                    });
                }
                self.data_bytes = next_bytes;
                self.data_lines.push(raw_val.to_owned());
            }
            "id" => {
                if raw_val.is_empty() {
                    self.pending_event_id = Some(None);
                } else if let Some(safe_id) = sanitize_last_event_id(raw_val) {
                    self.pending_event_id = Some(Some(safe_id));
                }
            }
            "retry" => {
                if raw_val.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = raw_val.parse::<u64>()
                {
                    self.retry_ms = Some(ms);
                }
            }
            _ => {}
        }
        Ok(None)
    }

    fn dispatch_frame(&mut self) -> Option<SseFrame> {
        if let Some(id_update) = self.pending_event_id.take() {
            self.last_event_id = id_update;
        }
        let event = self.event_type.take();
        self.data_bytes = 0;
        if self.data_lines.is_empty() {
            return None;
        }
        let retry_ms = self.retry_ms.take();
        let data = std::mem::take(&mut self.data_lines).join("\n");
        Some(SseFrame {
            event,
            data,
            id: self.last_event_id.clone(),
            retry_ms,
        })
    }
}

#[derive(Debug, Deserialize)]
struct PingPayload {
    #[serde(default)]
    interval: u32,
}

/// Decodes a completed [`SseFrame`] into an optional JMAP [`PushEvent`].
pub fn decode_jmap_sse_frame(frame: SseFrame) -> DriverResult<Option<PushEvent>> {
    let event_name = frame.event.as_deref().unwrap_or("message");
    match event_name {
        "state" => {
            let mut state_change: StateChangeEvent =
                serde_json::from_str(&frame.data).map_err(|err| DriverError::Transient {
                    detail: format!("failed to parse JMAP StateChange SSE payload: {err}"),
                })?;
            state_change.event_id = frame.id;
            Ok(Some(PushEvent::StateChange(state_change)))
        }
        "ping" => {
            let ping: PingPayload =
                serde_json::from_str(&frame.data).unwrap_or(PingPayload { interval: 0 });
            Ok(Some(PushEvent::Ping {
                interval_secs: ping.interval,
            }))
        }
        _ => Ok(None),
    }
}

/// Computes exponential reconnect backoff (`initial * 2^attempt`, capped at `max`) plus
/// `+0..25%` jitter scaled by `jitter_unit` in `0.0..=1.0`.
#[must_use]
pub fn compute_reconnect_backoff(
    initial: Duration,
    max: Duration,
    attempt: u32,
    jitter_unit: f64,
) -> Duration {
    let shift = attempt.min(16);
    let factor = 1u128 << shift;
    let scaled_ms = initial.as_millis().saturating_mul(factor);
    let max_ms = max.as_millis().max(1);
    let base_ms = scaled_ms.min(max_ms);
    let jitter_clamped = jitter_unit.clamp(0.0, 1.0);
    let extra_ms = ((base_ms as f64) * 0.25 * jitter_clamped).round() as u128;
    let total_ms = u64::try_from(base_ms.saturating_add(extra_ms)).unwrap_or(u64::MAX);
    Duration::from_millis(total_ms)
}

type ByteBoxStream = std::pin::Pin<
    Box<dyn futures_util::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send>,
>;

/// Live RFC 8620 EventSource SSE stream with automatic reconnect + `Last-Event-ID` resumption.
pub struct JmapPushStream {
    client: Arc<JmapClient>,
    ctx: DriverCtx,
    config: EventSourceConfig,
    url: Url,
    last_event_id: Option<String>,
    server_retry_hint: Option<Duration>,
    reconnect_attempts: usize,
    parser: SseParser,
    queued_events: std::collections::VecDeque<PushEvent>,
    active_stream: Option<ByteBoxStream>,
}

impl JmapPushStream {
    /// Expands `eventSourceUrl` from the JMAP session and opens the initial SSE connection.
    pub async fn connect(
        client: Arc<JmapClient>,
        ctx: DriverCtx,
        config: EventSourceConfig,
    ) -> DriverResult<Self> {
        if let Some(ref eid) = config.last_event_id
            && !eid.is_empty()
        {
            let _ = validate_last_event_id_header(eid)?;
        }
        let session = client.session(&ctx).await?;
        let url = session.expand_event_source_url(
            &config.types_param(),
            config.close_after.as_str(),
            config.ping_secs,
        )?;
        let last_event_id = config
            .last_event_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let resp = client
            .open_sse_response(&ctx, &url, last_event_id.as_deref())
            .await?;

        Ok(Self {
            client,
            ctx,
            config,
            url,
            last_event_id,
            server_retry_hint: None,
            reconnect_attempts: 0,
            parser: SseParser::new(),
            queued_events: std::collections::VecDeque::new(),
            active_stream: Some(Box::pin(resp.bytes_stream())),
        })
    }

    /// Returns the expanded RFC 8620 EventSource URL.
    #[must_use]
    pub const fn url(&self) -> &Url {
        &self.url
    }

    /// Returns the most recent `Last-Event-ID` received over the SSE stream.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// Yields the next [`PushEvent`] (`StateChange` or `Ping`), transparently reconnecting
    /// with exponential backoff + jitter and `Last-Event-ID` on transient drops.
    ///
    /// Returns `Ok(None)` when `ctx.cancel` is triggered or `closeafter=state` finishes cleanly.
    pub async fn next_event(&mut self) -> DriverResult<Option<PushEvent>> {
        loop {
            if let Some(ev) = self.queued_events.pop_front() {
                return Ok(Some(ev));
            }
            if self.ctx.cancel.is_cancelled() {
                return Ok(None);
            }

            if self.active_stream.is_none() && !self.reconnect().await? {
                return Ok(None);
            }

            let next_chunk = {
                let Some(stream) = self.active_stream.as_mut() else {
                    continue;
                };
                tokio::select! {
                    biased;
                    () = self.ctx.cancel.cancelled() => return Ok(None),
                    item = stream.next() => item,
                }
            };

            match next_chunk {
                Some(Ok(bytes)) => {
                    self.reconnect_attempts = 0;
                    let frames = self.parser.push_bytes(&bytes)?;
                    if let Some(eid) = self.parser.last_event_id() {
                        self.last_event_id = Some(eid.to_owned());
                    }
                    if let Some(retry_ms) = self.parser.take_retry_ms() {
                        self.server_retry_hint = Some(Duration::from_millis(retry_ms));
                    }
                    self.enqueue_frames(frames)?;
                }
                Some(Err(_err)) => {
                    self.active_stream = None;
                    self.parser = SseParser::new();
                }
                None => {
                    if let Some(frame) = self.parser.finish_eof()? {
                        self.enqueue_frames(vec![frame])?;
                    }
                    self.active_stream = None;
                    self.parser = SseParser::new();
                    if self.config.close_after == CloseAfter::State {
                        return Ok(self.queued_events.pop_front());
                    }
                }
            }
        }
    }

    fn enqueue_frames(&mut self, frames: Vec<SseFrame>) -> DriverResult<()> {
        for frame in frames {
            if let Some(ref eid) = frame.id {
                self.last_event_id = Some(eid.clone());
            }
            if let Some(retry_ms) = frame.retry_ms {
                self.server_retry_hint = Some(Duration::from_millis(retry_ms));
            }
            if let Some(event) = decode_jmap_sse_frame(frame)? {
                self.queued_events.push_back(event);
            }
        }
        Ok(())
    }

    async fn reconnect(&mut self) -> DriverResult<bool> {
        loop {
            if self.ctx.cancel.is_cancelled() {
                return Ok(false);
            }
            if let Some(max_attempts) = self.config.max_reconnect_attempts
                && self.reconnect_attempts >= max_attempts
            {
                return Err(DriverError::Transport {
                    detail: format!(
                        "JMAP EventSource exceeded max reconnect attempts ({max_attempts})"
                    ),
                });
            }

            let attempt = u32::try_from(self.reconnect_attempts).unwrap_or(u32::MAX);
            self.reconnect_attempts = self.reconnect_attempts.saturating_add(1);

            let wait = if let Some(hint) = self.server_retry_hint {
                hint.min(self.config.max_backoff)
            } else {
                let jitter: f64 = rand::rng().random_range(0.0..=1.0);
                compute_reconnect_backoff(
                    self.config.initial_backoff,
                    self.config.max_backoff,
                    attempt,
                    jitter,
                )
            };

            if !wait.is_zero() {
                tokio::select! {
                    biased;
                    () = self.ctx.cancel.cancelled() => return Ok(false),
                    () = tokio::time::sleep(wait) => {}
                }
            }

            match self
                .client
                .open_sse_response(&self.ctx, &self.url, self.last_event_id.as_deref())
                .await
            {
                Ok(resp) => {
                    self.active_stream = Some(Box::pin(resp.bytes_stream()));
                    return Ok(true);
                }
                Err(DriverError::AuthRequired { detail }) => {
                    return Err(DriverError::AuthRequired { detail });
                }
                Err(DriverError::InvalidInput { detail }) => {
                    return Err(DriverError::InvalidInput { detail });
                }
                Err(_transient) => {}
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn incremental_sse_parser_handles_split_chunks_crlf_and_state_change() {
        let mut parser = SseParser::new();
        let part1 = b": keepalive comment\r\nevent: state\r\nid: ev-42\r\ndata: {\"@type\":\"StateChange\",";
        let part2 =
            b"\r\ndata: \"changed\":{\"u1\":{\"Email\":\"e9\",\"Mailbox\":\"m3\"}}}\r\n\r\n";

        assert!(parser.push_bytes(part1).unwrap().is_empty());
        let frames = parser.push_bytes(part2).unwrap();
        assert_eq!(frames.len(), 1);

        let decoded = decode_jmap_sse_frame(frames[0].clone()).unwrap().unwrap();
        match decoded {
            PushEvent::StateChange(sc) => {
                assert_eq!(sc.event_id.as_deref(), Some("ev-42"));
                assert_eq!(sc.email_state("u1"), Some("e9"));
                assert_eq!(sc.mailbox_state("u1"), Some("m3"));
            }
            PushEvent::Ping { .. } => panic!("expected StateChange"),
        }
    }

    #[test]
    fn reconnect_backoff_grows_exponentially_and_caps_with_jitter() {
        let d0 = compute_reconnect_backoff(Duration::from_secs(1), Duration::from_secs(30), 0, 0.0);
        let d1 = compute_reconnect_backoff(Duration::from_secs(1), Duration::from_secs(30), 1, 0.0);
        let d5 = compute_reconnect_backoff(Duration::from_secs(1), Duration::from_secs(30), 5, 1.0);
        assert_eq!(d0, Duration::from_secs(1));
        assert_eq!(d1, Duration::from_secs(2));
        // Capped at 30s + 25% max jitter = 37.5s
        assert_eq!(d5, Duration::from_millis(37_500));
    }

    #[test]
    fn sse_parser_bounds_empty_data_flood_and_sanitizes_last_event_id() {
        let mut parser = SseParser::new();
        // Split CR | LF and bare CR line endings + multi-line data concatenation.
        let frames = parser.push_bytes(b"event: ping\rdata: line1\r").unwrap();
        assert!(frames.is_empty());
        let frames = parser.push_bytes(b"\ndata: line2\r\r").unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].data, "line1\nline2");

        // CR/LF/NUL/control injection in Last-Event-ID is strictly rejected.
        assert!(sanitize_last_event_id("ev-1\r\nX-Injected: evil").is_none());
        assert!(sanitize_last_event_id("ev-1\nX-Evil: 1").is_none());
        assert!(sanitize_last_event_id("ev-1\0tail").is_none());
        assert!(sanitize_last_event_id("ev-1\x1fbad").is_none());
        assert_eq!(sanitize_last_event_id("ev-42").as_deref(), Some("ev-42"));

        // Empty `data:` line flood cannot OOM past MAX_SSE_BUFFER_BYTES.
        let mut flood = SseParser::new();
        let chunk = b"data:\n".repeat(4096);
        let mut rejected = false;
        for _ in 0..300 {
            if flood.push_bytes(&chunk).is_err() {
                rejected = true;
                break;
            }
        }
        assert!(rejected, "expected empty data: flood to hit 1 MiB bound");

        // Truncated incomplete event at EOF is discarded cleanly (does not fail JSON parse).
        let mut eof_parser = SseParser::new();
        assert!(
            eof_parser
                .push_bytes(b"event: state\ndata: {\"truncated\":")
                .unwrap()
                .is_empty()
        );
        assert!(eof_parser.finish_eof().unwrap().is_none());
    }
}
