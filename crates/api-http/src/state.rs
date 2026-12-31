//! Shared HTTP application state, configuration, and real-time event fanout broadcaster.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use drivers_cloud_mail::HttpTransport;
use engine::{CorvusEngine, SyncSupervisor};
use storage_core::{EventOutboxStore, OutboxEvent};
use tokio::sync::broadcast;

/// Default maximum HTTP request payload size (16 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default broadcast channel capacity for live SSE / WebSocket event fanout.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 1024;

/// Runtime configuration for the HTTP API router and real-time streams.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// Maximum HTTP request body size enforced by `RequestBodyLimitLayer`.
    pub max_body_bytes: usize,
    /// Interval between SSE keepalive comments.
    pub sse_keepalive_interval: Duration,
    /// Interval between background outbox fallback polls inside SSE / WS connections.
    pub stream_poll_interval: Duration,
    /// Interval between WebSocket server heartbeat ping frames.
    pub ws_heartbeat_interval: Duration,
    /// Allowed CORS origins (`*` when empty).
    pub cors_allowed_origins: Vec<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            sse_keepalive_interval: Duration::from_secs(15),
            stream_poll_interval: Duration::from_millis(250),
            ws_heartbeat_interval: Duration::from_secs(30),
            cors_allowed_origins: Vec::new(),
        }
    }
}

/// In-process real-time fanout hub pushing committed [`OutboxEvent`]s to active SSE and WebSocket
/// subscribers while tracking the highest broadcast `seq` so duplicates are suppressed cleanly.
pub struct EventBroadcaster {
    tx: broadcast::Sender<OutboxEvent>,
    high_water_seq: AtomicU64,
}

impl EventBroadcaster {
    /// Creates a new broadcaster with the given channel capacity.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        let (tx, _) = broadcast::channel(cap);
        Self {
            tx,
            high_water_seq: AtomicU64::new(0),
        }
    }

    /// Publishes an [`OutboxEvent`] to all live subscribers if its `seq` advances the high-water mark.
    pub fn publish(&self, event: OutboxEvent) {
        let prev = self.high_water_seq.fetch_max(event.seq, Ordering::SeqCst);
        if event.seq > prev {
            let _ = self.tx.send(event);
        }
    }

    /// Reads any newly committed events from `outbox` after the current high-water mark and
    /// broadcasts them to all live subscribers.
    pub async fn sync_from_outbox(&self, outbox: &dyn EventOutboxStore) -> usize {
        let after = self.high_water_seq.load(Ordering::SeqCst);
        let Ok(events) = outbox.list_events_after(after, 256).await else {
            return 0;
        };
        let count = events.len();
        for event in events {
            self.publish(event);
        }
        count
    }

    /// Subscribes to live [`OutboxEvent`] fanout.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<OutboxEvent> {
        self.tx.subscribe()
    }

    /// Returns the highest outbox `seq` published through this broadcaster so far.
    #[must_use]
    pub fn high_water_seq(&self) -> u64 {
        self.high_water_seq.load(Ordering::SeqCst)
    }
}

impl Default for EventBroadcaster {
    fn default() -> Self {
        Self::new(DEFAULT_EVENT_CHANNEL_CAPACITY)
    }
}

/// Shared Axum router state passed into every HTTP, SSE, and WebSocket handler.
#[derive(Clone)]
pub struct AppState {
    pub engine: CorvusEngine,
    pub events: Arc<EventBroadcaster>,
    pub config: ApiConfig,
    pub started_at: DateTime<Utc>,
    /// Outbound HTTP transport used when connecting or refreshing Gmail accounts.
    /// Defaults to [`HttpTransport::RuntimeSsrf`].
    pub gmail_http_transport: HttpTransport,
    /// Optional outbound HTTP client override for A2A v1.0 discovery and send routes.
    /// Defaults to `None` (uses `engine.runtime().http_client()` SSRF-safe client).
    pub a2a_outbound_http: Option<reqwest::Client>,
}

impl AppState {
    /// Constructs [`AppState`] with default [`ApiConfig`] and a fresh [`EventBroadcaster`].
    #[must_use]
    pub fn new(engine: CorvusEngine) -> Self {
        Self::with_config(
            engine,
            Arc::new(EventBroadcaster::default()),
            ApiConfig::default(),
        )
    }

    /// Constructs [`AppState`] with explicit [`EventBroadcaster`] and [`ApiConfig`].
    #[must_use]
    pub fn with_config(
        engine: CorvusEngine,
        events: Arc<EventBroadcaster>,
        config: ApiConfig,
    ) -> Self {
        Self {
            engine,
            events,
            config,
            started_at: Utc::now(),
            gmail_http_transport: HttpTransport::RuntimeSsrf,
            a2a_outbound_http: None,
        }
    }

    /// Overrides the outbound HTTP transport used for Gmail OAuth/REST connections
    /// (intended for loopback mock-server integration tests).
    #[must_use]
    pub fn with_gmail_http_transport(mut self, transport: HttpTransport) -> Self {
        self.gmail_http_transport = transport;
        self
    }

    /// Overrides the outbound HTTP client used for A2A v1.0 discovery and send routes
    /// (intended for loopback E2E integration tests).
    #[must_use]
    pub fn with_a2a_outbound_http(mut self, client: reqwest::Client) -> Self {
        self.a2a_outbound_http = Some(client);
        self
    }

    /// Pulls any newly persisted outbox events into the live broadcaster so SSE/WS clients
    /// receive immediate notifications after mutating HTTP requests.
    pub async fn flush_outbox_events(&self) {
        let _ = self
            .events
            .sync_from_outbox(self.engine.storage().outbox.as_ref())
            .await;
    }

    /// Constructs a fenced [`SyncSupervisor`] bound to this state's storage, drivers, and runtime.
    ///
    /// Limited to one pass because the HTTP caller is waiting; the background worker continues
    /// any remaining pages.
    #[must_use]
    pub fn sync_supervisor(&self, tag: impl Into<String>) -> SyncSupervisor {
        SyncSupervisor::new(
            self.engine.storage().clone(),
            Arc::clone(self.engine.drivers()),
            Arc::clone(self.engine.runtime()),
            tag.into(),
        )
        .with_max_passes_per_lease(1)
    }
}
