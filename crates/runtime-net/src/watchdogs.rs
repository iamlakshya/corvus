//! Runtime resilience watchdogs:
//! - Two-tier concurrency semaphore (`GlobalSyncSemaphore` + per-account `AccountSyncSemaphore`)
//! - Per-account sync staleness tracker (`SyncStalenessTracker`)
//! - Independent OS-thread Tokio runtime heartbeat monitor (`HeartbeatWatchdog`)

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::NetError;

/// Global sync concurrency cap shared across all accounts.
#[derive(Debug, Clone)]
pub struct GlobalSyncSemaphore {
    max_permits: usize,
    semaphore: Arc<Semaphore>,
}

impl GlobalSyncSemaphore {
    /// Create a new global sync semaphore with `max_permits`.
    #[must_use]
    pub fn new(max_permits: usize) -> Self {
        let cap = max_permits.max(1);
        Self {
            max_permits: cap,
            semaphore: Arc::new(Semaphore::new(cap)),
        }
    }

    /// Configured global concurrency limit.
    #[must_use]
    pub const fn max_permits(&self) -> usize {
        self.max_permits
    }

    /// Number of currently available global permits.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Acquire one global permit asynchronously.
    pub async fn acquire(&self) -> Result<OwnedSemaphorePermit, NetError> {
        Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| NetError::ConnectionFailed("global sync semaphore closed".to_string()))
    }

    /// Attempt to acquire one global permit immediately without waiting.
    #[must_use]
    pub fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.semaphore).try_acquire_owned().ok()
    }
}

/// Per-account sync concurrency cap nested under [`GlobalSyncSemaphore`].
#[derive(Debug, Clone)]
pub struct AccountSyncSemaphore {
    account_id: String,
    max_permits: usize,
    semaphore: Arc<Semaphore>,
}

impl AccountSyncSemaphore {
    /// Create a new per-account sync semaphore with `max_permits`.
    #[must_use]
    pub fn new(account_id: impl Into<String>, max_permits: usize) -> Self {
        let cap = max_permits.max(1);
        Self {
            account_id: account_id.into(),
            max_permits: cap,
            semaphore: Arc::new(Semaphore::new(cap)),
        }
    }

    /// Account identifier owned by this semaphore.
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Configured per-account concurrency limit.
    #[must_use]
    pub const fn max_permits(&self) -> usize {
        self.max_permits
    }

    /// Currently available permits for this account.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Acquire one account-level permit asynchronously.
    pub async fn acquire(&self) -> Result<OwnedSemaphorePermit, NetError> {
        Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| {
                NetError::ConnectionFailed(format!(
                    "account sync semaphore closed for '{}'",
                    self.account_id
                ))
            })
    }

    /// Attempt to acquire one account-level permit immediately without waiting.
    #[must_use]
    pub fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.semaphore).try_acquire_owned().ok()
    }
}

/// RAII permit guard holding both the per-account and global sync permits.
#[derive(Debug)]
pub struct SyncPermitGuard {
    account_id: String,
    _global_permit: OwnedSemaphorePermit,
    _account_permit: OwnedSemaphorePermit,
}

impl SyncPermitGuard {
    /// Account identifier this permit belongs to.
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }
}

/// Two-tier sync concurrency coordinator combining a [`GlobalSyncSemaphore`] with
/// per-account [`AccountSyncSemaphore`] instances.
#[derive(Debug)]
pub struct SyncConcurrencyLimiter {
    global: GlobalSyncSemaphore,
    default_per_account: usize,
    accounts: RwLock<HashMap<String, Arc<AccountSyncSemaphore>>>,
}

impl SyncConcurrencyLimiter {
    /// Create a two-tier concurrency limiter with global and per-account limits.
    #[must_use]
    pub fn new(global_limit: usize, default_per_account: usize) -> Self {
        Self {
            global: GlobalSyncSemaphore::new(global_limit),
            default_per_account: default_per_account.max(1),
            accounts: RwLock::new(HashMap::new()),
        }
    }

    /// Borrow the global tier semaphore.
    #[must_use]
    pub fn global(&self) -> &GlobalSyncSemaphore {
        &self.global
    }

    /// Get or create the per-account tier semaphore for `account_id`.
    #[must_use]
    pub fn account_semaphore(&self, account_id: &str) -> Arc<AccountSyncSemaphore> {
        if let Some(sem) = self
            .accounts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(account_id)
        {
            return Arc::clone(sem);
        }
        let mut guard = self
            .accounts
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(guard.entry(account_id.to_string()).or_insert_with(|| {
            Arc::new(AccountSyncSemaphore::new(
                account_id,
                self.default_per_account,
            ))
        }))
    }

    /// Acquire both per-account and global permits asynchronously.
    ///
    /// Acquires the account tier first and then the global tier so a burst of tasks
    /// on one account cannot monopolize global permits while waiting on its own account cap.
    pub async fn acquire_permit(&self, account_id: &str) -> Result<SyncPermitGuard, NetError> {
        let acct_sem = self.account_semaphore(account_id);
        let account_permit = acct_sem.acquire().await?;
        let global_permit = self.global.acquire().await?;
        Ok(SyncPermitGuard {
            account_id: account_id.to_string(),
            _global_permit: global_permit,
            _account_permit: account_permit,
        })
    }

    /// Attempt to acquire both permits immediately without blocking.
    #[must_use]
    pub fn try_acquire_permit(&self, account_id: &str) -> Option<SyncPermitGuard> {
        let acct_sem = self.account_semaphore(account_id);
        let account_permit = acct_sem.try_acquire()?;
        let global_permit = self.global.try_acquire()?;
        Some(SyncPermitGuard {
            account_id: account_id.to_string(),
            _global_permit: global_permit,
            _account_permit: account_permit,
        })
    }
}

/// Snapshot describing a stale sync account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleAccountReport {
    /// Account identifier.
    pub account_id: String,
    /// Elapsed time since the last recorded sync progress.
    pub stale_for: Duration,
    /// Monotonic count of progress ticks recorded for this account.
    pub progress_ticks: u64,
}

#[derive(Debug, Clone)]
struct AccountProgress {
    last_progress: Instant,
    ticks: u64,
}

/// Tracks sync progress timestamps per account to detect wedged or silently stalled sync loops.
#[derive(Debug, Default)]
pub struct SyncStalenessTracker {
    entries: Mutex<HashMap<String, AccountProgress>>,
}

impl SyncStalenessTracker {
    /// Create a new empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record sync progress for `account_id` at `Instant::now()`.
    pub fn record_progress(&self, account_id: &str) {
        self.record_progress_at(account_id, Instant::now());
    }

    /// Record sync progress for `account_id` at an explicit `Instant`.
    pub fn record_progress_at(&self, account_id: &str, now: Instant) {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .entry(account_id.to_string())
            .and_modify(|p| {
                p.last_progress = now;
                p.ticks = p.ticks.saturating_add(1);
            })
            .or_insert(AccountProgress {
                last_progress: now,
                ticks: 1,
            });
    }

    /// Remove an account (e.g., on disconnect/purge).
    pub fn remove_account(&self, account_id: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(account_id);
    }

    /// Return `true` if `account_id` is registered and has made no progress within `threshold`.
    #[must_use]
    pub fn is_stale(&self, account_id: &str, threshold: Duration) -> bool {
        self.is_stale_at(account_id, threshold, Instant::now())
    }

    /// Deterministic clock variant of [`Self::is_stale`].
    #[must_use]
    pub fn is_stale_at(&self, account_id: &str, threshold: Duration, now: Instant) -> bool {
        let guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .get(account_id)
            .is_some_and(|p| now.saturating_duration_since(p.last_progress) >= threshold)
    }

    /// Return reports for all tracked accounts exceeding `threshold`.
    #[must_use]
    pub fn stale_accounts(&self, threshold: Duration) -> Vec<StaleAccountReport> {
        self.stale_accounts_at(threshold, Instant::now())
    }

    /// Deterministic clock variant of [`Self::stale_accounts`].
    #[must_use]
    pub fn stale_accounts_at(&self, threshold: Duration, now: Instant) -> Vec<StaleAccountReport> {
        let guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut reports: Vec<StaleAccountReport> = guard
            .iter()
            .filter_map(|(id, progress)| {
                let elapsed = now.saturating_duration_since(progress.last_progress);
                if elapsed >= threshold {
                    Some(StaleAccountReport {
                        account_id: id.clone(),
                        stale_for: elapsed,
                        progress_ticks: progress.ticks,
                    })
                } else {
                    None
                }
            })
            .collect();
        reports.sort_by(|a, b| a.account_id.cmp(&b.account_id));
        reports
    }
}

/// Configuration for the OS-thread [`HeartbeatWatchdog`].
#[derive(Debug, Clone, Copy)]
pub struct HeartbeatConfig {
    /// Interval between runtime heartbeat probes.
    pub probe_interval: Duration,
    /// Maximum acceptable scheduling latency before recording a Tokio stall.
    pub stall_threshold: Duration,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            probe_interval: Duration::from_secs(2),
            stall_threshold: Duration::from_millis(500),
        }
    }
}

/// Shared metrics exposed by [`HeartbeatWatchdog`].
#[derive(Debug, Default)]
pub struct HeartbeatMetrics {
    probes_succeeded: AtomicU64,
    stalls_detected: AtomicU64,
    last_lag_us: AtomicU64,
    healthy: AtomicBool,
}

impl HeartbeatMetrics {
    /// Number of successful heartbeat probes.
    #[must_use]
    pub fn probes_succeeded(&self) -> u64 {
        self.probes_succeeded.load(Ordering::Relaxed)
    }

    /// Number of detected event-loop stalls exceeding `stall_threshold`.
    #[must_use]
    pub fn stalls_detected(&self) -> u64 {
        self.stalls_detected.load(Ordering::Relaxed)
    }

    /// Most recently observed scheduling latency.
    #[must_use]
    pub fn last_lag(&self) -> Duration {
        Duration::from_micros(self.last_lag_us.load(Ordering::Relaxed))
    }

    /// Whether the most recent probe completed within `stall_threshold`.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
struct WatchdogState {
    stopped: bool,
    probe_seq: u64,
    acked_seq: u64,
}

/// Dedicated OS-thread monitor that probes a Tokio runtime handle outside the async
/// executor to detect blocked worker threads or event-loop starvation.
#[derive(Debug)]
pub struct HeartbeatWatchdog {
    metrics: Arc<HeartbeatMetrics>,
    /// Unified state + condvar shared by stop signaling and probe acknowledgements so
    /// `Drop` / `stop()` wakes the OS thread immediately even mid-probe (preventing
    /// `stall_threshold` shutdown hangs, spurious stall callbacks, and current-thread
    /// runtime `Drop` deadlocks).
    shared: Arc<(Mutex<WatchdogState>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl HeartbeatWatchdog {
    /// Spawn the OS-thread heartbeat monitor against `handle`.
    pub fn start(
        handle: Handle,
        config: HeartbeatConfig,
        on_stall: Option<Arc<dyn Fn(Duration) + Send + Sync>>,
    ) -> Result<Self, NetError> {
        let metrics = Arc::new(HeartbeatMetrics {
            probes_succeeded: AtomicU64::new(0),
            stalls_detected: AtomicU64::new(0),
            last_lag_us: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
        });
        let shared = Arc::new((Mutex::new(WatchdogState::default()), Condvar::new()));

        let thread_metrics = Arc::clone(&metrics);
        let thread_shared = Arc::clone(&shared);

        let join_handle = thread::Builder::new()
            .name("tokio-heartbeat-watchdog".to_string())
            .spawn(move || {
                run_watchdog_loop(handle, config, thread_metrics, thread_shared, on_stall);
            })
            .map_err(|e| {
                NetError::ConnectionFailed(format!(
                    "failed to spawn heartbeat watchdog thread: {e}"
                ))
            })?;

        Ok(Self {
            metrics,
            shared,
            thread: Some(join_handle),
        })
    }

    /// Access live heartbeat metrics.
    #[must_use]
    pub fn metrics(&self) -> Arc<HeartbeatMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Stop the watchdog thread and wait for it to exit cleanly.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        let (lock, cvar) = &*self.shared;
        {
            let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
            state.stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.thread.take()
            && handle.thread().id() != thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for HeartbeatWatchdog {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn run_watchdog_loop(
    handle: Handle,
    config: HeartbeatConfig,
    metrics: Arc<HeartbeatMetrics>,
    shared: Arc<(Mutex<WatchdogState>, Condvar)>,
    on_stall: Option<Arc<dyn Fn(Duration) + Send + Sync>>,
) {
    let (lock, cvar) = &*shared;

    loop {
        // Check stop flag and allocate the next probe sequence number.
        let seq = {
            let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
            if state.stopped {
                return;
            }
            state.probe_seq = state.probe_seq.saturating_add(1);
            state.probe_seq
        };

        // Probe the Tokio runtime from outside the executor.
        let started = Instant::now();
        let ack_shared = Arc::clone(&shared);
        handle.spawn(async move {
            let (m, cv) = &*ack_shared;
            let mut state = m.lock().unwrap_or_else(PoisonError::into_inner);
            if seq > state.acked_seq {
                state.acked_seq = seq;
                cv.notify_all();
            }
        });

        let responded = {
            let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let (guard, _) = cvar
                .wait_timeout_while(guard, config.stall_threshold, |st| {
                    !st.stopped && st.acked_seq < seq
                })
                .unwrap_or_else(PoisonError::into_inner);
            if guard.stopped {
                return;
            }
            guard.acked_seq >= seq
        };

        let lag = started.elapsed();
        metrics.last_lag_us.store(
            lag.as_micros().min(u128::from(u64::MAX)) as u64,
            Ordering::Relaxed,
        );

        if responded && lag <= config.stall_threshold {
            metrics.probes_succeeded.fetch_add(1, Ordering::Relaxed);
            metrics.healthy.store(true, Ordering::Relaxed);
        } else {
            metrics.stalls_detected.fetch_add(1, Ordering::Relaxed);
            metrics.healthy.store(false, Ordering::Relaxed);
            tracing::warn!(
                lag_ms = lag.as_millis() as u64,
                threshold_ms = config.stall_threshold.as_millis() as u64,
                "Tokio runtime heartbeat stall detected"
            );
            if let Some(ref cb) = on_stall {
                cb(lag);
            }
        }

        // Sleep until next probe or immediate stop signal.
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (guard, _) = cvar
            .wait_timeout_while(guard, config.probe_interval, |st| !st.stopped)
            .unwrap_or_else(PoisonError::into_inner);
        if guard.stopped {
            return;
        }
    }
}
