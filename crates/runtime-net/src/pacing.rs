//! Token-bucket quota pacing, RFC 9110 `Retry-After` parsing with dual backoff
//! (server-named waits vs unnamed rate limits), and per-endpoint circuit breakers
//! with exponential auth-refusal lockout.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep};

use crate::error::NetError;

/// Maximum server-named `Retry-After` wait clamp (24 hours).
pub const MAX_RETRY_AFTER_SECS: u64 = 24 * 60 * 60;

/// Base backoff for unnamed rate limits (60 seconds).
pub const UNNAMED_RATE_LIMIT_BASE_SECS: u64 = 60;

/// Maximum backoff for unnamed rate limits (1 hour).
pub const UNNAMED_RATE_LIMIT_MAX_SECS: u64 = 60 * 60;

/// Initial authentication refusal lockout duration (5 minutes).
pub const AUTH_LOCKOUT_BASE_SECS: u64 = 5 * 60;

/// Maximum authentication refusal lockout duration (5 hours).
pub const AUTH_LOCKOUT_MAX_SECS: u64 = 5 * 60 * 60;

/// Configuration for [`QuotaBucket`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct QuotaBucketConfig {
    /// Maximum token capacity (burst size).
    pub capacity: f64,
    /// Continuous token refill rate (units per second).
    pub refill_per_sec: f64,
    /// Minimum token reserve kept available for foreground (non-background) requests.
    /// Background requests wait until `tokens - units >= background_reserve`.
    pub background_reserve: f64,
}

impl QuotaBucketConfig {
    /// Gmail quota profile: 90 units/sec refill, 600 burst, 120 reserved for foreground.
    ///
    /// A full burst plus 60 seconds of refill is exactly Google's limit of 6,000 units per
    /// minute per user, so raising either value lets the driver exceed it.
    #[must_use]
    pub const fn gmail_default() -> Self {
        Self {
            capacity: 600.0,
            refill_per_sec: 90.0,
            background_reserve: 120.0,
        }
    }
}

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Asynchronous token-bucket quota pacer with foreground reservation.
#[derive(Debug)]
pub struct QuotaBucket {
    config: QuotaBucketConfig,
    /// Synchronous mutex: never held across `.await`, avoiding async mutex overhead.
    state: Mutex<BucketState>,
}

impl QuotaBucket {
    /// Construct a new [`QuotaBucket`] starting at full capacity.
    pub fn new(config: QuotaBucketConfig) -> Result<Self, NetError> {
        if !config.capacity.is_finite() || config.capacity <= 0.0 {
            return Err(NetError::QuotaExhausted(
                "quota bucket capacity must be positive and finite".to_string(),
            ));
        }
        if !config.refill_per_sec.is_finite() || config.refill_per_sec <= 0.0 {
            return Err(NetError::QuotaExhausted(
                "quota bucket refill_per_sec must be positive and finite".to_string(),
            ));
        }
        if !config.background_reserve.is_finite()
            || config.background_reserve < 0.0
            || config.background_reserve > config.capacity
        {
            return Err(NetError::QuotaExhausted(
                "quota bucket background_reserve must be within 0..=capacity".to_string(),
            ));
        }

        Ok(Self {
            config,
            state: Mutex::new(BucketState {
                tokens: config.capacity,
                last_refill: Instant::now(),
            }),
        })
    }

    /// Borrow the bucket configuration.
    #[must_use]
    pub const fn config(&self) -> QuotaBucketConfig {
        self.config
    }

    /// Return current available tokens after refilling up to `Instant::now()`.
    pub async fn available_tokens(&self) -> f64 {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.refill_locked(&mut guard, Instant::now());
        guard.tokens
    }

    /// Attempt to acquire `units` immediately without sleeping.
    pub async fn try_acquire(&self, units: f64, is_background: bool) -> Result<bool, NetError> {
        self.validate_request(units, is_background)?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.refill_locked(&mut guard, Instant::now());
        Ok(self
            .try_take_locked(&mut guard, units, is_background)
            .is_ok())
    }

    /// Asynchronously wait until `units` can be acquired while respecting `background_reserve`.
    pub async fn acquire(&self, units: f64, is_background: bool) -> Result<(), NetError> {
        self.validate_request(units, is_background)?;

        loop {
            let wait_duration = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                self.refill_locked(&mut guard, Instant::now());
                match self.try_take_locked(&mut guard, units, is_background) {
                    Ok(()) => return Ok(()),
                    Err(wait) => wait,
                }
            };
            sleep(wait_duration).await;
        }
    }

    fn try_take_locked(
        &self,
        state: &mut BucketState,
        units: f64,
        is_background: bool,
    ) -> Result<(), Duration> {
        let min_remaining = if is_background {
            self.config.background_reserve
        } else {
            0.0
        };
        let needed = units + min_remaining;
        if state.tokens >= needed {
            state.tokens -= units;
            Ok(())
        } else {
            let deficit = (needed - state.tokens).max(0.0);
            let secs = deficit / self.config.refill_per_sec;
            let clamped = if secs.is_finite() {
                secs.clamp(0.001, 3600.0)
            } else {
                3600.0
            };
            Err(Duration::from_secs_f64(clamped))
        }
    }

    fn validate_request(&self, units: f64, is_background: bool) -> Result<(), NetError> {
        if !units.is_finite() || units < 0.0 {
            return Err(NetError::QuotaExhausted(
                "quota units must be finite and non-negative".to_string(),
            ));
        }
        let max_requestable = if is_background {
            self.config.capacity - self.config.background_reserve
        } else {
            self.config.capacity
        };
        if units > max_requestable {
            return Err(NetError::QuotaExhausted(format!(
                "requested {units} units exceeds maximum acquirable {max_requestable} (is_background={is_background})"
            )));
        }
        Ok(())
    }

    fn refill_locked(&self, state: &mut BucketState, now: Instant) {
        let elapsed = now.saturating_duration_since(state.last_refill);
        if !elapsed.is_zero() {
            let added = elapsed.as_secs_f64() * self.config.refill_per_sec;
            state.tokens = (state.tokens + added).min(self.config.capacity);
            state.last_refill = now;
        }
    }
}

/// Source of a computed retry delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryWaitSource {
    /// Server explicitly returned a valid `Retry-After` header (delta-seconds or HTTP-date).
    ServerNamed,
    /// Server throttled without a valid `Retry-After`; using 60s..1h exponential backoff.
    UnnamedRateLimit,
}

/// Result of parsing `Retry-After` or computing dual backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryDecision {
    /// Whether the wait was server-named or inferred via unnamed rate-limit backoff.
    pub source: RetryWaitSource,
    /// Base delay before jitter (already clamped).
    pub base_delay: Duration,
    /// Final delay including `+0..10%` jitter.
    pub delay_with_jitter: Duration,
}

/// Parse an RFC 9110 `Retry-After` header value (either delta-seconds or IMF-fixdate / RFC 2822
/// HTTP-date), clamp to 24 hours, and apply `+0..10%` random jitter.
#[must_use]
pub fn parse_retry_after(header_val: &str, now: DateTime<Utc>) -> Option<RetryDecision> {
    let jitter_unit: f64 = rand::rng().random_range(0.0..=1.0);
    parse_retry_after_with_jitter_unit(header_val, now, jitter_unit)
}

/// Deterministic variant of [`parse_retry_after`] accepting `jitter_unit` in `0.0..=1.0`
/// (scaled to `+0..10%`).
#[must_use]
pub fn parse_retry_after_with_jitter_unit(
    header_val: &str,
    now: DateTime<Utc>,
    jitter_unit: f64,
) -> Option<RetryDecision> {
    let trimmed = header_val.trim();
    if trimmed.is_empty() {
        return None;
    }

    let raw_secs: u64 = if let Ok(delta_secs) = trimmed.parse::<u64>() {
        delta_secs
    } else if let Ok(http_date) = DateTime::parse_from_rfc2822(trimmed) {
        let diff = http_date.with_timezone(&Utc) - now;
        diff.num_seconds().max(0) as u64
    } else {
        return None;
    };

    let clamped_secs = raw_secs.min(MAX_RETRY_AFTER_SECS);
    let base_delay = Duration::from_secs(clamped_secs);
    let delay_with_jitter = apply_ten_percent_jitter(base_delay, jitter_unit);

    Some(RetryDecision {
        source: RetryWaitSource::ServerNamed,
        base_delay,
        delay_with_jitter,
    })
}

/// Compute dual rate-limit backoff:
/// - If `retry_after_header` contains a valid RFC 9110 `Retry-After`, returns a
///   [`RetryWaitSource::ServerNamed`] delay clamped to 24h + `0..10%` jitter.
/// - Otherwise returns a [`RetryWaitSource::UnnamedRateLimit`] exponential delay starting
///   at `60s` up to `1h` (`60 * 2^attempt`, capped at `3600s`) + `0..10%` jitter.
#[must_use]
pub fn compute_rate_limit_backoff(
    retry_after_header: Option<&str>,
    attempt: u32,
    now: DateTime<Utc>,
) -> RetryDecision {
    let jitter_unit: f64 = rand::rng().random_range(0.0..=1.0);
    compute_rate_limit_backoff_with_jitter_unit(retry_after_header, attempt, now, jitter_unit)
}

/// Deterministic variant of [`compute_rate_limit_backoff`] accepting `jitter_unit` in `0.0..=1.0`.
#[must_use]
pub fn compute_rate_limit_backoff_with_jitter_unit(
    retry_after_header: Option<&str>,
    attempt: u32,
    now: DateTime<Utc>,
    jitter_unit: f64,
) -> RetryDecision {
    if let Some(raw) = retry_after_header
        && let Some(server_wait) = parse_retry_after_with_jitter_unit(raw, now, jitter_unit)
    {
        return server_wait;
    }

    let shift = attempt.min(10);
    let secs = UNNAMED_RATE_LIMIT_BASE_SECS
        .saturating_mul(1u64 << shift)
        .min(UNNAMED_RATE_LIMIT_MAX_SECS);
    let base_delay = Duration::from_secs(secs);
    let delay_with_jitter = apply_ten_percent_jitter(base_delay, jitter_unit);

    RetryDecision {
        source: RetryWaitSource::UnnamedRateLimit,
        base_delay,
        delay_with_jitter,
    }
}

fn apply_ten_percent_jitter(base: Duration, jitter_unit: f64) -> Duration {
    let clamped_unit = jitter_unit.clamp(0.0, 1.0);
    let extra_ms = (base.as_millis() as f64 * 0.10 * clamped_unit).round() as u64;
    base + Duration::from_millis(extra_ms)
}

/// Configuration for [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    /// Consecutive transient failures required to trip `Closed -> Open`.
    pub failure_threshold: u32,
    /// Duration the circuit stays `Open` before permitting a `HalfOpen` probe.
    pub open_duration: Duration,
    /// Maximum simultaneous probe calls allowed in `HalfOpen` state.
    pub half_open_max_probes: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            open_duration: Duration::from_secs(30),
            half_open_max_probes: 1,
        }
    }
}

/// Observable state of a [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Normal operation; calls pass through.
    Closed,
    /// Circuit is tripped; calls fail fast until cooldown elapses.
    Open,
    /// Cooldown elapsed; bounded probe calls test recovery.
    HalfOpen,
}

#[derive(Debug)]
struct BreakerInner {
    state: CircuitState,
    consecutive_failures: u32,
    open_until: Option<Instant>,
    half_open_in_flight: u32,
    auth_refusal_count: u32,
    auth_locked_until: Option<Instant>,
}

/// Per-endpoint circuit breaker (`Closed -> Open -> HalfOpen`) with separate
/// exponential auth-refusal lockout (`5m` .. `5h`).
#[derive(Debug)]
pub struct CircuitBreaker {
    endpoint: String,
    config: CircuitBreakerConfig,
    inner: Mutex<BreakerInner>,
}

impl CircuitBreaker {
    /// Create a new [`CircuitBreaker`] for `endpoint`.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, config: CircuitBreakerConfig) -> Self {
        Self {
            endpoint: endpoint.into(),
            config,
            inner: Mutex::new(BreakerInner {
                state: CircuitState::Closed,
                consecutive_failures: 0,
                open_until: None,
                half_open_in_flight: 0,
                auth_refusal_count: 0,
                auth_locked_until: None,
            }),
        }
    }

    /// Return the current logical state as of `Instant::now()`.
    #[must_use]
    pub fn state(&self) -> CircuitState {
        self.state_at(Instant::now())
    }

    /// Return the logical state evaluated at an explicit `Instant`.
    #[must_use]
    pub fn state_at(&self, now: Instant) -> CircuitState {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.state {
            CircuitState::Open if guard.open_until.is_some_and(|until| now >= until) => {
                CircuitState::HalfOpen
            }
            other => other,
        }
    }

    /// Check whether an outbound call is allowed right now.
    pub fn check_allowed(&self) -> Result<(), NetError> {
        self.check_allowed_at(Instant::now())
    }

    /// Check whether an outbound call is allowed at a given `Instant`.
    pub fn check_allowed_at(&self, now: Instant) -> Result<(), NetError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(locked_until) = guard.auth_locked_until {
            if now < locked_until {
                let remaining = locked_until.saturating_duration_since(now).as_secs().max(1);
                return Err(NetError::AuthLockedOut {
                    endpoint: self.endpoint.clone(),
                    retry_after_secs: remaining,
                });
            }
            guard.auth_locked_until = None;
        }

        match guard.state {
            CircuitState::Closed => Ok(()),
            CircuitState::Open => {
                if let Some(until) = guard.open_until
                    && now < until
                {
                    let remaining = until.saturating_duration_since(now).as_secs().max(1);
                    return Err(NetError::CircuitOpen {
                        endpoint: self.endpoint.clone(),
                        retry_after_secs: remaining,
                    });
                }
                guard.state = CircuitState::HalfOpen;
                guard.open_until = None;
                guard.half_open_in_flight = 1;
                Ok(())
            }
            CircuitState::HalfOpen => {
                if guard.half_open_in_flight < self.config.half_open_max_probes.max(1) {
                    guard.half_open_in_flight += 1;
                    Ok(())
                } else {
                    Err(NetError::CircuitOpen {
                        endpoint: self.endpoint.clone(),
                        retry_after_secs: 1,
                    })
                }
            }
        }
    }

    /// Record a successful call, closing the circuit and clearing any auth-refusal streak.
    pub fn record_success(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.state = CircuitState::Closed;
        guard.consecutive_failures = 0;
        guard.open_until = None;
        guard.half_open_in_flight = 0;
        guard.auth_refusal_count = 0;
        guard.auth_locked_until = None;
    }

    /// Record a transient transport/5xx failure.
    pub fn record_failure(&self) {
        self.record_failure_at(Instant::now());
    }

    /// Record a transient failure at a specific `Instant`.
    pub fn record_failure_at(&self, now: Instant) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
        match guard.state {
            CircuitState::HalfOpen => {
                guard.state = CircuitState::Open;
                guard.open_until = Some(now + self.config.open_duration);
                guard.half_open_in_flight = 0;
            }
            CircuitState::Closed => {
                if guard.consecutive_failures >= self.config.failure_threshold.max(1) {
                    guard.state = CircuitState::Open;
                    guard.open_until = Some(now + self.config.open_duration);
                }
            }
            CircuitState::Open => {
                guard.open_until = Some(now + self.config.open_duration);
            }
        }
    }

    /// Forget earlier authentication refusals, because the credentials were replaced.
    pub fn clear_auth_lockout(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.auth_refusal_count = 0;
        guard.auth_locked_until = None;
    }

    /// Record an authentication refusal (e.g. `401 invalid_grant` / IMAP `NO [AUTHENTICATIONFAILED]`),
    /// escalating lockout exponentially from `5m` up to `5h`. Returns the lockout duration.
    pub fn record_auth_refusal(&self) -> Duration {
        self.record_auth_refusal_at(Instant::now())
    }

    /// Record an authentication refusal at a specific `Instant`, returning the lockout duration.
    pub fn record_auth_refusal_at(&self, now: Instant) -> Duration {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let shift = guard.auth_refusal_count.min(10);
        guard.auth_refusal_count = guard.auth_refusal_count.saturating_add(1);
        let lockout_secs = AUTH_LOCKOUT_BASE_SECS
            .saturating_mul(1u64 << shift)
            .min(AUTH_LOCKOUT_MAX_SECS);
        let lockout = Duration::from_secs(lockout_secs);
        guard.auth_locked_until = Some(now + lockout);
        lockout
    }
}

/// Thread-safe registry of per-endpoint [`CircuitBreaker`] instances.
#[derive(Debug)]
pub struct CircuitBreakerRegistry {
    default_config: CircuitBreakerConfig,
    breakers: RwLock<HashMap<String, Arc<CircuitBreaker>>>,
}

impl CircuitBreakerRegistry {
    /// Create a new registry with a default [`CircuitBreakerConfig`].
    #[must_use]
    pub fn new(default_config: CircuitBreakerConfig) -> Self {
        Self {
            default_config,
            breakers: RwLock::new(HashMap::new()),
        }
    }

    /// Get or create the [`CircuitBreaker`] for `endpoint`.
    #[must_use]
    pub fn get_or_create(&self, endpoint: &str) -> Arc<CircuitBreaker> {
        if let Some(breaker) = self
            .breakers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(endpoint)
        {
            return Arc::clone(breaker);
        }
        let mut guard = self
            .breakers
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(endpoint.to_string())
                .or_insert_with(|| Arc::new(CircuitBreaker::new(endpoint, self.default_config))),
        )
    }
}
