//! Unified [`EndpointRuntime`] facade composing SSRF protection, Happy Eyeballs
//! and greeting-safe proxy tunneling, TLS, quota pacing, circuit breakers,
//! autoconfig discovery, and runtime watchdogs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::autoconfig::{
    AutoconfigDiscoverer, AutoconfigResult, HickoryAutoconfigDns, SsrfAutoconfigFetcher,
};
use crate::error::NetError;
use crate::pacing::{
    CircuitBreaker, CircuitBreakerConfig, CircuitBreakerRegistry, QuotaBucket, QuotaBucketConfig,
};
use crate::proxy_tunnel::{
    ProxyConfig, happy_eyeballs_connect, http_connect_tunnel, socks5h_tunnel, upgrade_starttls,
};
use crate::ssrf::{IpPolicy, SsrfSafeHttpClient, SsrfSafeResolver};
use crate::tls::{TlsOptions, build_tls_connector, server_name_from_str};
use crate::watchdogs::{
    HeartbeatConfig, HeartbeatWatchdog, SyncConcurrencyLimiter, SyncPermitGuard,
    SyncStalenessTracker,
};

/// Configuration for building an [`EndpointRuntime`].
#[derive(Debug, Clone)]
pub struct EndpointRuntimeConfig {
    /// Socket-level SSRF policy.
    pub ip_policy: IpPolicy,
    /// TLS options (custom PEM CAs, SHA-256 fingerprint pins, ALPN).
    pub tls_options: TlsOptions,
    /// Optional outbound proxy for TCP mail/API connections.
    pub proxy: Option<ProxyConfig>,
    /// Default HTTP request timeout.
    pub http_timeout: Duration,
    /// Default TCP connect / proxy tunnel handshake timeout.
    pub connect_timeout: Duration,
    /// Default per-endpoint circuit breaker settings.
    pub circuit_breaker: CircuitBreakerConfig,
    /// Global sync concurrency cap.
    pub global_sync_limit: usize,
    /// Per-account sync concurrency cap.
    pub per_account_sync_limit: usize,
}

impl Default for EndpointRuntimeConfig {
    fn default() -> Self {
        Self {
            ip_policy: IpPolicy::strict(),
            tls_options: TlsOptions::new(),
            proxy: None,
            http_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(15),
            circuit_breaker: CircuitBreakerConfig::default(),
            global_sync_limit: 16,
            per_account_sync_limit: 2,
        }
    }
}

/// Unified networking & resilience runtime facade shared across protocol adapters.
pub struct EndpointRuntime {
    policy: Arc<IpPolicy>,
    resolver: Arc<SsrfSafeResolver>,
    http_client: SsrfSafeHttpClient,
    tls_connector: TlsConnector,
    proxy: Option<ProxyConfig>,
    connect_timeout: Duration,
    circuit_breakers: Arc<CircuitBreakerRegistry>,
    quota_buckets: Mutex<HashMap<String, Arc<QuotaBucket>>>,
    concurrency: Arc<SyncConcurrencyLimiter>,
    staleness: Arc<SyncStalenessTracker>,
}

impl std::fmt::Debug for EndpointRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointRuntime")
            .field("policy", &self.policy)
            .field("proxy", &self.proxy)
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

impl EndpointRuntime {
    /// Construct a new [`EndpointRuntime`] from [`EndpointRuntimeConfig`].
    pub fn new(config: EndpointRuntimeConfig) -> Result<Self, NetError> {
        let policy = Arc::new(config.ip_policy);
        let resolver = Arc::new(SsrfSafeResolver::from_system_conf(Arc::clone(&policy))?);
        let http_client = SsrfSafeHttpClient::with_resolver(
            Arc::clone(&resolver),
            Some(&config.tls_options),
            config.http_timeout,
        )?;
        let tls_connector = build_tls_connector(&config.tls_options)?;

        Ok(Self {
            policy,
            resolver,
            http_client,
            tls_connector,
            proxy: config.proxy,
            connect_timeout: config.connect_timeout,
            circuit_breakers: Arc::new(CircuitBreakerRegistry::new(config.circuit_breaker)),
            quota_buckets: Mutex::new(HashMap::new()),
            concurrency: Arc::new(SyncConcurrencyLimiter::new(
                config.global_sync_limit,
                config.per_account_sync_limit,
            )),
            staleness: Arc::new(SyncStalenessTracker::new()),
        })
    }

    /// Borrow the active [`IpPolicy`].
    #[must_use]
    pub fn policy(&self) -> &Arc<IpPolicy> {
        &self.policy
    }

    /// Borrow the SSRF-safe DNS resolver.
    #[must_use]
    pub fn resolver(&self) -> &Arc<SsrfSafeResolver> {
        &self.resolver
    }

    /// Borrow the SSRF-safe HTTP client.
    #[must_use]
    pub fn http_client(&self) -> &SsrfSafeHttpClient {
        &self.http_client
    }

    /// Borrow the default `tokio_rustls::TlsConnector`.
    #[must_use]
    pub fn tls_connector(&self) -> &TlsConnector {
        &self.tls_connector
    }

    /// Borrow the configured outbound proxy, if any.
    #[must_use]
    pub fn proxy(&self) -> Option<&ProxyConfig> {
        self.proxy.as_ref()
    }

    /// Get or create the per-endpoint [`CircuitBreaker`].
    #[must_use]
    pub fn circuit_breaker(&self, endpoint: &str) -> Arc<CircuitBreaker> {
        self.circuit_breakers.get_or_create(endpoint)
    }

    /// Register or replace a [`QuotaBucket`] for `endpoint`.
    pub fn register_quota_bucket(
        &self,
        endpoint: &str,
        config: QuotaBucketConfig,
    ) -> Result<Arc<QuotaBucket>, NetError> {
        let bucket = Arc::new(QuotaBucket::new(config)?);
        let mut guard = match self.quota_buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(endpoint.to_string(), Arc::clone(&bucket));
        Ok(bucket)
    }

    /// Lookup a previously registered [`QuotaBucket`] for `endpoint`.
    #[must_use]
    pub fn quota_bucket(&self, endpoint: &str) -> Option<Arc<QuotaBucket>> {
        let guard = match self.quota_buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(endpoint).cloned()
    }

    /// Borrow the two-tier sync concurrency limiter.
    #[must_use]
    pub fn concurrency(&self) -> &Arc<SyncConcurrencyLimiter> {
        &self.concurrency
    }

    /// Convenience helper acquiring a two-tier sync permit for `account_id`.
    pub async fn acquire_sync_permit(&self, account_id: &str) -> Result<SyncPermitGuard, NetError> {
        self.concurrency.acquire_permit(account_id).await
    }

    /// Borrow the per-account sync staleness tracker.
    #[must_use]
    pub fn staleness(&self) -> &Arc<SyncStalenessTracker> {
        &self.staleness
    }

    /// Open a TCP stream to `(host, port)` using SSRF-verified DNS + Happy Eyeballs v2,
    /// or via the configured greeting-safe HTTP CONNECT / SOCKS5h proxy tunnel.
    pub async fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream, NetError> {
        match &self.proxy {
            None => {
                let addrs = self.resolver.resolve_and_verify(host, port).await?;
                happy_eyeballs_connect(&addrs, self.connect_timeout).await
            }
            Some(ProxyConfig::HttpConnect {
                host: proxy_host,
                port: proxy_port,
                credentials,
            }) => {
                let proxy_addrs = self
                    .resolver
                    .resolve_and_verify(proxy_host, *proxy_port)
                    .await?;
                let mut stream = happy_eyeballs_connect(&proxy_addrs, self.connect_timeout).await?;
                http_connect_tunnel(
                    &mut stream,
                    host,
                    port,
                    credentials.as_ref(),
                    self.connect_timeout,
                )
                .await?;
                Ok(stream)
            }
            Some(ProxyConfig::Socks5h {
                host: proxy_host,
                port: proxy_port,
                credentials,
            }) => {
                let proxy_addrs = self
                    .resolver
                    .resolve_and_verify(proxy_host, *proxy_port)
                    .await?;
                let mut stream = happy_eyeballs_connect(&proxy_addrs, self.connect_timeout).await?;
                socks5h_tunnel(
                    &mut stream,
                    host,
                    port,
                    credentials.as_ref(),
                    self.connect_timeout,
                )
                .await?;
                Ok(stream)
            }
        }
    }

    /// Open an implicit-TLS stream to `(host, port)` (RFC 8314 preferred transport).
    pub async fn connect_tls(
        &self,
        host: &str,
        port: u16,
    ) -> Result<TlsStream<TcpStream>, NetError> {
        let tcp = self.connect_tcp(host, port).await?;
        let server_name = server_name_from_str(host)?;
        self.tls_connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| NetError::ConnectionFailed(format!("TLS handshake failed: {e}")))
    }

    /// Upgrade an existing cleartext stream via STARTTLS after enforcing the
    /// CVE-2021-3618 pre-TLS empty-buffer guard.
    pub async fn upgrade_stream_starttls(
        &self,
        stream: TcpStream,
        buffered_bytes: &[u8],
        host: &str,
    ) -> Result<TlsStream<TcpStream>, NetError> {
        let server_name = server_name_from_str(host)?;
        upgrade_starttls(stream, buffered_bytes, &self.tls_connector, server_name).await
    }

    /// Run concurrent mail autodiscovery (`.well-known`, ISPDB, MX+`psl`, RFC 6764 SRV).
    /// Automatically skips local DNS MX/SRV queries whenever a proxy is configured.
    pub async fn discover_autoconfig(&self, email: &str) -> Result<AutoconfigResult, NetError> {
        let fetcher = Arc::new(SsrfAutoconfigFetcher::new(self.http_client.clone()));
        let dns = Arc::new(HickoryAutoconfigDns::new(Arc::clone(
            self.resolver.hickory(),
        )));
        let discoverer = AutoconfigDiscoverer::new(fetcher, dns);
        discoverer.discover(email, self.proxy.is_some()).await
    }

    /// Spawn a dedicated OS-thread Tokio heartbeat monitor against `handle`.
    pub fn start_heartbeat_watchdog(
        &self,
        handle: Handle,
        config: HeartbeatConfig,
        on_stall: Option<Arc<dyn Fn(Duration) + Send + Sync>>,
    ) -> Result<HeartbeatWatchdog, NetError> {
        HeartbeatWatchdog::start(handle, config, on_stall)
    }
}
