//! `runtime-net`: Hardened networking, SSRF defense, greeting-safe proxy tunneling,
//! TLS with custom PEM & SHA-256 pinning, quota pacing, multi-audience single-flight
//! OAuth token brokering, mail autoconfig discovery, and runtime watchdogs.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod autoconfig;
pub mod error;
pub mod http_util;
pub mod oauth_broker;
pub mod pacing;
pub mod proxy_tunnel;
pub mod runtime;
pub mod ssrf;
pub mod tls;
pub mod watchdogs;

pub use autoconfig::{
    AutoconfigDiscoverer, AutoconfigDnsLookup, AutoconfigHttpFetcher, AutoconfigResult,
    AutoconfigSource, DiscoveredServer, HickoryAutoconfigDns, MailProtocol, MxRecord,
    SocketSecurity, SrvRecord, SsrfAutoconfigFetcher, extract_registrable_domain,
    parse_autoconfig_xml,
};
pub use error::NetError;
pub use http_util::{
    HttpUtilError, build_basic_auth_header, build_basic_auth_header_value,
    build_bearer_auth_header, build_bearer_auth_header_value, build_header_value,
    encode_path_segment, parse_http_base_url, read_bounded_bytes, read_truncated_bytes,
    strip_control_chars, validate_auth_token, validate_header_value, validate_http_url,
    validate_path_segment, validate_same_origin,
};
pub use oauth_broker::{
    AuthorizationUrlParams, OAuthCallbackResult, OAuthEndpointPolicy, OAuthFlowPath,
    OAuthTokenGrant, OAuthTokenProvider, OAuthTokenResponsePayload, PkcePair, TokenBroker,
    TokenCacheKey, TokenRefreshBackend, build_authorization_url,
    build_authorization_url_with_policy, build_xoauth2_initial_response, build_xoauth2_raw_bytes,
    compute_pkce_s256_challenge, generate_oauth_state, generate_oidc_nonce, generate_pkce_s256,
    parse_callback_url, parse_granted_scopes,
};
pub use pacing::{
    CircuitBreaker, CircuitBreakerConfig, CircuitBreakerRegistry, CircuitState, QuotaBucket,
    QuotaBucketConfig, RetryDecision, RetryWaitSource, compute_rate_limit_backoff,
    compute_rate_limit_backoff_with_jitter_unit, parse_retry_after,
    parse_retry_after_with_jitter_unit,
};
pub use proxy_tunnel::{
    HAPPY_EYEBALLS_STAGGER, ProxyConfig, ProxyCredentials, ensure_pre_tls_buffer_empty,
    happy_eyeballs_connect, happy_eyeballs_connect_with_stagger, http_connect_tunnel,
    interleave_v6_v4, socks5h_tunnel, upgrade_starttls,
};
pub use runtime::{EndpointRuntime, EndpointRuntimeConfig};
pub use ssrf::{
    IpPolicy, OutboundUrlError, SsrfSafeHttpClient, SsrfSafeResolver, build_ssrf_safe_http_client,
    build_ssrf_safe_http_client_with_resolver,
};
pub use tls::{
    TlsOptions, build_rustls_client_config, build_tls_connector, parse_sha256_fingerprint,
    server_name_from_str, sha256_fingerprint_hex,
};
pub use watchdogs::{
    AccountSyncSemaphore, GlobalSyncSemaphore, HeartbeatConfig, HeartbeatMetrics,
    HeartbeatWatchdog, StaleAccountReport, SyncConcurrencyLimiter, SyncPermitGuard,
    SyncStalenessTracker,
};
