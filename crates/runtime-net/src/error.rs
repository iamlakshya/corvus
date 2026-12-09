//! Unified error types for `runtime-net`.

use thiserror::Error;

/// Unified networking, security, and runtime error type.
#[derive(Debug, Error)]
pub enum NetError {
    /// Target URL or resolved IP address violated the SSRF policy.
    #[error("SSRF policy blocked request: {reason}")]
    SsrfBlocked {
        /// Human-readable reason explaining which policy rule blocked the request.
        reason: String,
    },

    /// Malformed or disallowed URL.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    /// DNS lookup failed.
    #[error("DNS resolution failed for '{host}': {reason}")]
    DnsResolutionFailed {
        /// Hostname that failed resolution.
        host: String,
        /// Underlying resolver error description.
        reason: String,
    },

    /// TCP/transport connection attempt failed.
    #[error("connection failed: {0}")]
    ConnectionFailed(String),

    /// HTTP CONNECT or SOCKS5 proxy tunnel negotiation failed.
    #[error("proxy tunnel failed: {0}")]
    ProxyTunnelFailed(String),

    /// Unread cleartext bytes remained in the receive buffer prior to STARTTLS
    /// negotiation (CVE-2021-3618 command injection guard).
    #[error(
        "pre-STARTTLS command injection detected: {trailing_bytes} unread cleartext bytes buffered before TLS upgrade"
    )]
    PreTlsInjectionDetected {
        /// Number of unexpected trailing bytes present before TLS handshake.
        trailing_bytes: usize,
    },

    /// TLS configuration or certificate parsing error.
    #[error("TLS configuration error: {0}")]
    TlsConfigError(String),

    /// TLS server certificate SHA-256 fingerprint did not match any configured pin.
    #[error("certificate SHA-256 pin mismatch: got {actual}")]
    CertificatePinMismatch {
        /// Observed leaf certificate SHA-256 hex digest.
        actual: String,
    },

    /// Endpoint circuit breaker is currently open.
    #[error("circuit breaker open for endpoint '{endpoint}'; retry after {retry_after_secs}s")]
    CircuitOpen {
        /// Endpoint identifier.
        endpoint: String,
        /// Remaining seconds until a half-open probe is permitted.
        retry_after_secs: u64,
    },

    /// Endpoint is locked out due to repeated authentication refusals.
    #[error(
        "authentication lockout active for endpoint '{endpoint}'; retry after {retry_after_secs}s"
    )]
    AuthLockedOut {
        /// Endpoint identifier.
        endpoint: String,
        /// Remaining seconds until auth retries are permitted.
        retry_after_secs: u64,
    },

    /// Requested quota acquisition cannot ever be satisfied by the configured bucket.
    #[error("quota request cannot be satisfied: {0}")]
    QuotaExhausted(String),

    /// OAuth flow, callback parsing, or token refresh error.
    #[error("OAuth error: {0}")]
    OAuthError(String),

    /// Invalid XOAUTH2 username or access token (e.g. contains CR, LF, or SOH).
    #[error("invalid XOAUTH2 credential input: {0}")]
    InvalidXoauth2Input(String),

    /// Autoconfig discovery or configuration error.
    #[error("autoconfig error: {0}")]
    AutoconfigError(String),

    /// Bounded XML security violation (size limit, depth limit, or DOCTYPE/XXE).
    #[error("XML security violation: {0}")]
    XmlSecurityViolation(String),

    /// Operation timed out.
    #[error("operation timed out: {0}")]
    Timeout(String),

    /// Underlying HTTP client error.
    #[error("HTTP error: {0}")]
    Http(String),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
