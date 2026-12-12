//! Zero-bypass socket-level SSRF protection closing all four `reqwest` SSRF vectors:
//!
//! 1. **Pre-dispatch URL verification** (`IpPolicy::verify_url`): catches raw IP literals
//!    (which bypass `reqwest::dns::Resolve`), embedded credentials, and non-HTTP(S) schemes.
//! 2. **Canonical IP & transition-mechanism inspection**: canonicalizes IPv4-mapped IPv6
//!    (`::ffff:0:0/96`), SIIT (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`),
//!    6to4 (`2002::/16`), Teredo (`2001::/32`), and deprecated IPv4-compatible IPv6;
//!    unconditionally blocks loopback, link-local/IMDS, site-local, unspecified, broadcast,
//!    and multicast; blocks RFC 1918, ULA, and CGNAT unless matched by
//!    `allowed_internal_cidrs` or `allowed_hosts`.
//! 3. **Connect-time DNS validation** (`SsrfSafeResolver` implementing `reqwest::dns::Resolve`
//!    via `hickory-resolver`): validates every resolved address at connect time, defeating
//!    `TTL=0` DNS rebinding.
//! 4. **Hardened `reqwest::Client` builder** (`build_ssrf_safe_http_client`): wires
//!    `.dns_resolver(...)`, `.redirect(Policy::none())`, and `.no_proxy()`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use ipnet::IpNet;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy as RedirectPolicy;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

use crate::error::NetError;
use crate::tls::{TlsOptions, build_rustls_client_config};

/// Typed error returned by [`IpPolicy::verify_https_or_allowlisted`].
#[derive(Debug, Error)]
pub enum OutboundUrlError {
    /// URL scheme was neither `https` nor `http`.
    #[error("unsupported URL scheme '{scheme}'; expected https")]
    UnsupportedScheme {
        /// The rejected scheme string.
        scheme: String,
    },

    /// Plaintext `http://` was requested without an explicit allowlist match and enabled HTTP scheme.
    #[error("HTTPS is required for host '{host}'")]
    HttpsRequired {
        /// The host string for which plaintext HTTP was rejected.
        host: String,
    },

    /// URL failed underlying SSRF, credential, or host validation.
    #[error(transparent)]
    SsrfBlocked(#[from] NetError),
}

/// AWS EC2 IPv6 Instance Metadata Service address (`fd00:ec2::254/128`).
const AWS_IPV6_IMDS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Policy controlling which URLs and resolved IP addresses are permitted for outbound requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpPolicy {
    /// Internal CIDRs (RFC 1918, ULA, Tailscale CGNAT) explicitly permitted by the operator.
    /// Note: loopback, link-local/IMDS, unspecified, broadcast, and multicast are
    /// **unconditionally** blocked and cannot be overridden by this list.
    #[serde(default)]
    pub allowed_internal_cidrs: Vec<IpNet>,

    /// Hostnames permitted to resolve to internal CIDRs (RFC 1918, ULA, CGNAT).
    /// Loopback, link-local/IMDS, unspecified, broadcast, and multicast remain
    /// unconditionally blocked even for allowlisted hosts.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,

    /// Whether plaintext `http://` URLs are allowed alongside `https://`.
    #[serde(default = "default_true")]
    pub allow_http_scheme: bool,
}

fn default_true() -> bool {
    true
}

impl Default for IpPolicy {
    fn default() -> Self {
        Self {
            allowed_internal_cidrs: Vec::new(),
            allowed_hosts: Vec::new(),
            allow_http_scheme: true,
        }
    }
}

impl IpPolicy {
    /// Create a strict default policy that blocks all non-public IP ranges.
    #[must_use]
    pub fn strict() -> Self {
        Self::default()
    }

    /// Allow an internal CIDR (e.g., `192.168.1.0/24` or `100.64.0.0/10` for Tailscale).
    #[must_use]
    pub fn with_allowed_internal_cidr(mut self, cidr: IpNet) -> Self {
        self.allowed_internal_cidrs.push(cidr);
        self
    }

    /// Allow an internal hostname (case-insensitive, trailing dot ignored).
    #[must_use]
    pub fn with_allowed_host(mut self, host: impl Into<String>) -> Self {
        self.allowed_hosts.push(normalize_host(&host.into()));
        self
    }

    /// Require `https://` exclusively in [`Self::verify_url`].
    #[must_use]
    pub fn https_only(mut self) -> Self {
        self.allow_http_scheme = false;
        self
    }

    /// Returns `true` if `host` matches an entry in [`Self::allowed_hosts`] after canonical
    /// normalization (case-insensitive, port and trailing dots stripped on both sides).
    #[must_use]
    pub fn is_host_allowlisted(&self, host: &str) -> bool {
        let norm = normalize_host(host);
        self.matches_normalized_allowed_host(&norm)
    }

    fn matches_normalized_allowed_host(&self, normalized_host: &str) -> bool {
        !normalized_host.is_empty()
            && self
                .allowed_hosts
                .iter()
                .any(|allowed| normalize_host(allowed) == normalized_host)
    }

    /// Canonical outbound URL validator combining [`Self::verify_url`] with an HTTPS-by-default
    /// policy: accepts `https://` (subject to SSRF checks) and permits plaintext `http://`
    /// **only** when `self.allow_http_scheme` is `true` AND the host is allowlisted via
    /// [`Self::is_host_allowlisted`].
    pub fn verify_https_or_allowlisted(&self, url: &Url) -> Result<(), OutboundUrlError> {
        match url.scheme() {
            "https" | "http" => {}
            other => {
                return Err(OutboundUrlError::UnsupportedScheme {
                    scheme: other.to_owned(),
                });
            }
        }

        if let Err(err) = self.verify_url(url) {
            if url.scheme() == "http" && !self.allow_http_scheme {
                return Err(OutboundUrlError::HttpsRequired {
                    host: url.host_str().unwrap_or("").to_owned(),
                });
            }
            return Err(OutboundUrlError::SsrfBlocked(err));
        }

        if url.scheme() == "http" {
            let host = url.host_str().unwrap_or("");
            if !(self.allow_http_scheme && self.is_host_allowlisted(host)) {
                return Err(OutboundUrlError::HttpsRequired {
                    host: host.to_owned(),
                });
            }
        }

        Ok(())
    }

    /// Pre-validate a URL before dispatching via `reqwest`.
    ///
    /// Closes SSRF Vector #1: raw IP literals (`http://127.0.0.1/`,
    /// `http://[::ffff:169.254.169.254]/`, decimal/hex IPv4 encodings parsed by `url`)
    /// bypass `reqwest::dns::Resolve` unless explicitly verified here.
    pub fn verify_url(&self, url: &Url) -> Result<(), NetError> {
        match url.scheme() {
            "https" => {}
            "http" if self.allow_http_scheme => {}
            other => {
                return Err(NetError::SsrfBlocked {
                    reason: format!("disallowed URL scheme '{other}'"),
                });
            }
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(NetError::SsrfBlocked {
                reason: "embedded URL credentials are forbidden".to_string(),
            });
        }

        let Some(host) = url.host() else {
            return Err(NetError::InvalidUrl("URL is missing a host".to_string()));
        };

        match host {
            Host::Ipv4(v4) => self.verify_ip_for_host(IpAddr::V4(v4), None),
            Host::Ipv6(v6) => self.verify_ip_for_host(IpAddr::V6(v6), None),
            Host::Domain(domain) => {
                let normalized = normalize_host(domain);
                if normalized.is_empty() {
                    return Err(NetError::InvalidUrl("empty host in URL".to_string()));
                }
                if is_unconditionally_blocked_hostname(&normalized) {
                    return Err(NetError::SsrfBlocked {
                        reason: format!("hostname '{normalized}' is unconditionally blocked"),
                    });
                }
                Ok(())
            }
        }
    }

    /// Validate an IP address without a hostname context.
    pub fn verify_ip(&self, ip: IpAddr) -> Result<(), NetError> {
        self.verify_ip_for_host(ip, None)
    }

    /// Validate an IP address, optionally associated with a queried hostname.
    pub fn verify_ip_for_host(&self, ip: IpAddr, host: Option<&str>) -> Result<(), NetError> {
        let normalized_host = host.map(normalize_host);
        if let Some(ref norm) = normalized_host
            && is_unconditionally_blocked_hostname(norm)
        {
            return Err(NetError::SsrfBlocked {
                reason: format!("hostname '{norm}' is unconditionally blocked"),
            });
        }

        let canonical = ip.to_canonical();
        match canonical {
            IpAddr::V4(v4) => self.verify_ipv4(v4, ip, normalized_host.as_deref()),
            // Inspect IPv6 transition/tunneling mechanisms so embedded IPv4 addresses
            // cannot smuggle loopback, IMDS, or private destinations past IPv6 checks.
            IpAddr::V6(v6) => {
                for embedded_v4 in extract_embedded_ipv4s(v6).into_iter().flatten() {
                    self.verify_ipv4(embedded_v4, ip, normalized_host.as_deref())?;
                }
                self.verify_ipv6(v6, ip, normalized_host.as_deref())
            }
        }
    }

    fn verify_ipv4(
        &self,
        v4: Ipv4Addr,
        original_ip: IpAddr,
        normalized_host: Option<&str>,
    ) -> Result<(), NetError> {
        if let Some(reason) = unconditionally_blocked_v4(v4) {
            return Err(NetError::SsrfBlocked {
                reason: format!("{original_ip} (canonical {v4}): {reason}"),
            });
        }

        if let Some(kind) = internal_v4_class(v4)
            && !self.is_internal_allowed(IpAddr::V4(v4), original_ip, normalized_host)
        {
            return Err(NetError::SsrfBlocked {
                reason: format!(
                    "{original_ip} (canonical {v4}) is in blocked {kind} range and not allowlisted"
                ),
            });
        }

        Ok(())
    }

    fn verify_ipv6(
        &self,
        v6: Ipv6Addr,
        original_ip: IpAddr,
        normalized_host: Option<&str>,
    ) -> Result<(), NetError> {
        if let Some(reason) = unconditionally_blocked_v6(v6) {
            return Err(NetError::SsrfBlocked {
                reason: format!("{original_ip}: {reason}"),
            });
        }

        if let Some(kind) = internal_v6_class(v6)
            && !self.is_internal_allowed(IpAddr::V6(v6), original_ip, normalized_host)
        {
            return Err(NetError::SsrfBlocked {
                reason: format!("{original_ip} is in blocked {kind} range and not allowlisted"),
            });
        }

        Ok(())
    }

    fn is_internal_allowed(
        &self,
        canonical: IpAddr,
        original: IpAddr,
        normalized_host: Option<&str>,
    ) -> bool {
        if self
            .allowed_internal_cidrs
            .iter()
            .any(|cidr| cidr.contains(&canonical) || cidr.contains(&original))
        {
            return true;
        }
        normalized_host.is_some_and(|norm| self.matches_normalized_allowed_host(norm))
    }
}

fn is_nat64_local(segs: [u16; 8]) -> bool {
    segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001
}

/// Extract embedded IPv4 addresses from IPv6 transition/tunneling prefixes without heap allocation:
/// - NAT64 well-known prefix `64:ff9b::/96` (RFC 6052)
/// - NAT64 local-use prefix `64:ff9b:1::/48` (RFC 8215)
/// - 6to4 prefix `2002::/16` (RFC 3056)
/// - Teredo prefix `2001:0000::/32` (RFC 4380; client IPv4 is XORed with `0xff`)
/// - SIIT IPv4-translated prefix `::ffff:0:0:0/96` (RFC 2765)
/// - Deprecated IPv4-compatible IPv6 `::a.b.c.d` (excluding `::` and `::1`)
fn extract_embedded_ipv4s(v6: Ipv6Addr) -> [Option<Ipv4Addr>; 2] {
    let segs = v6.segments();
    let o = v6.octets();

    // NAT64 well-known 64:ff9b::/96 or local-use 64:ff9b:1::/48
    if (segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0]) || is_nat64_local(segs) {
        return [Some(Ipv4Addr::new(o[12], o[13], o[14], o[15])), None];
    }

    // 6to4 2002::/16 -> embedded IPv4 in bytes 2..6
    if segs[0] == 0x2002 {
        return [Some(Ipv4Addr::new(o[2], o[3], o[4], o[5])), None];
    }

    // Teredo 2001:0000::/32 -> obfuscated client IPv4 in bytes 12..16, server IPv4 in bytes 4..8
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let client_v4 = Ipv4Addr::new(!o[12], !o[13], !o[14], !o[15]);
        let server_v4 = Ipv4Addr::new(o[4], o[5], o[6], o[7]);
        return [
            Some(client_v4),
            (!server_v4.is_unspecified()).then_some(server_v4),
        ];
    }

    // SIIT IPv4-translated ::ffff:0:a.b.c.d (RFC 2765)
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return [Some(Ipv4Addr::new(o[12], o[13], o[14], o[15])), None];
    }

    // Deprecated IPv4-compatible ::a.b.c.d (excluding :: and ::1)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
        return [Some(Ipv4Addr::new(o[12], o[13], o[14], o[15])), None];
    }

    [None, None]
}

fn unconditionally_blocked_v4(v4: Ipv4Addr) -> Option<&'static str> {
    let o = v4.octets();
    if v4.is_loopback() {
        Some("loopback (127.0.0.0/8) is unconditionally blocked")
    } else if v4.is_link_local() {
        Some("link-local / cloud IMDS (169.254.0.0/16) is unconditionally blocked")
    } else if o[0] == 0 {
        Some("unspecified / current network (0.0.0.0/8) is unconditionally blocked")
    } else if v4.is_broadcast() {
        Some("broadcast (255.255.255.255/32) is unconditionally blocked")
    } else if v4.is_multicast() {
        Some("multicast (224.0.0.0/4) is unconditionally blocked")
    } else if o[0] >= 240 {
        Some("reserved IPv4 space (240.0.0.0/4) is unconditionally blocked")
    } else {
        None
    }
}

fn internal_v4_class(v4: Ipv4Addr) -> Option<&'static str> {
    let o = v4.octets();
    if v4.is_private() {
        Some("RFC 1918 private")
    } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
        Some("RFC 6598 CGNAT / Tailscale (100.64.0.0/10)")
    } else {
        None
    }
}

fn unconditionally_blocked_v6(v6: Ipv6Addr) -> Option<&'static str> {
    let segs = v6.segments();
    if v6.is_loopback() {
        Some("IPv6 loopback (::1/128) is unconditionally blocked")
    } else if v6.is_unspecified() {
        Some("IPv6 unspecified (::/128) is unconditionally blocked")
    } else if v6 == AWS_IPV6_IMDS {
        Some("AWS EC2 IPv6 IMDS (fd00:ec2::254/128) is unconditionally blocked")
    } else if (segs[0] & 0xffc0) == 0xfe80 {
        Some("IPv6 link-local (fe80::/10) is unconditionally blocked")
    } else if (segs[0] & 0xffc0) == 0xfec0 {
        Some("IPv6 deprecated site-local (fec0::/10) is unconditionally blocked")
    } else if v6.is_multicast() {
        Some("IPv6 multicast (ff00::/8) is unconditionally blocked")
    } else {
        None
    }
}

fn internal_v6_class(v6: Ipv6Addr) -> Option<&'static str> {
    let segs = v6.segments();
    if (segs[0] & 0xfe00) == 0xfc00 {
        Some("IPv6 ULA (fc00::/7)")
    } else if is_nat64_local(segs) {
        Some("NAT64 local-use (64:ff9b:1::/48)")
    } else {
        None
    }
}

fn is_unconditionally_blocked_hostname(normalized_host: &str) -> bool {
    normalized_host == "localhost"
        || normalized_host.ends_with(".localhost")
        || normalized_host == "metadata.google.internal"
        || normalized_host == "metadata.goog"
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(inside, _)| inside)
    } else if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
    {
        h
    } else {
        trimmed
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

/// Parse literal IPs — including bracketed IPv6, IPv6 zone-indexed literals (`fe80::1%en0`),
/// and obfuscated IPv4 encodings (decimal `2130706433`, hex `0x7f000001`, octal, short forms).
fn parse_literal_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_zone = unbracketed
        .split_once('%')
        .map_or(unbracketed, |(ip, _)| ip);

    if let Ok(ip) = without_zone.parse::<IpAddr>() {
        return Some(ip);
    }

    match Host::parse(trimmed).ok()? {
        Host::Ipv4(v4) => Some(IpAddr::V4(v4)),
        Host::Ipv6(v6) => Some(IpAddr::V6(v6)),
        Host::Domain(_) => None,
    }
}

/// DNS resolver implementing [`reqwest::dns::Resolve`] backed by `hickory-resolver`,
/// enforcing [`IpPolicy`] on every resolved `SocketAddr` at connect time to defeat
/// `TTL=0` DNS rebinding attacks.
#[derive(Debug, Clone)]
pub struct SsrfSafeResolver {
    policy: Arc<IpPolicy>,
    resolver: Arc<TokioResolver>,
}

impl SsrfSafeResolver {
    /// Construct a resolver using system DNS configuration (`TokioResolver::builder_tokio`).
    pub fn from_system_conf(policy: Arc<IpPolicy>) -> Result<Self, NetError> {
        let resolver = TokioResolver::builder_tokio()
            .map_err(|e| NetError::DnsResolutionFailed {
                host: "<system-conf>".to_string(),
                reason: e.to_string(),
            })?
            .build()
            .map_err(|e| NetError::DnsResolutionFailed {
                host: "<system-conf>".to_string(),
                reason: e.to_string(),
            })?;
        Ok(Self {
            policy,
            resolver: Arc::new(resolver),
        })
    }

    /// Construct a resolver with an explicit `TokioResolver`.
    #[must_use]
    pub fn with_resolver(policy: Arc<IpPolicy>, resolver: Arc<TokioResolver>) -> Self {
        Self { policy, resolver }
    }

    /// Borrow the underlying [`IpPolicy`].
    #[must_use]
    pub fn policy(&self) -> &Arc<IpPolicy> {
        &self.policy
    }

    /// Borrow the underlying `hickory_resolver::TokioResolver`.
    #[must_use]
    pub fn hickory(&self) -> &Arc<TokioResolver> {
        &self.resolver
    }

    /// Resolve `host` and validate **every** returned IP address against [`IpPolicy`].
    ///
    /// Fails closed if any resolved IP violates policy, preventing mixed-record fallback
    /// attacks where a malicious domain returns one public IP and one loopback/IMDS IP.
    pub async fn resolve_and_verify(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, NetError> {
        let trimmed = host.trim();
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(NetError::InvalidUrl(format!("invalid host '{host}'")));
        }

        // Handle literal and obfuscated IPs (decimal/hex/octal/IPv6/zone-id) directly without DNS.
        if let Some(ip) = parse_literal_ip(trimmed) {
            self.policy.verify_ip_for_host(ip, None)?;
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let normalized = normalize_host(trimmed);
        if normalized.is_empty() {
            return Err(NetError::InvalidUrl(format!("empty host '{host}'")));
        }
        if is_unconditionally_blocked_hostname(&normalized) {
            return Err(NetError::SsrfBlocked {
                reason: format!("hostname '{normalized}' is unconditionally blocked"),
            });
        }

        let lookup = self
            .resolver
            .lookup_ip(normalized.as_str())
            .await
            .map_err(|e| NetError::DnsResolutionFailed {
                host: normalized.clone(),
                reason: e.to_string(),
            })?;

        let mut verified = Vec::new();
        for ip in lookup.iter() {
            self.policy.verify_ip_for_host(ip, Some(&normalized))?;
            verified.push(SocketAddr::new(ip, port));
        }

        if verified.is_empty() {
            return Err(NetError::DnsResolutionFailed {
                host: normalized,
                reason: "DNS lookup returned no IP addresses".to_string(),
            });
        }

        Ok(verified)
    }
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let this = self.clone();
        Box::pin(async move {
            let addrs = this
                .resolve_and_verify(name.as_str(), 0)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Build a hardened `reqwest::Client` that enforces socket-level SSRF checks:
/// - Custom [`SsrfSafeResolver`] via `.dns_resolver(...)`
/// - Redirects disabled via `.redirect(reqwest::redirect::Policy::none())`
/// - Ambient HTTP/SOCKS environment proxies disabled via `.no_proxy()`
/// - Explicit `rustls` (`ring` + `webpki-roots` + optional custom CA/pins) TLS config
pub fn build_ssrf_safe_http_client(
    policy: Arc<IpPolicy>,
    tls_options: Option<&TlsOptions>,
    timeout: Duration,
) -> Result<reqwest::Client, NetError> {
    let resolver = SsrfSafeResolver::from_system_conf(policy)?;
    build_ssrf_safe_http_client_with_resolver(Arc::new(resolver), tls_options, timeout)
}

/// Variant of [`build_ssrf_safe_http_client`] accepting a pre-constructed [`SsrfSafeResolver`].
pub fn build_ssrf_safe_http_client_with_resolver(
    resolver: Arc<SsrfSafeResolver>,
    tls_options: Option<&TlsOptions>,
    timeout: Duration,
) -> Result<reqwest::Client, NetError> {
    let default_tls = TlsOptions::new();
    let tls_cfg = build_rustls_client_config(tls_options.unwrap_or(&default_tls))?;

    reqwest::Client::builder()
        .dns_resolver(resolver)
        .redirect(RedirectPolicy::none())
        .no_proxy()
        .use_preconfigured_tls(tls_cfg)
        .timeout(timeout)
        .build()
        .map_err(|e| NetError::Http(format!("failed to build SSRF-safe reqwest client: {e}")))
}

/// Convenience wrapper pairing [`IpPolicy::verify_url`] with a hardened `reqwest::Client`
/// so callers cannot accidentally forget Vector #1 (raw IP literal pre-validation).
#[derive(Debug, Clone)]
pub struct SsrfSafeHttpClient {
    policy: Arc<IpPolicy>,
    client: reqwest::Client,
}

impl SsrfSafeHttpClient {
    /// Construct a new [`SsrfSafeHttpClient`].
    pub fn new(
        policy: Arc<IpPolicy>,
        tls_options: Option<&TlsOptions>,
        timeout: Duration,
    ) -> Result<Self, NetError> {
        let client = build_ssrf_safe_http_client(Arc::clone(&policy), tls_options, timeout)?;
        Ok(Self { policy, client })
    }

    /// Construct from an existing [`SsrfSafeResolver`].
    pub fn with_resolver(
        resolver: Arc<SsrfSafeResolver>,
        tls_options: Option<&TlsOptions>,
        timeout: Duration,
    ) -> Result<Self, NetError> {
        let policy = Arc::clone(resolver.policy());
        let client = build_ssrf_safe_http_client_with_resolver(resolver, tls_options, timeout)?;
        Ok(Self { policy, client })
    }

    /// Borrow the underlying [`IpPolicy`].
    #[must_use]
    pub fn policy(&self) -> &Arc<IpPolicy> {
        &self.policy
    }

    /// Borrow the underlying hardened `reqwest::Client`.
    #[must_use]
    pub fn inner(&self) -> &reqwest::Client {
        &self.client
    }

    /// Verify `url` against [`IpPolicy::verify_url`] and prepare a `GET` request.
    pub fn get(&self, url: &Url) -> Result<reqwest::RequestBuilder, NetError> {
        self.request(reqwest::Method::GET, url)
    }

    /// Verify `url` against [`IpPolicy::verify_url`] and prepare a `POST` request.
    pub fn post(&self, url: &Url) -> Result<reqwest::RequestBuilder, NetError> {
        self.request(reqwest::Method::POST, url)
    }

    /// Verify `url` against [`IpPolicy::verify_url`] and prepare a request with any HTTP method.
    pub fn request(
        &self,
        method: reqwest::Method,
        url: &Url,
    ) -> Result<reqwest::RequestBuilder, NetError> {
        self.policy.verify_url(url)?;
        Ok(self.client.request(method, url.clone()))
    }
}
