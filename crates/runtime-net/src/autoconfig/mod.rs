//! Concurrent mail server autodiscovery (`.well-known`, Mozilla ISPDB, MX + `psl`,
//! and RFC 6764 DNS SRV) with a bounded, XXE-safe `quick-xml` v1.1 parser and
//! RFC 8314 TLS preference enforcement.

mod discovery;
mod xml;

use serde::{Deserialize, Serialize};

use crate::error::NetError;

pub use discovery::{
    AutoconfigDiscoverer, AutoconfigDnsLookup, AutoconfigHttpFetcher, HickoryAutoconfigDns,
    MOZILLA_ISPDB_BASE_URL, SsrfAutoconfigFetcher,
};
pub use xml::{
    MAX_AUTOCONFIG_XML_BYTES, MAX_AUTOCONFIG_XML_DEPTH, expand_autoconfig_template,
    parse_autoconfig_xml,
};

/// Supported mail server protocols discovered via autoconfig or RFC 6764 SRV.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MailProtocol {
    /// IMAP4rev1 / IMAP4rev2.
    Imap,
    /// POP3.
    Pop3,
    /// SMTP submission.
    Smtp,
    /// JMAP (RFC 8620/8621).
    Jmap,
}

/// Transport security mode (RFC 8314). Cleartext is unconditionally rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketSecurity {
    /// Implicit TLS (RFC 8314 preferred: ports 993, 465, 995, 443).
    Tls,
    /// Explicit STARTTLS upgrade (ports 143, 587, 110).
    Starttls,
}

/// Discovered mail server endpoint candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredServer {
    /// Protocol (`imap`, `pop3`, `smtp`, `jmap`).
    pub protocol: MailProtocol,
    /// Server hostname.
    pub hostname: String,
    /// TCP port.
    pub port: u16,
    /// Required transport encryption (`Tls` preferred over `Starttls`; plain rejected).
    pub security: SocketSecurity,
    /// Expanded login username if provided by autoconfig XML.
    pub username: Option<String>,
    /// Authentication mechanisms advertised (e.g. `OAuth2`, `password-cleartext`).
    pub authentication: Vec<String>,
}

/// Provenance source for an autoconfig discovery result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoconfigSource {
    /// `https://{domain}/.well-known/autoconfig/mail/config-v1.1.xml`.
    WellKnownHttps,
    /// `https://autoconfig.{domain}/mail/config-v1.1.xml`.
    AutoconfigSubdomainHttps,
    /// Direct lookup in Mozilla ISPDB (`https://autoconfig.thunderbird.net/v1.1/{domain}`).
    MozillaIspdbDirect,
    /// RFC 6764 DNS SRV records pointing within the same registrable domain.
    DnsSrvSameDomain,
    /// RFC 6764 DNS SRV records pointing to a different registrable domain (untrusted).
    DnsSrvCrossDomain,
    /// DNS MX -> PSL registrable domain -> Mozilla ISPDB lookup (untrusted).
    MxDerivedIspdb,
    /// Plaintext `http://autoconfig.{domain}/mail/config-v1.1.xml` fallback (untrusted).
    AutoconfigHttpFallback,
}

/// Final autoconfig discovery result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoconfigResult {
    /// Provenance source that produced these server candidates.
    pub source: AutoconfigSource,
    /// Whether this result is cryptographically/domain-aligned trusted.
    /// `false` for HTTP fallbacks, MX-derived lookups, or cross-domain SRV targets
    /// (requiring explicit user confirmation before credential use).
    pub trusted: bool,
    /// Discovered servers ordered by protocol and RFC 8314 security preference (`Tls` before `Starttls`).
    pub servers: Vec<DiscoveredServer>,
}

/// DNS MX record entry used by autoconfig discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxRecord {
    /// MX preference (lower is higher priority).
    pub preference: u16,
    /// Mail exchange hostname.
    pub exchange: String,
}

/// DNS SRV record entry used by RFC 6764 discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    /// SRV priority (lower is higher priority).
    pub priority: u16,
    /// SRV weight.
    pub weight: u16,
    /// Service port.
    pub port: u16,
    /// Target hostname (`"."` indicates service not offered).
    pub target: String,
}

/// Extract the registrable domain (eTLD+1) from a hostname using the Public Suffix List (`psl`).
///
/// Examples:
/// - `"mx.mail.co.uk"` -> `Some("mail.co.uk")`
/// - `"ASPMX.L.GOOGLE.COM."` -> `Some("google.com")`
#[must_use]
pub fn extract_registrable_domain(host: &str) -> Option<String> {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    psl::domain_str(&normalized).map(ToString::to_string)
}

/// Split an email address into `(local_part, domain)`, rejecting malformed or
/// URL-injectable domains (path separators, query strings, credentials, control bytes).
pub fn split_email_address(email: &str) -> Result<(String, String), NetError> {
    let trimmed = email.trim();
    let (local, raw_domain) = trimmed.rsplit_once('@').ok_or_else(|| {
        NetError::AutoconfigError(format!("invalid email address '{email}': missing '@'"))
    })?;
    let domain = raw_domain.trim_end_matches('.').to_ascii_lowercase();
    if local.is_empty()
        || local
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || !is_valid_dns_domain(&domain)
    {
        return Err(NetError::AutoconfigError(format!(
            "invalid email address '{email}'"
        )));
    }
    Ok((local.to_string(), domain))
}

fn is_valid_dns_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub(crate) fn sort_servers_rfc8314(servers: &mut [DiscoveredServer]) {
    servers.sort_by(|a, b| {
        a.protocol
            .cmp(&b.protocol)
            .then_with(|| a.security.cmp(&b.security))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.hostname.cmp(&b.hostname))
    });
}
