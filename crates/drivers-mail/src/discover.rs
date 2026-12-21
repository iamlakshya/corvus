//! Clean-room mail provider autodiscovery for Corvus.
//!
//! Resolves an email address into recommended protocol, endpoints, TLS security mode,
//! and authentication hints using a layered, SSRF-safe pipeline:
//! 1. Strict email & DNS domain validation (rejecting whitespace, control chars, malformed domains).
//! 2. Built-in well-known provider table (`gmail.com`, `outlook.com`, `fastmail.com`,
//!    `icloud.com`, `proton.me`, `yahoo.com`, and aliases).
//! 3. DNS MX host suffix mapping (Google Workspace, Microsoft 365, Fastmail, iCloud, Proton).
//! 4. RFC 8620 `https://{domain}/.well-known/jmap` session probe.
//! 5. Domain-hosted Mozilla Autoconfig XML (`/.well-known/autoconfig/mail/config-v1.1.xml`,
//!    `https://autoconfig.{domain}/mail/config-v1.1.xml`) and Mozilla/Thunderbird ISPDB
//!    (`https://autoconfig.thunderbird.net/v1.1/{domain}`), parsed with `runtime-net`'s
//!    bounded, XXE-safe RFC 8314 XML parser (`<= 256 KiB`).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use engine::{DriverError, DriverResult};
use runtime_net::autoconfig::{
    AutoconfigDnsLookup, HickoryAutoconfigDns, MAX_AUTOCONFIG_XML_BYTES, MOZILLA_ISPDB_BASE_URL,
    MailProtocol, SocketSecurity, parse_autoconfig_xml,
};
use runtime_net::http_util::{HttpUtilError, read_bounded_bytes};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use serde::{Deserialize, Serialize};
use url::Url;

/// Hard response-size cap for remote autoconfig, ISPDB, and `/.well-known/jmap` fetches (256 KiB).
pub const MAX_DISCOVERY_RESPONSE_BYTES: usize = MAX_AUTOCONFIG_XML_BYTES;

/// Canonical primary protocol recommendation produced by provider discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedProtocol {
    GmailRest,
    GraphRest,
    Jmap,
    ImapSmtp,
}

/// Transport encryption mode for a discovered endpoint (RFC 8314 — cleartext forbidden).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    ImplicitTls,
    StartTls,
}

/// Recommended authentication mechanism hint for onboarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethodHint {
    OAuth2,
    Password,
    AppPassword,
    BridgePassword,
}

/// Provenance indicating which discovery stage produced the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    WellKnownTable,
    MxRecord,
    JmapWellKnown,
    DomainAutoconfig,
    MozillaIspdb,
}

/// Individual protocol endpoint returned as part of [`ProviderDiscovery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    /// Wire protocol identifier (`"gmail_rest"`, `"graph_rest"`, `"jmap"`, `"imap"`, `"smtp"`, `"pop3"`).
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_hint: Option<String>,
    pub auth_methods: Vec<AuthMethodHint>,
}

/// Complete clean-room provider autodiscovery output suitable for REST/CLI onboarding flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderDiscovery {
    pub email: String,
    pub domain: String,
    pub provider_id: String,
    pub display_name: String,
    pub recommended_protocol: RecommendedProtocol,
    pub supported_protocols: Vec<RecommendedProtocol>,
    pub endpoints: Vec<DiscoveredEndpoint>,
    pub auth_methods: Vec<AuthMethodHint>,
    pub source: DiscoverySource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup_hint: Option<String>,
}

/// Injectable network & DNS transport used by [`discover_provider`].
#[async_trait]
pub trait DiscoveryTransport: Send + Sync {
    /// Fetches bounded response bytes (`<= MAX_DISCOVERY_RESPONSE_BYTES`) from `url`.
    ///
    /// Returns `Ok(None)` when the endpoint returns `404 Not Found` / `410 Gone`.
    async fn fetch_bytes(&self, url: &Url) -> DriverResult<Option<Vec<u8>>>;

    /// Resolves DNS MX exchange hostnames (ascending preference order) for `domain`.
    async fn resolve_mx(&self, domain: &str) -> DriverResult<Vec<String>>;
}

/// Production [`DiscoveryTransport`] backed by [`EndpointRuntime`]'s SSRF-safe HTTP client
/// and `hickory-resolver` MX lookup (automatically skipping local DNS when a proxy is set).
#[derive(Clone)]
pub struct DefaultDiscoveryTransport {
    runtime: Arc<EndpointRuntime>,
}

impl std::fmt::Debug for DefaultDiscoveryTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultDiscoveryTransport")
            .field("proxy_configured", &self.runtime.proxy().is_some())
            .finish()
    }
}

impl DefaultDiscoveryTransport {
    /// Wraps an existing [`EndpointRuntime`].
    #[must_use]
    pub const fn new(runtime: Arc<EndpointRuntime>) -> Self {
        Self { runtime }
    }

    /// Creates a [`DefaultDiscoveryTransport`] using default strict SSRF policies.
    pub fn from_default_runtime() -> DriverResult<Self> {
        let runtime =
            EndpointRuntime::new(EndpointRuntimeConfig::default()).map_err(DriverError::from)?;
        Ok(Self::new(Arc::new(runtime)))
    }
}

#[async_trait]
impl DiscoveryTransport for DefaultDiscoveryTransport {
    async fn fetch_bytes(&self, url: &Url) -> DriverResult<Option<Vec<u8>>> {
        if url.scheme() != "https" {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "discovery fetch requires https:// URL, got '{}'",
                    url.scheme()
                ),
            });
        }
        let safe_target = format!("{}{}", url.origin().ascii_serialization(), url.path());
        let req = self
            .runtime
            .http_client()
            .get(url)
            .map_err(DriverError::from)?;
        let resp = req.send().await.map_err(|err| DriverError::Transport {
            detail: format!(
                "discovery HTTP fetch failed for {safe_target}: {}",
                err.without_url()
            ),
        })?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::GONE {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(DriverError::Transport {
                detail: format!(
                    "discovery HTTP status {} for {safe_target}",
                    status.as_u16()
                ),
            });
        }

        let bytes = read_bounded_bytes(resp, MAX_DISCOVERY_RESPONSE_BYTES)
            .await
            .map_err(|err| match err {
                HttpUtilError::ResponseTooLarge { limit } => DriverError::InvalidInput {
                    detail: format!(
                        "discovery response from {safe_target} exceeded maximum size of {limit} bytes"
                    ),
                },
                other => DriverError::Transport {
                    detail: format!("failed reading discovery body from {safe_target}: {other}"),
                },
            })?;
        Ok(Some(bytes))
    }

    async fn resolve_mx(&self, domain: &str) -> DriverResult<Vec<String>> {
        if self.runtime.proxy().is_some() {
            return Ok(Vec::new());
        }
        let dns = HickoryAutoconfigDns::new(Arc::clone(self.runtime.resolver().hickory()));
        let records = dns.lookup_mx(domain).await.map_err(DriverError::from)?;
        Ok(records.into_iter().map(|r| r.exchange).collect())
    }
}

/// Offline / deterministic [`DiscoveryTransport`] backed by static HTTP and MX maps.
#[derive(Debug, Clone, Default)]
pub struct StaticDiscoveryTransport {
    http_responses: BTreeMap<String, Vec<u8>>,
    mx_records: BTreeMap<String, Vec<String>>,
}

impl StaticDiscoveryTransport {
    /// Creates an empty offline transport (only built-in well-known entries match).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an exact URL -> response bytes fixture.
    #[must_use]
    pub fn with_http_response(mut self, url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        self.http_responses.insert(url.into(), body.into());
        self
    }

    /// Registers DNS MX hostnames (preference-ordered) for `domain`.
    #[must_use]
    pub fn with_mx_records<I, S>(mut self, domain: impl Into<String>, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let key = normalize_domain(&domain.into());
        self.mx_records
            .insert(key, hosts.into_iter().map(Into::into).collect());
        self
    }
}

#[async_trait]
impl DiscoveryTransport for StaticDiscoveryTransport {
    async fn fetch_bytes(&self, url: &Url) -> DriverResult<Option<Vec<u8>>> {
        Ok(self.http_responses.get(url.as_str()).cloned())
    }

    async fn resolve_mx(&self, domain: &str) -> DriverResult<Vec<String>> {
        let key = normalize_domain(domain);
        Ok(self.mx_records.get(&key).cloned().unwrap_or_default())
    }
}

/// Parses and validates an email address into `(normalized_email, normalized_domain)`.
///
/// Strictly rejects control characters, whitespace anywhere, missing or duplicate `@`,
/// empty local-parts, and malformed DNS domain labels.
pub fn parse_discovery_email(email: &str) -> DriverResult<(String, String)> {
    if email.is_empty()
        || email
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b.is_ascii_control())
        || email.chars().any(char::is_whitespace)
    {
        return Err(DriverError::InvalidInput {
            detail: "email address must not be empty or contain whitespace or control characters"
                .to_owned(),
        });
    }

    let (local, raw_domain) = email
        .split_once('@')
        .ok_or_else(|| DriverError::InvalidInput {
            detail: "email address must contain '@'".to_owned(),
        })?;
    if local.is_empty() || raw_domain.contains('@') {
        return Err(DriverError::InvalidInput {
            detail: "email address has empty local-part or multiple '@' symbols".to_owned(),
        });
    }

    let domain = normalize_domain(raw_domain);
    if !is_valid_dns_domain(&domain) {
        return Err(DriverError::InvalidInput {
            detail: format!("invalid email domain '{raw_domain}'"),
        });
    }

    Ok((format!("{local}@{domain}"), domain))
}

/// Looks up a domain in the built-in offline well-known provider table.
#[must_use]
pub fn discover_well_known(domain: &str) -> Option<ProviderDiscovery> {
    let normalized = normalize_domain(domain);
    match normalized.as_str() {
        "gmail.com" | "googlemail.com" => Some(gmail_discovery(
            "",
            &normalized,
            DiscoverySource::WellKnownTable,
        )),
        "outlook.com" | "hotmail.com" | "live.com" | "office365.com" => Some(
            microsoft_365_discovery("", &normalized, DiscoverySource::WellKnownTable),
        ),
        "fastmail.com" | "fastmail.fm" => Some(fastmail_discovery(
            "",
            &normalized,
            DiscoverySource::WellKnownTable,
        )),
        "icloud.com" | "me.com" | "mac.com" => Some(icloud_discovery(
            "",
            &normalized,
            DiscoverySource::WellKnownTable,
        )),
        "proton.me" | "protonmail.com" | "pm.me" | "protonmail.ch" => Some(proton_discovery(
            "",
            &normalized,
            DiscoverySource::WellKnownTable,
        )),
        "yahoo.com" | "ymail.com" => Some(yahoo_discovery(
            "",
            &normalized,
            DiscoverySource::WellKnownTable,
        )),
        _ => None,
    }
}

/// Parses Mozilla/Thunderbird ISPDB autoconfig XML (`<clientConfig><emailProvider>`) into
/// [`DiscoveredEndpoint`] entries using `runtime-net`'s XXE-safe, depth-bounded, RFC 8314
/// TLS-enforcing XML parser.
pub fn parse_ispdb_xml(xml_bytes: &[u8], email: &str) -> DriverResult<Vec<DiscoveredEndpoint>> {
    if xml_bytes.len() > MAX_DISCOVERY_RESPONSE_BYTES {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "autoconfig XML payload ({} bytes) exceeds maximum limit of {} bytes",
                xml_bytes.len(),
                MAX_DISCOVERY_RESPONSE_BYTES
            ),
        });
    }
    let servers =
        parse_autoconfig_xml(xml_bytes, email).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to parse autoconfig/ISPDB XML: {err}"),
        })?;
    if servers.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "autoconfig/ISPDB XML contained no valid TLS or STARTTLS mail servers"
                .to_owned(),
        });
    }

    let endpoints = servers
        .into_iter()
        .map(|srv| {
            let protocol = match srv.protocol {
                MailProtocol::Imap => "imap",
                MailProtocol::Smtp => "smtp",
                MailProtocol::Pop3 => "pop3",
                MailProtocol::Jmap => "jmap",
            }
            .to_owned();
            let tls = match srv.security {
                SocketSecurity::Tls => TlsMode::ImplicitTls,
                SocketSecurity::Starttls => TlsMode::StartTls,
            };
            let url = (srv.protocol == MailProtocol::Jmap).then(|| {
                if srv.port == 443 {
                    format!("https://{}/.well-known/jmap", srv.hostname)
                } else {
                    format!("https://{}:{}/.well-known/jmap", srv.hostname, srv.port)
                }
            });
            DiscoveredEndpoint {
                protocol,
                host: srv.hostname,
                port: srv.port,
                tls,
                url,
                username_hint: srv.username,
                auth_methods: map_auth_hints(&srv.authentication),
            }
        })
        .collect();
    Ok(endpoints)
}

/// Runs clean-room provider autodiscovery for `email` using `transport`.
pub async fn discover_provider(
    email: &str,
    transport: &dyn DiscoveryTransport,
) -> Result<ProviderDiscovery, DriverError> {
    let (normalized_email, domain) = parse_discovery_email(email)?;

    // 1. Built-in well-known consumer/hosted domains (zero network I/O).
    if let Some(mut known) = discover_well_known(&domain) {
        known.email = normalized_email;
        return Ok(known);
    }

    // 2. DNS MX suffix matching for custom corporate domains hosted on major suites.
    if let Ok(mx_hosts) = transport.resolve_mx(&domain).await
        && let Some(mx_match) = match_mx_hosts(&normalized_email, &domain, &mx_hosts)
    {
        return Ok(mx_match);
    }

    // 3. RFC 8620 `https://{domain}/.well-known/jmap` probe.
    let jmap_url = build_https_url(&format!("https://{domain}/.well-known/jmap"))?;
    if let Some(bytes) = fetch_optional_checked(transport, &jmap_url).await?
        && let Some(discovery) =
            try_parse_jmap_session(&normalized_email, &domain, &jmap_url, &bytes)
    {
        return Ok(discovery);
    }

    // 4. Domain-hosted autoconfig XML and Mozilla/Thunderbird ISPDB XML.
    let xml_candidates = [
        (
            build_https_url(&format!(
                "https://{domain}/.well-known/autoconfig/mail/config-v1.1.xml"
            ))?,
            DiscoverySource::DomainAutoconfig,
        ),
        (
            build_https_url(&format!("https://autoconfig.{domain}/mail/config-v1.1.xml"))?,
            DiscoverySource::DomainAutoconfig,
        ),
        (
            build_https_url(&format!("{MOZILLA_ISPDB_BASE_URL}/{domain}"))?,
            DiscoverySource::MozillaIspdb,
        ),
    ];

    let mut last_parse_err: Option<DriverError> = None;
    for (url, source) in xml_candidates {
        let Some(xml_bytes) = fetch_optional_checked(transport, &url).await? else {
            continue;
        };
        match parse_ispdb_xml(&xml_bytes, &normalized_email) {
            Ok(endpoints) => {
                return Ok(discovery_from_xml_endpoints(
                    &normalized_email,
                    &domain,
                    endpoints,
                    source,
                ));
            }
            Err(err) => {
                last_parse_err = Some(err);
            }
        }
    }

    if let Some(parse_err) = last_parse_err {
        return Err(parse_err);
    }

    Err(DriverError::NotFound {
        resource: "mail_provider",
        id: domain,
    })
}

async fn fetch_optional_checked(
    transport: &dyn DiscoveryTransport,
    url: &Url,
) -> DriverResult<Option<Vec<u8>>> {
    let maybe_bytes = match transport.fetch_bytes(url).await {
        Ok(opt) => opt,
        // Surface SSRF or size-limit violations immediately; tolerate transient miss on individual probe.
        Err(err @ DriverError::InvalidInput { .. }) => return Err(err),
        Err(_) => return Ok(None),
    };
    if let Some(ref bytes) = maybe_bytes
        && bytes.len() > MAX_DISCOVERY_RESPONSE_BYTES
    {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "discovery response from '{}' ({} bytes) exceeds maximum limit of {} bytes",
                url.origin().ascii_serialization(),
                bytes.len(),
                MAX_DISCOVERY_RESPONSE_BYTES
            ),
        });
    }
    Ok(maybe_bytes)
}

fn try_parse_jmap_session(
    email: &str,
    domain: &str,
    session_url: &Url,
    bytes: &[u8],
) -> Option<ProviderDiscovery> {
    let json: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let api_url_str = json.get("apiUrl")?.as_str()?.trim();
    let api_url = Url::parse(api_url_str).ok()?;
    if api_url.scheme() != "https" {
        return None;
    }
    let host = api_url.host_str()?.to_ascii_lowercase();
    let port = api_url.port_or_known_default().unwrap_or(443);

    Some(ProviderDiscovery {
        email: email.to_owned(),
        domain: domain.to_owned(),
        provider_id: format!("jmap:{domain}"),
        display_name: format!("JMAP ({domain})"),
        recommended_protocol: RecommendedProtocol::Jmap,
        supported_protocols: vec![RecommendedProtocol::Jmap],
        endpoints: vec![DiscoveredEndpoint {
            protocol: "jmap".to_owned(),
            host,
            port,
            tls: TlsMode::ImplicitTls,
            url: Some(session_url.as_str().to_owned()),
            username_hint: Some(email.to_owned()),
            auth_methods: vec![AuthMethodHint::OAuth2, AuthMethodHint::Password],
        }],
        auth_methods: vec![AuthMethodHint::OAuth2, AuthMethodHint::Password],
        source: DiscoverySource::JmapWellKnown,
        setup_hint: None,
    })
}

fn discovery_from_xml_endpoints(
    email: &str,
    domain: &str,
    endpoints: Vec<DiscoveredEndpoint>,
    source: DiscoverySource,
) -> ProviderDiscovery {
    let has_jmap = endpoints.iter().any(|e| e.protocol == "jmap");
    let has_imap_or_smtp = endpoints
        .iter()
        .any(|e| e.protocol == "imap" || e.protocol == "smtp");

    let mut supported_protocols = Vec::new();
    if has_jmap {
        supported_protocols.push(RecommendedProtocol::Jmap);
    }
    if has_imap_or_smtp || supported_protocols.is_empty() {
        supported_protocols.push(RecommendedProtocol::ImapSmtp);
    }
    let recommended_protocol = supported_protocols[0];

    let mut auth_methods = Vec::new();
    for ep in &endpoints {
        for &method in &ep.auth_methods {
            if !auth_methods.contains(&method) {
                auth_methods.push(method);
            }
        }
    }
    if auth_methods.is_empty() {
        auth_methods.push(AuthMethodHint::Password);
    }

    ProviderDiscovery {
        email: email.to_owned(),
        domain: domain.to_owned(),
        provider_id: domain.to_owned(),
        display_name: domain.to_owned(),
        recommended_protocol,
        supported_protocols,
        endpoints,
        auth_methods,
        source,
        setup_hint: None,
    }
}

fn match_mx_hosts(email: &str, domain: &str, mx_hosts: &[String]) -> Option<ProviderDiscovery> {
    for raw_host in mx_hosts {
        let host = normalize_domain(raw_host);
        if host.is_empty() {
            continue;
        }
        if host_matches_suffix(&host, "google.com") || host_matches_suffix(&host, "googlemail.com")
        {
            return Some(gmail_discovery(email, domain, DiscoverySource::MxRecord));
        }
        if host_matches_suffix(&host, "mail.protection.outlook.com")
            || host_matches_suffix(&host, "outlook.com")
        {
            return Some(microsoft_365_discovery(
                email,
                domain,
                DiscoverySource::MxRecord,
            ));
        }
        if host_matches_suffix(&host, "messagingengine.com") {
            return Some(fastmail_discovery(email, domain, DiscoverySource::MxRecord));
        }
        if host_matches_suffix(&host, "mail.icloud.com") {
            return Some(icloud_discovery(email, domain, DiscoverySource::MxRecord));
        }
        if host_matches_suffix(&host, "protonmail.ch") {
            return Some(proton_discovery(email, domain, DiscoverySource::MxRecord));
        }
    }
    None
}

fn host_matches_suffix(host: &str, suffix: &str) -> bool {
    let h = normalize_domain(host);
    let s = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
    h == s || h.ends_with(&format!(".{s}"))
}

fn map_auth_hints(raw_methods: &[String]) -> Vec<AuthMethodHint> {
    let mut hints = Vec::new();
    for raw in raw_methods {
        let mapped = match raw.trim().to_ascii_lowercase().as_str() {
            "oauth2" => Some(AuthMethodHint::OAuth2),
            "password-cleartext" | "password-encrypted" | "plain" | "login" => {
                Some(AuthMethodHint::Password)
            }
            _ => None,
        };
        if let Some(hint) = mapped
            && !hints.contains(&hint)
        {
            hints.push(hint);
        }
    }
    if hints.is_empty() {
        hints.push(AuthMethodHint::Password);
    }
    hints
}

fn build_https_url(raw: &str) -> DriverResult<Url> {
    Url::parse(raw).map_err(|err| DriverError::InvalidInput {
        detail: format!("failed to construct discovery URL '{raw}': {err}"),
    })
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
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

fn gmail_discovery(email: &str, domain: &str, source: DiscoverySource) -> ProviderDiscovery {
    let is_workspace = !matches!(domain, "gmail.com" | "googlemail.com");
    ProviderDiscovery {
        email: email.to_owned(),
        domain: domain.to_owned(),
        provider_id: if is_workspace {
            "google_workspace".to_owned()
        } else {
            "gmail".to_owned()
        },
        display_name: if is_workspace {
            "Google Workspace (Gmail)".to_owned()
        } else {
            "Gmail".to_owned()
        },
        recommended_protocol: RecommendedProtocol::GmailRest,
        supported_protocols: vec![
            RecommendedProtocol::GmailRest,
            RecommendedProtocol::ImapSmtp,
        ],
        endpoints: vec![
            DiscoveredEndpoint {
                protocol: "gmail_rest".to_owned(),
                host: "gmail.googleapis.com".to_owned(),
                port: 443,
                tls: TlsMode::ImplicitTls,
                url: Some("https://gmail.googleapis.com/gmail/v1".to_owned()),
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::OAuth2],
            },
            DiscoveredEndpoint {
                protocol: "imap".to_owned(),
                host: "imap.gmail.com".to_owned(),
                port: 993,
                tls: TlsMode::ImplicitTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::OAuth2],
            },
            DiscoveredEndpoint {
                protocol: "smtp".to_owned(),
                host: "smtp.gmail.com".to_owned(),
                port: 465,
                tls: TlsMode::ImplicitTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::OAuth2],
            },
        ],
        auth_methods: vec![AuthMethodHint::OAuth2],
        source,
        setup_hint: None,
    }
}

fn microsoft_365_discovery(
    email: &str,
    domain: &str,
    source: DiscoverySource,
) -> ProviderDiscovery {
    ProviderDiscovery {
        email: email.to_owned(),
        domain: domain.to_owned(),
        provider_id: "microsoft_365".to_owned(),
        display_name: "Outlook / Microsoft 365".to_owned(),
        recommended_protocol: RecommendedProtocol::GraphRest,
        supported_protocols: vec![
            RecommendedProtocol::GraphRest,
            RecommendedProtocol::ImapSmtp,
        ],
        endpoints: vec![
            DiscoveredEndpoint {
                protocol: "graph_rest".to_owned(),
                host: "graph.microsoft.com".to_owned(),
                port: 443,
                tls: TlsMode::ImplicitTls,
                url: Some("https://graph.microsoft.com/v1.0".to_owned()),
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::OAuth2],
            },
            DiscoveredEndpoint {
                protocol: "imap".to_owned(),
                host: "outlook.office365.com".to_owned(),
                port: 993,
                tls: TlsMode::ImplicitTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::OAuth2],
            },
            DiscoveredEndpoint {
                protocol: "smtp".to_owned(),
                host: "smtp.office365.com".to_owned(),
                port: 587,
                tls: TlsMode::StartTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::OAuth2],
            },
        ],
        auth_methods: vec![AuthMethodHint::OAuth2],
        source,
        setup_hint: None,
    }
}

fn fastmail_discovery(email: &str, domain: &str, source: DiscoverySource) -> ProviderDiscovery {
    ProviderDiscovery {
        email: email.to_owned(),
        domain: domain.to_owned(),
        provider_id: "fastmail".to_owned(),
        display_name: "Fastmail".to_owned(),
        recommended_protocol: RecommendedProtocol::Jmap,
        supported_protocols: vec![RecommendedProtocol::Jmap, RecommendedProtocol::ImapSmtp],
        endpoints: vec![
            DiscoveredEndpoint {
                protocol: "jmap".to_owned(),
                host: "api.fastmail.com".to_owned(),
                port: 443,
                tls: TlsMode::ImplicitTls,
                url: Some("https://api.fastmail.com/jmap/session".to_owned()),
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::OAuth2, AuthMethodHint::AppPassword],
            },
            DiscoveredEndpoint {
                protocol: "imap".to_owned(),
                host: "imap.fastmail.com".to_owned(),
                port: 993,
                tls: TlsMode::ImplicitTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::AppPassword],
            },
            DiscoveredEndpoint {
                protocol: "smtp".to_owned(),
                host: "smtp.fastmail.com".to_owned(),
                port: 465,
                tls: TlsMode::ImplicitTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::AppPassword],
            },
        ],
        auth_methods: vec![AuthMethodHint::OAuth2, AuthMethodHint::AppPassword],
        source,
        setup_hint: None,
    }
}

fn icloud_discovery(email: &str, domain: &str, source: DiscoverySource) -> ProviderDiscovery {
    ProviderDiscovery {
        email: email.to_owned(),
        domain: domain.to_owned(),
        provider_id: "icloud".to_owned(),
        display_name: "iCloud Mail".to_owned(),
        recommended_protocol: RecommendedProtocol::ImapSmtp,
        supported_protocols: vec![RecommendedProtocol::ImapSmtp],
        endpoints: vec![
            DiscoveredEndpoint {
                protocol: "imap".to_owned(),
                host: "imap.mail.me.com".to_owned(),
                port: 993,
                tls: TlsMode::ImplicitTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::AppPassword],
            },
            DiscoveredEndpoint {
                protocol: "smtp".to_owned(),
                host: "smtp.mail.me.com".to_owned(),
                port: 587,
                tls: TlsMode::StartTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::AppPassword],
            },
        ],
        auth_methods: vec![AuthMethodHint::AppPassword],
        source,
        setup_hint: Some(
            "Generate an app-specific password in your Apple Account security settings.".to_owned(),
        ),
    }
}

fn proton_discovery(email: &str, domain: &str, source: DiscoverySource) -> ProviderDiscovery {
    ProviderDiscovery {
        email: email.to_owned(),
        domain: domain.to_owned(),
        provider_id: "proton_bridge".to_owned(),
        display_name: "Proton Mail (Bridge)".to_owned(),
        recommended_protocol: RecommendedProtocol::ImapSmtp,
        supported_protocols: vec![RecommendedProtocol::ImapSmtp],
        endpoints: vec![
            DiscoveredEndpoint {
                protocol: "imap".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: 1143,
                tls: TlsMode::StartTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::BridgePassword],
            },
            DiscoveredEndpoint {
                protocol: "smtp".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: 1025,
                tls: TlsMode::StartTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::BridgePassword],
            },
        ],
        auth_methods: vec![AuthMethodHint::BridgePassword],
        source,
        setup_hint: Some(
            "Requires Proton Mail Bridge running locally; use the Bridge-generated password."
                .to_owned(),
        ),
    }
}

fn yahoo_discovery(email: &str, domain: &str, source: DiscoverySource) -> ProviderDiscovery {
    ProviderDiscovery {
        email: email.to_owned(),
        domain: domain.to_owned(),
        provider_id: "yahoo".to_owned(),
        display_name: "Yahoo Mail".to_owned(),
        recommended_protocol: RecommendedProtocol::ImapSmtp,
        supported_protocols: vec![RecommendedProtocol::ImapSmtp],
        endpoints: vec![
            DiscoveredEndpoint {
                protocol: "imap".to_owned(),
                host: "imap.mail.yahoo.com".to_owned(),
                port: 993,
                tls: TlsMode::ImplicitTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::OAuth2, AuthMethodHint::AppPassword],
            },
            DiscoveredEndpoint {
                protocol: "smtp".to_owned(),
                host: "smtp.mail.yahoo.com".to_owned(),
                port: 465,
                tls: TlsMode::ImplicitTls,
                url: None,
                username_hint: (!email.is_empty()).then(|| email.to_owned()),
                auth_methods: vec![AuthMethodHint::OAuth2, AuthMethodHint::AppPassword],
            },
        ],
        auth_methods: vec![AuthMethodHint::OAuth2, AuthMethodHint::AppPassword],
        source,
        setup_hint: Some(
            "Sign in with OAuth2 or generate a Yahoo app password for IMAP/SMTP access.".to_owned(),
        ),
    }
}
