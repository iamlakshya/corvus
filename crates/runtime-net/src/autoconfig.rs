//! Concurrent mail server autodiscovery (`.well-known`, Mozilla ISPDB, MX + `psl`,
//! and RFC 6764 DNS SRV) with a bounded, XXE-safe `quick-xml` v1.1 parser and
//! RFC 8314 TLS preference enforcement.

use std::sync::Arc;

use async_trait::async_trait;
use hickory_resolver::TokioResolver;
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::NetError;
use crate::ssrf::SsrfSafeHttpClient;

/// Maximum permitted XML document size for Mozilla Autoconfig v1.1 (256 KiB).
pub const MAX_AUTOCONFIG_XML_BYTES: usize = 256 * 1024;

/// Maximum permitted XML element nesting depth.
pub const MAX_AUTOCONFIG_XML_DEPTH: usize = 16;

/// Default Mozilla ISPDB base URL.
pub const MOZILLA_ISPDB_BASE_URL: &str = "https://autoconfig.thunderbird.net/v1.1";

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

/// Split an email address into `(local_part, domain)`.
pub fn split_email_address(email: &str) -> Result<(String, String), NetError> {
    let trimmed = email.trim();
    let (local, domain) = trimmed.rsplit_once('@').ok_or_else(|| {
        NetError::AutoconfigError(format!("invalid email address '{email}': missing '@'"))
    })?;
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if local.is_empty() || domain.is_empty() || !domain.contains('.') {
        return Err(NetError::AutoconfigError(format!(
            "invalid email address '{email}'"
        )));
    }
    Ok((local.to_string(), domain))
}

/// Expand Mozilla Autoconfig v1.1 username template placeholders:
/// `%EMAILADDRESS%`, `%EMAILLOCALPART%`, and `%EMAILDOMAIN%`.
#[must_use]
pub fn expand_autoconfig_template(
    template: &str,
    email: &str,
    local: &str,
    domain: &str,
) -> String {
    template
        .replace("%EMAILADDRESS%", email)
        .replace("%EMAILLOCALPART%", local)
        .replace("%EMAILDOMAIN%", domain)
}

/// Parse Mozilla Autoconfig v1.1 XML with strict security bounds:
/// - Enforces payload size `<= 256 KiB`
/// - Enforces XML nesting depth `<= 16`
/// - Rejects any `<!DOCTYPE ...>` declaration (XXE / entity-expansion protection)
/// - Expands `%EMAILADDRESS%`, `%EMAILLOCALPART%`, `%EMAILDOMAIN%`
/// - Enforces RFC 8314: accepts `SSL`/`TLS` and `STARTTLS`, drops/rejects cleartext,
///   and sorts `Tls` strictly ahead of `Starttls`.
pub fn parse_autoconfig_xml(
    xml_bytes: &[u8],
    email: &str,
) -> Result<Vec<DiscoveredServer>, NetError> {
    if xml_bytes.len() > MAX_AUTOCONFIG_XML_BYTES {
        return Err(NetError::XmlSecurityViolation(format!(
            "autoconfig XML size {} exceeds limit of {} bytes",
            xml_bytes.len(),
            MAX_AUTOCONFIG_XML_BYTES
        )));
    }

    let (local_part, domain) = split_email_address(email)?;
    let full_email = format!("{local_part}@{domain}");

    let mut reader = Reader::from_reader(xml_bytes);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::new();
    let mut depth: usize = 0;

    #[derive(Default)]
    struct ServerBuilder {
        protocol: Option<MailProtocol>,
        hostname: Option<String>,
        port: Option<u16>,
        socket_type: Option<String>,
        username: Option<String>,
        authentication: Vec<String>,
    }

    let mut current_server: Option<ServerBuilder> = None;
    let mut current_field: Option<String> = None;
    let mut servers = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(NetError::XmlSecurityViolation(
                    "XML DOCTYPE declarations are forbidden (XXE protection)".to_string(),
                ));
            }
            Ok(Event::Start(ref e)) => {
                depth += 1;
                if depth > MAX_AUTOCONFIG_XML_DEPTH {
                    return Err(NetError::XmlSecurityViolation(format!(
                        "XML nesting depth {depth} exceeds limit of {MAX_AUTOCONFIG_XML_DEPTH}"
                    )));
                }

                let tag_name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                if tag_name == "incomingserver" || tag_name == "outgoingserver" {
                    let mut proto: Option<MailProtocol> = None;
                    for attr_res in e.attributes() {
                        let attr = attr_res.map_err(|err| {
                            NetError::AutoconfigError(format!("invalid XML attribute: {err}"))
                        })?;
                        if attr.key.as_ref().eq_ignore_ascii_case(b"type") {
                            let val = String::from_utf8_lossy(&attr.value).to_ascii_lowercase();
                            proto = match val.as_str() {
                                "imap" => Some(MailProtocol::Imap),
                                "pop3" => Some(MailProtocol::Pop3),
                                "smtp" => Some(MailProtocol::Smtp),
                                "jmap" => Some(MailProtocol::Jmap),
                                _ => None,
                            };
                        }
                    }
                    if proto.is_some() {
                        current_server = Some(ServerBuilder {
                            protocol: proto,
                            ..ServerBuilder::default()
                        });
                    }
                } else if current_server.is_some() {
                    current_field = Some(tag_name);
                }
            }
            Ok(Event::Empty(ref e)) => {
                if depth + 1 > MAX_AUTOCONFIG_XML_DEPTH {
                    return Err(NetError::XmlSecurityViolation(format!(
                        "XML nesting depth {} exceeds limit of {MAX_AUTOCONFIG_XML_DEPTH}",
                        depth + 1
                    )));
                }
                let _ = e;
            }
            Ok(Event::Text(ref e)) => {
                if let (Some(builder), Some(field)) =
                    (current_server.as_mut(), current_field.as_deref())
                {
                    let text = e
                        .unescape()
                        .map_err(|err| {
                            NetError::AutoconfigError(format!("XML text unescape error: {err}"))
                        })?
                        .trim()
                        .to_string();

                    if !text.is_empty() {
                        match field {
                            "hostname" => {
                                builder.hostname = Some(
                                    expand_autoconfig_template(
                                        &text,
                                        &full_email,
                                        &local_part,
                                        &domain,
                                    )
                                    .trim_end_matches('.')
                                    .to_ascii_lowercase(),
                                );
                            }
                            "port" => {
                                if let Ok(p) = text.parse::<u16>() {
                                    builder.port = Some(p);
                                }
                            }
                            "sockettype" => {
                                builder.socket_type = Some(text.to_ascii_uppercase());
                            }
                            "username" => {
                                builder.username = Some(expand_autoconfig_template(
                                    &text,
                                    &full_email,
                                    &local_part,
                                    &domain,
                                ));
                            }
                            "authentication" => {
                                builder.authentication.push(text);
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                let tag_name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                if tag_name == "incomingserver" || tag_name == "outgoingserver" {
                    if let Some(builder) = current_server.take()
                        && let (Some(protocol), Some(hostname), Some(port), Some(socket_type)) = (
                            builder.protocol,
                            builder.hostname,
                            builder.port,
                            builder.socket_type,
                        )
                    {
                        // RFC 8314: Accept SSL/TLS and STARTTLS only; reject plain cleartext.
                        let security = match socket_type.as_str() {
                            "SSL" | "TLS" => Some(SocketSecurity::Tls),
                            "STARTTLS" => Some(SocketSecurity::Starttls),
                            _ => None, // Reject "plain", "none", or unknown cleartext modes
                        };
                        if let Some(sec) = security
                            && !hostname.is_empty()
                            && port > 0
                        {
                            servers.push(DiscoveredServer {
                                protocol,
                                hostname,
                                port,
                                security: sec,
                                username: builder.username,
                                authentication: builder.authentication,
                            });
                        }
                    }
                    current_field = None;
                } else {
                    current_field = None;
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(NetError::AutoconfigError(format!(
                    "malformed autoconfig XML: {err}"
                )));
            }
            _ => {}
        }
        buf.clear();
    }

    sort_servers_rfc8314(&mut servers);
    Ok(servers)
}

fn sort_servers_rfc8314(servers: &mut [DiscoveredServer]) {
    servers.sort_by(|a, b| {
        a.protocol
            .cmp(&b.protocol)
            .then_with(|| a.security.cmp(&b.security))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.hostname.cmp(&b.hostname))
    });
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

/// Injectable HTTP fetcher trait for autoconfig XML retrieval.
#[async_trait]
pub trait AutoconfigHttpFetcher: Send + Sync {
    /// Fetch bounded XML bytes (`<= 256 KiB`) from `url`.
    async fn fetch_xml(&self, url: &Url) -> Result<Vec<u8>, NetError>;
}

/// Production [`AutoconfigHttpFetcher`] backed by [`SsrfSafeHttpClient`].
#[derive(Debug, Clone)]
pub struct SsrfAutoconfigFetcher {
    client: SsrfSafeHttpClient,
}

impl SsrfAutoconfigFetcher {
    /// Wrap an [`SsrfSafeHttpClient`].
    #[must_use]
    pub fn new(client: SsrfSafeHttpClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl AutoconfigHttpFetcher for SsrfAutoconfigFetcher {
    async fn fetch_xml(&self, url: &Url) -> Result<Vec<u8>, NetError> {
        let resp = self
            .client
            .get(url)?
            .send()
            .await
            .map_err(|e| NetError::Http(format!("autoconfig fetch failed for {url}: {e}")))?;

        if !resp.status().is_success() {
            return Err(NetError::AutoconfigError(format!(
                "autoconfig HTTP status {} for {url}",
                resp.status()
            )));
        }

        if let Some(len) = resp.content_length()
            && len > MAX_AUTOCONFIG_XML_BYTES as u64
        {
            return Err(NetError::XmlSecurityViolation(format!(
                "autoconfig response Content-Length {len} exceeds {MAX_AUTOCONFIG_XML_BYTES} bytes"
            )));
        }

        let mut resp = resp;
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| NetError::Http(format!("failed reading autoconfig body: {e}")))?
        {
            if out.len() + chunk.len() > MAX_AUTOCONFIG_XML_BYTES {
                return Err(NetError::XmlSecurityViolation(format!(
                    "autoconfig response body exceeded {MAX_AUTOCONFIG_XML_BYTES} bytes"
                )));
            }
            out.extend_from_slice(&chunk);
        }

        Ok(out)
    }
}

/// Injectable DNS lookup trait for MX and RFC 6764 SRV discovery.
#[async_trait]
pub trait AutoconfigDnsLookup: Send + Sync {
    /// Resolve MX records for `domain`.
    async fn lookup_mx(&self, domain: &str) -> Result<Vec<MxRecord>, NetError>;
    /// Resolve SRV records for `name` (e.g. `_imaps._tcp.example.com.`).
    async fn lookup_srv(&self, name: &str) -> Result<Vec<SrvRecord>, NetError>;
}

/// Production [`AutoconfigDnsLookup`] backed by `hickory-resolver`.
#[derive(Debug, Clone)]
pub struct HickoryAutoconfigDns {
    resolver: Arc<TokioResolver>,
}

impl HickoryAutoconfigDns {
    /// Wrap a `TokioResolver`.
    #[must_use]
    pub fn new(resolver: Arc<TokioResolver>) -> Self {
        Self { resolver }
    }
}

#[async_trait]
impl AutoconfigDnsLookup for HickoryAutoconfigDns {
    async fn lookup_mx(&self, domain: &str) -> Result<Vec<MxRecord>, NetError> {
        let lookup =
            self.resolver
                .mx_lookup(domain)
                .await
                .map_err(|e| NetError::DnsResolutionFailed {
                    host: domain.to_string(),
                    reason: e.to_string(),
                })?;

        let mut records: Vec<MxRecord> = lookup
            .iter()
            .map(|mx| MxRecord {
                preference: mx.preference(),
                exchange: mx.exchange().to_utf8(),
            })
            .collect();
        records.sort_by_key(|r| r.preference);
        Ok(records)
    }

    async fn lookup_srv(&self, name: &str) -> Result<Vec<SrvRecord>, NetError> {
        let lookup =
            self.resolver
                .srv_lookup(name)
                .await
                .map_err(|e| NetError::DnsResolutionFailed {
                    host: name.to_string(),
                    reason: e.to_string(),
                })?;

        let mut records: Vec<SrvRecord> = lookup
            .iter()
            .map(|srv| SrvRecord {
                priority: srv.priority(),
                weight: srv.weight(),
                port: srv.port(),
                target: srv.target().to_utf8(),
            })
            .collect();
        records.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| b.weight.cmp(&a.weight))
        });
        Ok(records)
    }
}

/// Concurrent autodiscovery coordinator for `.well-known`, ISPDB, MX+`psl`, and RFC 6764 SRV.
#[derive(Debug, Clone)]
pub struct AutoconfigDiscoverer<F: AutoconfigHttpFetcher, D: AutoconfigDnsLookup> {
    http: Arc<F>,
    dns: Arc<D>,
    ispdb_base_url: String,
    allow_http_fallback: bool,
}

impl<F: AutoconfigHttpFetcher, D: AutoconfigDnsLookup> AutoconfigDiscoverer<F, D> {
    /// Create a new [`AutoconfigDiscoverer`].
    #[must_use]
    pub fn new(http: Arc<F>, dns: Arc<D>) -> Self {
        Self {
            http,
            dns,
            ispdb_base_url: MOZILLA_ISPDB_BASE_URL.to_string(),
            allow_http_fallback: true,
        }
    }

    /// Override the Mozilla ISPDB base URL (e.g. for local mirror or testing).
    #[must_use]
    pub fn with_ispdb_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.ispdb_base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Enable or disable the untrusted `http://autoconfig.{domain}` fallback.
    #[must_use]
    pub fn with_http_fallback(mut self, allow: bool) -> Self {
        self.allow_http_fallback = allow;
        self
    }

    /// Run concurrent autodiscovery for `email`.
    ///
    /// When `proxy_configured` is `true`, DNS MX and RFC 6764 SRV lookups are **skipped**
    /// so local DNS queries cannot leak outside the configured proxy.
    pub async fn discover(
        &self,
        email: &str,
        proxy_configured: bool,
    ) -> Result<AutoconfigResult, NetError> {
        let (_, domain) = split_email_address(email)?;

        let well_known_url = Url::parse(&format!(
            "https://{domain}/.well-known/autoconfig/mail/config-v1.1.xml"
        ))
        .map_err(|e| NetError::InvalidUrl(e.to_string()))?;

        let subdomain_https_url =
            Url::parse(&format!("https://autoconfig.{domain}/mail/config-v1.1.xml"))
                .map_err(|e| NetError::InvalidUrl(e.to_string()))?;

        let ispdb_url = Url::parse(&format!("{}/{domain}", self.ispdb_base_url))
            .map_err(|e| NetError::InvalidUrl(e.to_string()))?;

        let subdomain_http_url =
            Url::parse(&format!("http://autoconfig.{domain}/mail/config-v1.1.xml"))
                .map_err(|e| NetError::InvalidUrl(e.to_string()))?;

        let (well_known_res, sub_https_res, ispdb_res, http_fallback_res, mx_res, srv_res) = tokio::join!(
            self.fetch_and_parse(
                &well_known_url,
                email,
                AutoconfigSource::WellKnownHttps,
                true
            ),
            self.fetch_and_parse(
                &subdomain_https_url,
                email,
                AutoconfigSource::AutoconfigSubdomainHttps,
                true
            ),
            self.fetch_and_parse(
                &ispdb_url,
                email,
                AutoconfigSource::MozillaIspdbDirect,
                true
            ),
            async {
                if self.allow_http_fallback {
                    self.fetch_and_parse(
                        &subdomain_http_url,
                        email,
                        AutoconfigSource::AutoconfigHttpFallback,
                        false,
                    )
                    .await
                } else {
                    None
                }
            },
            async {
                if proxy_configured {
                    None
                } else {
                    self.discover_via_mx_ispdb(email, &domain).await
                }
            },
            async {
                if proxy_configured {
                    None
                } else {
                    self.discover_via_rfc6764_srv(&domain).await
                }
            }
        );

        // Priority order: trusted sources first, then untrusted fallbacks.
        let candidates = [
            well_known_res,
            sub_https_res,
            ispdb_res,
            srv_res.as_ref().filter(|r| r.trusted).cloned(),
            mx_res,
            srv_res.filter(|r| !r.trusted),
            http_fallback_res,
        ];

        for candidate in candidates.into_iter().flatten() {
            if !candidate.servers.is_empty() {
                return Ok(candidate);
            }
        }

        Err(NetError::AutoconfigError(format!(
            "no valid encrypted mail server configuration discovered for '{domain}'"
        )))
    }

    async fn fetch_and_parse(
        &self,
        url: &Url,
        email: &str,
        source: AutoconfigSource,
        trusted: bool,
    ) -> Option<AutoconfigResult> {
        let bytes = self.http.fetch_xml(url).await.ok()?;
        let servers = parse_autoconfig_xml(&bytes, email).ok()?;
        if servers.is_empty() {
            return None;
        }
        Some(AutoconfigResult {
            source,
            trusted,
            servers,
        })
    }

    async fn discover_via_mx_ispdb(&self, email: &str, domain: &str) -> Option<AutoconfigResult> {
        let mx_records = self.dns.lookup_mx(domain).await.ok()?;
        let top_mx = mx_records.first()?;
        let mx_reg_domain = extract_registrable_domain(&top_mx.exchange)?;

        if mx_reg_domain == domain {
            return None;
        }

        let url = Url::parse(&format!("{}/{mx_reg_domain}", self.ispdb_base_url)).ok()?;
        // MX-derived ISPDB results are always marked `trusted: false`.
        self.fetch_and_parse(&url, email, AutoconfigSource::MxDerivedIspdb, false)
            .await
    }

    async fn discover_via_rfc6764_srv(&self, domain: &str) -> Option<AutoconfigResult> {
        let queries = [
            (
                format!("_imaps._tcp.{domain}"),
                MailProtocol::Imap,
                SocketSecurity::Tls,
            ),
            (
                format!("_imap._tcp.{domain}"),
                MailProtocol::Imap,
                SocketSecurity::Starttls,
            ),
            (
                format!("_submissions._tcp.{domain}"),
                MailProtocol::Smtp,
                SocketSecurity::Tls,
            ),
            (
                format!("_submission._tcp.{domain}"),
                MailProtocol::Smtp,
                SocketSecurity::Starttls,
            ),
            (
                format!("_pop3s._tcp.{domain}"),
                MailProtocol::Pop3,
                SocketSecurity::Tls,
            ),
            (
                format!("_jmap._tcp.{domain}"),
                MailProtocol::Jmap,
                SocketSecurity::Tls,
            ),
        ];

        let email_reg_domain = extract_registrable_domain(domain);
        let mut servers = Vec::new();
        let mut all_same_domain = true;

        let (r0, r1, r2, r3, r4, r5) = tokio::join!(
            self.dns.lookup_srv(&queries[0].0),
            self.dns.lookup_srv(&queries[1].0),
            self.dns.lookup_srv(&queries[2].0),
            self.dns.lookup_srv(&queries[3].0),
            self.dns.lookup_srv(&queries[4].0),
            self.dns.lookup_srv(&queries[5].0),
        );

        let results = [r0, r1, r2, r3, r4, r5];
        for (res, (_, proto, sec)) in results.into_iter().zip(queries) {
            let Ok(records) = res else {
                continue;
            };
            for srv in records {
                let target = srv.target.trim().trim_end_matches('.').to_ascii_lowercase();
                // RFC 6764: target "." means service is decidedly not offered.
                if target.is_empty() || srv.target.trim() == "." || srv.port == 0 {
                    continue;
                }

                let target_reg = extract_registrable_domain(&target);
                if email_reg_domain.is_none() || target_reg != email_reg_domain {
                    all_same_domain = false;
                }

                servers.push(DiscoveredServer {
                    protocol: proto,
                    hostname: target,
                    port: srv.port,
                    security: sec,
                    username: None,
                    authentication: Vec::new(),
                });
            }
        }

        if servers.is_empty() {
            return None;
        }

        sort_servers_rfc8314(&mut servers);
        let source = if all_same_domain {
            AutoconfigSource::DnsSrvSameDomain
        } else {
            AutoconfigSource::DnsSrvCrossDomain
        };

        Some(AutoconfigResult {
            source,
            trusted: all_same_domain,
            servers,
        })
    }
}
