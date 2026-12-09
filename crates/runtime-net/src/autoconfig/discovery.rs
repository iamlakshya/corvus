//! Concurrent mail autodiscovery coordinator and injectable HTTP/DNS adapters.

use std::sync::Arc;

use async_trait::async_trait;
use hickory_resolver::TokioResolver;
use url::Url;

use crate::error::NetError;
use crate::ssrf::SsrfSafeHttpClient;

use super::{
    AutoconfigResult, AutoconfigSource, DiscoveredServer, MAX_AUTOCONFIG_XML_BYTES, MailProtocol,
    MxRecord, SocketSecurity, SrvRecord, extract_registrable_domain, parse_autoconfig_xml,
    sort_servers_rfc8314, split_email_address,
};

/// Default Mozilla ISPDB base URL.
pub const MOZILLA_ISPDB_BASE_URL: &str = "https://autoconfig.thunderbird.net/v1.1";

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
        let mut resp = self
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

        let initial_cap = match resp.content_length() {
            Some(len) if len > MAX_AUTOCONFIG_XML_BYTES as u64 => {
                return Err(NetError::XmlSecurityViolation(format!(
                    "autoconfig response Content-Length {len} exceeds {MAX_AUTOCONFIG_XML_BYTES} bytes"
                )));
            }
            Some(len) => len as usize,
            None => 0,
        };

        let mut out = Vec::with_capacity(initial_cap);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| NetError::Http(format!("failed reading autoconfig body: {e}")))?
        {
            if out.len().saturating_add(chunk.len()) > MAX_AUTOCONFIG_XML_BYTES {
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
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                hickory_resolver::proto::rr::RData::MX(mx) => Some(mx),
                _ => None,
            })
            .map(|mx| MxRecord {
                preference: mx.preference,
                exchange: mx.exchange.to_utf8(),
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
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                hickory_resolver::proto::rr::RData::SRV(srv) => Some(srv),
                _ => None,
            })
            .map(|srv| SrvRecord {
                priority: srv.priority,
                weight: srv.weight,
                port: srv.port,
                target: srv.target.to_utf8(),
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

        let (srv_trusted, srv_untrusted) = match srv_res {
            Some(res) if res.trusted => (Some(res), None),
            other => (None, other),
        };

        // Priority order: trusted sources first, then untrusted fallbacks.
        let candidates = [
            well_known_res,
            sub_https_res,
            ispdb_res,
            srv_trusted,
            mx_res,
            srv_untrusted,
            http_fallback_res,
        ];

        candidates.into_iter().flatten().next().ok_or_else(|| {
            NetError::AutoconfigError(format!(
                "no valid encrypted mail server configuration discovered for '{domain}'"
            ))
        })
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
        let top_mx = mx_records
            .iter()
            .filter(|mx| !mx.exchange.trim().trim_end_matches('.').is_empty())
            .min_by_key(|mx| mx.preference)?;
        let mx_reg_domain = extract_registrable_domain(&top_mx.exchange)?;

        if mx_reg_domain == domain {
            return None;
        }

        let url = Url::parse(&format!("{}/{mx_reg_domain}", self.ispdb_base_url)).ok()?;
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
                // RFC 6764: target "." (normalized to empty) means service is not offered.
                if target.is_empty() || srv.port == 0 {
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
