#![allow(clippy::expect_used, clippy::unwrap_used)]
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant as StdInstant};

use async_trait::async_trait;
use url::Url;

use runtime_net::{
    AutoconfigDiscoverer, AutoconfigDnsLookup, AutoconfigHttpFetcher, AutoconfigSource,
    EndpointRuntime, EndpointRuntimeConfig, HeartbeatConfig, HeartbeatWatchdog, MailProtocol,
    MxRecord, NetError, QuotaBucketConfig, SocketSecurity, SrvRecord, SyncConcurrencyLimiter,
    SyncStalenessTracker, extract_registrable_domain, parse_autoconfig_xml,
};

const SAMPLE_XML: &[u8] = br#"<clientConfig version="1.1">
  <emailProvider>
    <incomingServer type="imap">
      <hostname>imap.provider.co.uk</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
  </emailProvider>
</clientConfig>"#;

#[test]
fn autoconfig_xml_parser_expands_placeholders_enforces_rfc8314_and_rejects_plain() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="example.com">
    <incomingServer type="imap">
      <hostname>imap.%EMAILDOMAIN%</hostname>
      <port>143</port>
      <socketType>plain</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <incomingServer type="imap">
      <hostname>imap.%EMAILDOMAIN%</hostname>
      <port>143</port>
      <socketType>STARTTLS</socketType>
      <authentication>OAuth2</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <incomingServer type="imap">
      <hostname>imap.%EMAILDOMAIN%</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <authentication>OAuth2</authentication>
      <username>%EMAILLOCALPART%</username>
    </incomingServer>
    <incomingServer type="jmap">
      <hostname>api.%EMAILDOMAIN%</hostname>
      <port>443</port>
      <socketType>TLS</socketType>
      <authentication>OAuth2</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>smtp.%EMAILDOMAIN%</hostname>
      <port>465</port>
      <socketType>SSL</socketType>
      <authentication>OAuth2</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
  </emailProvider>
</clientConfig>"#;

    let servers = parse_autoconfig_xml(xml, "alice@example.com").expect("valid XML");
    assert_eq!(servers.len(), 4);

    let imaps: Vec<_> = servers
        .iter()
        .filter(|s| s.protocol == MailProtocol::Imap)
        .collect();
    assert_eq!(imaps.len(), 2);
    assert_eq!(imaps[0].security, SocketSecurity::Tls);
    assert_eq!(imaps[0].port, 993);
    assert_eq!(imaps[0].hostname, "imap.example.com");
    assert_eq!(imaps[0].username.as_deref(), Some("alice"));
    assert_eq!(imaps[1].security, SocketSecurity::Starttls);
    assert_eq!(imaps[1].port, 143);
    assert_eq!(imaps[1].username.as_deref(), Some("alice@example.com"));

    assert!(
        servers
            .iter()
            .any(|s| s.protocol == MailProtocol::Jmap && s.port == 443)
    );
    assert!(
        servers
            .iter()
            .any(|s| s.protocol == MailProtocol::Smtp && s.port == 465)
    );
}

#[test]
fn autoconfig_xml_rejects_doctype_xxe_oversize_and_excessive_depth() {
    let xxe = br#"<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<clientConfig version="1.1"><emailProvider><incomingServer type="imap"><hostname>&xxe;</hostname><port>993</port><socketType>SSL</socketType></incomingServer></emailProvider></clientConfig>"#;
    let err = parse_autoconfig_xml(xxe, "alice@example.com").expect_err("XXE must fail");
    assert!(matches!(err, NetError::XmlSecurityViolation(_)));

    let huge = vec![b' '; 256 * 1024 + 1];
    let size_err = parse_autoconfig_xml(&huge, "alice@example.com").expect_err("oversize");
    assert!(matches!(size_err, NetError::XmlSecurityViolation(_)));

    let mut deep = String::new();
    for i in 0..18 {
        deep.push_str(&format!("<n{i}>"));
    }
    for i in (0..18).rev() {
        deep.push_str(&format!("</n{i}>"));
    }
    let depth_err =
        parse_autoconfig_xml(deep.as_bytes(), "alice@example.com").expect_err("deep nesting");
    assert!(matches!(depth_err, NetError::XmlSecurityViolation(_)));
}

#[test]
fn psl_extracts_registrable_domain_for_multi_label_tlds() {
    assert_eq!(
        extract_registrable_domain("mx.mail.co.uk"),
        Some("mail.co.uk".to_string())
    );
    assert_eq!(
        extract_registrable_domain("ASPMX.L.GOOGLE.COM."),
        Some("google.com".to_string())
    );
    assert_eq!(
        extract_registrable_domain("mail.hosted.example.com.au"),
        Some("example.com.au".to_string())
    );
}

struct MockHttpFetcher {
    responses: HashMap<String, Vec<u8>>,
}

#[async_trait]
impl AutoconfigHttpFetcher for MockHttpFetcher {
    async fn fetch_xml(&self, url: &Url) -> Result<Vec<u8>, NetError> {
        self.responses
            .get(url.as_str())
            .cloned()
            .ok_or_else(|| NetError::AutoconfigError(format!("404 {url}")))
    }
}

struct MockDnsLookup {
    mx: HashMap<String, Vec<MxRecord>>,
    srv: HashMap<String, Vec<SrvRecord>>,
    calls: AtomicUsize,
}

#[async_trait]
impl AutoconfigDnsLookup for MockDnsLookup {
    async fn lookup_mx(&self, domain: &str) -> Result<Vec<MxRecord>, NetError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.mx
            .get(domain)
            .cloned()
            .ok_or_else(|| NetError::DnsResolutionFailed {
                host: domain.to_string(),
                reason: "NXDOMAIN".to_string(),
            })
    }

    async fn lookup_srv(&self, name: &str) -> Result<Vec<SrvRecord>, NetError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.srv
            .get(name)
            .cloned()
            .ok_or_else(|| NetError::DnsResolutionFailed {
                host: name.to_string(),
                reason: "NXDOMAIN".to_string(),
            })
    }
}

#[tokio::test]
async fn autoconfig_discoverer_marks_mx_and_cross_domain_srv_untrusted_and_skips_dns_on_proxy() {
    let mut responses = HashMap::new();
    responses.insert(
        "https://autoconfig.thunderbird.net/v1.1/mail.co.uk".to_string(),
        SAMPLE_XML.to_vec(),
    );
    let mut mx = HashMap::new();
    mx.insert(
        "acme.org".to_string(),
        vec![MxRecord {
            preference: 10,
            exchange: "mx1.mail.co.uk.".to_string(),
        }],
    );

    let dns = Arc::new(MockDnsLookup {
        mx,
        srv: HashMap::new(),
        calls: AtomicUsize::new(0),
    });
    let discoverer =
        AutoconfigDiscoverer::new(Arc::new(MockHttpFetcher { responses }), Arc::clone(&dns));

    // Proxy configured: skip local DNS MX/SRV lookups.
    let proxied = discoverer.discover("bob@acme.org", true).await;
    assert!(proxied.is_err());
    assert_eq!(dns.calls.load(Ordering::SeqCst), 0);

    // Without proxy, MX+PSL resolves to mail.co.uk ISPDB with trusted=false
    let mx_res = discoverer
        .discover("bob@acme.org", false)
        .await
        .expect("MX+PSL ISPDB succeeds");
    assert_eq!(mx_res.source, AutoconfigSource::MxDerivedIspdb);
    assert!(!mx_res.trusted);
    assert_eq!(mx_res.servers[0].hostname, "imap.provider.co.uk");

    let mut srv = HashMap::new();
    srv.insert(
        "_imaps._tcp.cross.example".to_string(),
        vec![SrvRecord {
            priority: 0,
            weight: 1,
            port: 993,
            target: "imap.fastmail.com.".to_string(),
        }],
    );
    srv.insert(
        "_imaps._tcp.selfhost.org".to_string(),
        vec![
            SrvRecord {
                priority: 0,
                weight: 1,
                port: 993,
                target: "mail.selfhost.org.".to_string(),
            },
            SrvRecord {
                priority: 10,
                weight: 0,
                port: 0,
                target: ".".to_string(),
            },
        ],
    );

    let srv_discoverer = AutoconfigDiscoverer::new(
        Arc::new(MockHttpFetcher {
            responses: HashMap::new(),
        }),
        Arc::new(MockDnsLookup {
            mx: HashMap::new(),
            srv,
            calls: AtomicUsize::new(0),
        }),
    );

    let cross = srv_discoverer
        .discover("alice@cross.example", false)
        .await
        .expect("cross SRV");
    assert_eq!(cross.source, AutoconfigSource::DnsSrvCrossDomain);
    assert!(!cross.trusted);

    let same = srv_discoverer
        .discover("alice@selfhost.org", false)
        .await
        .expect("same SRV");
    assert_eq!(same.source, AutoconfigSource::DnsSrvSameDomain);
    assert!(same.trusted);
    assert_eq!(same.servers.len(), 1);
}

#[tokio::test]
async fn autoconfig_discoverer_prefers_well_known_https_over_http_fallback() {
    let mut responses = HashMap::new();
    responses.insert(
        "http://autoconfig.example.org/mail/config-v1.1.xml".to_string(),
        SAMPLE_XML.to_vec(),
    );
    let dns = Arc::new(MockDnsLookup {
        mx: HashMap::new(),
        srv: HashMap::new(),
        calls: AtomicUsize::new(0),
    });

    let http_only = AutoconfigDiscoverer::new(
        Arc::new(MockHttpFetcher {
            responses: responses.clone(),
        }),
        Arc::clone(&dns),
    );
    let fallback = http_only
        .discover("alice@example.org", true)
        .await
        .expect("http fallback");
    assert_eq!(fallback.source, AutoconfigSource::AutoconfigHttpFallback);
    assert!(!fallback.trusted);

    responses.insert(
        "https://example.org/.well-known/autoconfig/mail/config-v1.1.xml".to_string(),
        SAMPLE_XML.to_vec(),
    );
    let with_https = AutoconfigDiscoverer::new(Arc::new(MockHttpFetcher { responses }), dns);
    let trusted = with_https
        .discover("alice@example.org", true)
        .await
        .expect("well-known HTTPS");
    assert_eq!(trusted.source, AutoconfigSource::WellKnownHttps);
    assert!(trusted.trusted);
}

#[test]
fn two_tier_sync_concurrency_limiter_and_staleness_tracker() {
    let limiter = SyncConcurrencyLimiter::new(3, 2);

    let a1 = limiter.try_acquire_permit("acc_a").expect("a1");
    let a2 = limiter.try_acquire_permit("acc_a").expect("a2");
    assert!(limiter.try_acquire_permit("acc_a").is_none());

    let b1 = limiter.try_acquire_permit("acc_b").expect("b1");
    assert!(limiter.try_acquire_permit("acc_b").is_none());
    assert!(limiter.try_acquire_permit("acc_c").is_none());
    assert_eq!(limiter.global().available_permits(), 0);

    drop(a1);
    assert_eq!(limiter.global().available_permits(), 1);
    let c1 = limiter.try_acquire_permit("acc_c").expect("c1");
    assert_eq!(c1.account_id(), "acc_c");
    drop((a2, b1, c1));
    assert_eq!(limiter.global().available_permits(), 3);

    let tracker = SyncStalenessTracker::new();
    let t0 = StdInstant::now();
    tracker.record_progress_at("acc_a", t0);
    tracker.record_progress_at("acc_b", t0 + Duration::from_secs(50));

    let check_time = t0 + Duration::from_secs(65);
    assert!(tracker.is_stale_at("acc_a", Duration::from_secs(60), check_time));
    assert!(!tracker.is_stale_at("acc_b", Duration::from_secs(60), check_time));

    let stale = tracker.stale_accounts_at(Duration::from_secs(60), check_time);
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].account_id, "acc_a");
}

#[tokio::test]
async fn heartbeat_watchdog_probes_tokio_runtime_on_os_thread() {
    let watchdog = HeartbeatWatchdog::start(
        tokio::runtime::Handle::current(),
        HeartbeatConfig {
            probe_interval: Duration::from_millis(20),
            stall_threshold: Duration::from_millis(500),
        },
        None,
    )
    .expect("start watchdog");

    tokio::time::sleep(Duration::from_millis(90)).await;
    let metrics = watchdog.metrics();
    assert!(metrics.probes_succeeded() >= 2);
    assert!(metrics.is_healthy());
    assert_eq!(metrics.stalls_detected(), 0);
    watchdog.stop();
}

#[tokio::test]
async fn endpoint_runtime_facade_wires_all_subsystems() {
    let runtime = EndpointRuntime::new(EndpointRuntimeConfig::default()).expect("build runtime");
    let bucket = runtime
        .register_quota_bucket("gmail:acc_01", QuotaBucketConfig::gmail_default())
        .expect("register bucket");
    assert!(bucket.try_acquire(60.0, false).await.expect("acquire"));
    assert!(runtime.quota_bucket("gmail:acc_01").is_some());

    let breaker = runtime.circuit_breaker("gmail:acc_01");
    assert!(breaker.check_allowed().is_ok());

    let permit = runtime.acquire_sync_permit("acc_01").await.expect("permit");
    runtime.staleness().record_progress(permit.account_id());
    assert!(
        !runtime
            .staleness()
            .is_stale("acc_01", Duration::from_secs(60))
    );
}

#[test]
fn autoconfig_rejects_url_injectable_email_domains() {
    for bad_email in [
        "alice@evil.com/../../admin",
        "alice@evil.com?x=.example.org",
        "alice@evil.com:443",
        "alice@-bad.example.com",
        "alice@bad..example.com",
    ] {
        let err = parse_autoconfig_xml(SAMPLE_XML, bad_email).expect_err(bad_email);
        assert!(matches!(err, NetError::AutoconfigError(_)));
    }
}

#[tokio::test]
async fn heartbeat_watchdog_drop_exits_os_thread_immediately_without_spurious_stall() {
    let stall_callbacks = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&stall_callbacks);

    let watchdog = HeartbeatWatchdog::start(
        tokio::runtime::Handle::current(),
        HeartbeatConfig {
            probe_interval: Duration::from_secs(5),
            stall_threshold: Duration::from_secs(5),
        },
        Some(Arc::new(move |_| {
            cb_count.fetch_add(1, Ordering::SeqCst);
        })),
    )
    .expect("start watchdog");

    let metrics = watchdog.metrics();
    let drop_started = StdInstant::now();
    // Drop directly (without `.stop()`) on a current-thread Tokio test runtime:
    // must wake the OS thread immediately and join without hanging for stall_threshold.
    drop(watchdog);
    assert!(
        drop_started.elapsed() < Duration::from_millis(250),
        "HeartbeatWatchdog::drop took too long: {:?}",
        drop_started.elapsed()
    );
    assert_eq!(metrics.stalls_detected(), 0);
    assert_eq!(stall_callbacks.load(Ordering::SeqCst), 0);
}
