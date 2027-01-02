#![allow(clippy::expect_used, clippy::unwrap_used)]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use rcgen::generate_simple_self_signed;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use url::Url;

use runtime_net::{
    IpPolicy, NetError, ProxyCredentials, SsrfSafeHttpClient, SsrfSafeResolver, TlsOptions,
    build_rustls_client_config, build_tls_connector, ensure_pre_tls_buffer_empty,
    happy_eyeballs_connect_with_stagger, http_connect_tunnel, interleave_v6_v4,
    sha256_fingerprint_hex, socks5h_tunnel,
};

#[test]
fn ssrf_verify_url_blocks_raw_ip_literals_and_obfuscated_encodings() {
    let policy = IpPolicy::strict();

    let blocked_urls = [
        "http://127.0.0.1/",
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://[fe80::1]/",
        "http://[fd00:ec2::254]/",
        "http://2130706433/", // Decimal 127.0.0.1 parsed by `url`
        "http://0x7f000001/", // Hex 127.0.0.1 parsed by `url`
        "http://0.0.0.0/",
        "http://localhost/secret",
        "http://sub.localhost/secret",
        "http://metadata.google.internal/computeMetadata/v1/",
    ];

    for raw in blocked_urls {
        let parsed = Url::parse(raw).expect("valid URL syntax");
        let err = policy.verify_url(&parsed).expect_err(raw);
        assert!(
            matches!(err, NetError::SsrfBlocked { .. }),
            "expected SsrfBlocked for {raw}, got {err:?}"
        );
    }
}

#[test]
fn ssrf_verify_url_rejects_embedded_credentials_and_non_http_schemes() {
    let policy = IpPolicy::strict();

    for raw in [
        "https://user:pass@example.com/hook",
        "https://user@example.com/hook",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "gopher://example.com:70/",
    ] {
        let parsed = Url::parse(raw).expect("valid URL syntax");
        let err = policy.verify_url(&parsed).expect_err(raw);
        assert!(
            matches!(err, NetError::SsrfBlocked { .. }),
            "expected SsrfBlocked for {raw}, got {err:?}"
        );
    }

    let ok = Url::parse("https://hooks.example.com/v1/mail").expect("valid URL");
    assert!(policy.verify_url(&ok).is_ok());

    let https_only = IpPolicy::strict().https_only();
    let http_url = Url::parse("http://hooks.example.com/v1/mail").expect("valid URL");
    assert!(matches!(
        https_only.verify_url(&http_url),
        Err(NetError::SsrfBlocked { .. })
    ));
}

#[test]
fn ssrf_canonicalizes_ipv4_mapped_nat64_6to4_and_teredo() {
    let policy = IpPolicy::strict();

    // IPv4-mapped IPv6 IMDS (`::ffff:169.254.169.254`)
    let mapped_imds: IpAddr = "::ffff:169.254.169.254".parse().expect("valid IPv6");
    assert!(matches!(
        policy.verify_ip(mapped_imds),
        Err(NetError::SsrfBlocked { .. })
    ));

    // NAT64 well-known `64:ff9b::/96` embedding 169.254.169.254 (`a9fe:a9fe`)
    let nat64_imds: IpAddr = "64:ff9b::a9fe:a9fe".parse().expect("valid IPv6");
    assert!(matches!(
        policy.verify_ip(nat64_imds),
        Err(NetError::SsrfBlocked { .. })
    ));

    // NAT64 local-use `64:ff9b:1::/48` embedding 10.0.0.1
    let nat64_local: IpAddr = "64:ff9b:1::a00:1".parse().expect("valid IPv6");
    assert!(matches!(
        policy.verify_ip(nat64_local),
        Err(NetError::SsrfBlocked { .. })
    ));

    // 6to4 `2002::/16` embedding 169.254.169.254 (`2002:a9fe:a9fe::1`)
    let six_to_four_imds: IpAddr = "2002:a9fe:a9fe::1".parse().expect("valid IPv6");
    assert!(matches!(
        policy.verify_ip(six_to_four_imds),
        Err(NetError::SsrfBlocked { .. })
    ));

    // Teredo `2001:0000::/32` with XOR-obfuscated client IP 169.254.169.254:
    // !169 = 0x56, !254 = 0x01 -> 0x5601:5601
    let teredo_imds: IpAddr = "2001:0000:4136:e378:8000:63bf:5601:5601"
        .parse()
        .expect("valid IPv6");
    assert!(matches!(
        policy.verify_ip(teredo_imds),
        Err(NetError::SsrfBlocked { .. })
    ));

    // Public global unicast addresses pass
    let public_v4: IpAddr = "93.184.216.34".parse().expect("valid IPv4");
    let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946"
        .parse()
        .expect("valid IPv6");
    assert!(policy.verify_ip(public_v4).is_ok());
    assert!(policy.verify_ip(public_v6).is_ok());
}

#[test]
fn ssrf_lan_cidr_and_host_allowlist_never_override_unconditional_blocks() {
    let lan_cidr: IpNet = "192.168.1.0/24".parse().expect("valid CIDR");
    let ts_cidr: IpNet = "100.64.0.0/10".parse().expect("valid CIDR");
    let ula_cidr: IpNet = "fc00::/7".parse().expect("valid CIDR");
    // Even if someone mistakenly puts loopback/IMDS in allowed_internal_cidrs, it MUST stay blocked.
    let bad_loopback_cidr: IpNet = "127.0.0.0/8".parse().expect("valid CIDR");
    let bad_imds_cidr: IpNet = "169.254.0.0/16".parse().expect("valid CIDR");

    let strict = IpPolicy::strict();
    assert!(
        strict
            .verify_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)))
            .is_err()
    );
    assert!(
        strict
            .verify_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 12, 34)))
            .is_err()
    );
    assert!(
        strict
            .verify_ip("fd12:3456:789a::1".parse().expect("valid"))
            .is_err()
    );

    let policy = IpPolicy::strict()
        .with_allowed_internal_cidr(lan_cidr)
        .with_allowed_internal_cidr(ts_cidr)
        .with_allowed_internal_cidr(ula_cidr)
        .with_allowed_internal_cidr(bad_loopback_cidr)
        .with_allowed_internal_cidr(bad_imds_cidr)
        .with_allowed_host("mail-agent.internal.lan");

    // Allowlisted internal CIDRs pass
    assert!(
        policy
            .verify_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)))
            .is_ok()
    );
    assert!(
        policy
            .verify_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 12, 34)))
            .is_ok()
    );
    assert!(
        policy
            .verify_ip("fd12:3456:789a::1".parse().expect("valid"))
            .is_ok()
    );

    // Allowlisted host permits RFC 1918 10/8 even without CIDR
    assert!(
        policy
            .verify_ip_for_host(
                IpAddr::V4(Ipv4Addr::new(10, 0, 5, 9)),
                Some("mail-agent.internal.lan")
            )
            .is_ok()
    );
    // Unlisted RFC 1918 without host match remains blocked
    assert!(
        policy
            .verify_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 5, 9)))
            .is_err()
    );

    // Unconditional blocks cannot be overridden by CIDR/host allowlists.
    assert!(policy.verify_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_err());
    assert!(
        policy
            .verify_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
            .is_err()
    );
    assert!(
        policy
            .verify_ip("fd00:ec2::254".parse().expect("AWS IPv6 IMDS"))
            .is_err()
    );
    assert!(
        policy
            .verify_ip_for_host(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Some("mail-agent.internal.lan")
            )
            .is_err()
    );
    assert!(policy.verify_ip(IpAddr::V4(Ipv4Addr::BROADCAST)).is_err());
    assert!(
        policy
            .verify_ip(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)))
            .is_err()
    );
}

#[test]
fn ssrf_safe_http_client_blocks_raw_ip_before_dispatch() {
    let client =
        SsrfSafeHttpClient::new(Arc::new(IpPolicy::strict()), None, Duration::from_secs(5))
            .expect("build client");
    let imds = Url::parse("http://[::ffff:169.254.169.254]/latest/meta-data/").expect("valid");
    let err = client.get(&imds).expect_err("must reject raw IP literal");
    assert!(matches!(err, NetError::SsrfBlocked { .. }));
}

#[test]
fn happy_eyeballs_interleaves_v6_before_v4() {
    let v4_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    let v4_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), 443);
    let v4_3 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443);
    let v6_1 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)),
        443,
    );
    let v6_2 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 2)),
        443,
    );

    let ordered = interleave_v6_v4(&[v4_1, v4_2, v6_1, v4_3, v6_2]);
    assert_eq!(ordered, vec![v6_1, v4_1, v6_2, v4_2, v4_3]);
}

#[tokio::test]
async fn happy_eyeballs_connect_enables_tcp_nodelay_and_fails_over() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let live_addr = listener.local_addr().expect("local addr");

    // Pick a closed port to exercise failover alongside live listener.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind temp");
    let dead_addr = closed_listener.local_addr().expect("dead addr");
    drop(closed_listener);

    let accept_task = tokio::spawn(async move {
        let (_sock, _) = listener.accept().await.expect("accept");
    });

    let stream = happy_eyeballs_connect_with_stagger(
        &[dead_addr, live_addr],
        Duration::from_secs(3),
        Duration::from_millis(50),
    )
    .await
    .expect("should fail over to live_addr");

    assert!(stream.nodelay().expect("read nodelay"));
    accept_task.await.expect("accept task done");
}

#[tokio::test]
async fn http_connect_tunnel_preserves_coalesced_imap_greeting_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock proxy");
    let proxy_addr = listener.local_addr().expect("proxy addr");

    let expected_greeting = b"* OK IMAP4rev2 Ready\r\n";

    let server_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept proxy client");
        let mut req_buf = vec![0u8; 512];
        let n = sock.read(&mut req_buf).await.expect("read CONNECT request");
        let req_str = std::str::from_utf8(&req_buf[..n]).expect("utf8");
        assert!(req_str.starts_with("CONNECT imap.example.com:993 HTTP/1.1\r\n"));
        assert!(req_str.contains("Proxy-Authorization: Basic "));

        // Coalesce proxy 200 OK and IMAP greeting into a single TCP write.
        let mut coalesced = Vec::new();
        coalesced.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
        coalesced.extend_from_slice(expected_greeting);
        sock.write_all(&coalesced).await.expect("write coalesced");
        sock.flush().await.expect("flush");
    });

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect proxy");
    let creds = ProxyCredentials {
        username: "alice".to_string(),
        password: "secret".to_string(),
    };

    http_connect_tunnel(
        &mut client,
        "imap.example.com",
        993,
        Some(&creds),
        Duration::from_secs(3),
    )
    .await
    .expect("CONNECT succeeds");

    let mut greeting_buf = vec![0u8; expected_greeting.len()];
    client
        .read_exact(&mut greeting_buf)
        .await
        .expect("read preserved IMAP greeting");
    assert_eq!(greeting_buf.as_slice(), expected_greeting);

    server_task.await.expect("server done");
}

#[tokio::test]
async fn http_connect_tunnel_rejects_non_200_and_header_injection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let proxy_addr = listener.local_addr().expect("addr");

    let server_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 256];
        let _ = sock.read(&mut buf).await.expect("read");
        sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .expect("write 407");
    });

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let err = http_connect_tunnel(
        &mut client,
        "imap.example.com",
        993,
        None,
        Duration::from_secs(3),
    )
    .await
    .expect_err("407 must fail");
    assert!(matches!(err, NetError::ProxyTunnelFailed(_)));
    server_task.await.expect("done");

    // CRLF injection in target_host rejected before touching stream
    let (mut a, _b) = tokio::io::duplex(64);
    let inj = http_connect_tunnel(
        &mut a,
        "imap.example.com\r\nX-Injected: yes",
        993,
        None,
        Duration::from_secs(1),
    )
    .await
    .expect_err("CRLF host must be rejected");
    assert!(matches!(inj, NetError::ProxyTunnelFailed(_)));
}

#[tokio::test]
async fn socks5h_tunnel_uses_domain_atyp_and_preserves_pop3_greeting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let proxy_addr = listener.local_addr().expect("addr");
    let expected_greeting = b"+OK Dovecot ready.\r\n";

    let server_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");

        // 1. Greeting: version 5, 2 methods (0x00, 0x02)
        let mut greet = [0u8; 4];
        sock.read_exact(&mut greet).await.expect("read greet");
        assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
        sock.write_all(&[0x05, 0x02])
            .await
            .expect("choose user/pass");

        // 2. RFC 1929 auth
        let mut ver_ulen = [0u8; 2];
        sock.read_exact(&mut ver_ulen).await.expect("read ver/ulen");
        assert_eq!(ver_ulen[0], 0x01);
        let mut u = vec![0u8; usize::from(ver_ulen[1])];
        sock.read_exact(&mut u).await.expect("read user");
        let mut plen = [0u8; 1];
        sock.read_exact(&mut plen).await.expect("read plen");
        let mut p = vec![0u8; usize::from(plen[0])];
        sock.read_exact(&mut p).await.expect("read pass");
        assert_eq!(u, b"socksuser");
        assert_eq!(p, b"sockspass");
        sock.write_all(&[0x01, 0x00]).await.expect("auth ok");

        // 3. CONNECT request must use ATYP 0x03 (domain name -> socks5h)
        let mut head = [0u8; 5];
        sock.read_exact(&mut head).await.expect("read connect head");
        assert_eq!(&head[0..4], &[0x05, 0x01, 0x00, 0x03]);
        let mut domain = vec![0u8; usize::from(head[4])];
        sock.read_exact(&mut domain).await.expect("read domain");
        let mut port_bytes = [0u8; 2];
        sock.read_exact(&mut port_bytes).await.expect("read port");
        assert_eq!(domain, b"pop.mail.example.com");
        assert_eq!(u16::from_be_bytes(port_bytes), 995);

        // Coalesce SOCKS5 success reply + POP3 greeting in one TCP write
        let mut coalesced = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00];
        coalesced.extend_from_slice(expected_greeting);
        sock.write_all(&coalesced).await.expect("write coalesced");
        sock.flush().await.expect("flush");
    });

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let creds = ProxyCredentials {
        username: "socksuser".to_string(),
        password: "sockspass".to_string(),
    };
    socks5h_tunnel(
        &mut client,
        "pop.mail.example.com",
        995,
        Some(&creds),
        Duration::from_secs(3),
    )
    .await
    .expect("socks5h succeeds");

    let mut greeting = vec![0u8; expected_greeting.len()];
    client
        .read_exact(&mut greeting)
        .await
        .expect("read coalesced POP3 greeting");
    assert_eq!(greeting.as_slice(), expected_greeting);

    server_task.await.expect("server done");
}

#[test]
fn cve_2021_3618_pre_starttls_guard_rejects_trailing_bytes() {
    assert!(ensure_pre_tls_buffer_empty(&[]).is_ok());

    let injected = b"a002 LOGIN attacker secret\r\n";
    let err = ensure_pre_tls_buffer_empty(injected).expect_err("must reject trailing bytes");
    assert!(matches!(
        err,
        NetError::PreTlsInjectionDetected { trailing_bytes } if trailing_bytes == injected.len()
    ));
}

#[tokio::test]
async fn tls_custom_ca_pem_and_pinned_sha256_handshake_verification() {
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).expect("generate cert");
    let cert_der = cert.cert.der().clone();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let fingerprint = sha256_fingerprint_hex(cert_der.as_ref());

    // rustls 0.23.48+ marks `ring::default_provider` deprecated; runtime-net builds with `ring` only.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    async fn try_handshake(
        acceptor: TlsAcceptor,
        options: &TlsOptions,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let srv = tokio::spawn(async move {
            if let Ok((sock, _)) = listener.accept().await
                && let Ok(mut tls) = acceptor.accept(sock).await
            {
                let _ = tls.write_all(b"HELLO").await;
                let _ = tls.shutdown().await;
            }
        });

        let connector = build_tls_connector(options)?;
        let stream = TcpStream::connect(addr).await?;
        let sni = ServerName::try_from("localhost".to_string())?;
        let mut tls_stream = connector.connect(sni, stream).await?;
        let mut buf = [0u8; 5];
        tls_stream.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"HELLO");
        let _ = srv.await;
        Ok(())
    }

    // 1. Matching SHA-256 fingerprint pin succeeds (formatted with colons & uppercase)
    let formatted_pin = fingerprint
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).expect("ascii").to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(":");
    let pinned_opts = TlsOptions::new().with_pinned_sha256(formatted_pin);
    assert!(try_handshake(acceptor.clone(), &pinned_opts).await.is_ok());

    // 2. Wrong SHA-256 fingerprint pin fails
    let wrong_pin = "0".repeat(64);
    let wrong_opts = TlsOptions::new().with_pinned_sha256(wrong_pin);
    assert!(try_handshake(acceptor.clone(), &wrong_opts).await.is_err());

    // 3. Custom CA PEM trusts the self-signed cert
    let custom_ca_opts = TlsOptions::new().with_custom_ca_pem(cert_pem);
    assert!(build_rustls_client_config(&custom_ca_opts).is_ok());
    assert!(try_handshake(acceptor, &custom_ca_opts).await.is_ok());
}

#[tokio::test]
async fn ssrf_blocks_ipv4_compatible_siit_site_local_obfuscated_resolver_and_normalizes_hosts() {
    let strict = IpPolicy::strict();

    // Deprecated IPv4-compatible IPv6, SIIT ::ffff:0:0:0/96, and deprecated site-local fec0::/10
    for addr_str in [
        "::169.254.169.254",
        "::127.0.0.1",
        "::ffff:0:169.254.169.254",
        "fec0::1",
    ] {
        let ip: IpAddr = addr_str.parse().expect("valid IPv6");
        assert!(
            matches!(strict.verify_ip(ip), Err(NetError::SsrfBlocked { .. })),
            "expected SsrfBlocked for {addr_str}"
        );
    }

    for raw_url in [
        "http://[::169.254.169.254]/latest/meta-data/",
        "http://[::ffff:0:169.254.169.254]/latest/meta-data/",
        "http://[fec0::1]/",
        "http://LOCALHOST./secret",
    ] {
        let url = Url::parse(raw_url).expect("valid URL");
        assert!(
            matches!(strict.verify_url(&url), Err(NetError::SsrfBlocked { .. })),
            "expected SsrfBlocked for {raw_url}"
        );
    }

    // Host normalization handles uppercase, trailing dots, and :port suffixes,
    // while unconditionally blocked hostnames remain blocked even if allowlisted.
    let policy = IpPolicy::strict()
        .with_allowed_host("MAIL-AGENT.INTERNAL.LAN.:8443")
        .with_allowed_host("localhost");
    assert!(
        policy
            .verify_ip_for_host(
                IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
                Some("mail-agent.internal.lan")
            )
            .is_ok()
    );
    assert!(
        policy
            .verify_ip_for_host(
                IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
                Some("MAIL-AGENT.INTERNAL.LAN.:443")
            )
            .is_ok()
    );
    assert!(matches!(
        policy.verify_ip_for_host(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)), Some("LOCALHOST.")),
        Err(NetError::SsrfBlocked { .. })
    ));

    // SsrfSafeResolver::resolve_and_verify catches obfuscated IPv4, zone IDs, and padded literals
    let resolver = SsrfSafeResolver::from_system_conf(Arc::new(strict)).expect("resolver");
    for bad_host in [
        "2130706433",
        "0x7f000001",
        " 127.0.0.1 ",
        "fe80::1%en0",
        "::169.254.169.254",
    ] {
        let err = resolver
            .resolve_and_verify(bad_host, 443)
            .await
            .expect_err(bad_host);
        assert!(
            matches!(err, NetError::SsrfBlocked { .. }),
            "expected SsrfBlocked for {bad_host}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn http_connect_tunnel_enforces_header_size_cap_and_rejects_authority_smuggling() {
    // Oversized proxy response (> 16 KiB without \r\n\r\n) must be terminated immediately (DoS guard).
    let (mut client, mut proxy) = tokio::io::duplex(32 * 1024);
    let server = tokio::spawn(async move {
        let mut req = [0u8; 256];
        let _ = proxy.read(&mut req).await;
        let junk = vec![b'A'; 20 * 1024];
        let _ = proxy.write_all(&junk).await;
    });

    let err = http_connect_tunnel(
        &mut client,
        "imap.example.com",
        993,
        None,
        Duration::from_secs(2),
    )
    .await
    .expect_err("oversized CONNECT headers must fail");
    assert!(matches!(err, NetError::ProxyTunnelFailed(_)));
    let _ = server.await;

    // Port smuggling, path smuggling, and zero port rejected before touching the stream.
    let (mut a, _b) = tokio::io::duplex(64);
    for (host, port) in [
        ("imap.example.com:993", 443),
        ("imap.example.com/evil", 993),
        ("user@imap.example.com", 993),
        ("imap.example.com", 0),
    ] {
        let err = http_connect_tunnel(&mut a, host, port, None, Duration::from_secs(1))
            .await
            .expect_err(host);
        assert!(matches!(err, NetError::ProxyTunnelFailed(_)));
    }
}

#[test]
fn ip_policy_verify_https_or_allowlisted_normalizes_trailing_dots_and_blocks_http() {
    use runtime_net::OutboundUrlError;
    use url::Url;

    let mut policy = IpPolicy::strict();
    policy.allowed_hosts.push("Peer.Internal.Lan.".to_owned());

    assert!(policy.is_host_allowlisted("peer.internal.lan"));
    assert!(policy.is_host_allowlisted("PEER.INTERNAL.LAN."));
    assert!(policy.is_host_allowlisted("peer.internal.lan:8080"));
    assert!(!policy.is_host_allowlisted("other.internal.lan"));

    // HTTPS allowed for normal hosts, still SSRF-checked for loopback.
    assert!(
        policy
            .verify_https_or_allowlisted(&Url::parse("https://api.example.com/hook").unwrap())
            .is_ok()
    );
    assert!(matches!(
        policy.verify_https_or_allowlisted(&Url::parse("https://127.0.0.1/hook").unwrap()),
        Err(OutboundUrlError::SsrfBlocked(NetError::SsrfBlocked { .. }))
    ));

    // HTTP allowed ONLY when allow_http_scheme == true AND host is allowlisted.
    assert!(
        policy
            .verify_https_or_allowlisted(&Url::parse("http://peer.internal.lan./hook").unwrap())
            .is_ok()
    );
    assert!(matches!(
        policy.verify_https_or_allowlisted(&Url::parse("http://public.example.com/hook").unwrap()),
        Err(OutboundUrlError::HttpsRequired { .. })
    ));
    assert!(matches!(
        policy.verify_https_or_allowlisted(&Url::parse("http://127.0.0.1/hook").unwrap()),
        Err(OutboundUrlError::SsrfBlocked(NetError::SsrfBlocked { .. }))
    ));
    assert!(matches!(
        policy.verify_https_or_allowlisted(&Url::parse("ftp://peer.internal.lan/hook").unwrap()),
        Err(OutboundUrlError::UnsupportedScheme { .. })
    ));

    // When allow_http_scheme is false, even allowlisted hosts reject http:// with HttpsRequired.
    let https_only = policy.https_only();
    assert!(matches!(
        https_only
            .verify_https_or_allowlisted(&Url::parse("http://peer.internal.lan/hook").unwrap()),
        Err(OutboundUrlError::HttpsRequired { .. })
    ));
}
