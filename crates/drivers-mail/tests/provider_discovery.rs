#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use drivers_mail::{
    AuthMethodHint, DiscoverySource, MAX_DISCOVERY_RESPONSE_BYTES, RecommendedProtocol,
    StaticDiscoveryTransport, TlsMode, discover_provider, discover_well_known, parse_ispdb_xml,
};
use engine::DriverError;
use runtime_net::autoconfig::MOZILLA_ISPDB_BASE_URL;

#[tokio::test]
async fn discovers_all_built_in_well_known_providers_offline() {
    let transport = StaticDiscoveryTransport::new();

    let gmail = discover_provider("Alice@Gmail.COM", &transport)
        .await
        .unwrap();
    assert_eq!(gmail.recommended_protocol, RecommendedProtocol::GmailRest);
    assert_eq!(gmail.source, DiscoverySource::WellKnownTable);
    assert_eq!(gmail.email, "Alice@gmail.com");

    let gmail_alt = discover_well_known("googlemail.com").unwrap();
    assert_eq!(
        gmail_alt.recommended_protocol,
        RecommendedProtocol::GmailRest
    );

    for domain in ["outlook.com", "hotmail.com", "live.com", "office365.com"] {
        let ms = discover_provider(&format!("user@{domain}"), &transport)
            .await
            .unwrap();
        assert_eq!(ms.recommended_protocol, RecommendedProtocol::GraphRest);
        assert_eq!(ms.source, DiscoverySource::WellKnownTable);
    }

    let fm = discover_provider("dev@fastmail.com", &transport)
        .await
        .unwrap();
    assert_eq!(fm.recommended_protocol, RecommendedProtocol::Jmap);
    assert_eq!(
        fm.supported_protocols,
        vec![RecommendedProtocol::Jmap, RecommendedProtocol::ImapSmtp]
    );

    let icloud = discover_provider("user@icloud.com", &transport)
        .await
        .unwrap();
    assert_eq!(icloud.recommended_protocol, RecommendedProtocol::ImapSmtp);
    assert!(icloud.auth_methods.contains(&AuthMethodHint::AppPassword));

    let proton = discover_provider("privacy@proton.me", &transport)
        .await
        .unwrap();
    assert_eq!(proton.recommended_protocol, RecommendedProtocol::ImapSmtp);
    assert!(
        proton
            .auth_methods
            .contains(&AuthMethodHint::BridgePassword)
    );
    assert!(
        proton
            .setup_hint
            .as_deref()
            .is_some_and(|h| h.contains("Bridge"))
    );

    let yahoo = discover_provider("bob@yahoo.com", &transport)
        .await
        .unwrap();
    assert_eq!(yahoo.recommended_protocol, RecommendedProtocol::ImapSmtp);
}

#[tokio::test]
async fn resolves_custom_corporate_domains_via_mx_and_blocks_lookalike_suffixes() {
    let transport = StaticDiscoveryTransport::new()
        .with_mx_records("acme.io", ["ASPMX.L.GOOGLE.COM."])
        .with_mx_records("contoso.com", ["contoso-com.mail.protection.outlook.com."])
        .with_mx_records("myfast.org", ["in1-smtp.messagingengine.com."])
        .with_mx_records("spoof.test", ["mx.evilgoogle.com."]);

    let gw = discover_provider("ceo@acme.io", &transport).await.unwrap();
    assert_eq!(gw.recommended_protocol, RecommendedProtocol::GmailRest);
    assert_eq!(gw.provider_id, "google_workspace");
    assert_eq!(gw.source, DiscoverySource::MxRecord);

    let m365 = discover_provider("ops@contoso.com", &transport)
        .await
        .unwrap();
    assert_eq!(m365.recommended_protocol, RecommendedProtocol::GraphRest);
    assert_eq!(m365.source, DiscoverySource::MxRecord);

    let fm = discover_provider("me@myfast.org", &transport)
        .await
        .unwrap();
    assert_eq!(fm.recommended_protocol, RecommendedProtocol::Jmap);
    assert_eq!(fm.source, DiscoverySource::MxRecord);

    // Lookalike MX `mx.evilgoogle.com` MUST NOT match Google Workspace!
    let spoof_err = discover_provider("victim@spoof.test", &transport)
        .await
        .unwrap_err();
    assert!(matches!(spoof_err, DriverError::NotFound { .. }));
}

#[tokio::test]
async fn parses_mozilla_ispdb_xml_with_tls_and_auth_hints() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
    <clientConfig version="1.1">
      <emailProvider id="mailbox.example">
        <displayName>Mailbox Example</displayName>
        <incomingServer type="imap">
          <hostname>imap.mailbox.example</hostname>
          <port>993</port>
          <socketType>SSL</socketType>
          <authentication>OAuth2</authentication>
          <authentication>password-cleartext</authentication>
          <username>%EMAILADDRESS%</username>
        </incomingServer>
        <outgoingServer type="smtp">
          <hostname>smtp.mailbox.example</hostname>
          <port>587</port>
          <socketType>STARTTLS</socketType>
          <authentication>password-cleartext</authentication>
          <username>%EMAILADDRESS%</username>
        </outgoingServer>
      </emailProvider>
    </clientConfig>"#;

    let transport = StaticDiscoveryTransport::new().with_http_response(
        format!("{MOZILLA_ISPDB_BASE_URL}/mailbox.example"),
        xml.to_vec(),
    );

    let found = discover_provider("ada@mailbox.example", &transport)
        .await
        .unwrap();
    assert_eq!(found.recommended_protocol, RecommendedProtocol::ImapSmtp);
    assert_eq!(found.source, DiscoverySource::MozillaIspdb);
    assert_eq!(found.endpoints.len(), 2);

    let imap = found
        .endpoints
        .iter()
        .find(|e| e.protocol == "imap")
        .unwrap();
    assert_eq!(imap.host, "imap.mailbox.example");
    assert_eq!(imap.port, 993);
    assert_eq!(imap.tls, TlsMode::ImplicitTls);
    assert_eq!(imap.username_hint.as_deref(), Some("ada@mailbox.example"));
    assert_eq!(
        imap.auth_methods,
        vec![AuthMethodHint::OAuth2, AuthMethodHint::Password]
    );

    let smtp = found
        .endpoints
        .iter()
        .find(|e| e.protocol == "smtp")
        .unwrap();
    assert_eq!(smtp.host, "smtp.mailbox.example");
    assert_eq!(smtp.port, 587);
    assert_eq!(smtp.tls, TlsMode::StartTls);
    assert_eq!(smtp.auth_methods, vec![AuthMethodHint::Password]);
}

#[tokio::test]
async fn discovers_self_hosted_jmap_via_well_known_probe() {
    let session_json = br#"{
        "capabilities": {
            "urn:ietf:params:jmap:core": {},
            "urn:ietf:params:jmap:mail": {}
        },
        "apiUrl": "https://jmap.stalwart.example/jmap/",
        "downloadUrl": "https://jmap.stalwart.example/download/{accountId}/{blobId}/{name}",
        "uploadUrl": "https://jmap.stalwart.example/upload/{accountId}/",
        "eventSourceUrl": "https://jmap.stalwart.example/events/"
    }"#;

    let transport = StaticDiscoveryTransport::new().with_http_response(
        "https://stalwart.example/.well-known/jmap",
        session_json.to_vec(),
    );

    let found = discover_provider("alice@stalwart.example", &transport)
        .await
        .unwrap();
    assert_eq!(found.recommended_protocol, RecommendedProtocol::Jmap);
    assert_eq!(found.source, DiscoverySource::JmapWellKnown);
    assert_eq!(found.endpoints.len(), 1);
    assert_eq!(found.endpoints[0].protocol, "jmap");
    assert_eq!(found.endpoints[0].host, "jmap.stalwart.example");
    assert_eq!(found.endpoints[0].port, 443);
    assert_eq!(
        found.endpoints[0].url.as_deref(),
        Some("https://stalwart.example/.well-known/jmap")
    );
}

#[tokio::test]
async fn rejects_malformed_xml_xxe_doctype_and_oversized_responses() {
    let malformed = b"<clientConfig><emailProvider><incomingServer type=\"imap\"></broken>";
    let err = parse_ispdb_xml(malformed, "u@broken.example").unwrap_err();
    assert!(matches!(err, DriverError::InvalidInput { .. }));

    let xxe = br#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
        <clientConfig><emailProvider><incomingServer type="imap">
        <hostname>&xxe;</hostname><port>993</port><socketType>SSL</socketType>
        </incomingServer></emailProvider></clientConfig>"#;
    let xxe_err = parse_ispdb_xml(xxe, "u@xxe.example").unwrap_err();
    assert!(matches!(xxe_err, DriverError::InvalidInput { .. }));

    let oversized = vec![b'x'; MAX_DISCOVERY_RESPONSE_BYTES + 1];
    let size_err = parse_ispdb_xml(&oversized, "u@big.example").unwrap_err();
    assert!(matches!(size_err, DriverError::InvalidInput { .. }));

    let transport = StaticDiscoveryTransport::new()
        .with_http_response("https://huge.example/.well-known/jmap", oversized);
    let probe_err = discover_provider("u@huge.example", &transport)
        .await
        .unwrap_err();
    assert!(matches!(probe_err, DriverError::InvalidInput { .. }));
}

#[tokio::test]
async fn rejects_invalid_emails_with_whitespace_control_chars_or_bad_domains() {
    let transport = StaticDiscoveryTransport::new();
    for bad in [
        "",
        "no-at-sign.com",
        "@gmail.com",
        "alice@",
        "a@b@gmail.com",
        "alice @gmail.com",
        "alice@gmail.com ",
        "alice@gm\r\nail.com",
        "alice@gm\0ail.com",
        "alice@localhost",
        "alice@-bad.com",
        "alice@bad-.com",
        "alice@bad..com",
        "alice@evil.com/path",
    ] {
        let err = discover_provider(bad, &transport).await.unwrap_err();
        assert!(
            matches!(err, DriverError::InvalidInput { .. }),
            "expected InvalidInput for bad email {bad:?}, got {err:?}"
        );
    }
}
