//! Bounded, XXE-safe Mozilla Autoconfig v1.1 XML parser with RFC 8314 TLS enforcement.

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::error::NetError;

use super::{
    DiscoveredServer, MailProtocol, SocketSecurity, sort_servers_rfc8314, split_email_address,
};

/// Maximum permitted XML document size for Mozilla Autoconfig v1.1 (256 KiB).
pub const MAX_AUTOCONFIG_XML_BYTES: usize = 256 * 1024;

/// Maximum permitted XML element nesting depth.
pub const MAX_AUTOCONFIG_XML_DEPTH: usize = 16;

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

#[derive(Default)]
struct ServerBuilder {
    protocol: Option<MailProtocol>,
    hostname: Option<String>,
    port: Option<u16>,
    socket_type: Option<String>,
    username: Option<String>,
    authentication: Vec<String>,
}

impl ServerBuilder {
    fn finish(self) -> Option<DiscoveredServer> {
        let protocol = self.protocol?;
        let hostname = self.hostname?;
        let port = self.port?;
        let socket_type = self.socket_type?;

        // RFC 8314: Accept SSL/TLS and STARTTLS only; reject plain cleartext.
        let security = match socket_type.as_str() {
            "SSL" | "TLS" => SocketSecurity::Tls,
            "STARTTLS" => SocketSecurity::Starttls,
            _ => return None,
        };

        if hostname.is_empty() || port == 0 {
            return None;
        }

        Some(DiscoveredServer {
            protocol,
            hostname,
            port,
            security,
            username: self.username,
            authentication: self.authentication,
        })
    }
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

    let mut buf = Vec::new();
    let mut depth: usize = 0;
    let mut current_server: Option<ServerBuilder> = None;
    let mut current_field: Option<String> = None;
    let mut field_buf = String::new();
    let mut servers = Vec::new();

    loop {
        buf.clear();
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
                    if let Some(proto) = parse_server_protocol_attr(e)? {
                        current_server = Some(ServerBuilder {
                            protocol: Some(proto),
                            ..ServerBuilder::default()
                        });
                    }
                } else if current_server.is_some() {
                    current_field = Some(tag_name);
                    field_buf.clear();
                }
            }
            Ok(Event::Empty(_)) => {
                if depth + 1 > MAX_AUTOCONFIG_XML_DEPTH {
                    return Err(NetError::XmlSecurityViolation(format!(
                        "XML nesting depth {} exceeds limit of {MAX_AUTOCONFIG_XML_DEPTH}",
                        depth + 1
                    )));
                }
            }
            Ok(Event::Text(ref e)) => {
                if current_server.is_none() || current_field.is_none() {
                    continue;
                }
                let decoded = e.decode().map_err(|err| {
                    NetError::AutoconfigError(format!("XML text decode error: {err}"))
                })?;
                append_bounded_field(&mut field_buf, &decoded)?;
            }
            Ok(Event::CData(ref e)) => {
                if current_server.is_none() || current_field.is_none() {
                    continue;
                }
                let decoded = e.decode().map_err(|err| {
                    NetError::AutoconfigError(format!("XML CDATA decode error: {err}"))
                })?;
                append_bounded_field(&mut field_buf, &decoded)?;
            }
            Ok(Event::GeneralRef(ref e)) => {
                if current_server.is_none() || current_field.is_none() {
                    continue;
                }
                if let Some(ch) = e.resolve_char_ref().map_err(|err| {
                    NetError::AutoconfigError(format!("invalid XML character reference: {err}"))
                })? {
                    let mut tmp = [0u8; 4];
                    append_bounded_field(&mut field_buf, ch.encode_utf8(&mut tmp))?;
                } else {
                    let name = e.decode().map_err(|err| {
                        NetError::AutoconfigError(format!("invalid XML entity reference: {err}"))
                    })?;
                    let resolved =
                        quick_xml::escape::resolve_xml_entity(&name).ok_or_else(|| {
                            NetError::XmlSecurityViolation(format!(
                                "unknown XML entity '&{name};' is forbidden"
                            ))
                        })?;
                    append_bounded_field(&mut field_buf, resolved)?;
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                let tag_name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                if let (Some(builder), Some(field)) =
                    (current_server.as_mut(), current_field.take())
                {
                    let trimmed = field_buf.trim();
                    if !trimmed.is_empty() {
                        apply_server_field(
                            builder,
                            &field,
                            trimmed,
                            &full_email,
                            &local_part,
                            &domain,
                        );
                    }
                }
                field_buf.clear();
                if (tag_name == "incomingserver" || tag_name == "outgoingserver")
                    && let Some(server) = current_server.take().and_then(ServerBuilder::finish)
                {
                    servers.push(server);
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
    }

    sort_servers_rfc8314(&mut servers);
    Ok(servers)
}

fn parse_server_protocol_attr(
    e: &quick_xml::events::BytesStart<'_>,
) -> Result<Option<MailProtocol>, NetError> {
    let mut proto = None;
    for attr_res in e.attributes() {
        let attr = attr_res
            .map_err(|err| NetError::AutoconfigError(format!("invalid XML attribute: {err}")))?;
        if !attr.key.as_ref().eq_ignore_ascii_case(b"type") {
            continue;
        }
        let val = String::from_utf8_lossy(&attr.value).to_ascii_lowercase();
        proto = match val.as_str() {
            "imap" => Some(MailProtocol::Imap),
            "pop3" => Some(MailProtocol::Pop3),
            "smtp" => Some(MailProtocol::Smtp),
            "jmap" => Some(MailProtocol::Jmap),
            _ => None,
        };
    }
    Ok(proto)
}

fn apply_server_field(
    builder: &mut ServerBuilder,
    field: &str,
    text: &str,
    full_email: &str,
    local_part: &str,
    domain: &str,
) {
    match field {
        "hostname" => {
            builder.hostname = Some(
                expand_autoconfig_template(text, full_email, local_part, domain)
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
                text, full_email, local_part, domain,
            ));
        }
        "authentication" => {
            builder.authentication.push(text.to_string());
        }
        _ => {}
    }
}

const MAX_AUTOCONFIG_FIELD_BYTES: usize = 4096;

fn append_bounded_field(buf: &mut String, piece: &str) -> Result<(), NetError> {
    if buf.len().saturating_add(piece.len()) > MAX_AUTOCONFIG_FIELD_BYTES {
        return Err(NetError::XmlSecurityViolation(format!(
            "autoconfig XML field exceeds {MAX_AUTOCONFIG_FIELD_BYTES} bytes"
        )));
    }
    buf.push_str(piece);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod entity_tests {
    use super::parse_autoconfig_xml;

    #[test]
    fn resolves_xml_entities_in_fields_and_rejects_unknown_entities() {
        let xml = br#"<clientConfig version="1.1">
            <emailProvider id="example.com">
                <incomingServer type="imap">
                    <hostname>imap.example.com</hostname>
                    <port>993</port>
                    <socketType>SSL</socketType>
                    <username>a&amp;b&#64;example.com</username>
                </incomingServer>
            </emailProvider>
        </clientConfig>"#;
        let servers = parse_autoconfig_xml(xml, "user@example.com").expect("valid autoconfig");
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].username.as_deref(), Some("a&b@example.com"));

        let bad_entity = br#"<clientConfig version="1.1">
            <emailProvider id="example.com">
                <incomingServer type="imap">
                    <hostname>&xxe;.example.com</hostname>
                    <port>993</port>
                    <socketType>SSL</socketType>
                </incomingServer>
            </emailProvider>
        </clientConfig>"#;
        assert!(parse_autoconfig_xml(bad_entity, "user@example.com").is_err());
    }
}
