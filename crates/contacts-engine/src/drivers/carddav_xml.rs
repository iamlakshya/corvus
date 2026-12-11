//! Streaming namespace-agnostic WebDAV / CardDAV XML multistatus parser (`quick-xml`).

use engine::{DriverError, DriverResult};
use quick_xml::Reader;
use quick_xml::events::{BytesRef, Event};

const MAX_DAV_XML_DEPTH: usize = 64;
const MAX_DAV_RESPONSES: usize = 100_000;
const MAX_CARDDAV_XML_TEXT_BYTES: usize = 2 * 1024 * 1024;

fn push_bounded_text(buf: &mut String, chunk: &str) -> DriverResult<()> {
    if buf.len().saturating_add(chunk.len()) > MAX_CARDDAV_XML_TEXT_BYTES {
        return Err(DriverError::InvalidInput {
            detail: format!("CardDAV XML element text exceeded {MAX_CARDDAV_XML_TEXT_BYTES} bytes"),
        });
    }
    buf.push_str(chunk);
    Ok(())
}

fn push_xml_entity(buf: &mut String, entity: &BytesRef<'_>) -> DriverResult<()> {
    if let Some(ch) = entity
        .resolve_char_ref()
        .map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid XML character reference in CardDAV multistatus: {err}"),
        })?
    {
        let mut tmp = [0u8; 4];
        return push_bounded_text(buf, ch.encode_utf8(&mut tmp));
    }
    let name = entity.decode().map_err(|err| DriverError::InvalidInput {
        detail: format!("invalid XML entity name in CardDAV multistatus: {err}"),
    })?;
    let resolved = match name.as_ref() {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        other => {
            return Err(DriverError::InvalidInput {
                detail: format!("disallowed or unknown XML entity '&{other};' in CardDAV XML"),
            });
        }
    };
    push_bounded_text(buf, resolved)
}

#[derive(Debug, Default)]
pub(crate) struct DavResponse {
    pub href: String,
    pub status: Option<String>,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub etag: Option<String>,
    pub sync_token: Option<String>,
    pub ctag: Option<String>,
    pub address_data: Option<String>,
    pub current_user_principal: Option<String>,
    pub addressbook_home_set: Option<String>,
    pub is_addressbook: bool,
}

impl DavResponse {
    pub(crate) fn is_deleted(&self) -> bool {
        self.status
            .as_deref()
            .is_some_and(|s| s.contains(" 404 ") || s.ends_with(" 404"))
    }
}

fn local_name_of(raw: &[u8]) -> String {
    let s = std::str::from_utf8(raw).unwrap_or("");
    let local = s.rsplit_once(':').map_or(s, |(_, tail)| tail);
    local.to_ascii_lowercase()
}

pub(crate) fn parse_multistatus_xml(xml: &str) -> DriverResult<Vec<DavResponse>> {
    Ok(parse_multistatus_with_token(xml)?.0)
}

pub(crate) fn parse_multistatus_with_token(
    xml: &str,
) -> DriverResult<(Vec<DavResponse>, Option<String>)> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut results: Vec<DavResponse> = Vec::new();
    let mut top_level_sync_token: Option<String> = None;
    let mut current: Option<DavResponse> = None;
    let mut text_buf = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(DriverError::InvalidInput {
                    detail: "DOCTYPE declarations are forbidden in CardDAV XML".to_owned(),
                });
            }
            Ok(Event::Start(e)) => {
                if stack.len() >= MAX_DAV_XML_DEPTH {
                    return Err(DriverError::InvalidInput {
                        detail: format!("CardDAV XML nesting depth exceeded {MAX_DAV_XML_DEPTH}"),
                    });
                }
                let name = local_name_of(e.name().as_ref());
                if name == "response" {
                    current = Some(DavResponse::default());
                } else if name == "addressbook"
                    && stack.iter().any(|s| s == "resourcetype")
                    && let Some(resp) = current.as_mut()
                {
                    resp.is_addressbook = true;
                }
                stack.push(name);
                text_buf.clear();
            }
            Ok(Event::Empty(e)) => {
                if stack.len() >= MAX_DAV_XML_DEPTH {
                    return Err(DriverError::InvalidInput {
                        detail: format!("CardDAV XML nesting depth exceeded {MAX_DAV_XML_DEPTH}"),
                    });
                }
                let name = local_name_of(e.name().as_ref());
                if name == "addressbook"
                    && stack.iter().any(|s| s == "resourcetype")
                    && let Some(resp) = current.as_mut()
                {
                    resp.is_addressbook = true;
                }
            }
            Ok(Event::Text(t)) => {
                let decoded = t.decode().map_err(|err| DriverError::InvalidInput {
                    detail: format!("failed decoding CardDAV XML text: {err}"),
                })?;
                push_bounded_text(&mut text_buf, &decoded)?;
            }
            Ok(Event::GeneralRef(ref e)) => {
                push_xml_entity(&mut text_buf, e)?;
            }
            Ok(Event::CData(c)) => {
                let decoded = c.decode().map_err(|err| DriverError::InvalidInput {
                    detail: format!("failed decoding CardDAV XML CDATA: {err}"),
                })?;
                push_bounded_text(&mut text_buf, &decoded)?;
            }
            Ok(Event::End(e)) => {
                let name = local_name_of(e.name().as_ref());
                let _ = stack.pop();
                if let Some(resp) = current.as_mut() {
                    let parent = stack.last().map(String::as_str);
                    let trimmed = text_buf.trim();
                    match name.as_str() {
                        "href" => match parent {
                            Some("response") => resp.href = trimmed.to_owned(),
                            Some("current-user-principal") if !trimmed.is_empty() => {
                                resp.current_user_principal = Some(trimmed.to_owned());
                            }
                            Some("addressbook-home-set") if !trimmed.is_empty() => {
                                resp.addressbook_home_set = Some(trimmed.to_owned());
                            }
                            _ => {}
                        },
                        "status" if parent == Some("response") && !trimmed.is_empty() => {
                            resp.status = Some(trimmed.to_owned());
                        }
                        "displayname" if !trimmed.is_empty() => {
                            resp.display_name = Some(trimmed.to_owned());
                        }
                        "addressbook-description" if !trimmed.is_empty() => {
                            resp.description = Some(trimmed.to_owned());
                        }
                        "getetag" if !trimmed.is_empty() => {
                            resp.etag = Some(trimmed.to_owned());
                        }
                        "sync-token" if !trimmed.is_empty() => {
                            resp.sync_token = Some(trimmed.to_owned());
                        }
                        "getctag" if !trimmed.is_empty() => {
                            resp.ctag = Some(trimmed.to_owned());
                        }
                        "address-data" if !text_buf.is_empty() => {
                            resp.address_data = Some(text_buf.clone());
                        }
                        "response" => {
                            if results.len() >= MAX_DAV_RESPONSES {
                                return Err(DriverError::InvalidInput {
                                    detail: format!(
                                        "CardDAV multistatus exceeded {MAX_DAV_RESPONSES} responses"
                                    ),
                                });
                            }
                            if let Some(done) = current.take() {
                                results.push(done);
                            }
                        }
                        _ => {}
                    }
                } else if name == "sync-token" {
                    let trimmed = text_buf.trim();
                    if !trimmed.is_empty() && top_level_sync_token.is_none() {
                        top_level_sync_token = Some(trimmed.to_owned());
                    }
                }
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(DriverError::InvalidInput {
                    detail: format!("failed parsing CardDAV XML multistatus: {err}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }
    Ok((results, top_level_sync_token))
}

pub(crate) fn extract_etag(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn single_pass_extracts_responses_and_top_level_sync_token() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">
  <D:response>
    <D:href>/dav/alice/contacts/1.vcf</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"etag-1"</D:getetag>
        <D:sync-token>per-response-token</D:sync-token>
        <C:address-data><![CDATA[BEGIN:VCARD
FN:Alice &amp; Bob
END:VCARD]]></C:address-data>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:sync-token>  https://dav.example.com/sync?a=1&amp;b=2  </D:sync-token>
</D:multistatus>"#;

        let (responses, token) = parse_multistatus_with_token(xml).unwrap();
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].href, "/dav/alice/contacts/1.vcf");
        assert_eq!(
            responses[0].sync_token.as_deref(),
            Some("per-response-token")
        );
        assert!(
            responses[0]
                .address_data
                .as_deref()
                .is_some_and(|d| d.contains("FN:Alice &amp; Bob"))
        );
        assert_eq!(
            token.as_deref(),
            Some("https://dav.example.com/sync?a=1&b=2")
        );
    }

    #[test]
    fn rejects_oversized_text_cdata_entities_and_excessive_responses() {
        let huge_text = format!(
            "<D:multistatus><D:response><D:displayname>{}</D:displayname></D:response></D:multistatus>",
            "A".repeat(MAX_CARDDAV_XML_TEXT_BYTES + 1)
        );
        assert!(matches!(
            parse_multistatus_xml(&huge_text),
            Err(DriverError::InvalidInput { ref detail }) if detail.contains("exceeded")
        ));

        let huge_cdata = format!(
            "<D:multistatus><D:response><C:address-data><![CDATA[{}]]></C:address-data></D:response></D:multistatus>",
            "B".repeat(MAX_CARDDAV_XML_TEXT_BYTES + 1)
        );
        assert!(matches!(
            parse_multistatus_xml(&huge_cdata),
            Err(DriverError::InvalidInput { ref detail }) if detail.contains("exceeded")
        ));

        let entity_overflow = format!(
            "<D:multistatus><D:response><D:displayname>{}&amp;</D:displayname></D:response></D:multistatus>",
            "C".repeat(MAX_CARDDAV_XML_TEXT_BYTES)
        );
        assert!(matches!(
            parse_multistatus_xml(&entity_overflow),
            Err(DriverError::InvalidInput { ref detail }) if detail.contains("exceeded")
        ));

        let mut many_responses = String::with_capacity(64 + (MAX_DAV_RESPONSES + 1) * 21);
        many_responses.push_str("<D:multistatus>");
        for _ in 0..=MAX_DAV_RESPONSES {
            many_responses.push_str("<response></response>");
        }
        many_responses.push_str("</D:multistatus>");
        assert!(matches!(
            parse_multistatus_xml(&many_responses),
            Err(DriverError::InvalidInput { ref detail }) if detail.contains("responses")
        ));
    }
}
