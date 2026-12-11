//! Hardened namespace-agnostic CalDAV XML multistatus parser (`quick-xml`).

use engine::{DriverError, DriverResult};
use quick_xml::Reader;
use quick_xml::events::Event;

const MAX_CALDAV_XML_DEPTH: usize = 64;
const MAX_CALDAV_XML_TEXT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CALDAV_RESPONSES: usize = 100_000;

#[derive(Debug, Default)]
pub(crate) struct DavResponse {
    pub href: String,
    pub status: Option<String>,
    pub displayname: Option<String>,
    pub description: Option<String>,
    pub color: Option<String>,
    pub timezone: Option<String>,
    pub etag: Option<String>,
    pub calendar_data: Option<String>,
    pub is_calendar: bool,
    pub principal_href: Option<String>,
    pub calendar_home_set: Option<String>,
    pub schedule_outbox_url: Option<String>,
}

impl DavResponse {
    pub(crate) fn is_deleted(&self) -> bool {
        self.status
            .as_deref()
            .is_some_and(|s| s.contains(" 404 ") || s.contains("404 Not Found"))
    }
}

fn push_bounded_text(buf: &mut String, chunk: &str) -> DriverResult<()> {
    if buf.len().saturating_add(chunk.len()) > MAX_CALDAV_XML_TEXT_BYTES {
        return Err(DriverError::InvalidInput {
            detail: format!("CalDAV XML element text exceeded {MAX_CALDAV_XML_TEXT_BYTES} bytes"),
        });
    }
    buf.push_str(chunk);
    Ok(())
}

pub(crate) fn parse_multistatus(xml: &str) -> DriverResult<Vec<DavResponse>> {
    Ok(parse_multistatus_with_token(xml)?.0)
}

pub(crate) fn parse_multistatus_with_token(
    xml: &str,
) -> DriverResult<(Vec<DavResponse>, Option<String>)> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut responses = Vec::new();
    let mut sync_token: Option<String> = None;
    let mut cur: Option<DavResponse> = None;
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(DriverError::InvalidInput {
                    detail: "DOCTYPE declarations are forbidden in CalDAV XML".to_owned(),
                });
            }
            Ok(Event::Start(e)) => {
                if stack.len() >= MAX_CALDAV_XML_DEPTH {
                    return Err(DriverError::InvalidInput {
                        detail: format!("CalDAV XML nesting depth exceeded {MAX_CALDAV_XML_DEPTH}"),
                    });
                }
                let local = local_name(e.name().as_ref());
                if local == "response" {
                    cur = Some(DavResponse::default());
                } else if local == "calendar"
                    && stack.iter().any(|s| s == "resourcetype")
                    && let Some(r) = cur.as_mut()
                {
                    r.is_calendar = true;
                }
                stack.push(local);
                text_buf.clear();
            }
            Ok(Event::Empty(e)) => {
                if stack.len() >= MAX_CALDAV_XML_DEPTH {
                    return Err(DriverError::InvalidInput {
                        detail: format!("CalDAV XML nesting depth exceeded {MAX_CALDAV_XML_DEPTH}"),
                    });
                }
                let local = local_name(e.name().as_ref());
                if local == "calendar"
                    && stack.iter().any(|s| s == "resourcetype")
                    && let Some(r) = cur.as_mut()
                {
                    r.is_calendar = true;
                }
            }
            Ok(Event::Text(e)) => {
                let decoded = e.decode().map_err(|err| DriverError::InvalidInput {
                    detail: format!("failed decoding CalDAV XML text: {err}"),
                })?;
                push_bounded_text(&mut text_buf, &decoded)?;
            }
            Ok(Event::CData(e)) => {
                let decoded = e.decode().map_err(|err| DriverError::InvalidInput {
                    detail: format!("failed decoding CalDAV XML CDATA: {err}"),
                })?;
                push_bounded_text(&mut text_buf, &decoded)?;
            }
            Ok(Event::GeneralRef(e)) => {
                if let Some(ch) = e
                    .resolve_char_ref()
                    .map_err(|err| DriverError::InvalidInput {
                        detail: format!("invalid XML character reference in CalDAV XML: {err}"),
                    })?
                {
                    let mut tmp = [0u8; 4];
                    push_bounded_text(&mut text_buf, ch.encode_utf8(&mut tmp))?;
                } else {
                    let name = e.decode().map_err(|err| DriverError::InvalidInput {
                        detail: format!("invalid XML entity in CalDAV XML: {err}"),
                    })?;
                    let resolved =
                        quick_xml::escape::resolve_xml_entity(&name).ok_or_else(|| {
                            DriverError::InvalidInput {
                                detail: format!("unknown XML entity '&{name};' in CalDAV XML"),
                            }
                        })?;
                    push_bounded_text(&mut text_buf, resolved)?;
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name(e.name().as_ref());
                let val = text_buf.trim().to_owned();
                let parent = stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| stack.get(i))
                    .map(String::as_str);

                if local == "sync-token" && !val.is_empty() && cur.is_none() {
                    sync_token = Some(val);
                } else if let Some(r) = cur.as_mut() {
                    match (parent, local.as_str()) {
                        (Some("response"), "href") => r.href = val,
                        (Some("response"), "status") => r.status = Some(val),
                        (Some("current-user-principal"), "href") if !val.is_empty() => {
                            r.principal_href = Some(val);
                        }
                        (Some("calendar-home-set"), "href") if !val.is_empty() => {
                            r.calendar_home_set = Some(val);
                        }
                        (Some("schedule-outbox-url"), "href") if !val.is_empty() => {
                            r.schedule_outbox_url = Some(val);
                        }
                        (_, "displayname") if !val.is_empty() => r.displayname = Some(val),
                        (_, "calendar-description") if !val.is_empty() => {
                            r.description = Some(val);
                        }
                        (_, "calendar-color") if !val.is_empty() => r.color = Some(val),
                        (_, "calendar-timezone") if !val.is_empty() => r.timezone = Some(val),
                        (_, "getetag") if !val.is_empty() => r.etag = Some(val),
                        (_, "calendar-data") if !val.is_empty() => r.calendar_data = Some(val),
                        _ => {}
                    }
                }

                if local == "response"
                    && let Some(finished) = cur.take()
                {
                    if responses.len() >= MAX_CALDAV_RESPONSES {
                        return Err(DriverError::InvalidInput {
                            detail: format!(
                                "CalDAV multistatus exceeded {MAX_CALDAV_RESPONSES} responses"
                            ),
                        });
                    }
                    responses.push(finished);
                }
                let _ = stack.pop();
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(DriverError::InvalidInput {
                    detail: format!("failed parsing CalDAV XML multistatus: {err}"),
                });
            }
            _ => {}
        }
    }

    Ok((responses, sync_token))
}

fn local_name(raw: &[u8]) -> String {
    let slice = match raw.iter().rposition(|&b| b == b':') {
        Some(pos) => &raw[pos + 1..],
        None => raw,
    };
    String::from_utf8_lossy(slice).to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_doctype_malformed_depth_and_oversized_element_text() {
        let xxe = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]><D:multistatus/>"#;
        assert!(matches!(
            parse_multistatus(xxe),
            Err(DriverError::InvalidInput { ref detail }) if detail.contains("DOCTYPE")
        ));

        let malformed = r#"<D:multistatus><D:response><D:href>/a</D:broken></D:multistatus>"#;
        assert!(matches!(
            parse_multistatus_with_token(malformed),
            Err(DriverError::InvalidInput { .. })
        ));

        let deep = format!("{}<x/>{}", "<a>".repeat(65), "</a>".repeat(65));
        assert!(matches!(
            parse_multistatus(&deep),
            Err(DriverError::InvalidInput { ref detail }) if detail.contains("depth")
        ));

        let huge_text = format!(
            "<D:multistatus><D:response><D:displayname>{}</D:displayname></D:response></D:multistatus>",
            "A".repeat(MAX_CALDAV_XML_TEXT_BYTES + 1)
        );
        assert!(matches!(
            parse_multistatus(&huge_text),
            Err(DriverError::InvalidInput { ref detail }) if detail.contains("exceeded")
        ));
    }

    #[test]
    fn rejects_excessive_response_count() {
        let mut xml = String::with_capacity(64 + (MAX_CALDAV_RESPONSES + 1) * 21);
        xml.push_str("<D:multistatus>");
        for _ in 0..=MAX_CALDAV_RESPONSES {
            xml.push_str("<response></response>");
        }
        xml.push_str("</D:multistatus>");
        assert!(matches!(
            parse_multistatus(&xml),
            Err(DriverError::InvalidInput { ref detail }) if detail.contains("responses")
        ));
    }
}
