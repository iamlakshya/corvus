//! Streaming namespace-agnostic WebDAV / CardDAV XML multistatus parser (`quick-xml`).

use engine::{DriverError, DriverResult};
use quick_xml::Reader;
use quick_xml::events::{BytesRef, Event};

const MAX_DAV_XML_DEPTH: usize = 64;
const MAX_DAV_RESPONSES: usize = 100_000;

fn push_xml_entity(buf: &mut String, entity: &BytesRef<'_>) -> DriverResult<()> {
    if let Some(ch) = entity
        .resolve_char_ref()
        .map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid XML character reference in CardDAV multistatus: {err}"),
        })?
    {
        buf.push(ch);
        return Ok(());
    }
    let name = entity.decode().map_err(|err| DriverError::InvalidInput {
        detail: format!("invalid XML entity name in CardDAV multistatus: {err}"),
    })?;
    match name.as_ref() {
        "amp" => buf.push('&'),
        "lt" => buf.push('<'),
        "gt" => buf.push('>'),
        "quot" => buf.push('"'),
        "apos" => buf.push('\''),
        other => {
            return Err(DriverError::InvalidInput {
                detail: format!("disallowed or unknown XML entity '&{other};' in CardDAV XML"),
            });
        }
    }
    Ok(())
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

pub(crate) fn parse_top_level_sync_token(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<String> = Vec::new();
    let mut buf = Vec::new();
    let mut text_acc = String::new();
    let mut capturing = false;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                if stack.len() >= MAX_DAV_XML_DEPTH {
                    break;
                }
                let name = local_name_of(e.name().as_ref());
                if name == "sync-token" && !stack.iter().any(|s| s == "response") {
                    capturing = true;
                    text_acc.clear();
                }
                stack.push(name);
            }
            Ok(Event::DocType(_)) => break,
            Ok(Event::Text(t)) if capturing => {
                if let Ok(decoded) = t.decode() {
                    text_acc.push_str(&decoded);
                }
            }
            Ok(Event::GeneralRef(ref e)) if capturing => {
                if push_xml_entity(&mut text_acc, e).is_err() {
                    break;
                }
            }
            Ok(Event::End(e)) => {
                let name = local_name_of(e.name().as_ref());
                if capturing && name == "sync-token" {
                    let trimmed = text_acc.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_owned());
                    }
                    capturing = false;
                }
                let _ = stack.pop();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    None
}

pub(crate) fn parse_multistatus_xml(xml: &str) -> DriverResult<Vec<DavResponse>> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut results: Vec<DavResponse> = Vec::new();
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
                if let Ok(decoded) = t.decode() {
                    text_buf.push_str(&decoded);
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                push_xml_entity(&mut text_buf, e)?;
            }
            Ok(Event::CData(c)) => {
                if let Ok(decoded) = std::str::from_utf8(c.as_ref()) {
                    text_buf.push_str(decoded);
                }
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
    Ok(results)
}

pub(crate) fn extract_etag(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

pub(crate) fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
