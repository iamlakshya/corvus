//! RFC 4918 / RFC 4331 / RFC 3744 WebDAV XML builders and XXE-safe `quick-xml` parsers.
//!
//! Parses `207 Multi-Status` `PROPFIND` responses including:
//! `displayname`, `getcontentlength`, `getcontenttype`, `getetag`, `getlastmodified`,
//! `resourcetype` (`collection`), `quota-used-bytes`, `quota-available-bytes`,
//! `lockdiscovery` (`activelock`), and RFC 3744 `current-user-privilege-set` ACLs.

use chrono::{DateTime, Utc};
use core_model::FileNodeKind;
use engine::{DriverError, DriverResult};
use quick_xml::Reader;
use quick_xml::events::{BytesRef, Event};
use serde::{Deserialize, Serialize};

/// Maximum permitted WebDAV XML response payload size (16 MiB).
pub const MAX_WEBDAV_XML_BYTES: usize = 16 * 1024 * 1024;

/// Maximum permitted XML element nesting depth (guards against deeply nested DoS XML).
pub const MAX_WEBDAV_XML_DEPTH: usize = 32;

/// Maximum permitted text bytes accumulated inside a single XML element (1 MiB).
const MAX_XML_ELEMENT_TEXT_BYTES: usize = 1024 * 1024;

/// RFC 4918 `Depth` header values supported by Corvus WebDAV `PROPFIND`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebDavDepth {
    Zero,
    One,
}

impl WebDavDepth {
    #[must_use]
    pub const fn as_header_str(self) -> &'static str {
        match self {
            Self::Zero => "0",
            Self::One => "1",
        }
    }
}

/// Active RFC 4918 WebDAV lock parsed from `<d:lockdiscovery><d:activelock>`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WebDavActiveLock {
    pub lock_token: Option<String>,
    pub owner: Option<String>,
    pub timeout_secs: Option<u64>,
    pub depth: Option<String>,
    pub exclusive: bool,
    pub write_lock: bool,
}

/// RFC 3744 WebDAV Access Control privileges parsed from `<d:current-user-privilege-set>`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WebDavPrivileges {
    pub read: bool,
    pub write: bool,
    pub write_content: bool,
    pub write_properties: bool,
    pub bind: bool,
    pub unbind: bool,
    pub unlock: bool,
    pub read_acl: bool,
    pub write_acl: bool,
    pub all: bool,
    pub raw_privileges: Vec<String>,
}

impl WebDavPrivileges {
    /// Returns `true` if the current user may read this resource.
    #[must_use]
    pub const fn can_read(&self) -> bool {
        self.all || self.read
    }

    /// Returns `true` if the current user may write content/children to this resource.
    #[must_use]
    pub const fn can_write(&self) -> bool {
        self.all || self.write || self.write_content || self.bind
    }

    /// Returns `true` if the current user may delete/unbind children or this resource.
    #[must_use]
    pub const fn can_delete(&self) -> bool {
        self.all || self.write || self.unbind
    }

    fn record_privilege(&mut self, local_name: &str) {
        let lower = local_name.to_ascii_lowercase();
        if !self.raw_privileges.iter().any(|p| p == &lower) {
            self.raw_privileges.push(lower.clone());
        }
        match lower.as_str() {
            "all" => self.all = true,
            "read" => self.read = true,
            "write" => self.write = true,
            "write-content" => self.write_content = true,
            "write-properties" => self.write_properties = true,
            "bind" => self.bind = true,
            "unbind" => self.unbind = true,
            "unlock" => self.unlock = true,
            "read-acl" => self.read_acl = true,
            "write-acl" => self.write_acl = true,
            _ => {}
        }
    }
}

/// Decoded `<d:response>` entry from a WebDAV `207 Multi-Status` `PROPFIND` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDavEntry {
    pub href: String,
    pub display_name: Option<String>,
    pub kind: FileNodeKind,
    pub content_length: u64,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<DateTime<Utc>>,
    pub quota_used_bytes: Option<u64>,
    pub quota_available_bytes: Option<u64>,
    pub active_lock: Option<WebDavActiveLock>,
    pub privileges: Option<WebDavPrivileges>,
}

/// Builds the canonical RFC 4918 + RFC 4331 + RFC 3744 `PROPFIND` request XML body.
#[must_use]
pub fn build_propfind_xml() -> &'static str {
    concat!(
        r#"<?xml version="1.0" encoding="utf-8"?>"#,
        r#"<d:propfind xmlns:d="DAV:">"#,
        r#"<d:prop>"#,
        r#"<d:displayname/>"#,
        r#"<d:getcontentlength/>"#,
        r#"<d:getcontenttype/>"#,
        r#"<d:getetag/>"#,
        r#"<d:getlastmodified/>"#,
        r#"<d:resourcetype/>"#,
        r#"<d:quota-used-bytes/>"#,
        r#"<d:quota-available-bytes/>"#,
        r#"<d:lockdiscovery/>"#,
        r#"<d:current-user-privilege-set/>"#,
        r#"</d:prop>"#,
        r#"</d:propfind>"#,
    )
}

/// Builds an RFC 4918 `LOCK` request XML body (`exclusive` or `shared` write lock).
#[must_use]
pub fn build_lock_xml(owner: &str, exclusive: bool) -> String {
    let scope = if exclusive {
        "<d:exclusive/>"
    } else {
        "<d:shared/>"
    };
    let escaped_owner = escape_xml_text(owner);
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="utf-8"?>"#,
            r#"<d:lockinfo xmlns:d="DAV:">"#,
            r#"<d:lockscope>{scope}</d:lockscope>"#,
            r#"<d:locktype><d:write/></d:locktype>"#,
            r#"<d:owner><d:href>{owner}</d:href></d:owner>"#,
            r#"</d:lockinfo>"#,
        ),
        scope = scope,
        owner = escaped_owner,
    )
}

/// Escapes special XML characters and drops XML 1.0 illegal control characters for safe
/// element text interpolation.
#[must_use]
pub fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            other => out.push(other),
        }
    }
    out
}

/// Parses a WebDAV `207 Multi-Status` XML body into [`WebDavEntry`] items.
///
/// Enforces payload size and nesting-depth bounds, rejects `<!DOCTYPE>` declarations
/// (XXE defense), handles arbitrary XML namespace prefixes, and commits only
/// `<propstat>` blocks whose `<status>` indicates HTTP `2xx` success.
pub fn parse_multistatus_xml(xml_bytes: &[u8]) -> DriverResult<Vec<WebDavEntry>> {
    struct MultiState {
        entries: Vec<WebDavEntry>,
        cur_response: Option<ResponseAcc>,
        cur_propstat: Option<PropstatAcc>,
    }

    let mut state = MultiState {
        entries: Vec::new(),
        cur_response: None,
        cur_propstat: None,
    };

    drive_xml_events(
        xml_bytes,
        "multistatus",
        &mut state,
        |st, stack, name, is_empty| {
            handle_open_tag(
                stack,
                name,
                &mut st.cur_response,
                &mut st.cur_propstat,
                is_empty,
            );
        },
        |st, stack, closing, value| {
            apply_closing_tag(
                stack,
                closing,
                value,
                &mut st.cur_response,
                &mut st.cur_propstat,
                &mut st.entries,
            );
        },
    )?;

    Ok(state.entries)
}

/// Parses an RFC 4918 `LOCK` response XML (`<d:prop><d:lockdiscovery><d:activelock>...`)
/// into a [`WebDavActiveLock`].
pub fn parse_lock_response_xml(xml_bytes: &[u8]) -> DriverResult<Option<WebDavActiveLock>> {
    validate_xml_size(xml_bytes)?;
    if xml_bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }

    let mut active_lock: Option<WebDavActiveLock> = None;
    drive_xml_events(
        xml_bytes,
        "LOCK",
        &mut active_lock,
        |lock, stack, name, _is_empty| {
            handle_lock_open(stack, name, lock);
        },
        |lock, stack, closing, value| {
            if let Some(active) = lock.as_mut() {
                apply_lock_text(stack, closing, value, active);
            }
        },
    )?;

    Ok(active_lock)
}

fn drive_xml_events<S, OnOpen, OnClose>(
    xml_bytes: &[u8],
    context: &str,
    state: &mut S,
    mut on_open: OnOpen,
    mut on_close: OnClose,
) -> DriverResult<()>
where
    OnOpen: FnMut(&mut S, &[String], &str, bool),
    OnClose: FnMut(&mut S, &[String], &str, &str),
{
    validate_xml_size(xml_bytes)?;

    let mut reader = Reader::from_reader(xml_bytes);
    reader.config_mut().trim_text(false);

    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::with_capacity(16);
    let mut text_buf = String::new();

    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(DriverError::InvalidInput {
                    detail: format!(
                        "WebDAV {context} XML DOCTYPE declarations are forbidden (XXE protection)"
                    ),
                });
            }
            Ok(Event::Start(ref e)) => {
                let name = local_name_lower(e.name().as_ref());
                stack.push(name.clone());
                check_depth(stack.len())?;
                text_buf.clear();
                on_open(state, &stack, &name, false);
            }
            Ok(Event::Empty(ref e)) => {
                let name = local_name_lower(e.name().as_ref());
                stack.push(name.clone());
                check_depth(stack.len())?;
                on_open(state, &stack, &name, true);
                let _ = stack.pop();
            }
            Ok(Event::Text(ref e)) => {
                let decoded = e.xml10_content().map_err(|err| DriverError::Transient {
                    detail: format!("WebDAV {context} XML text decode error: {err}"),
                })?;
                append_bounded_text(&mut text_buf, &decoded)?;
            }
            Ok(Event::CData(ref e)) => {
                let decoded = String::from_utf8_lossy(e.as_ref());
                append_bounded_text(&mut text_buf, &decoded)?;
            }
            Ok(Event::GeneralRef(ref e)) => {
                append_general_ref(&mut text_buf, e)?;
                if text_buf.len() > MAX_XML_ELEMENT_TEXT_BYTES {
                    return Err(DriverError::InvalidInput {
                        detail: "WebDAV XML element text exceeds maximum allowed length".to_owned(),
                    });
                }
            }
            Ok(Event::End(_)) => {
                let closing = stack.last().cloned().unwrap_or_default();
                let value = text_buf.trim().to_owned();
                text_buf.clear();
                on_close(state, &stack, &closing, &value);
                let _ = stack.pop();
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(DriverError::Transient {
                    detail: format!("WebDAV {context} XML parse error: {err}"),
                });
            }
        }
    }
    Ok(())
}

fn append_bounded_text(buf: &mut String, chunk: &str) -> DriverResult<()> {
    if buf.len().saturating_add(chunk.len()) > MAX_XML_ELEMENT_TEXT_BYTES {
        return Err(DriverError::InvalidInput {
            detail: "WebDAV XML element text exceeds maximum allowed length".to_owned(),
        });
    }
    buf.push_str(chunk);
    Ok(())
}

/// Parses an RFC 4918 `Timeout` value (e.g. `"Second-600"`, `"Infinite"`) into seconds.
#[must_use]
pub fn parse_lock_timeout(raw: &str) -> Option<u64> {
    for part in raw.split(',') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Second-")
            .or_else(|| trimmed.strip_prefix("second-"))
            && let Ok(secs) = rest.trim().parse::<u64>()
        {
            return Some(secs);
        }
    }
    None
}

/// Strips optional angle brackets (`<opaquelocktoken:...>`) from a WebDAV lock token.
#[must_use]
pub fn normalize_lock_token(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_owned()
}

/// Parses WebDAV `getlastmodified` timestamps (RFC 2822 / HTTP-date or RFC 3339).
#[must_use]
pub fn parse_webdav_datetime(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    DateTime::parse_from_rfc2822(trimmed)
        .or_else(|_| DateTime::parse_from_rfc3339(trimmed))
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

#[derive(Default)]
struct ResponseAcc {
    href: Option<String>,
    display_name: Option<String>,
    is_collection: bool,
    content_length: u64,
    content_type: Option<String>,
    etag: Option<String>,
    last_modified: Option<DateTime<Utc>>,
    quota_used_bytes: Option<u64>,
    quota_available_bytes: Option<u64>,
    active_lock: Option<WebDavActiveLock>,
    privileges: Option<WebDavPrivileges>,
}

impl ResponseAcc {
    fn merge_ok_propstat(&mut self, ps: PropstatAcc) {
        if ps.display_name.is_some() {
            self.display_name = ps.display_name;
        }
        if ps.is_collection {
            self.is_collection = true;
        }
        if let Some(len) = ps.content_length {
            self.content_length = len;
        }
        if ps.content_type.is_some() {
            self.content_type = ps.content_type;
        }
        if ps.etag.is_some() {
            self.etag = ps.etag;
        }
        if ps.last_modified.is_some() {
            self.last_modified = ps.last_modified;
        }
        if ps.quota_used_bytes.is_some() {
            self.quota_used_bytes = ps.quota_used_bytes;
        }
        if ps.quota_available_bytes.is_some() {
            self.quota_available_bytes = ps.quota_available_bytes;
        }
        if ps.active_lock.is_some() {
            self.active_lock = ps.active_lock;
        }
        if ps.privileges.is_some() {
            self.privileges = ps.privileges;
        }
    }

    fn into_entry(self) -> Option<WebDavEntry> {
        let href = self.href?;
        Some(WebDavEntry {
            href,
            display_name: self.display_name,
            kind: if self.is_collection {
                FileNodeKind::Directory
            } else {
                FileNodeKind::File
            },
            content_length: self.content_length,
            content_type: self.content_type,
            etag: self.etag,
            last_modified: self.last_modified,
            quota_used_bytes: self.quota_used_bytes,
            quota_available_bytes: self.quota_available_bytes,
            active_lock: self.active_lock,
            privileges: self.privileges,
        })
    }
}

#[derive(Default)]
struct PropstatAcc {
    status_ok: Option<bool>,
    display_name: Option<String>,
    is_collection: bool,
    content_length: Option<u64>,
    content_type: Option<String>,
    etag: Option<String>,
    last_modified: Option<DateTime<Utc>>,
    quota_used_bytes: Option<u64>,
    quota_available_bytes: Option<u64>,
    active_lock: Option<WebDavActiveLock>,
    privileges: Option<WebDavPrivileges>,
}

fn handle_open_tag(
    stack: &[String],
    name: &str,
    cur_response: &mut Option<ResponseAcc>,
    cur_propstat: &mut Option<PropstatAcc>,
    is_empty: bool,
) {
    if name == "response" && !is_empty {
        *cur_response = Some(ResponseAcc::default());
        *cur_propstat = None;
        return;
    }
    if name == "propstat" && cur_response.is_some() && !is_empty {
        *cur_propstat = Some(PropstatAcc::default());
        return;
    }
    let Some(ps) = cur_propstat.as_mut() else {
        return;
    };
    if name == "collection" && stack_contains(stack, "resourcetype") {
        ps.is_collection = true;
    }
    if name == "current-user-privilege-set" && ps.privileges.is_none() {
        ps.privileges = Some(WebDavPrivileges::default());
    }
    if stack_parent_is(stack, "privilege") && stack_contains(stack, "current-user-privilege-set") {
        ps.privileges
            .get_or_insert_with(WebDavPrivileges::default)
            .record_privilege(name);
    }
    if stack_contains(stack, "lockdiscovery") {
        handle_lock_open(stack, name, &mut ps.active_lock);
    }
}

fn handle_lock_open(stack: &[String], name: &str, active_lock: &mut Option<WebDavActiveLock>) {
    if name == "activelock" && active_lock.is_none() {
        *active_lock = Some(WebDavActiveLock::default());
        return;
    }
    let Some(lock) = active_lock.as_mut() else {
        return;
    };
    if name == "exclusive" && stack_contains(stack, "lockscope") {
        lock.exclusive = true;
    } else if name == "write" && stack_contains(stack, "locktype") {
        lock.write_lock = true;
    }
}

fn apply_closing_tag(
    stack: &[String],
    closing: &str,
    value: &str,
    cur_response: &mut Option<ResponseAcc>,
    cur_propstat: &mut Option<PropstatAcc>,
    entries: &mut Vec<WebDavEntry>,
) {
    if closing == "response" {
        if let Some(resp) = cur_response.take()
            && let Some(entry) = resp.into_entry()
        {
            entries.push(entry);
        }
        *cur_propstat = None;
        return;
    }
    if closing == "propstat" {
        if let (Some(resp), Some(ps)) = (cur_response.as_mut(), cur_propstat.take())
            && ps.status_ok.unwrap_or(true)
        {
            resp.merge_ok_propstat(ps);
        }
        return;
    }
    if closing == "href" && stack_parent_is(stack, "response") {
        if let Some(resp) = cur_response.as_mut()
            && !value.is_empty()
        {
            resp.href = Some(value.to_owned());
        }
        return;
    }
    let Some(ps) = cur_propstat.as_mut() else {
        return;
    };
    if closing == "status" && stack_parent_is(stack, "propstat") {
        ps.status_ok = Some(is_http_2xx_status(value));
        return;
    }
    if stack_contains(stack, "activelock") {
        if let Some(lock) = ps.active_lock.as_mut() {
            apply_lock_text(stack, closing, value, lock);
        }
        return;
    }
    if !stack_contains(stack, "prop") || value.is_empty() {
        return;
    }
    match closing {
        "displayname" => ps.display_name = Some(value.to_owned()),
        "getcontentlength" => {
            if let Ok(len) = value.parse::<u64>() {
                ps.content_length = Some(len);
            }
        }
        "getcontenttype" => ps.content_type = Some(value.to_owned()),
        "getetag" => ps.etag = Some(value.to_owned()),
        "getlastmodified" => ps.last_modified = parse_webdav_datetime(value),
        "quota-used-bytes" => {
            if let Ok(v) = value.parse::<u64>() {
                ps.quota_used_bytes = Some(v);
            }
        }
        "quota-available-bytes" => {
            if let Ok(v) = value.parse::<u64>() {
                ps.quota_available_bytes = Some(v);
            }
        }
        _ => {}
    }
}

fn apply_lock_text(stack: &[String], closing: &str, value: &str, lock: &mut WebDavActiveLock) {
    if value.is_empty() {
        return;
    }
    match closing {
        "href" if stack_contains(stack, "locktoken") => {
            lock.lock_token = Some(normalize_lock_token(value));
        }
        "href" if stack_contains(stack, "owner") => {
            lock.owner = Some(value.to_owned());
        }
        "owner" if lock.owner.is_none() => {
            lock.owner = Some(value.to_owned());
        }
        "timeout" => {
            lock.timeout_secs = parse_lock_timeout(value);
        }
        "depth" => {
            lock.depth = Some(value.to_owned());
        }
        _ => {}
    }
}

fn validate_xml_size(xml_bytes: &[u8]) -> DriverResult<()> {
    if xml_bytes.len() > MAX_WEBDAV_XML_BYTES {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "WebDAV XML response size {} exceeds limit of {MAX_WEBDAV_XML_BYTES} bytes",
                xml_bytes.len()
            ),
        });
    }
    Ok(())
}

fn check_depth(depth: usize) -> DriverResult<()> {
    if depth > MAX_WEBDAV_XML_DEPTH {
        return Err(DriverError::InvalidInput {
            detail: format!(
                "WebDAV XML nesting depth {depth} exceeds limit of {MAX_WEBDAV_XML_DEPTH}"
            ),
        });
    }
    Ok(())
}

fn local_name_lower(raw: &[u8]) -> String {
    let local = raw
        .iter()
        .rposition(|&b| b == b':')
        .map_or(raw, |idx| &raw[idx + 1..]);
    String::from_utf8_lossy(local).to_ascii_lowercase()
}

fn stack_contains(stack: &[String], needle: &str) -> bool {
    stack.iter().any(|item| item == needle)
}

fn stack_parent_is(stack: &[String], parent: &str) -> bool {
    stack.len() >= 2 && stack[stack.len() - 2] == parent
}

fn is_http_2xx_status(status_line: &str) -> bool {
    status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code))
}

fn append_general_ref(buf: &mut String, entity: &BytesRef<'_>) -> DriverResult<()> {
    if let Ok(Some(ch)) = entity.resolve_char_ref() {
        buf.push(ch);
        return Ok(());
    }
    let name = entity
        .xml10_content()
        .map_err(|err| DriverError::Transient {
            detail: format!("WebDAV XML entity decode error: {err}"),
        })?;
    match name.as_ref() {
        "amp" => buf.push('&'),
        "lt" => buf.push('<'),
        "gt" => buf.push('>'),
        "quot" => buf.push('"'),
        "apos" => buf.push('\''),
        other => {
            buf.push('&');
            buf.push_str(other);
            buf.push(';');
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_multistatus_with_quota_locks_and_rfc3744_acls() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <D:multistatus xmlns:D="DAV:">
          <D:response>
            <D:href>/dav/alice/</D:href>
            <D:propstat>
              <D:prop>
                <D:displayname>Alice &amp; Team</D:displayname>
                <D:resourcetype><D:collection/></D:resourcetype>
                <D:quota-used-bytes>1024</D:quota-used-bytes>
                <D:quota-available-bytes>99999</D:quota-available-bytes>
                <D:current-user-privilege-set>
                  <D:privilege><D:read/></D:privilege>
                  <D:privilege><D:write/></D:privilege>
                  <D:privilege><D:unbind/></D:privilege>
                </D:current-user-privilege-set>
              </D:prop>
              <D:status>HTTP/1.1 200 OK</D:status>
            </D:propstat>
            <D:propstat>
              <D:prop><D:getcontentlength>999999</D:getcontentlength></D:prop>
              <D:status>HTTP/1.1 404 Not Found</D:status>
            </D:propstat>
          </D:response>
          <D:response>
            <D:href>/dav/alice/report.pdf</D:href>
            <D:propstat>
              <D:prop>
                <D:displayname>report.pdf</D:displayname>
                <D:getcontentlength>4096</D:getcontentlength>
                <D:getcontenttype>application/pdf</D:getcontenttype>
                <D:getetag>"etag-42"</D:getetag>
                <D:getlastmodified>Mon, 09 Dec 2026 12:00:00 GMT</D:getlastmodified>
                <D:resourcetype/>
                <D:lockdiscovery>
                  <D:activelock>
                    <D:locktype><D:write/></D:locktype>
                    <D:lockscope><D:exclusive/></D:lockscope>
                    <D:depth>0</D:depth>
                    <D:owner><D:href>alice@example.com</D:href></D:owner>
                    <D:timeout>Second-600</D:timeout>
                    <D:locktoken><D:href>urn:uuid:lock-123</D:href></D:locktoken>
                  </D:activelock>
                </D:lockdiscovery>
              </D:prop>
              <D:status>HTTP/1.1 200 OK</D:status>
            </D:propstat>
          </D:response>
        </D:multistatus>"#;

        let entries = parse_multistatus_xml(xml.as_bytes()).unwrap();
        assert_eq!(entries.len(), 2);

        let root = &entries[0];
        assert_eq!(root.kind, FileNodeKind::Directory);
        assert_eq!(root.display_name.as_deref(), Some("Alice & Team"));
        assert_eq!(root.content_length, 0); // 404 propstat ignored!
        assert_eq!(root.quota_used_bytes, Some(1024));
        assert_eq!(root.quota_available_bytes, Some(99_999));
        let privs = root.privileges.as_ref().unwrap();
        assert!(privs.can_read());
        assert!(privs.can_write());
        assert!(privs.can_delete());

        let file = &entries[1];
        assert_eq!(file.kind, FileNodeKind::File);
        assert_eq!(file.content_length, 4096);
        assert_eq!(file.etag.as_deref(), Some("\"etag-42\""));
        let lock = file.active_lock.as_ref().unwrap();
        assert!(lock.exclusive);
        assert!(lock.write_lock);
        assert_eq!(lock.lock_token.as_deref(), Some("urn:uuid:lock-123"));
        assert_eq!(lock.owner.as_deref(), Some("alice@example.com"));
        assert_eq!(lock.timeout_secs, Some(600));
    }

    #[test]
    fn rejects_xxe_doctype_depth_overflow_and_escapes_lock_owner() {
        let evil = br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><d:multistatus/>"#;
        assert!(parse_multistatus_xml(evil).is_err());
        assert!(parse_lock_response_xml(evil).is_err());

        // Deeply nested XML exceeding MAX_WEBDAV_XML_DEPTH (32) must be rejected.
        let deep = format!("{}<leaf/>{}", "<a>".repeat(40), "</a>".repeat(40));
        assert!(parse_multistatus_xml(deep.as_bytes()).is_err());

        // LOCK owner XML injection & control characters must be escaped/stripped.
        let xml = build_lock_xml("alice</d:href><d:evil/>\0\x07&\"'", true);
        assert!(!xml.contains("<d:evil/>"));
        assert!(!xml.contains('\0'));
        assert!(!xml.contains('\x07'));
        assert!(xml.contains("&lt;/d:href&gt;&lt;d:evil/&gt;&amp;&quot;&apos;"));
    }
}
