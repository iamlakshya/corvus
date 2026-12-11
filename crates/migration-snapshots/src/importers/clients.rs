//! Client-specific mail & account importers:
//! - **Thunderbird** (`ImapMail/` & `Mail/` profile discovery, skipping `.msf` indexes)
//! - **K-9 Mail** (`.k9s` XML account & server settings parser)
//! - **Apple Mail** (`.emlx` byte-count header + trailing `<plist>` flag bitmask parser)
//! - **Raw `.eml` directory** recursive importer

use std::path::{Path, PathBuf};

use core_model::Keyword;
use mime_context::inbound::MAX_RAW_MIME_BYTES;
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use storage_core::StorageBundle;

use crate::MigrationError;
use crate::importers::mboxrd::import_mboxrd_file;
use crate::importers::{ImportOptions, ImportSummary, RawImportMessage, ingest_raw_message};
use crate::safe_fs::{ensure_within_canonical_root, read_bounded_file, walk_safe_dir};

/// Maximum trailing XML `<plist>` size permitted inside an Apple Mail `.emlx` file (1 MiB).
const MAX_EMLX_PLIST_BYTES: usize = 1024 * 1024;

/// Maximum byte length of the first-line decimal byte-count header in `.emlx`.
const MAX_EMLX_HEADER_LINE_BYTES: usize = 64;

/// Maximum XML element nesting depth permitted in K-9 settings and `.emlx` plists.
const MAX_XML_DEPTH: usize = 64;

/// Maximum buffered text bytes for a single XML element (64 KiB).
const MAX_XML_TEXT_BYTES: usize = 64 * 1024;

/// Discovers Thunderbird mbox files under `ImapMail/` and `Mail/` (recursing into
/// `.sbd` folder directories and ignoring `.msf` Mork index files and metadata files),
/// strictly rejecting symlink escapes and excessive nesting depth.
pub fn discover_thunderbird_mboxes(profile_root: &Path) -> Result<Vec<PathBuf>, MigrationError> {
    let root_canon = std::fs::canonicalize(profile_root)?;
    let mut found = Vec::new();
    for top in ["ImapMail", "Mail"] {
        let dir = profile_root.join(top);
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(MigrationError::PathTraversal {
                        path: dir.display().to_string(),
                    });
                }
                if meta.file_type().is_dir() {
                    ensure_within_canonical_root(&root_canon, &dir)?;
                    walk_safe_dir(&root_canon, &dir, 0, &mut |path, _canon, meta| {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy())
                            .unwrap_or_default();
                        if name.starts_with('.') {
                            return Ok(false);
                        }
                        if meta.file_type().is_file() && is_thunderbird_mbox_file(&name) {
                            found.push(path.to_path_buf());
                        }
                        Ok(true)
                    })?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(MigrationError::Io(err)),
        }
    }
    found.sort();
    Ok(found)
}

fn is_thunderbird_mbox_file(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "msgfilterrules.dat" | "popstate.dat" | "folderflags.dat" | "virtualfolders.dat"
    ) {
        return false;
    }
    for skip_ext in [
        ".msf",
        ".dat",
        ".json",
        ".sqlite",
        ".sqlite-wal",
        ".sqlite-shm",
        ".bak",
        ".ini",
        ".rdf",
        ".html",
        ".txt",
        ".log",
        ".wdseml",
    ] {
        if lower.ends_with(skip_ext) {
            return false;
        }
    }
    true
}

/// Discovers and imports all Thunderbird mbox mailboxes inside `profile_root`.
pub async fn import_thunderbird_profile(
    storage: &StorageBundle,
    opts: &ImportOptions,
    profile_root: &Path,
) -> Result<ImportSummary, MigrationError> {
    let mut summary = ImportSummary::new("thunderbird");
    let mboxes = discover_thunderbird_mboxes(profile_root)?;
    for mbox_path in mboxes {
        let sub = import_mboxrd_file(storage, opts, &mbox_path).await?;
        summary.merge(&sub);
    }
    Ok(summary)
}

/// Parsed K-9 Mail incoming or outgoing server configuration from `.k9s` XML.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K9ServerConfig {
    pub server_type: String,
    pub host: String,
    pub port: Option<u16>,
    pub connection_security: Option<String>,
    pub authentication_type: Option<String>,
    pub username: Option<String>,
}

/// Parsed K-9 Mail sender identity from `.k9s` XML.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K9Identity {
    pub name: Option<String>,
    pub email: String,
}

/// Parsed K-9 Mail account entry from a `.k9s` XML export.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct K9AccountConfig {
    pub uuid: Option<String>,
    pub name: String,
    pub incoming: Option<K9ServerConfig>,
    pub outgoing: Option<K9ServerConfig>,
    pub identities: Vec<K9Identity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum K9Section {
    Account,
    Incoming,
    Outgoing,
    Identity,
}

/// Parses a K-9 Mail `.k9s` XML settings document into structured [`K9AccountConfig`]s.
pub fn parse_k9s_settings(xml: &str) -> Result<Vec<K9AccountConfig>, MigrationError> {
    let mut reader = Reader::from_str(xml);

    let mut accounts = Vec::new();
    let mut current_account: Option<K9AccountConfig> = None;
    let mut current_server: Option<K9ServerConfig> = None;
    let mut current_identity: Option<K9Identity> = None;
    let mut section_stack: Vec<K9Section> = Vec::new();
    let mut current_tag = String::new();
    let mut text_buf = String::new();
    let mut depth: usize = 0;
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(MigrationError::Xml(
                    "XML DOCTYPE declarations are forbidden in .k9s settings".to_owned(),
                ));
            }
            Ok(Event::Start(e)) => {
                depth += 1;
                if depth > MAX_XML_DEPTH {
                    return Err(MigrationError::Xml(format!(
                        "XML nesting depth {depth} exceeds limit of {MAX_XML_DEPTH}"
                    )));
                }
                text_buf.clear();
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                match tag.as_str() {
                    "account" => {
                        let uuid = attr_value(&e, b"uuid");
                        current_account = Some(K9AccountConfig {
                            uuid,
                            ..K9AccountConfig::default()
                        });
                        section_stack.push(K9Section::Account);
                        current_tag.clear();
                    }
                    "incoming-server" | "outgoing-server" => {
                        let server_type = attr_value(&e, b"type").unwrap_or_default();
                        current_server = Some(K9ServerConfig {
                            server_type,
                            ..K9ServerConfig::default()
                        });
                        section_stack.push(if tag == "incoming-server" {
                            K9Section::Incoming
                        } else {
                            K9Section::Outgoing
                        });
                        current_tag.clear();
                    }
                    "identity" => {
                        current_identity = Some(K9Identity::default());
                        section_stack.push(K9Section::Identity);
                        current_tag.clear();
                    }
                    _ => {
                        current_tag = tag;
                    }
                }
            }
            Ok(Event::Empty(_)) => {
                if depth + 1 > MAX_XML_DEPTH {
                    return Err(MigrationError::Xml(format!(
                        "XML nesting depth {} exceeds limit of {MAX_XML_DEPTH}",
                        depth + 1
                    )));
                }
            }
            Ok(Event::Text(text)) => {
                if !current_tag.is_empty() {
                    let decoded = text
                        .decode()
                        .map_err(|err| MigrationError::Xml(err.to_string()))?;
                    append_bounded_xml_text(&mut text_buf, &decoded)?;
                }
            }
            Ok(Event::CData(cdata)) => {
                if !current_tag.is_empty() {
                    let decoded = cdata
                        .decode()
                        .map_err(|err| MigrationError::Xml(err.to_string()))?;
                    append_bounded_xml_text(&mut text_buf, &decoded)?;
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                let resolved = resolve_xml_general_ref(e)?;
                if !current_tag.is_empty() {
                    append_bounded_xml_text(&mut text_buf, &resolved)?;
                }
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if tag == current_tag && !current_tag.is_empty() {
                    let value = text_buf.trim().to_owned();
                    if !value.is_empty() {
                        match section_stack.last().copied() {
                            Some(K9Section::Account) => {
                                if let Some(acc) = current_account.as_mut()
                                    && current_tag == "name"
                                {
                                    acc.name = value;
                                }
                            }
                            Some(K9Section::Incoming | K9Section::Outgoing) => {
                                if let Some(srv) = current_server.as_mut() {
                                    match current_tag.as_str() {
                                        "host" => srv.host = value,
                                        "port" => srv.port = value.parse::<u16>().ok(),
                                        "connection-security" => {
                                            srv.connection_security = Some(value);
                                        }
                                        "authentication-type" => {
                                            srv.authentication_type = Some(value);
                                        }
                                        "username" => srv.username = Some(value),
                                        _ => {}
                                    }
                                }
                            }
                            Some(K9Section::Identity) => {
                                if let Some(id) = current_identity.as_mut() {
                                    match current_tag.as_str() {
                                        "name" => id.name = Some(value),
                                        "email" => id.email = value,
                                        _ => {}
                                    }
                                }
                            }
                            None => {}
                        }
                    }
                }
                match tag.as_str() {
                    "incoming-server" => {
                        if let (Some(acc), Some(srv)) =
                            (current_account.as_mut(), current_server.take())
                        {
                            acc.incoming = Some(srv);
                        }
                        section_stack.pop();
                    }
                    "outgoing-server" => {
                        if let (Some(acc), Some(srv)) =
                            (current_account.as_mut(), current_server.take())
                        {
                            acc.outgoing = Some(srv);
                        }
                        section_stack.pop();
                    }
                    "identity" => {
                        if let (Some(acc), Some(id)) =
                            (current_account.as_mut(), current_identity.take())
                            && !id.email.is_empty()
                        {
                            acc.identities.push(id);
                        }
                        section_stack.pop();
                    }
                    "account" => {
                        if let Some(acc) = current_account.take() {
                            accounts.push(acc);
                        }
                        section_stack.pop();
                    }
                    _ => {}
                }
                current_tag.clear();
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(MigrationError::Xml(err.to_string())),
            _ => {}
        }
        buf.clear();
    }

    Ok(accounts)
}

fn append_bounded_xml_text(buf: &mut String, piece: &str) -> Result<(), MigrationError> {
    if buf.len().saturating_add(piece.len()) > MAX_XML_TEXT_BYTES {
        return Err(MigrationError::Xml(format!(
            "XML element text exceeded maximum length of {MAX_XML_TEXT_BYTES} bytes"
        )));
    }
    buf.push_str(piece);
    Ok(())
}

fn resolve_xml_general_ref(e: &quick_xml::events::BytesRef<'_>) -> Result<String, MigrationError> {
    if let Some(ch) = e
        .resolve_char_ref()
        .map_err(|err| MigrationError::Xml(format!("invalid XML character reference: {err}")))?
    {
        Ok(ch.to_string())
    } else {
        let name = e
            .decode()
            .map_err(|err| MigrationError::Xml(format!("invalid XML entity reference: {err}")))?;
        let resolved = quick_xml::escape::resolve_xml_entity(&name).ok_or_else(|| {
            MigrationError::Xml(format!("unknown XML entity '&{name};' is forbidden"))
        })?;
        Ok(resolved.to_owned())
    }
}

fn attr_value(e: &quick_xml::events::BytesStart<'_>, key: &[u8]) -> Option<String> {
    for attr in e.attributes().flatten() {
        if attr.key.as_ref() == key {
            return String::from_utf8(attr.value.into_owned()).ok();
        }
    }
    None
}

/// Parsed Apple Mail `.emlx` message containing the exact RFC 5322 slice and plist flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEmlx {
    pub raw_mime: Vec<u8>,
    pub keywords: Vec<Keyword>,
    pub raw_flags: Option<u64>,
    pub date_received_unix: Option<i64>,
}

/// Parses Apple Mail `.emlx` bytes:
/// 1. First line holds the exact decimal byte count `N` of the RFC 5322 message.
/// 2. Next `N` bytes are the raw RFC 5322 message (strictly bounded by `MAX_RAW_MIME_BYTES`).
/// 3. Remaining bytes contain an Apple XML `<plist>` `<dict>` with `flags` bitmask.
pub fn parse_emlx_bytes(bytes: &[u8]) -> Result<ParsedEmlx, MigrationError> {
    let header_window = bytes.len().min(MAX_EMLX_HEADER_LINE_BYTES);
    let newline_pos = bytes[..header_window]
        .iter()
        .position(|&b| b == b'\n')
        .ok_or_else(|| {
            MigrationError::InvalidFormat("missing or oversized .emlx byte-count header".to_owned())
        })?;

    let count_str = std::str::from_utf8(&bytes[..newline_pos])
        .map_err(|_| MigrationError::InvalidFormat("non-UTF-8 .emlx byte-count line".to_owned()))?
        .trim();
    let mime_len = count_str.parse::<usize>().map_err(|_| {
        MigrationError::InvalidFormat(format!("invalid .emlx byte count '{count_str}'"))
    })?;
    if mime_len == 0 || mime_len > MAX_RAW_MIME_BYTES {
        return Err(MigrationError::InvalidFormat(format!(
            ".emlx declared byte count {mime_len} outside allowed range 1..={MAX_RAW_MIME_BYTES}"
        )));
    }

    let mime_start = newline_pos + 1;
    let mime_end = mime_start
        .checked_add(mime_len)
        .ok_or_else(|| MigrationError::InvalidFormat(".emlx byte count overflow".to_owned()))?;
    if mime_end > bytes.len() {
        return Err(MigrationError::InvalidFormat(format!(
            ".emlx declared {mime_len} MIME bytes but file only has {} remaining bytes",
            bytes.len().saturating_sub(mime_start)
        )));
    }

    let plist_slice = &bytes[mime_end..];
    if plist_slice.len() > MAX_EMLX_PLIST_BYTES {
        return Err(MigrationError::InvalidFormat(format!(
            ".emlx trailing plist ({} bytes) exceeds cap of {MAX_EMLX_PLIST_BYTES} bytes",
            plist_slice.len()
        )));
    }

    let raw_mime = bytes[mime_start..mime_end].to_vec();
    let (raw_flags, date_received_unix) = if plist_slice.is_empty() {
        (None, None)
    } else {
        parse_emlx_plist(&String::from_utf8_lossy(plist_slice))?
    };

    let keywords = raw_flags.map(decode_apple_mail_flags).unwrap_or_default();
    Ok(ParsedEmlx {
        raw_mime,
        keywords,
        raw_flags,
        date_received_unix,
    })
}

fn parse_emlx_plist(xml: &str) -> Result<(Option<u64>, Option<i64>), MigrationError> {
    let mut reader = Reader::from_str(xml);

    let mut current_tag = String::new();
    let mut text_buf = String::new();
    let mut depth: usize = 0;
    let mut pending_key: Option<String> = None;
    let mut flags: Option<u64> = None;
    let mut date_received: Option<i64> = None;
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(e)) => {
                let dt = e
                    .decode()
                    .map_err(|err| MigrationError::Xml(err.to_string()))?;
                let upper = dt.to_ascii_uppercase();
                let trimmed_start = dt.trim_start();
                let is_plist_doctype = trimmed_start
                    .get(..5)
                    .is_some_and(|p| p.eq_ignore_ascii_case("plist"))
                    && trimmed_start
                        .as_bytes()
                        .get(5)
                        .is_none_or(u8::is_ascii_whitespace);
                if !is_plist_doctype || dt.contains('[') || upper.contains("<!ENTITY") {
                    return Err(MigrationError::Xml(
                        "forbidden XML DOCTYPE / internal DTD subset in .emlx plist".to_owned(),
                    ));
                }
            }
            Ok(Event::Start(e)) => {
                depth += 1;
                if depth > MAX_XML_DEPTH {
                    return Err(MigrationError::Xml(format!(
                        "XML nesting depth {depth} exceeds limit of {MAX_XML_DEPTH}"
                    )));
                }
                current_tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                text_buf.clear();
            }
            Ok(Event::Empty(_)) => {
                if depth + 1 > MAX_XML_DEPTH {
                    return Err(MigrationError::Xml(format!(
                        "XML nesting depth {} exceeds limit of {MAX_XML_DEPTH}",
                        depth + 1
                    )));
                }
            }
            Ok(Event::Text(text)) => {
                if !current_tag.is_empty() {
                    let decoded = text
                        .decode()
                        .map_err(|err| MigrationError::Xml(err.to_string()))?;
                    append_bounded_xml_text(&mut text_buf, &decoded)?;
                }
            }
            Ok(Event::CData(cdata)) => {
                if !current_tag.is_empty() {
                    let decoded = cdata
                        .decode()
                        .map_err(|err| MigrationError::Xml(err.to_string()))?;
                    append_bounded_xml_text(&mut text_buf, &decoded)?;
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                let resolved = resolve_xml_general_ref(e)?;
                if !current_tag.is_empty() {
                    append_bounded_xml_text(&mut text_buf, &resolved)?;
                }
            }
            Ok(Event::End(e)) => {
                depth = depth.saturating_sub(1);
                let name = e.name();
                let tag = String::from_utf8_lossy(name.as_ref());
                if tag == current_tag && !current_tag.is_empty() {
                    let value = text_buf.trim().to_owned();
                    if current_tag == "key" {
                        pending_key = Some(value);
                    } else if matches!(current_tag.as_str(), "integer" | "real")
                        && let Some(key) = pending_key.take()
                    {
                        match key.as_str() {
                            "flags" => flags = value.parse::<u64>().ok(),
                            "date-received" => {
                                date_received = value
                                    .parse::<f64>()
                                    .ok()
                                    .filter(|f| f.is_finite())
                                    .map(|f| f.trunc() as i64);
                            }
                            _ => {}
                        }
                    }
                }
                current_tag.clear();
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(MigrationError::Xml(err.to_string())),
            _ => {}
        }
        buf.clear();
    }

    Ok((flags, date_received))
}

/// Decodes Apple Mail `.emlx` plist integer bitmask into canonical [`Keyword`]s.
fn decode_apple_mail_flags(flags: u64) -> Vec<Keyword> {
    [
        (0u32, Keyword::Seen),
        (2, Keyword::Answered),
        (4, Keyword::Flagged),
        (6, Keyword::Draft),
        (8, Keyword::Forwarded),
        (21, Keyword::Junk),
    ]
    .into_iter()
    .filter(|(bit, _)| flags & (1u64 << bit) != 0)
    .map(|(_, kw)| kw)
    .collect()
}

/// Recursively imports all `.emlx` files under `dir`, rejecting symlinks and oversized files.
pub async fn import_emlx_directory(
    storage: &StorageBundle,
    opts: &ImportOptions,
    dir: &Path,
) -> Result<ImportSummary, MigrationError> {
    let spec = DirImportSpec {
        format_name: "apple_mail_emlx",
        ext_lower: "emlx",
        default_label: "message.emlx",
        max_file_bytes: opts
            .max_message_bytes
            .saturating_add(MAX_EMLX_PLIST_BYTES)
            .saturating_add(MAX_EMLX_HEADER_LINE_BYTES),
    };
    import_extension_directory(storage, opts, dir, spec, |bytes, label| {
        let parsed = parse_emlx_bytes(&bytes)?;
        let received_at_override = parsed
            .date_received_unix
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0));
        Ok(RawImportMessage {
            raw_mime: parsed.raw_mime,
            keywords: parsed.keywords,
            source_hint: label,
            received_at_override,
        })
    })
    .await
}

/// Recursively imports all `.eml` files under `dir`, rejecting symlinks and oversized files.
pub async fn import_eml_directory(
    storage: &StorageBundle,
    opts: &ImportOptions,
    dir: &Path,
) -> Result<ImportSummary, MigrationError> {
    let spec = DirImportSpec {
        format_name: "eml_directory",
        ext_lower: "eml",
        default_label: "message.eml",
        max_file_bytes: opts.max_message_bytes,
    };
    import_extension_directory(storage, opts, dir, spec, |raw_mime, label| {
        Ok(RawImportMessage {
            raw_mime,
            keywords: Vec::new(),
            source_hint: label,
            received_at_override: None,
        })
    })
    .await
}

struct DirImportSpec {
    format_name: &'static str,
    ext_lower: &'static str,
    default_label: &'static str,
    max_file_bytes: usize,
}

async fn import_extension_directory<F>(
    storage: &StorageBundle,
    opts: &ImportOptions,
    dir: &Path,
    spec: DirImportSpec,
    decode: F,
) -> Result<ImportSummary, MigrationError>
where
    F: Fn(Vec<u8>, String) -> Result<RawImportMessage, MigrationError>,
{
    let mut summary = ImportSummary::new(spec.format_name);
    let root_canon = std::fs::canonicalize(dir)?;
    let mut files = Vec::new();
    walk_safe_dir(&root_canon, dir, 0, &mut |path, _canon, meta| {
        if meta.file_type().is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case(spec.ext_lower))
        {
            files.push(path.to_path_buf());
        }
        Ok(true)
    })?;
    files.sort();

    for path in files {
        let label = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(spec.default_label)
            .to_owned();
        let bytes = match read_bounded_file(&path, spec.max_file_bytes).await {
            Ok(b) => b,
            Err(err @ MigrationError::PathTraversal { .. }) => return Err(err),
            Err(err) => {
                summary.errors.push(format!("{label}: {err}"));
                continue;
            }
        };
        let raw_msg = match decode(bytes, label.clone()) {
            Ok(msg) => msg,
            Err(err) => {
                summary.errors.push(format!("{label}: {err}"));
                continue;
            }
        };
        if let Err(err) = ingest_raw_message(storage, opts, raw_msg, &mut summary).await {
            summary.errors.push(format!("{label}: {err}"));
        }
    }

    Ok(summary)
}
