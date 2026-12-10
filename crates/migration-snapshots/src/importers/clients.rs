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
use crate::safe_fs::{
    MAX_WALK_DEPTH, ensure_within_canonical_root, read_bounded_file, reject_if_symlink,
};

/// Maximum trailing XML `<plist>` size permitted inside an Apple Mail `.emlx` file (1 MiB).
const MAX_EMLX_PLIST_BYTES: usize = 1024 * 1024;

/// Maximum byte length of the first-line decimal byte-count header in `.emlx`.
const MAX_EMLX_HEADER_LINE_BYTES: usize = 64;

// ---------------------------------------------------------------------------
// Thunderbird Profile Discovery & Mbox Import
// ---------------------------------------------------------------------------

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
                    collect_thunderbird_mboxes(&root_canon, &dir, 0, &mut found)?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(MigrationError::Io(err)),
        }
    }
    found.sort();
    Ok(found)
}

fn collect_thunderbird_mboxes(
    root_canon: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), MigrationError> {
    if depth > MAX_WALK_DEPTH {
        return Err(MigrationError::PathTraversal {
            path: dir.display().to_string(),
        });
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = reject_if_symlink(&path)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        ensure_within_canonical_root(root_canon, &path)?;
        if meta.file_type().is_dir() {
            // Recurse into account subdirectories and `*.sbd` nested folder containers.
            collect_thunderbird_mboxes(root_canon, &path, depth + 1, out)?;
        } else if meta.file_type().is_file() && is_thunderbird_mbox_file(&name) {
            out.push(path);
        }
    }
    Ok(())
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

// ---------------------------------------------------------------------------
// K-9 Mail `.k9s` XML Settings Importer
// ---------------------------------------------------------------------------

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
    reader.config_mut().trim_text(true);

    let mut accounts = Vec::new();
    let mut current_account: Option<K9AccountConfig> = None;
    let mut current_server: Option<K9ServerConfig> = None;
    let mut current_identity: Option<K9Identity> = None;
    let mut section_stack: Vec<K9Section> = Vec::new();
    let mut current_tag = String::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                match tag.as_str() {
                    "account" => {
                        let uuid = attr_value(&e, b"uuid");
                        current_account = Some(K9AccountConfig {
                            uuid,
                            ..K9AccountConfig::default()
                        });
                        section_stack.push(K9Section::Account);
                    }
                    "incoming-server" => {
                        let server_type = attr_value(&e, b"type").unwrap_or_default();
                        current_server = Some(K9ServerConfig {
                            server_type,
                            ..K9ServerConfig::default()
                        });
                        section_stack.push(K9Section::Incoming);
                    }
                    "outgoing-server" => {
                        let server_type = attr_value(&e, b"type").unwrap_or_default();
                        current_server = Some(K9ServerConfig {
                            server_type,
                            ..K9ServerConfig::default()
                        });
                        section_stack.push(K9Section::Outgoing);
                    }
                    "identity" => {
                        current_identity = Some(K9Identity::default());
                        section_stack.push(K9Section::Identity);
                    }
                    _ => {}
                }
                current_tag = tag;
            }
            Ok(Event::Text(text)) => {
                let value = text
                    .decode()
                    .map_err(|err| MigrationError::Xml(err.to_string()))?
                    .trim()
                    .to_owned();
                if value.is_empty() {
                    continue;
                }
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
                                "connection-security" => srv.connection_security = Some(value),
                                "authentication-type" => srv.authentication_type = Some(value),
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
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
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
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(MigrationError::Xml(err.to_string())),
            _ => {}
        }
        buf.clear();
    }

    Ok(accounts)
}

fn attr_value(e: &quick_xml::events::BytesStart<'_>, key: &[u8]) -> Option<String> {
    for attr in e.attributes().flatten() {
        if attr.key.as_ref() == key {
            return String::from_utf8(attr.value.into_owned()).ok();
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Apple Mail `.emlx` Byte-Count + Plist Flags Parser
// ---------------------------------------------------------------------------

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
    reader.config_mut().trim_text(true);

    let mut current_tag = String::new();
    let mut pending_key: Option<String> = None;
    let mut flags: Option<u64> = None;
    let mut date_received: Option<i64> = None;
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                current_tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
            }
            Ok(Event::Text(text)) => {
                let value = text
                    .decode()
                    .map_err(|err| MigrationError::Xml(err.to_string()))?
                    .trim()
                    .to_owned();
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
            Ok(Event::End(_)) => {
                current_tag.clear();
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
    let mut out = Vec::new();
    if flags & (1 << 0) != 0 {
        out.push(Keyword::Seen);
    }
    if flags & (1 << 2) != 0 {
        out.push(Keyword::Answered);
    }
    if flags & (1 << 4) != 0 {
        out.push(Keyword::Flagged);
    }
    if flags & (1 << 6) != 0 {
        out.push(Keyword::Draft);
    }
    if flags & (1 << 8) != 0 {
        out.push(Keyword::Forwarded);
    }
    if flags & (1 << 21) != 0 {
        out.push(Keyword::Junk);
    }
    out
}

/// Recursively imports all `.emlx` files under `dir`, rejecting symlinks and oversized files.
pub async fn import_emlx_directory(
    storage: &StorageBundle,
    opts: &ImportOptions,
    dir: &Path,
) -> Result<ImportSummary, MigrationError> {
    let mut summary = ImportSummary::new("apple_mail_emlx");
    let root_canon = std::fs::canonicalize(dir)?;
    let mut files = Vec::new();
    collect_files_by_extension(&root_canon, dir, "emlx", 0, &mut files)?;
    files.sort();

    let max_emlx_file_bytes = opts
        .max_message_bytes
        .saturating_add(MAX_EMLX_PLIST_BYTES)
        .saturating_add(MAX_EMLX_HEADER_LINE_BYTES);

    for path in files {
        let label = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("message.emlx")
            .to_owned();
        let bytes = match read_bounded_file(&path, max_emlx_file_bytes).await {
            Ok(b) => b,
            Err(err @ MigrationError::PathTraversal { .. }) => return Err(err),
            Err(err) => {
                summary.errors.push(format!("{label}: {err}"));
                continue;
            }
        };
        let parsed = match parse_emlx_bytes(&bytes) {
            Ok(p) => p,
            Err(err) => {
                summary.errors.push(format!("{label}: {err}"));
                continue;
            }
        };
        let received_at_override = parsed
            .date_received_unix
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0));

        if let Err(err) = ingest_raw_message(
            storage,
            opts,
            RawImportMessage {
                raw_mime: parsed.raw_mime,
                keywords: parsed.keywords,
                source_hint: label.clone(),
                received_at_override,
            },
            &mut summary,
        )
        .await
        {
            summary.errors.push(format!("{label}: {err}"));
        }
    }

    Ok(summary)
}

// ---------------------------------------------------------------------------
// Raw `.eml` Directory Importer
// ---------------------------------------------------------------------------

/// Recursively imports all `.eml` files under `dir`, rejecting symlinks and oversized files.
pub async fn import_eml_directory(
    storage: &StorageBundle,
    opts: &ImportOptions,
    dir: &Path,
) -> Result<ImportSummary, MigrationError> {
    let mut summary = ImportSummary::new("eml_directory");
    let root_canon = std::fs::canonicalize(dir)?;
    let mut files = Vec::new();
    collect_files_by_extension(&root_canon, dir, "eml", 0, &mut files)?;
    files.sort();

    for path in files {
        let label = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("message.eml")
            .to_owned();
        let raw_mime = match read_bounded_file(&path, opts.max_message_bytes).await {
            Ok(b) => b,
            Err(err @ MigrationError::PathTraversal { .. }) => return Err(err),
            Err(err) => {
                summary.errors.push(format!("{label}: {err}"));
                continue;
            }
        };
        if let Err(err) = ingest_raw_message(
            storage,
            opts,
            RawImportMessage {
                raw_mime,
                keywords: Vec::new(),
                source_hint: label.clone(),
                received_at_override: None,
            },
            &mut summary,
        )
        .await
        {
            summary.errors.push(format!("{label}: {err}"));
        }
    }

    Ok(summary)
}

fn collect_files_by_extension(
    root_canon: &Path,
    dir: &Path,
    ext_lower: &str,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), MigrationError> {
    if depth > MAX_WALK_DEPTH {
        return Err(MigrationError::PathTraversal {
            path: dir.display().to_string(),
        });
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = reject_if_symlink(&path)?;
        ensure_within_canonical_root(root_canon, &path)?;
        if meta.file_type().is_dir() {
            collect_files_by_extension(root_canon, &path, ext_lower, depth + 1, out)?;
        } else if meta.file_type().is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case(ext_lower))
        {
            out.push(path);
        }
    }
    Ok(())
}
