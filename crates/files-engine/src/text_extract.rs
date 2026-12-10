//! Safe, bounded full-text extractor for mail attachments (`extract_attachment_text`).
//!
//! Extracts searchable text from UTF-8 / UTF-16 LE / UTF-16 BE plain text, Markdown,
//! CSV/TSV, JSON, XML/HTML (with `<script>`/`<style>` stripping and entity decoding),
//! and RFC 5322 `.eml` messages while enforcing strict input byte caps, output text caps,
//! recursion depth bounds, and ZIP/archive zip-bomb header inspection.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use core_model::CorvusError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default maximum raw attachment payload size processed by the text extractor (10 MiB).
pub const DEFAULT_MAX_EXTRACT_INPUT_BYTES: usize = 10 * 1024 * 1024;

/// Default maximum extracted UTF-8 text output size (1 MiB).
pub const DEFAULT_MAX_EXTRACT_OUTPUT_BYTES: usize = 1024 * 1024;

/// Maximum permitted ZIP uncompressed-to-compressed ratio before rejecting as a zip bomb.
pub const MAX_ZIP_EXPANSION_RATIO: u64 = 100;

/// Maximum permitted ZIP declared uncompressed total bytes (64 MiB).
pub const MAX_ZIP_DECLARED_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum JSON / `.eml` multipart nesting depth.
const MAX_NESTING_DEPTH: usize = 32;

/// Maximum HTML/XML tag nesting depth emitted during markup stripping.
const MAX_MARKUP_DEPTH: usize = 128;

/// Maximum ZIP entries inspected before rejecting an archive as a zip-bomb / file-count bomb.
const MAX_ZIP_ENTRIES: usize = 10_000;

/// Maximum MIME parts extracted from a single `.eml` attachment.
const MAX_EML_PARTS: usize = 256;

/// Tuning and safety limits for [`extract_attachment_text`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextExtractConfig {
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    pub max_zip_expansion_ratio: u64,
    pub max_zip_uncompressed_bytes: u64,
}

impl Default for TextExtractConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_EXTRACT_INPUT_BYTES,
            max_output_bytes: DEFAULT_MAX_EXTRACT_OUTPUT_BYTES,
            max_zip_expansion_ratio: MAX_ZIP_EXPANSION_RATIO,
            max_zip_uncompressed_bytes: MAX_ZIP_DECLARED_UNCOMPRESSED_BYTES,
        }
    }
}

/// Detected attachment format for text extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractedFormat {
    PlainText,
    Markdown,
    Csv,
    Json,
    Html,
    Xml,
    Eml,
    Unsupported,
}

/// Result returned by [`extract_attachment_text`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedAttachmentText {
    pub format: ExtractedFormat,
    pub text: String,
    pub truncated: bool,
}

/// Extracts normalized searchable UTF-8 text from an attachment payload using default limits.
pub fn extract_attachment_text(
    mime_type: &str,
    filename: Option<&str>,
    bytes: &[u8],
) -> Result<ExtractedAttachmentText, CorvusError> {
    extract_attachment_text_with_config(mime_type, filename, bytes, &TextExtractConfig::default())
}

/// Extracts normalized searchable UTF-8 text with explicit byte-size and zip-bomb limits.
pub fn extract_attachment_text_with_config(
    mime_type: &str,
    filename: Option<&str>,
    bytes: &[u8],
    config: &TextExtractConfig,
) -> Result<ExtractedAttachmentText, CorvusError> {
    if bytes.len() > config.max_input_bytes {
        return Err(CorvusError::Validation {
            code: "attachment.extract_size_limit".to_owned(),
            detail: format!(
                "attachment payload ({} bytes) exceeds extraction limit ({} bytes)",
                bytes.len(),
                config.max_input_bytes
            ),
        });
    }

    // Inspect ZIP local & central-directory headers to reject zip bombs before any processing.
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        inspect_zip_headers_for_bomb(bytes, config)?;
    }

    let format = detect_format(mime_type, filename);
    let output_budget = config.max_output_bytes.saturating_mul(2).max(1024);
    let raw_extracted = match format {
        ExtractedFormat::PlainText | ExtractedFormat::Markdown => decode_utf_text(bytes),
        ExtractedFormat::Csv => normalize_csv_text(&decode_utf_text(bytes), output_budget),
        ExtractedFormat::Json => extract_json_text(&decode_utf_text(bytes), output_budget),
        ExtractedFormat::Html => strip_markup_bounded(&decode_utf_text(bytes), true, output_budget),
        ExtractedFormat::Xml => strip_markup_bounded(&decode_utf_text(bytes), false, output_budget),
        ExtractedFormat::Eml => extract_eml_text(bytes, output_budget),
        ExtractedFormat::Unsupported => {
            return Ok(ExtractedAttachmentText {
                format,
                text: String::new(),
                truncated: false,
            });
        }
    };

    let normalized = collapse_whitespace(&raw_extracted);
    let (text, truncated) = truncate_utf8_bytes(&normalized, config.max_output_bytes);
    Ok(ExtractedAttachmentText {
        format,
        text,
        truncated,
    })
}

/// Scans ZIP local-file headers (`PK\x03\x04`) and Central Directory headers (`PK\x01\x02`)
/// for declared uncompressed size overflow, ZIP64 sentinels, file-count bombs, or
/// pathological compression ratios (without allocating decompression buffers).
fn inspect_zip_headers_for_bomb(
    bytes: &[u8],
    config: &TextExtractConfig,
) -> Result<(), CorvusError> {
    let mut offset = 0usize;
    let mut local_uncompressed: u64 = 0;
    let mut local_entries = 0usize;

    while offset + 30 <= bytes.len() && &bytes[offset..offset + 4] == b"PK\x03\x04" {
        local_entries += 1;
        if local_entries > MAX_ZIP_ENTRIES {
            return Err(zip_bomb_err(format!(
                "archive entry count exceeds safe limit ({MAX_ZIP_ENTRIES})"
            )));
        }
        let compressed = u32::from_le_bytes([
            bytes[offset + 18],
            bytes[offset + 19],
            bytes[offset + 20],
            bytes[offset + 21],
        ]);
        let uncompressed = u32::from_le_bytes([
            bytes[offset + 22],
            bytes[offset + 23],
            bytes[offset + 24],
            bytes[offset + 25],
        ]);
        let name_len = usize::from(u16::from_le_bytes([bytes[offset + 26], bytes[offset + 27]]));
        let extra_len = usize::from(u16::from_le_bytes([bytes[offset + 28], bytes[offset + 29]]));

        check_zip_entry_sizes(compressed, uncompressed, &mut local_uncompressed, config)?;

        let comp_usize = usize::try_from(compressed)
            .map_err(|_| zip_bomb_err("archive compressed entry size overflows memory"))?;
        let next = offset
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(extra_len)
            .saturating_add(comp_usize);
        if next <= offset {
            break;
        }
        offset = next;
    }

    // Also inspect Central Directory entries (`PK\x01\x02`) to catch streaming/data-descriptor
    // ZIP bombs whose local file headers declare 0/0 sizes.
    let mut cd_uncompressed: u64 = 0;
    let mut cd_entries = 0usize;
    let mut scan = 0usize;
    while scan + 46 <= bytes.len() {
        let Some(rel) = bytes[scan..].windows(4).position(|w| w == b"PK\x01\x02") else {
            break;
        };
        let pos = scan + rel;
        if pos + 46 > bytes.len() {
            break;
        }
        cd_entries += 1;
        if cd_entries > MAX_ZIP_ENTRIES {
            return Err(zip_bomb_err(format!(
                "archive central directory entry count exceeds safe limit ({MAX_ZIP_ENTRIES})"
            )));
        }
        let compressed = u32::from_le_bytes([
            bytes[pos + 20],
            bytes[pos + 21],
            bytes[pos + 22],
            bytes[pos + 23],
        ]);
        let uncompressed = u32::from_le_bytes([
            bytes[pos + 24],
            bytes[pos + 25],
            bytes[pos + 26],
            bytes[pos + 27],
        ]);
        let name_len = usize::from(u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]));
        let extra_len = usize::from(u16::from_le_bytes([bytes[pos + 30], bytes[pos + 31]]));
        let comment_len = usize::from(u16::from_le_bytes([bytes[pos + 32], bytes[pos + 33]]));

        check_zip_entry_sizes(compressed, uncompressed, &mut cd_uncompressed, config)?;

        let step = 46usize
            .saturating_add(name_len)
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        scan = pos.saturating_add(step.max(4));
    }
    Ok(())
}

fn check_zip_entry_sizes(
    compressed_u32: u32,
    uncompressed_u32: u32,
    total_uncompressed: &mut u64,
    config: &TextExtractConfig,
) -> Result<(), CorvusError> {
    if compressed_u32 == u32::MAX || uncompressed_u32 == u32::MAX {
        return Err(zip_bomb_err(
            "archive uses ZIP64 4 GiB sentinel size exceeding safe extraction limits",
        ));
    }
    let compressed = u64::from(compressed_u32);
    let uncompressed = u64::from(uncompressed_u32);
    *total_uncompressed = total_uncompressed.saturating_add(uncompressed);
    if *total_uncompressed > config.max_zip_uncompressed_bytes {
        return Err(zip_bomb_err(format!(
            "archive declared uncompressed size ({} bytes) exceeds cap ({} bytes)",
            *total_uncompressed, config.max_zip_uncompressed_bytes
        )));
    }
    if compressed > 0 && uncompressed > compressed.saturating_mul(config.max_zip_expansion_ratio) {
        return Err(zip_bomb_err(format!(
            "archive compression ratio exceeds safe limit ({}:1)",
            config.max_zip_expansion_ratio
        )));
    }
    if compressed == 0 && uncompressed > 0 {
        return Err(zip_bomb_err(
            "archive entry declares non-zero uncompressed payload with zero compressed bytes",
        ));
    }
    Ok(())
}

fn zip_bomb_err(detail: impl Into<String>) -> CorvusError {
    CorvusError::Validation {
        code: "attachment.zip_bomb_detected".to_owned(),
        detail: detail.into(),
    }
}

/// Classifies an attachment's extractable format from its MIME type and optional filename.
#[must_use]
pub fn detect_format(mime_type: &str, filename: Option<&str>) -> ExtractedFormat {
    let base_mime = mime_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    match base_mime.as_str() {
        "text/plain" | "text/log" => return ExtractedFormat::PlainText,
        "text/markdown" | "text/x-markdown" => return ExtractedFormat::Markdown,
        "text/csv" | "text/tab-separated-values" | "application/csv" => {
            return ExtractedFormat::Csv;
        }
        "application/json" | "text/json" => return ExtractedFormat::Json,
        "text/html" | "application/xhtml+xml" => return ExtractedFormat::Html,
        "application/xml" | "text/xml" => return ExtractedFormat::Xml,
        "message/rfc822" => return ExtractedFormat::Eml,
        _ => {}
    }

    if base_mime.ends_with("+json") {
        return ExtractedFormat::Json;
    }
    if base_mime.ends_with("+xml") {
        return ExtractedFormat::Xml;
    }
    if base_mime.starts_with("text/") {
        return ExtractedFormat::PlainText;
    }

    if let Some(ext) = filename
        .and_then(|f| f.rsplit_once('.'))
        .map(|(_, ext)| ext.to_ascii_lowercase())
    {
        return match ext.as_str() {
            "txt" | "log" | "ini" | "cfg" | "toml" | "yaml" | "yml" => ExtractedFormat::PlainText,
            "md" | "markdown" => ExtractedFormat::Markdown,
            "csv" | "tsv" => ExtractedFormat::Csv,
            "json" | "ndjson" => ExtractedFormat::Json,
            "html" | "htm" | "xhtml" => ExtractedFormat::Html,
            "xml" | "svg" => ExtractedFormat::Xml,
            "eml" => ExtractedFormat::Eml,
            _ => ExtractedFormat::Unsupported,
        };
    }

    ExtractedFormat::Unsupported
}

/// Decodes UTF-8 (with or without BOM), UTF-16 LE/BE (with BOM or NUL-pattern heuristic),
/// falling back safely to lossy UTF-8.
#[must_use]
pub fn decode_utf_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16(rest, false);
    }
    // Heuristic UTF-16 detection when BOM is absent (alternating NUL bytes on ASCII text).
    // Must run BEFORE std::str::from_utf8 because NUL is valid UTF-8!
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let sample = &bytes[..bytes.len().min(64)];
        let odd_nuls = sample
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|&&b| b == 0)
            .count();
        let even_nuls = sample.iter().step_by(2).filter(|&&b| b == 0).count();
        let half = sample.len() / 2;
        if odd_nuls * 4 >= half * 3 && even_nuls == 0 {
            return decode_utf16(bytes, true);
        }
        if even_nuls * 4 >= half * 3 && odd_nuls == 0 {
            return decode_utf16(bytes, false);
        }
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| {
            if little_endian {
                u16::from_le_bytes(pair)
            } else {
                u16::from_be_bytes(pair)
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

fn normalize_csv_text(raw: &str, max_out: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_out));
    for line in raw.lines() {
        for cell in line.split([',', '\t', ';']) {
            if out.len() >= max_out {
                return out;
            }
            let trimmed = cell.trim().trim_matches('"');
            if !trimmed.is_empty() {
                out.push_str(trimmed);
                out.push(' ');
            }
        }
        out.push('\n');
    }
    out
}

fn extract_json_text(raw: &str, max_out: usize) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(val) => {
            let mut out = String::new();
            collect_json_tokens(&val, 0, max_out, &mut out);
            out
        }
        Err(_) => raw.to_owned(),
    }
}

fn collect_json_tokens(val: &Value, depth: usize, max_out: usize, out: &mut String) {
    if depth > MAX_NESTING_DEPTH || out.len() >= max_out {
        return;
    }
    match val {
        Value::Null => {}
        Value::Bool(b) => {
            out.push_str(if *b { "true " } else { "false " });
        }
        Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push(' ');
        }
        Value::String(s) => {
            out.push_str(s);
            out.push(' ');
        }
        Value::Array(arr) => {
            for item in arr {
                if out.len() >= max_out {
                    break;
                }
                collect_json_tokens(item, depth + 1, max_out, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= max_out {
                    break;
                }
                out.push_str(k);
                out.push(' ');
                collect_json_tokens(v, depth + 1, max_out, out);
            }
        }
    }
}

/// Strips HTML/XML tags, drops `<script>`/`<style>` blocks in HTML mode, enforces nesting-depth
/// bounds, and decodes common entities in strictly linear O(n) time.
#[must_use]
pub fn strip_markup_to_text(input: &str, drop_script_and_style: bool) -> String {
    strip_markup_bounded(
        input,
        drop_script_and_style,
        DEFAULT_MAX_EXTRACT_OUTPUT_BYTES.saturating_mul(2),
    )
}

fn strip_markup_bounded(input: &str, drop_script_and_style: bool, max_out: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_out));
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut skip_tag: Option<&'static str> = None;
    let mut depth = 0usize;

    while i < bytes.len() && out.len() < max_out {
        if bytes[i] == b'<' {
            let Some(rel_end) = input[i..].find('>') else {
                break;
            };
            let tag_inner = input[i + 1..i + rel_end].trim();
            let is_closing = tag_inner.starts_with('/');
            let is_self_closing = tag_inner.ends_with('/');
            let is_special = tag_inner.starts_with('!') || tag_inner.starts_with('?');
            let tag_name = tag_inner
                .trim_start_matches('/')
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();

            if !is_special && !tag_name.is_empty() {
                if is_closing {
                    depth = depth.saturating_sub(1);
                } else if !is_self_closing
                    && !(drop_script_and_style && is_void_html_tag(&tag_name))
                {
                    depth = depth.saturating_add(1);
                }
            }

            if drop_script_and_style {
                if let Some(active) = skip_tag {
                    if is_closing && tag_name == active {
                        skip_tag = None;
                    }
                } else if !is_closing && !is_self_closing {
                    if tag_name == "script" {
                        skip_tag = Some("script");
                    } else if tag_name == "style" {
                        skip_tag = Some("style");
                    }
                }
            }
            if skip_tag.is_none() && depth <= MAX_MARKUP_DEPTH {
                out.push(' ');
            }
            i += rel_end + 1;
            continue;
        }

        let next_lt = input[i..].find('<').map_or(bytes.len(), |rel| i + rel);
        if skip_tag.is_none() && depth <= MAX_MARKUP_DEPTH {
            decode_html_entities_into(&input[i..next_lt], max_out, &mut out);
        }
        i = next_lt;
    }
    out
}

fn is_void_html_tag(tag_name: &str) -> bool {
    matches!(
        tag_name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn decode_html_entities_into(segment: &str, max_out: usize, out: &mut String) {
    let mut rest = segment;
    while let Some(amp) = rest.find('&') {
        if out.len() >= max_out {
            return;
        }
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        // Bound semicolon scan to 13 bytes so adversarial "&&&&..." inputs stay strictly O(n).
        if let Some(semi) = after.as_bytes().iter().take(13).position(|&b| b == b';') {
            let entity = &after[..semi];
            if let Some(ch) = resolve_entity(entity) {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    if out.len() < max_out {
        out.push_str(rest);
    }
}

fn resolve_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" | "#39" => Some('\''),
        "nbsp" => Some(' '),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}

/// Extracts headers (`Subject`, `From`, `To`, `Date`) and decoded text/HTML bodies from
/// an RFC 5322 `.eml` payload (supporting single-part and multipart MIME recursively).
fn extract_eml_text(bytes: &[u8], max_out: usize) -> String {
    let decoded = decode_utf_text(bytes);
    let mut out = String::new();
    let mut parts_seen = 0usize;
    extract_eml_str(&decoded, 0, max_out, &mut parts_seen, &mut out);
    out
}

fn extract_eml_str(
    text: &str,
    depth: usize,
    max_out: usize,
    parts_seen: &mut usize,
    out: &mut String,
) {
    if depth > MAX_NESTING_DEPTH || out.len() >= max_out || *parts_seen >= MAX_EML_PARTS {
        return;
    }
    *parts_seen += 1;
    let (header_block, body_block) = split_rfc5322_headers_and_body(text);

    let mut content_type = String::new();
    let mut transfer_encoding = String::new();

    for (name, value) in parse_unfolded_headers(header_block) {
        if out.len() >= max_out {
            return;
        }
        match name.to_ascii_lowercase().as_str() {
            "subject" | "from" | "to" | "cc" | "date" => {
                out.push_str(&name);
                out.push_str(": ");
                out.push_str(&value);
                out.push('\n');
            }
            "content-type" => content_type = value,
            "content-transfer-encoding" => transfer_encoding = value.to_ascii_lowercase(),
            _ => {}
        }
    }

    if let Some(boundary) = extract_mime_boundary(&content_type) {
        let marker = format!("--{boundary}");
        for part in body_block.split(&marker).skip(1) {
            if part.starts_with("--") || out.len() >= max_out || *parts_seen >= MAX_EML_PARTS {
                break;
            }
            let part_trimmed = part.trim_start_matches(['\r', '\n']);
            if part_trimmed.is_empty() {
                continue;
            }
            let before = out.len();
            extract_eml_str(part_trimmed, depth + 1, max_out, parts_seen, out);
            if out.len() > before {
                out.push('\n');
            }
        }
        return;
    }

    let decoded_body = decode_transfer_encoding(body_block, &transfer_encoding);
    let lower_ct = content_type.to_ascii_lowercase();
    if lower_ct.contains("text/html") {
        let remaining = max_out.saturating_sub(out.len());
        out.push_str(&strip_markup_bounded(&decoded_body, true, remaining));
    } else if lower_ct.is_empty()
        || lower_ct.contains("text/")
        || lower_ct.contains("message/rfc822")
    {
        out.push_str(&decoded_body);
    }
}

fn split_rfc5322_headers_and_body(raw: &str) -> (&str, &str) {
    if let Some(idx) = raw.find("\r\n\r\n") {
        (&raw[..idx], &raw[idx + 4..])
    } else if let Some(idx) = raw.find("\n\n") {
        (&raw[..idx], &raw[idx + 2..])
    } else {
        (raw, "")
    }
}

fn parse_unfolded_headers(block: &str) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in block.lines() {
        let line = line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some((_, val)) = headers.last_mut()
        {
            val.push(' ');
            val.push_str(line.trim());
        } else if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    headers
}

fn extract_mime_boundary(content_type: &str) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.contains("multipart/") {
        return None;
    }
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let clean = v.trim().trim_matches('"').to_owned();
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

fn decode_transfer_encoding(body: &str, encoding: &str) -> String {
    match encoding.trim() {
        "base64" => {
            let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            BASE64_STANDARD
                .decode(compact.as_bytes())
                .map(|raw| decode_utf_text(&raw))
                .unwrap_or_else(|_| body.to_owned())
        }
        "quoted-printable" => decode_quoted_printable(body),
        _ => body.to_owned(),
    }
}

fn decode_quoted_printable(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn collapse_whitespace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_ws = true;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        let _ = out.pop();
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_owned(), true)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn extracts_utf16_html_json_csv_and_eml() {
        // UTF-16 LE with BOM
        let mut utf16_bytes = vec![0xFF, 0xFE];
        for unit in "Invoice #9876".encode_utf16() {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let plain = extract_attachment_text("text/plain", Some("note.txt"), &utf16_bytes).unwrap();
        assert_eq!(plain.format, ExtractedFormat::PlainText);
        assert_eq!(plain.text, "Invoice #9876");

        // HTML with script & entity stripping
        let html = b"<html><head><style>body{color:red}</style><script>alert(1)</script></head><body><h1>Q4 &amp; Annual</h1><p>Revenue</p></body></html>";
        let html_out = extract_attachment_text("text/html", Some("rep.html"), html).unwrap();
        assert_eq!(html_out.format, ExtractedFormat::Html);
        assert!(html_out.text.contains("Q4 & Annual Revenue"));
        assert!(!html_out.text.contains("alert(1)"));

        // JSON
        let json_out = extract_attachment_text(
            "application/json",
            Some("data.json"),
            br#"{"project":"Corvus","budget":42000}"#,
        )
        .unwrap();
        assert!(json_out.text.contains("Corvus"));
        assert!(json_out.text.contains("42000"));

        // RFC 5322 .eml with quoted-printable body
        let eml = b"From: alice@example.com\r\nSubject: Forwarded Spec\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHello=20World!\r\n";
        let eml_out = extract_attachment_text("message/rfc822", Some("fwd.eml"), eml).unwrap();
        assert_eq!(eml_out.format, ExtractedFormat::Eml);
        assert!(eml_out.text.contains("Forwarded Spec"));
        assert!(eml_out.text.contains("Hello World!"));
    }

    #[test]
    fn rejects_zip_bomb_headers_and_oversized_inputs() {
        // Synthetic ZIP local header: compressed = 100 bytes, uncompressed = 50_000_000 bytes (ratio 500_000:1)
        let mut bomb = vec![0u8; 40];
        bomb[0..4].copy_from_slice(b"PK\x03\x04");
        bomb[18..22].copy_from_slice(&100u32.to_le_bytes());
        bomb[22..26].copy_from_slice(&50_000_000u32.to_le_bytes());
        let err = extract_attachment_text("application/zip", Some("bomb.zip"), &bomb).unwrap_err();
        assert_eq!(err.to_problem_detail().code, "attachment.zip_bomb_detected");

        let tiny_cfg = TextExtractConfig {
            max_input_bytes: 8,
            ..TextExtractConfig::default()
        };
        let err2 = extract_attachment_text_with_config(
            "text/plain",
            Some("big.txt"),
            b"0123456789",
            &tiny_cfg,
        )
        .unwrap_err();
        assert_eq!(
            err2.to_problem_detail().code,
            "attachment.extract_size_limit"
        );
    }

    #[test]
    fn rejects_central_directory_zip_bomb_and_bounds_html_depth_and_entities() {
        // Streaming/data-descriptor ZIP bomb: local header declares 0/0, Central Directory has 50 MB!
        let mut cd_bomb = vec![0u8; 30 + 46];
        cd_bomb[0..4].copy_from_slice(b"PK\x03\x04");
        cd_bomb[30..34].copy_from_slice(b"PK\x01\x02");
        cd_bomb[50..54].copy_from_slice(&100u32.to_le_bytes());
        cd_bomb[54..58].copy_from_slice(&50_000_000u32.to_le_bytes());
        let err =
            extract_attachment_text("application/zip", Some("stream.zip"), &cd_bomb).unwrap_err();
        assert_eq!(err.to_problem_detail().code, "attachment.zip_bomb_detected");

        // Adversarial 100k ampersands without semicolons must finish in linear O(n) time.
        let amps = "&".repeat(100_000);
        let res = extract_attachment_text("text/html", Some("amps.html"), amps.as_bytes()).unwrap();
        assert_eq!(res.text.len(), 100_000);

        // Deeply nested HTML stops emitting text past MAX_MARKUP_DEPTH (128).
        let deep_html = format!(
            "<p>top</p>{}deep-secret{}",
            "<div>".repeat(150),
            "</div>".repeat(150)
        );
        let deep_out =
            extract_attachment_text("text/html", Some("deep.html"), deep_html.as_bytes()).unwrap();
        assert!(deep_out.text.contains("top"));
        assert!(!deep_out.text.contains("deep-secret"));

        // BOM-less UTF-16 LE ASCII decodes cleanly instead of returning NUL-interleaved UTF-8.
        let utf16_no_bom: Vec<u8> = "Hello".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_utf_text(&utf16_no_bom), "Hello");
    }
}
