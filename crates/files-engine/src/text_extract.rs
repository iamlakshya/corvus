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

    // Inspect ZIP local headers (magic PK\x03\x04) to reject zip bombs before any processing.
    if bytes.starts_with(b"PK\x03\x04") {
        inspect_zip_headers_for_bomb(bytes, config)?;
    }

    let format = detect_format(mime_type, filename);
    let raw_extracted = match format {
        ExtractedFormat::PlainText | ExtractedFormat::Markdown => decode_utf_text(bytes),
        ExtractedFormat::Csv => normalize_csv_text(&decode_utf_text(bytes)),
        ExtractedFormat::Json => extract_json_text(&decode_utf_text(bytes)),
        ExtractedFormat::Html => strip_markup_to_text(&decode_utf_text(bytes), true),
        ExtractedFormat::Xml => strip_markup_to_text(&decode_utf_text(bytes), false),
        ExtractedFormat::Eml => extract_eml_text(bytes, 0),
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

/// Scans ZIP local-file headers (`PK\x03\x04`) for declared uncompressed size overflow or
/// pathological compression ratios (zip-bomb defense without allocating decompression buffers).
fn inspect_zip_headers_for_bomb(
    bytes: &[u8],
    config: &TextExtractConfig,
) -> Result<(), CorvusError> {
    let mut offset = 0usize;
    let mut total_uncompressed: u64 = 0;
    let mut entries = 0usize;

    while offset + 30 <= bytes.len() && entries < 10_000 {
        if &bytes[offset..offset + 4] != b"PK\x03\x04" {
            break;
        }
        entries += 1;
        let compressed = u64::from(u32::from_le_bytes([
            bytes[offset + 18],
            bytes[offset + 19],
            bytes[offset + 20],
            bytes[offset + 21],
        ]));
        let uncompressed = u64::from(u32::from_le_bytes([
            bytes[offset + 22],
            bytes[offset + 23],
            bytes[offset + 24],
            bytes[offset + 25],
        ]));
        let name_len = usize::from(u16::from_le_bytes([bytes[offset + 26], bytes[offset + 27]]));
        let extra_len = usize::from(u16::from_le_bytes([bytes[offset + 28], bytes[offset + 29]]));

        total_uncompressed = total_uncompressed.saturating_add(uncompressed);
        if total_uncompressed > config.max_zip_uncompressed_bytes {
            return Err(CorvusError::Validation {
                code: "attachment.zip_bomb_detected".to_owned(),
                detail: format!(
                    "archive declared uncompressed size ({total_uncompressed} bytes) exceeds cap ({} bytes)",
                    config.max_zip_uncompressed_bytes
                ),
            });
        }
        if compressed > 0 && uncompressed / compressed > config.max_zip_expansion_ratio {
            return Err(CorvusError::Validation {
                code: "attachment.zip_bomb_detected".to_owned(),
                detail: format!(
                    "archive compression ratio ({}:1) exceeds safe limit ({}:1)",
                    uncompressed / compressed,
                    config.max_zip_expansion_ratio
                ),
            });
        }
        if compressed == 0 && uncompressed > config.max_output_bytes as u64 {
            return Err(CorvusError::Validation {
                code: "attachment.zip_bomb_detected".to_owned(),
                detail:
                    "archive entry declares large uncompressed payload with zero compressed bytes"
                        .to_owned(),
            });
        }

        let Some(comp_usize) = usize::try_from(compressed).ok() else {
            return Err(CorvusError::Validation {
                code: "attachment.zip_bomb_detected".to_owned(),
                detail: "archive compressed entry size overflows addressable memory".to_owned(),
            });
        };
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
    Ok(())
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
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    // Heuristic UTF-16 detection when BOM is absent (alternating NUL bytes on ASCII text).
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

fn normalize_csv_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        for cell in line.split([',', '\t', ';']) {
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

fn extract_json_text(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(val) => {
            let mut out = String::new();
            collect_json_tokens(&val, 0, &mut out);
            out
        }
        Err(_) => raw.to_owned(),
    }
}

fn collect_json_tokens(val: &Value, depth: usize, out: &mut String) {
    if depth > MAX_NESTING_DEPTH {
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
                collect_json_tokens(item, depth + 1, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                out.push_str(k);
                out.push(' ');
                collect_json_tokens(v, depth + 1, out);
            }
        }
    }
}

/// Strips HTML/XML tags, drops `<script>`/`<style>` blocks in HTML mode, and decodes common entities.
#[must_use]
pub fn strip_markup_to_text(input: &str, drop_script_and_style: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut skip_tag: Option<&'static str> = None;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(rel_end) = input[i..].find('>') else {
                break;
            };
            let tag_inner = input[i + 1..i + rel_end].trim();
            let lower = tag_inner.to_ascii_lowercase();
            let tag_name = lower
                .trim_start_matches('/')
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or_default();

            if drop_script_and_style {
                if let Some(active) = skip_tag {
                    if lower.starts_with('/') && tag_name == active {
                        skip_tag = None;
                    }
                } else if !lower.starts_with('/') && !lower.ends_with('/') {
                    if tag_name == "script" {
                        skip_tag = Some("script");
                    } else if tag_name == "style" {
                        skip_tag = Some("style");
                    }
                }
            }
            if skip_tag.is_none() {
                out.push(' ');
            }
            i += rel_end + 1;
            continue;
        }

        let next_lt = input[i..].find('<').map_or(bytes.len(), |rel| i + rel);
        if skip_tag.is_none() {
            decode_html_entities_into(&input[i..next_lt], &mut out);
        }
        i = next_lt;
    }
    out
}

fn decode_html_entities_into(segment: &str, out: &mut String) {
    let mut rest = segment;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';')
            && semi <= 12
        {
            let entity = &after[..semi];
            if let Some(decoded) = resolve_entity(entity) {
                out.push_str(&decoded);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
}

fn resolve_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".to_owned()),
        "lt" => Some("<".to_owned()),
        "gt" => Some(">".to_owned()),
        "quot" => Some("\"".to_owned()),
        "apos" | "#39" => Some("'".to_owned()),
        "nbsp" => Some(" ".to_owned()),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
                .map(|c| c.to_string())
        }
        _ if entity.starts_with('#') => entity[1..]
            .parse::<u32>()
            .ok()
            .and_then(char::from_u32)
            .map(|c| c.to_string()),
        _ => None,
    }
}

/// Extracts headers (`Subject`, `From`, `To`, `Date`) and decoded text/HTML bodies from
/// an RFC 5322 `.eml` payload (supporting single-part and multipart MIME recursively).
fn extract_eml_text(bytes: &[u8], depth: usize) -> String {
    if depth > MAX_NESTING_DEPTH {
        return String::new();
    }
    let text = decode_utf_text(bytes);
    let (header_block, body_block) = split_rfc5322_headers_and_body(&text);

    let mut out = String::new();
    let mut content_type = String::new();
    let mut transfer_encoding = String::new();

    for (name, value) in parse_unfolded_headers(header_block) {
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
            if part.starts_with("--") {
                break;
            }
            let part_trimmed = part.trim_start_matches(['\r', '\n']);
            if part_trimmed.is_empty() {
                continue;
            }
            let extracted_part = extract_eml_text(part_trimmed.as_bytes(), depth + 1);
            if !extracted_part.is_empty() {
                out.push_str(&extracted_part);
                out.push('\n');
            }
        }
        return out;
    }

    let decoded_body = decode_transfer_encoding(body_block, &transfer_encoding);
    let lower_ct = content_type.to_ascii_lowercase();
    if lower_ct.contains("text/html") {
        out.push_str(&strip_markup_to_text(&decoded_body, true));
    } else if lower_ct.is_empty()
        || lower_ct.contains("text/")
        || lower_ct.contains("message/rfc822")
    {
        out.push_str(&decoded_body);
    }
    out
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
}
