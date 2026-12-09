//! Inbound MIME parser, gateway repair shims, Gmail double-UTF-8 guard,
//! Bidi spoofing sanitizer, inline vs attachment disambiguator, and recursive
//! `.eml` sub-message isolator.

use std::collections::HashMap;

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use encoding_rs::Encoding;
use mail_parser::{Address, HeaderValue, MessageParser, MessagePart, MessageRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::MimeContextError;
use crate::flowed::decode_flowed;

const UTF7_B64_ENGINE: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// Multiple of 8 Base64 chars (48 bits = 3 exact UTF-16BE code units) for bounded scratch decoding.
const UTF7_B64_CHUNK_BYTES: usize = 8192;

/// Maximum raw MIME input size accepted by `parse_raw_mime` (50 MiB).
pub const MAX_RAW_MIME_BYTES: usize = 50 * 1024 * 1024;

/// Maximum MIME parts walked per message.
pub const MAX_MIME_PARTS: usize = 500;

/// Maximum recursion depth for embedded `message/rfc822` / `message/global` parts.
pub const MAX_EMBEDDED_MESSAGE_DEPTH: usize = 3;

/// Threshold of surviving `=XX` hex artifacts triggering lenient QP recovery.
pub const LENIENT_QP_ARTIFACT_THRESHOLD: usize = 8;

/// Normalized address entry with Unicode Bidi controls stripped from display names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAddress {
    pub name: Option<String>,
    pub address: String,
}

/// Disambiguated attachment disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentDisposition {
    Attachment,
    Inline,
}

/// Extracted attachment or inline `cid:` asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedAttachment {
    pub filename: Option<String>,
    pub mime_type: String,
    pub size_bytes: usize,
    pub sha256_hex: String,
    pub disposition: AttachmentDisposition,
    pub content_id: Option<String>,
    pub bytes: Vec<u8>,
}

/// Extracted `text/calendar` / `.ics` part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarPart {
    pub method: Option<String>,
    pub filename: Option<String>,
    pub content: String,
}

/// Extracted machine-readable report part (`message/delivery-status`, `feedback-report`, MDN).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPart {
    pub mime_type: String,
    pub content: String,
}

/// Complete parsed inbound MIME message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMimeMessage {
    pub message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub subject: Option<String>,
    pub from: Vec<EmailAddress>,
    pub sender: Vec<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub reply_to: Vec<EmailAddress>,
    pub date_rfc2822: Option<String>,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
    pub attachments: Vec<ParsedAttachment>,
    pub inline_assets: Vec<ParsedAttachment>,
    pub calendar_parts: Vec<CalendarPart>,
    pub report_parts: Vec<ReportPart>,
    pub attached_messages: Vec<ParsedMimeMessage>,
    pub headers: HashMap<String, Vec<String>>,
    pub repairs_applied: Vec<String>,
    pub depth: usize,
}

/// Strip Unicode `Bidi_Control` characters (`U+061C`, `U+200E..=U+200F`,
/// `U+202A..=U+202E`, `U+2066..=U+2069`) to defeat right-to-left filename and
/// display-name spoofing (e.g. `invoice_\u{202E}fdp.exe`).
#[must_use]
pub fn strip_bidi_controls(input: &str) -> String {
    input.chars().filter(|&c| !is_bidi_control(c)).collect()
}

#[inline]
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Decode RFC 2152 UTF-7 bytes (e.g. `+ADw-script+AD4-` -> `<script>`) prior to
/// HTML sanitization so UTF-7 XSS smuggling is impossible.
#[must_use]
pub fn decode_utf7(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < input.len() {
        if input[i] >= 0x80 {
            let start = i;
            while i < input.len() && input[i] >= 0x80 {
                i += 1;
            }
            out.push_str(&String::from_utf8_lossy(&input[start..i]));
            continue;
        }

        if input[i] != b'+' {
            out.push(char::from(input[i]));
            i += 1;
            continue;
        }

        // Literal `+-` encodes `+`.
        if i + 1 < input.len() && input[i + 1] == b'-' {
            out.push('+');
            i += 2;
            continue;
        }

        // Collect RFC 2152 modified Base64 alphabet (`A-Z`, `a-z`, `0-9`, `+`, `/`).
        let start = i + 1;
        let mut end = start;
        while end < input.len() && is_utf7_b64(input[end]) {
            end += 1;
        }

        let b64_slice = &input[start..end];
        if let Some(decoded) = decode_utf7_b64_chunk(b64_slice) {
            out.push_str(&decoded);
            // Explicit `-` shift-out terminator is consumed only when decoding succeeded.
            i = if end < input.len() && input[end] == b'-' {
                end + 1
            } else {
                end
            };
        } else {
            // Invalid/truncated shifted sequence: preserve literal `+`, payload, and any `-`.
            out.push('+');
            out.push_str(&String::from_utf8_lossy(b64_slice));
            i = end;
        }
    }

    out
}

fn is_utf7_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

fn decode_utf7_b64_chunk(b64: &[u8]) -> Option<String> {
    // At least 3 Base64 chars (18 bits) are required to encode a single 16-bit UTF-16BE unit,
    // and `len % 4 == 1` is never valid Base64.
    if b64.len() < 3 || b64.len() % 4 == 1 {
        return None;
    }

    let mut utf16 = Vec::with_capacity((b64.len() * 3) / 8 + 1);
    let mut raw_buf = Vec::new();
    for chunk in b64.chunks(UTF7_B64_CHUNK_BYTES) {
        raw_buf.clear();
        UTF7_B64_ENGINE.decode_vec(chunk, &mut raw_buf).ok()?;
        for &pair in raw_buf.as_chunks::<2>().0 {
            utf16.push(u16::from_be_bytes(pair));
        }
    }

    if utf16.is_empty() {
        return None;
    }

    Some(String::from_utf16_lossy(&utf16))
}

/// Gmail REST double-UTF-8 guard for inline body parts.
///
/// Gmail REST API `format=full` often transcodes inline bodies to UTF-8 while leaving
/// the part's `Content-Type` header declaring `charset=iso-8859-1` or `windows-1252`.
/// Checking `std::str::from_utf8` first prevents `ç` (`0xC3 0xA7`) from being corrupted
/// into `Ã§`, while still honoring UTF-7 and ISO-2022 escape-switched encodings.
#[must_use]
pub fn decode_gmail_inline_part(bytes: &[u8], declared_charset: Option<&str>) -> String {
    if let Some(cs) = declared_charset {
        let lower = cs.trim().to_ascii_lowercase();
        if lower == "utf-7" || lower == "unicode-1-1-utf-7" {
            return decode_utf7(bytes);
        }
        if lower.starts_with("iso-2022-") && bytes.contains(&0x1B) {
            return decode_raw_charset_part(bytes, declared_charset);
        }
    }

    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }

    decode_raw_charset_part(bytes, declared_charset)
}

/// Decode raw bytes honoring their declared MIME charset (for attachment blobs and raw parts).
#[must_use]
pub fn decode_raw_charset_part(bytes: &[u8], declared_charset: Option<&str>) -> String {
    if let Some(cs) = declared_charset {
        let trimmed = cs.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower == "utf-7" || lower == "unicode-1-1-utf-7" {
            return decode_utf7(bytes);
        }
        if let Some(enc) = Encoding::for_label(trimmed.as_bytes()) {
            let (cow, _, _) = enc.decode(bytes);
            return cow.into_owned();
        }
    }

    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
            cow.into_owned()
        }
    }
}

/// Count raw `=XX` hexadecimal quoted-printable artifacts remaining in text.
#[must_use]
pub fn count_qp_hex_artifacts(input: &str) -> usize {
    let bytes = input.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'=' && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit()
        {
            count += 1;
            i += 3;
        } else {
            i += 1;
        }
    }
    count
}

/// Leniently decode gateway-mangled `quoted-printable` sequences (`=XX` and soft `=\n` breaks).
#[must_use]
pub fn lenient_qp_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'=' {
            // Soft line break `=\r\n` or `=\n`.
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            // Hex pair `=XX`.
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
            {
                decoded.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }

    match String::from_utf8(decoded) {
        Ok(s) => s,
        Err(err) => {
            let raw = err.into_bytes();
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(&raw);
            cow.into_owned()
        }
    }
}

/// Repair gateway-mangled QP text only when `>= LENIENT_QP_ARTIFACT_THRESHOLD` (8)
/// raw `=XX` artifacts remain.
#[must_use]
pub fn maybe_repair_lenient_qp(input: &str) -> (String, bool) {
    if count_qp_hex_artifacts(input) >= LENIENT_QP_ARTIFACT_THRESHOLD {
        (lenient_qp_decode(input), true)
    } else {
        (input.to_string(), false)
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse raw RFC 5322 / MIME bytes into a structured `ParsedMimeMessage`.
pub fn parse_raw_mime(bytes: &[u8]) -> Result<ParsedMimeMessage, MimeContextError> {
    if bytes.len() > MAX_RAW_MIME_BYTES {
        return Err(MimeContextError::SizeLimitExceeded {
            limit: MAX_RAW_MIME_BYTES,
            actual: bytes.len(),
        });
    }

    let parsed = MessageParser::new()
        .parse(bytes)
        .ok_or_else(|| MimeContextError::InvalidMime("failed to parse raw MIME message".into()))?;

    parse_message_ref(parsed.root(), 0)
}

fn parse_message_ref(
    msg: MessageRef<'_>,
    depth: usize,
) -> Result<ParsedMimeMessage, MimeContextError> {
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    for hdr in msg.headers().iter() {
        let key = hdr.raw_name().to_ascii_lowercase();
        let val = header_value_to_string(hdr.value(), hdr.raw_value());
        headers.entry(key).or_default().push(val);
    }

    let message_id = msg.headers().message_id().map(ToString::to_string);
    let in_reply_to = msg
        .headers()
        .in_reply_to()
        .map(|list| list.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    let references = msg
        .headers()
        .references()
        .map(|list| list.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    let subject = msg.headers().subject().map(strip_bidi_controls);
    let date_rfc2822 = msg.headers().date().map(|d| d.to_rfc822());

    let from = extract_addresses(msg.headers().from());
    let sender = extract_addresses(msg.headers().sender());
    let to = extract_addresses(msg.headers().to());
    let cc = extract_addresses(msg.headers().cc());
    let bcc = extract_addresses(msg.headers().bcc());
    let reply_to = extract_addresses(msg.headers().reply_to());

    let mut collector = PartCollector::default();
    collector.walk(msg.root_part(), depth)?;

    let text_body = (!collector.text_parts.is_empty()).then(|| collector.text_parts.join("\n"));
    let html_body = (!collector.html_parts.is_empty()).then(|| collector.html_parts.join("\n"));

    Ok(ParsedMimeMessage {
        message_id,
        in_reply_to,
        references,
        subject,
        from,
        sender,
        to,
        cc,
        bcc,
        reply_to,
        date_rfc2822,
        text_body,
        html_body,
        attachments: collector.attachments,
        inline_assets: collector.inline_assets,
        calendar_parts: collector.calendar_parts,
        report_parts: collector.report_parts,
        attached_messages: collector.attached_messages,
        headers,
        repairs_applied: collector.repairs_applied,
        depth,
    })
}

#[derive(Default)]
struct PartCollector {
    visited_parts: usize,
    text_parts: Vec<String>,
    html_parts: Vec<String>,
    attachments: Vec<ParsedAttachment>,
    inline_assets: Vec<ParsedAttachment>,
    calendar_parts: Vec<CalendarPart>,
    report_parts: Vec<ReportPart>,
    attached_messages: Vec<ParsedMimeMessage>,
    repairs_applied: Vec<String>,
}

impl PartCollector {
    fn record_repair(&mut self, repair: &str) {
        if !self.repairs_applied.iter().any(|r| r == repair) {
            self.repairs_applied.push(repair.to_string());
        }
    }

    fn walk(&mut self, part: MessagePart<'_>, depth: usize) -> Result<(), MimeContextError> {
        self.visited_parts += 1;
        if self.visited_parts > MAX_MIME_PARTS {
            self.record_repair("truncated_excess_mime_parts");
            return Ok(());
        }

        if part.is_multipart() {
            for child in part.children() {
                self.walk(child, depth)?;
            }
            return Ok(());
        }

        let ctype = part
            .content_type()
            .map(|ct| match ct.subtype() {
                Some(sub) => format!("{}/{}", ct.ctype(), sub).to_ascii_lowercase(),
                None => ct.ctype().to_ascii_lowercase(),
            })
            .unwrap_or_else(|| "text/plain".to_string());

        // Isolate embedded `message/rfc822` and `message/global` `.eml` parts recursively (depth <= 3).
        if ctype == "message/rfc822" || ctype == "message/global" {
            if depth < MAX_EMBEDDED_MESSAGE_DEPTH {
                if let Some(nested) = part.nested() {
                    self.attached_messages
                        .push(parse_message_ref(nested, depth + 1)?);
                    return Ok(());
                }
                let raw_bytes = part.decoded();
                if let Some(nested_msg) = MessageParser::new().parse(&raw_bytes) {
                    self.attached_messages
                        .push(parse_message_ref(nested_msg.root(), depth + 1)?);
                    return Ok(());
                }
            } else {
                self.record_repair("embedded_message_depth_limit_reached");
            }
        }

        let disposition_type = part
            .content_disposition()
            .map(|d| d.ctype().to_ascii_lowercase());
        let is_explicit_attachment = disposition_type.as_deref() == Some("attachment");
        let content_id = part
            .content_id()
            .map(|cid| cid.trim_matches(['<', '>']).to_string());
        let filename = part
            .attachment_name()
            .map(strip_bidi_controls)
            .filter(|s| !s.is_empty());

        // Machine-readable report parts (`message/delivery-status`, `feedback-report`, MDN).
        if matches!(
            ctype.as_str(),
            "message/delivery-status"
                | "message/global-delivery-status"
                | "message/feedback-report"
                | "message/disposition-notification"
        ) {
            let decoded = self.decode_part_text(part);
            self.report_parts.push(ReportPart {
                mime_type: ctype,
                content: decoded,
            });
            return Ok(());
        }

        // Calendar parts (`text/calendar`, `application/ics`).
        if ctype == "text/calendar" || ctype == "application/ics" {
            let method = part
                .content_type()
                .and_then(|ct| ct.attribute("method"))
                .map(|m| m.to_ascii_uppercase());
            let decoded = self.decode_part_text(part);
            self.calendar_parts.push(CalendarPart {
                method,
                filename: filename.clone(),
                content: decoded,
            });
            if !is_explicit_attachment {
                return Ok(());
            }
        }

        // Main body parts: `text/plain` or `text/html` when NOT marked as explicit attachment.
        if !is_explicit_attachment && filename.is_none() && ctype == "text/plain" {
            let mut text = self.decode_part_text(part);
            if let Some(ct) = part.content_type()
                && ct
                    .attribute("format")
                    .is_some_and(|v| v.eq_ignore_ascii_case("flowed"))
            {
                let delsp = ct
                    .attribute("delsp")
                    .is_some_and(|v| v.eq_ignore_ascii_case("yes"));
                text = decode_flowed(&text, delsp);
                self.record_repair("decoded_format_flowed");
            }
            self.text_parts.push(text);
            return Ok(());
        }

        if !is_explicit_attachment && filename.is_none() && ctype == "text/html" {
            let html = self.decode_part_text(part);
            self.html_parts.push(html);
            return Ok(());
        }

        // Attachment vs inline `cid:` disambiguation:
        // `Content-Disposition: attachment` ALWAYS wins even if `Content-ID` is present!
        let bytes = part.decoded().into_owned();
        let sha256_hex = sha256_hex(&bytes);
        let disposition = if is_explicit_attachment {
            AttachmentDisposition::Attachment
        } else if content_id.is_some() || disposition_type.as_deref() == Some("inline") {
            AttachmentDisposition::Inline
        } else {
            AttachmentDisposition::Attachment
        };

        let item = ParsedAttachment {
            filename,
            mime_type: ctype,
            size_bytes: bytes.len(),
            sha256_hex,
            disposition,
            content_id,
            bytes,
        };

        match disposition {
            AttachmentDisposition::Attachment => self.attachments.push(item),
            AttachmentDisposition::Inline => self.inline_assets.push(item),
        }

        Ok(())
    }

    fn decode_part_text(&mut self, part: MessagePart<'_>) -> String {
        let declared_charset = part
            .content_type()
            .and_then(|ct| ct.attribute("charset"))
            .map(str::trim);

        let initial = if let Some(cs) = declared_charset {
            if cs.eq_ignore_ascii_case("utf-7") || cs.eq_ignore_ascii_case("unicode-1-1-utf-7") {
                self.record_repair("predecoded_utf7");
                decode_utf7(&part.decoded())
            } else if let Some(text) = part.text() {
                text.into_owned()
            } else {
                decode_raw_charset_part(&part.decoded(), Some(cs))
            }
        } else if let Some(text) = part.text() {
            text.into_owned()
        } else {
            decode_raw_charset_part(&part.decoded(), None)
        };

        let (repaired, did_repair) = maybe_repair_lenient_qp(&initial);
        if did_repair {
            self.record_repair("lenient_qp_recovery");
        }
        repaired
    }
}

fn extract_addresses(list: Option<mail_parser::AddressList<'_>>) -> Vec<EmailAddress> {
    let Some(list) = list else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in list.iter() {
        match item {
            Address::Mailbox(mb) => {
                if let Some(addr) = mb.address() {
                    out.push(EmailAddress {
                        name: mb.name().map(strip_bidi_controls),
                        address: addr.to_string(),
                    });
                }
            }
            Address::Group(grp) => {
                for mb in grp.mailboxes() {
                    if let Some(addr) = mb.address() {
                        out.push(EmailAddress {
                            name: mb.name().map(strip_bidi_controls),
                            address: addr.to_string(),
                        });
                    }
                }
            }
        }
    }
    out
}

fn header_value_to_string(val: HeaderValue<'_>, raw: &[u8]) -> String {
    if let Some(text) = val.as_text() {
        text.to_string()
    } else {
        String::from_utf8_lossy(raw).trim().to_string()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    crate::hex_encode(&hasher.finalize())
}
