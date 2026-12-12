#![forbid(unsafe_code)]

//! Pure domain models, prefixed UUIDv7 identifiers, configurable permission
//! bitmasks, outbound guardrails, and canonical RFC 9457 error specifications
//! for Corvus.
//!
//! This crate intentionally has **zero** I/O, networking, or database driver
//! dependencies.

pub mod agent_mail;
pub mod calendar;
pub mod contacts;
pub mod errors;
pub mod files;
pub mod guardrails;
pub mod ids;
pub mod mail;
pub mod permissions;
pub mod rules;
pub mod search_ast;
pub mod signals;
pub mod spotlighting;
mod spotlighting_agent_mail;

pub use agent_mail::*;
pub use calendar::*;
pub use contacts::*;
pub use errors::*;
pub use files::*;
pub use guardrails::*;
pub use ids::*;
pub use mail::*;
pub use permissions::*;
pub use rules::*;
pub use search_ast::*;
pub use signals::*;

/// Encodes `bytes` as lowercase hexadecimal without format-machinery overhead.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a single ASCII hexadecimal character (`0-9`, `a-f`, `A-F`) into its 4-bit value.
#[must_use]
pub const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Escapes special XML characters and drops XML 1.0 illegal control characters
/// (`< 0x20` other than `\t`, `\n`, `\r`) in a single pass.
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

/// Stamps RFC 4122 version 5 and variant 1 bits onto the first 16 bytes of a
/// 32-byte SHA-256 digest to produce a deterministic UUID.
#[must_use]
pub fn uuid_v5_from_sha256(digest: &[u8; 32]) -> uuid::Uuid {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes)
}

/// Returns `(header_end, separator_len)` for the first RFC 5322 header/body
/// boundary by scanning lines delimited by `\n` and stopping at the first empty
/// line (`""` or `"\r"`). Handles `\r\n\r\n`, `\n\n`, mixed `\r\n\n` / `\n\r\n`,
/// and leading blank lines (`\r\n...` / `\n...`).
#[must_use]
pub fn find_rfc5322_header_body_split(bytes: &[u8]) -> (usize, usize) {
    let mut pos = 0usize;
    let mut prev_line_content_end = 0usize;

    while pos < bytes.len() {
        let (line_end, next_pos) = match bytes[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => (pos + rel, pos + rel + 1),
            None => (bytes.len(), bytes.len()),
        };
        let content_end = if line_end > pos && bytes[line_end - 1] == b'\r' {
            line_end - 1
        } else {
            line_end
        };
        if content_end == pos {
            if pos == 0 {
                return (0, next_pos);
            }
            return (prev_line_content_end, next_pos - prev_line_content_end);
        }
        prev_line_content_end = content_end;
        pos = next_pos;
    }

    (bytes.len(), 0)
}

#[cfg(test)]
mod util_tests {
    use super::{
        escape_xml_text, find_rfc5322_header_body_split, hex_encode, hex_nibble,
        uuid_v5_from_sha256,
    };

    #[test]
    fn hex_encode_formats_lowercase() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0x0a, 0xde, 0xad, 0xff]), "000adeadff");
    }

    #[test]
    fn hex_nibble_decodes_ascii_hex() {
        assert_eq!(hex_nibble(b'0'), Some(0));
        assert_eq!(hex_nibble(b'9'), Some(9));
        assert_eq!(hex_nibble(b'a'), Some(10));
        assert_eq!(hex_nibble(b'F'), Some(15));
        assert_eq!(hex_nibble(b'g'), None);
    }

    #[test]
    fn escape_xml_text_escapes_markup_and_strips_illegal_controls() {
        assert_eq!(
            escape_xml_text("a&b<c>d\"e'f\x00\x0b\t\n\r"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f\t\n\r"
        );
    }

    #[test]
    fn uuid_v5_from_sha256_sets_rfc4122_version_and_variant() {
        let id = uuid_v5_from_sha256(&[0xaa; 32]);
        assert_eq!(id.get_version_num(), 5);
        assert_eq!(id.get_variant(), uuid::Variant::RFC4122);
    }

    #[test]
    fn header_body_split_handles_crlf_lf_mixed_and_leading_blank_lines() {
        let crlf = b"From: a@b\r\n\r\nBody";
        assert_eq!(find_rfc5322_header_body_split(crlf), (9, 4));

        let lf = b"From: a@b\n\nBody";
        assert_eq!(find_rfc5322_header_body_split(lf), (9, 2));

        let mixed_lf_crlf = b"From: a@b\n\r\nBody";
        assert_eq!(find_rfc5322_header_body_split(mixed_lf_crlf), (9, 3));

        let mixed_crlf_lf = b"From: a@b\r\n\nBody";
        assert_eq!(find_rfc5322_header_body_split(mixed_crlf_lf), (9, 3));

        let leading_crlf = b"\r\nAuto-Submitted: no";
        assert_eq!(find_rfc5322_header_body_split(leading_crlf), (0, 2));

        let leading_lf = b"\nAuto-Submitted: no";
        assert_eq!(find_rfc5322_header_body_split(leading_lf), (0, 1));
    }
}
