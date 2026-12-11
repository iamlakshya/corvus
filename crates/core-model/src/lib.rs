#![forbid(unsafe_code)]

//! Pure domain models, prefixed UUIDv7 identifiers, configurable permission
//! bitmasks, outbound guardrails, and canonical RFC 9457 error specifications
//! for Corvus.
//!
//! This crate intentionally has **zero** I/O, networking, or database driver
//! dependencies.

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

#[cfg(test)]
mod util_tests {
    use super::{escape_xml_text, hex_encode, hex_nibble};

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
}
