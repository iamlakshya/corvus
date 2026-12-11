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

#[cfg(test)]
mod hex_tests {
    use super::hex_encode;

    #[test]
    fn hex_encode_formats_lowercase() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0x0a, 0xde, 0xad, 0xff]), "000adeadff");
    }
}
