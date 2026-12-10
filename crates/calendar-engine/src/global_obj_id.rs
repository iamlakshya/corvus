//! Microsoft Exchange `GlobalObjectId` / Graph `iCalUId` -> canonical `series_uid`
//! normalization (`[MS-OXOCAL]` §2.2.1.27).
//!
//! Microsoft Exchange encodes calendar UIDs as a binary `GlobalObjectId` structure
//! (transported as uppercase hex in iCalendar `UID` / Graph `iCalUId`, or base64 in
//! MAPI `PidLidGlobalObjectId` / EWS):
//!
//! - Bytes `0..16`: fixed GUID `040000008200E00074C5B7101A82E008`
//! - Bytes `16..20`: exception `RECURRENCE-ID` date (`YH`, `YL` big-endian year, `M`, `D`),
//!   all zeroes for the recurring master series.
//! - Bytes `20..28`: creation `FILETIME`
//! - Bytes `28..36`: reserved (8 zero bytes)
//! - Bytes `36..40`: little-endian `u32` `Data` byte length
//! - Bytes `40..`: `Data` payload; if prefixed by `vCal-Uid\x01\x00\x00\x00` (12 bytes),
//!   contains a wrapped third-party RFC 5545 `UID`.
//!
//! Normalizing zeroes bytes `16..20` for native Exchange IDs and unwraps `vCal-Uid`
//! payloads so recurring masters, detached exceptions, and emailed `.ics` invites
//! always converge on the exact same `series_uid`.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use chrono::{Datelike, NaiveDate};

/// Fixed 16-byte Microsoft Exchange `GlobalObjectId` header GUID (`[MS-OXOCAL]` §2.2.1.27).
pub const EXCHANGE_GOID_PREFIX: [u8; 16] = [
    0x04, 0x00, 0x00, 0x00, 0x82, 0x00, 0xE0, 0x00, 0x74, 0xC5, 0xB7, 0x10, 0x1A, 0x82, 0xE0, 0x08,
];

/// 12-byte marker inside `GlobalObjectId.Data` wrapping a third-party RFC 5545 `UID`.
const VCAL_UID_WRAPPER: &[u8; 12] = b"vCal-Uid\x01\x00\x00\x00";

/// Minimum valid `GlobalObjectId` length: 16 (GUID) + 4 (Y/M/D) + 8 (time) + 8 (rsv) + 4 (size).
const MIN_GOID_LEN: usize = 40;

/// Decoded classification of a raw calendar `UID` / `iCalUId` / `GlobalObjectId`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedSeriesUid {
    /// Canonical `series_uid` shared across recurring master and all detached exceptions.
    pub series_uid: String,
    /// Optional exception date encoded in Exchange `GlobalObjectId` bytes `16..20`.
    pub exception_date: Option<NaiveDate>,
    /// True if the input was an Exchange `GlobalObjectId` (native or `vCal-Uid` wrapped).
    pub was_exchange_goid: bool,
    /// True if a third-party RFC 5545 `UID` was unwrapped from `vCal-Uid\x01\x00\x00\x00`.
    pub unwrapped_third_party_uid: bool,
}

/// Normalizes an iCalendar `UID`, Graph `iCalUId`, or MAPI/EWS base64 `GlobalObjectId`
/// into a canonical `series_uid` matching recurring masters and detached exceptions.
#[must_use]
pub fn normalize_series_uid(raw_uid: &str) -> String {
    inspect_series_uid(raw_uid).series_uid
}

/// Decodes an iCalendar `UID` / Exchange `GlobalObjectId` and returns both its canonical
/// `series_uid` and any embedded `[MS-OXOCAL]` exception date (`YH`/`YL`/`M`/`D`).
#[must_use]
pub fn inspect_series_uid(raw_uid: &str) -> NormalizedSeriesUid {
    let trimmed = raw_uid.trim();
    if let Some(mut bytes) = try_decode_exchange_goid_bytes(trimmed) {
        let exception_date = extract_date_from_goid_bytes(&bytes);
        if let Some(unwrapped) = extract_vcal_uid(&bytes) {
            return NormalizedSeriesUid {
                series_uid: unwrapped,
                exception_date,
                was_exchange_goid: true,
                unwrapped_third_party_uid: true,
            };
        }
        // Zero bytes 16..20 (YH, YL, M, D) so master & detached exceptions share one series_uid.
        bytes[16..20].fill(0);
        return NormalizedSeriesUid {
            series_uid: encode_upper_hex(&bytes),
            exception_date,
            was_exchange_goid: true,
            unwrapped_third_party_uid: false,
        };
    }

    NormalizedSeriesUid {
        series_uid: trimmed.to_owned(),
        exception_date: None,
        was_exchange_goid: false,
        unwrapped_third_party_uid: false,
    }
}

/// Extracts the `[MS-OXOCAL]` exception `NaiveDate` (bytes `16..20`) if `raw_uid` is a
/// detached-exception Exchange `GlobalObjectId`.
#[must_use]
pub fn extract_goid_exception_date(raw_uid: &str) -> Option<NaiveDate> {
    let bytes = try_decode_exchange_goid_bytes(raw_uid.trim())?;
    extract_date_from_goid_bytes(&bytes)
}

/// Constructs a valid binary `[MS-OXOCAL]` Exchange `GlobalObjectId` (returned as uppercase
/// hex) for tests and interop. When `exception_date` is `Some`, bytes `16..20` encode `YH/YL/M/D`.
#[must_use]
pub fn encode_exchange_goid_hex(data: &[u8], exception_date: Option<NaiveDate>) -> String {
    let mut bytes = Vec::with_capacity(MIN_GOID_LEN + data.len());
    bytes.extend_from_slice(&EXCHANGE_GOID_PREFIX);
    if let Some(date) = exception_date {
        let year = u16::try_from(date.year_ce().1).unwrap_or(0);
        let month = u8::try_from(chrono::Datelike::month(&date)).unwrap_or(0);
        let day = u8::try_from(chrono::Datelike::day(&date)).unwrap_or(0);
        bytes.extend_from_slice(&year.to_be_bytes());
        bytes.push(month);
        bytes.push(day);
    } else {
        bytes.extend_from_slice(&[0, 0, 0, 0]);
    }
    // 8 bytes creation FILETIME + 8 bytes reserved.
    bytes.extend_from_slice(&[0u8; 16]);
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(data);
    encode_upper_hex(&bytes)
}

fn try_decode_exchange_goid_bytes(input: &str) -> Option<Vec<u8>> {
    // 1. Hex-encoded GlobalObjectId (Outlook / Graph iCalUId format).
    if input.len() >= MIN_GOID_LEN * 2
        && input.len().is_multiple_of(2)
        && input.bytes().all(|b| b.is_ascii_hexdigit())
        && let Some(decoded) = decode_hex(input)
        && decoded.starts_with(&EXCHANGE_GOID_PREFIX)
    {
        return Some(decoded);
    }

    // 2. Base64-encoded binary GlobalObjectId (MAPI PidLidGlobalObjectId / EWS format).
    if input.len() >= 52
        && let Ok(decoded) = STANDARD
            .decode(input)
            .or_else(|_| STANDARD_NO_PAD.decode(input))
        && decoded.len() >= MIN_GOID_LEN
        && decoded.starts_with(&EXCHANGE_GOID_PREFIX)
    {
        return Some(decoded);
    }

    None
}

fn extract_date_from_goid_bytes(bytes: &[u8]) -> Option<NaiveDate> {
    if bytes.len() < 20 {
        return None;
    }
    let year = u16::from_be_bytes([bytes[16], bytes[17]]);
    let month = bytes[18];
    let day = bytes[19];
    if year == 0 && month == 0 && day == 0 {
        return None;
    }
    NaiveDate::from_ymd_opt(i32::from(year), u32::from(month), u32::from(day))
}

fn extract_vcal_uid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < MIN_GOID_LEN + VCAL_UID_WRAPPER.len() {
        return None;
    }
    let declared_size = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]) as usize;
    let available = bytes.len().saturating_sub(MIN_GOID_LEN);
    let data_len = declared_size.min(available);
    let data = &bytes[MIN_GOID_LEN..MIN_GOID_LEN + data_len];
    let rest = data.strip_prefix(VCAL_UID_WRAPPER)?;
    let trimmed = match rest.iter().position(|&b| b == 0) {
        Some(pos) => &rest[..pos],
        None => rest,
    };
    let s = std::str::from_utf8(trimmed).ok()?.trim();
    if s.is_empty() || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(s.to_owned())
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let (chunks, _) = raw.as_chunks::<2>();
    for chunk in chunks {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_upper_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02X}");
    }
    out
}
