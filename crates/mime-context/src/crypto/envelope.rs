//! OpenPGP/MIME & S/MIME envelope inspection, RFC 3156 boundary extraction,
//! and CRLF wire canonicalization helpers.

use mail_parser::MessageParser;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};

use crate::MimeContextError;

/// Detected cryptographic MIME envelope type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoEnvelopeKind {
    None,
    PgpSigned,
    PgpEncrypted,
    PgpInlineEncrypted,
    SmimeSignedMultipart,
    SmimePkcs7Signed,
    SmimePkcs7Encrypted,
    SmimePkcs7Unknown,
}

/// Metadata extracted by inspecting a raw MIME message for OpenPGP or S/MIME envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoEnvelopeInfo {
    pub kind: CryptoEnvelopeKind,
    pub encrypted: bool,
    pub signed: bool,
    pub protocol: Option<String>,
    pub micalg: Option<String>,
    pub smime_type: Option<String>,
    pub content_unavailable_reason: Option<String>,
}

impl CryptoEnvelopeInfo {
    fn none() -> Self {
        Self {
            kind: CryptoEnvelopeKind::None,
            encrypted: false,
            signed: false,
            protocol: None,
            micalg: None,
            smime_type: None,
            content_unavailable_reason: None,
        }
    }

    fn encrypted(
        kind: CryptoEnvelopeKind,
        protocol: Option<String>,
        micalg: Option<String>,
        smime_type: Option<String>,
    ) -> Self {
        Self {
            kind,
            encrypted: true,
            signed: false,
            protocol,
            micalg,
            smime_type,
            content_unavailable_reason: Some("encrypted".to_string()),
        }
    }

    fn signed(
        kind: CryptoEnvelopeKind,
        protocol: Option<String>,
        micalg: Option<String>,
        smime_type: Option<String>,
    ) -> Self {
        Self {
            kind,
            encrypted: false,
            signed: true,
            protocol,
            micalg,
            smime_type,
            content_unavailable_reason: None,
        }
    }
}

/// Inspect a raw MIME message for OpenPGP/MIME, inline PGP, or S/MIME (`.p7m`/`.p7s`) envelopes.
#[must_use]
pub fn inspect_crypto_envelope(raw_mime: &[u8]) -> CryptoEnvelopeInfo {
    let Some(parsed) = MessageParser::new().parse(raw_mime) else {
        return CryptoEnvelopeInfo::none();
    };

    for part in parsed.parts() {
        let Some(ct) = part.content_type() else {
            continue;
        };
        let main = ct.ctype().to_ascii_lowercase();
        let sub = ct.subtype().unwrap_or("").to_ascii_lowercase();
        let protocol = ct.attribute("protocol").map(|s| s.to_ascii_lowercase());
        let micalg = ct.attribute("micalg").map(|s| s.to_ascii_lowercase());
        let smime_type = ct.attribute("smime-type").map(|s| s.to_ascii_lowercase());

        if main == "multipart" && sub == "encrypted" {
            return CryptoEnvelopeInfo::encrypted(
                CryptoEnvelopeKind::PgpEncrypted,
                protocol,
                micalg,
                None,
            );
        }

        if main == "multipart" && sub == "signed" {
            let is_smime = protocol
                .as_deref()
                .is_some_and(|p| p.contains("pkcs7-signature"));
            let kind = if is_smime {
                CryptoEnvelopeKind::SmimeSignedMultipart
            } else {
                CryptoEnvelopeKind::PgpSigned
            };
            return CryptoEnvelopeInfo::signed(kind, protocol, micalg, None);
        }

        if main == "application" && (sub == "pkcs7-mime" || sub == "x-pkcs7-mime") {
            let full_proto = Some(format!("{main}/{sub}"));
            let is_signed = smime_type
                .as_deref()
                .is_some_and(|t| t.contains("signed-data"));
            let is_enveloped = smime_type
                .as_deref()
                .is_some_and(|t| t.contains("enveloped-data") || t.contains("auth-enveloped-data"));

            return if is_signed {
                CryptoEnvelopeInfo::signed(
                    CryptoEnvelopeKind::SmimePkcs7Signed,
                    full_proto,
                    micalg,
                    smime_type,
                )
            } else if is_enveloped || smime_type.is_none() {
                CryptoEnvelopeInfo::encrypted(
                    CryptoEnvelopeKind::SmimePkcs7Encrypted,
                    full_proto,
                    micalg,
                    smime_type,
                )
            } else {
                CryptoEnvelopeInfo {
                    kind: CryptoEnvelopeKind::SmimePkcs7Unknown,
                    protocol: full_proto,
                    micalg,
                    smime_type,
                    ..CryptoEnvelopeInfo::none()
                }
            };
        }

        if main == "application" && (sub == "pkcs7-signature" || sub == "x-pkcs7-signature") {
            return CryptoEnvelopeInfo::signed(
                CryptoEnvelopeKind::SmimeSignedMultipart,
                Some(format!("{main}/{sub}")),
                micalg,
                None,
            );
        }

        // Check filename fallback for `.p7m` / `.p7s`
        if let Some(name) = part.attachment_name() {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".p7m") {
                return CryptoEnvelopeInfo::encrypted(
                    CryptoEnvelopeKind::SmimePkcs7Encrypted,
                    Some("application/pkcs7-mime".to_string()),
                    None,
                    smime_type,
                );
            }
            if lower.ends_with(".p7s") {
                return CryptoEnvelopeInfo::signed(
                    CryptoEnvelopeKind::SmimeSignedMultipart,
                    Some("application/pkcs7-signature".to_string()),
                    None,
                    None,
                );
            }
        }
    }

    if let Some(block) = extract_pgp_armor_block(raw_mime)
        && block.contains("BEGIN PGP MESSAGE")
    {
        return CryptoEnvelopeInfo::encrypted(
            CryptoEnvelopeKind::PgpInlineEncrypted,
            Some("application/pgp-encrypted".to_string()),
            None,
            None,
        );
    }

    CryptoEnvelopeInfo::none()
}

pub(super) fn normalize_to_crlf(s: &str) -> String {
    s.replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n")
}

/// Losslessly normalize raw byte line endings (`\r\n`, bare `\r`, bare `\n`) to CRLF (`\r\n`).
pub(super) fn normalize_bytes_to_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                out.extend_from_slice(b"\r\n");
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\n' => {
                out.extend_from_slice(b"\r\n");
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

pub(super) fn random_boundary(prefix: &str) -> String {
    let mut buf = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut buf);
    format!("={prefix}-{}=", crate::hex_encode(&buf))
}

/// Extract exact wire bytes of part 1 (signed entity) and part 2 (signature part) from
/// an RFC 3156 `multipart/signed` payload, matching boundary delimiters only on line
/// boundaries after the root header block.
pub(super) fn extract_multipart_signed_parts(
    raw_mime: &[u8],
    boundary: &str,
) -> Result<(Vec<u8>, Vec<u8>), MimeContextError> {
    let body_start = find_body_start(raw_mime);
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();

    let first_pos =
        find_boundary_line(raw_mime, body_start, delim_bytes, false).ok_or_else(|| {
            MimeContextError::Crypto("opening multipart/signed boundary not found".into())
        })?;
    let part1_start = advance_past_line_ending(raw_mime, first_pos + delim_bytes.len());

    let second_pos =
        find_boundary_line(raw_mime, part1_start, delim_bytes, false).ok_or_else(|| {
            MimeContextError::Crypto("second multipart/signed boundary not found".into())
        })?;

    // RFC 2046 §5.1.1: The CRLF (or LF) immediately preceding the boundary delimiter belongs to the boundary.
    let mut part1_end = second_pos;
    if part1_end >= 2 && &raw_mime[part1_end - 2..part1_end] == b"\r\n" {
        part1_end -= 2;
    } else if part1_end >= 1 && raw_mime[part1_end - 1] == b'\n' {
        part1_end -= 1;
    }

    let part2_start = advance_past_line_ending(raw_mime, second_pos + delim_bytes.len());
    let part2_end =
        find_boundary_line(raw_mime, part2_start, delim_bytes, true).unwrap_or(raw_mime.len());

    Ok((
        raw_mime[part1_start..part1_end].to_vec(),
        raw_mime[part2_start..part2_end].to_vec(),
    ))
}

pub(super) fn extract_pgp_armor_block(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let start = text.find("-----BEGIN PGP ")?;
    let after_start = &text[start..];
    let end_marker = after_start.find("-----END PGP ")?;
    let tail = &after_start[end_marker..];
    let line_end = tail
        .find('\n')
        .map(|p| end_marker + p + 1)
        .unwrap_or(after_start.len());
    Some(after_start[..line_end].to_string())
}

fn find_body_start(raw: &[u8]) -> usize {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        pos + 4
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        pos + 2
    } else {
        0
    }
}

fn advance_past_line_ending(raw: &[u8], mut pos: usize) -> usize {
    while matches!(raw.get(pos), Some(b' ' | b'\t')) {
        pos += 1;
    }
    if raw.get(pos..pos + 2) == Some(b"\r\n") {
        pos + 2
    } else if raw.get(pos) == Some(&b'\n') {
        pos + 1
    } else {
        pos
    }
}

fn find_boundary_line(raw: &[u8], from: usize, delim: &[u8], closing: bool) -> Option<usize> {
    if delim.is_empty() || from >= raw.len() {
        return None;
    }
    let mut idx = from;
    while idx + delim.len() <= raw.len() {
        let at_line_start = idx == from || raw[idx - 1] == b'\n';
        if at_line_start && &raw[idx..idx + delim.len()] == delim {
            let mut after = idx + delim.len();
            let suffix_ok = if closing {
                if raw.get(after..after + 2) == Some(b"--") {
                    after += 2;
                    true
                } else {
                    false
                }
            } else {
                true
            };
            if suffix_ok {
                while matches!(raw.get(after), Some(b' ' | b'\t')) {
                    after += 1;
                }
                if after == raw.len()
                    || raw.get(after) == Some(&b'\n')
                    || raw.get(after..after + 2) == Some(b"\r\n")
                {
                    return Some(idx);
                }
            }
        }
        match raw[idx..].iter().position(|&b| b == b'\n') {
            Some(rel) => idx += rel + 1,
            None => break,
        }
    }
    None
}
