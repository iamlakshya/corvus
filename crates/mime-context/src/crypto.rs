//! Pure-Rust OpenPGP/MIME (`pgp` / `rPGP`) sign, verify, encrypt, decrypt,
//! 7-bit signing canonicalizer, and S/MIME envelope inspection.
//!
//! Zero LGPL dependencies and zero `gpg` subprocesses.

use std::io::Cursor;

use mail_parser::MessageParser;
use pgp::composed::{
    ArmorOptions, Deserializable, DetachedSignature, EncryptionCaps, KeyType,
    Message as PgpMessage, MessageBuilder as PgpMessageBuilder, SecretKeyParamsBuilder,
    SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyDetails as _, Password};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};

use crate::MimeContextError;

/// Generated OpenPGP keypair in ASCII-armored form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgpKeyPair {
    pub user_id: String,
    pub fingerprint_hex: String,
    pub public_key_armored: String,
    pub secret_key_armored: String,
}

/// Output of OpenPGP/MIME `multipart/signed` creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMimeEnvelope {
    pub boundary: String,
    pub signature_armored: String,
    pub raw_mime: Vec<u8>,
}

/// Result of OpenPGP detached / `multipart/signed` verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgpVerificationResult {
    pub valid: bool,
    pub signer_fingerprint: Option<String>,
    pub micalg: Option<String>,
    pub error: Option<String>,
}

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

/// Canonicalize text into MTA-safe 7-bit quoted-printable form prior to OpenPGP/MIME signing.
///
/// - Normalizes all line endings (`\r\n`, `\r`, `\n`) to CRLF (`\r\n`).
/// - Encodes leading `"From "` as `"=46rom "` so mbox MTAs never insert `>`.
/// - Encodes trailing spaces (`=20`) and trailing tabs (`=09`) so MTAs never strip them.
/// - Encodes `=` (`=3D`) and non-7-bit bytes (`>= 0x80`) as quoted-printable hex pairs,
///   wrapping lines cleanly at <= 76 ASCII characters.
#[must_use]
pub fn seven_bit_for_signing(input: &str) -> String {
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len() + 32);

    let lines: Vec<&str> = normalized.split('\n').collect();
    for (idx, line) in lines.iter().enumerate() {
        let mut encoded_line = String::with_capacity(line.len() + 8);
        let bytes = line.as_bytes();
        let mut col = 0usize;

        for (i, &b) in bytes.iter().enumerate() {
            let is_last = i + 1 == bytes.len();
            let is_from_prefix = i == 0 && bytes.starts_with(b"From ");

            let piece: String = if is_from_prefix {
                "=46".to_string()
            } else if is_last && b == b' ' {
                "=20".to_string()
            } else if is_last && b == b'\t' {
                "=09".to_string()
            } else if b == b'=' || b >= 0x80 || (b < 0x20 && b != b'\t') || b == 0x7F {
                format!("={b:02X}")
            } else {
                char::from(b).to_string()
            };

            if col + piece.len() > 75 {
                encoded_line.push_str("=\r\n");
                col = 0;
            }
            encoded_line.push_str(&piece);
            col += piece.len();
        }

        out.push_str(&encoded_line);
        if idx + 1 < lines.len() {
            out.push_str("\r\n");
        }
    }

    out
}

/// Generate a fresh pure-Rust OpenPGP keypair (Ed25519 primary signing key + Curve25519 ECDH
/// encryption subkey) using `rPGP`.
pub fn generate_pgp_keypair(
    user_id: &str,
    passphrase: Option<&str>,
) -> Result<PgpKeyPair, MimeContextError> {
    let mut rng = rand::thread_rng();

    let mut enc_sub_builder = SubkeyParamsBuilder::default();
    enc_sub_builder
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_encrypt(EncryptionCaps::All);
    if let Some(pw) = passphrase {
        enc_sub_builder.passphrase(Some(pw.to_string()));
    }
    let enc_sub = enc_sub_builder
        .build()
        .map_err(|e| MimeContextError::Crypto(format!("subkey params error: {e}")))?;

    let mut key_builder = SecretKeyParamsBuilder::default();
    key_builder
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(user_id.to_string())
        .subkeys(vec![enc_sub]);
    if let Some(pw) = passphrase {
        key_builder.passphrase(Some(pw.to_string()));
    }

    let secret_params = key_builder
        .build()
        .map_err(|e| MimeContextError::Crypto(format!("key params error: {e}")))?;

    let secret_key = secret_params
        .generate(&mut rng)
        .map_err(|e| MimeContextError::Crypto(format!("key generation failed: {e}")))?;
    let public_key = secret_key.to_public_key();

    let secret_key_armored = secret_key
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| MimeContextError::Crypto(format!("secret armor failed: {e}")))?;
    let public_key_armored = public_key
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| MimeContextError::Crypto(format!("public armor failed: {e}")))?;
    let fingerprint_hex = format!("{:X}", secret_key.fingerprint());

    Ok(PgpKeyPair {
        user_id: user_id.to_string(),
        fingerprint_hex,
        public_key_armored,
        secret_key_armored,
    })
}

/// Import an ASCII-armored OpenPGP public key.
pub fn import_public_key(armored: &str) -> Result<SignedPublicKey, MimeContextError> {
    let (key, _headers) = SignedPublicKey::from_string(armored)
        .map_err(|e| MimeContextError::Crypto(format!("invalid armored public key: {e}")))?;
    Ok(key)
}

/// Import an ASCII-armored OpenPGP secret key.
pub fn import_secret_key(armored: &str) -> Result<SignedSecretKey, MimeContextError> {
    let (key, _headers) = SignedSecretKey::from_string(armored)
        .map_err(|e| MimeContextError::Crypto(format!("invalid armored secret key: {e}")))?;
    Ok(key)
}

/// Create a detached SHA-256 OpenPGP signature over raw bytes.
pub fn sign_detached_sha256(
    data: &[u8],
    secret_key_armored: &str,
    passphrase: Option<&str>,
) -> Result<String, MimeContextError> {
    let secret_key = import_secret_key(secret_key_armored)?;
    let pw = password_from_opt(passphrase);
    let mut rng = rand::thread_rng();

    let sig = DetachedSignature::sign_binary_data(
        &mut rng,
        &secret_key.primary_key,
        &pw,
        HashAlgorithm::Sha256,
        Cursor::new(data),
    )
    .map_err(|e| MimeContextError::Crypto(format!("detached signing failed: {e}")))?;

    sig.to_armored_string(ArmorOptions::default())
        .map_err(|e| MimeContextError::Crypto(format!("signature armor failed: {e}")))
}

/// Verify an ASCII-armored detached OpenPGP signature over `data`.
pub fn verify_detached_sha256(
    data: &[u8],
    signature_armored: &str,
    public_key_armored: &str,
) -> Result<PgpVerificationResult, MimeContextError> {
    let public_key = import_public_key(public_key_armored)?;
    let (sig, _headers) = DetachedSignature::from_string(signature_armored)
        .map_err(|e| MimeContextError::Crypto(format!("invalid armored signature: {e}")))?;

    let fp = format!("{:X}", public_key.fingerprint());
    if sig.verify(&public_key.primary_key, data).is_ok() {
        return Ok(PgpVerificationResult {
            valid: true,
            signer_fingerprint: Some(fp),
            micalg: Some("pgp-sha256".to_string()),
            error: None,
        });
    }

    for sub in &public_key.public_subkeys {
        if sig.verify(&sub.key, data).is_ok() {
            return Ok(PgpVerificationResult {
                valid: true,
                signer_fingerprint: Some(format!("{:X}", sub.key.fingerprint())),
                micalg: Some("pgp-sha256".to_string()),
                error: None,
            });
        }
    }

    Ok(PgpVerificationResult {
        valid: false,
        signer_fingerprint: Some(fp),
        micalg: Some("pgp-sha256".to_string()),
        error: Some("signature verification failed".to_string()),
    })
}

/// Build an RFC 3156 §5 `multipart/signed` (`pgp-sha256`) MIME entity.
///
/// The input `mime_entity` (headers + CRLFCRLF + body of the signed part) is normalized
/// to CRLF before detached signing so MTAs preserve the exact signed octets.
pub fn sign_multipart_mime(
    mime_entity: &str,
    secret_key_armored: &str,
    passphrase: Option<&str>,
) -> Result<SignedMimeEnvelope, MimeContextError> {
    let canonical = normalize_to_crlf(mime_entity);
    let signature_armored =
        sign_detached_sha256(canonical.as_bytes(), secret_key_armored, passphrase)?;
    let boundary = random_boundary("corvus-pgp-signed");

    let mut raw = String::new();
    raw.push_str(&format!(
        "MIME-Version: 1.0\r\n\
         Content-Type: multipart/signed; micalg=\"pgp-sha256\"; \
         protocol=\"application/pgp-signature\"; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n"
    ));
    raw.push_str(&canonical);
    raw.push_str(&format!(
        "\r\n--{boundary}\r\n\
         Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n\
         Content-Description: OpenPGP digital signature\r\n\
         Content-Disposition: attachment; filename=\"signature.asc\"\r\n\
         \r\n"
    ));
    raw.push_str(&normalize_to_crlf(&signature_armored));
    if !raw.ends_with("\r\n") {
        raw.push_str("\r\n");
    }
    raw.push_str(&format!("--{boundary}--\r\n"));

    Ok(SignedMimeEnvelope {
        boundary,
        signature_armored,
        raw_mime: raw.into_bytes(),
    })
}

/// Verify an RFC 3156 §5 `multipart/signed` MIME message byte-for-byte against `public_key_armored`.
pub fn verify_multipart_signed(
    raw_mime: &[u8],
    public_key_armored: &str,
) -> Result<PgpVerificationResult, MimeContextError> {
    let parsed = MessageParser::new()
        .parse(raw_mime)
        .ok_or_else(|| MimeContextError::InvalidMime("failed to parse multipart/signed".into()))?;

    let root = parsed.root_part();
    let ct = root
        .content_type()
        .ok_or_else(|| MimeContextError::Crypto("missing Content-Type on signed message".into()))?;
    if !ct.ctype().eq_ignore_ascii_case("multipart")
        || !ct
            .subtype()
            .is_some_and(|s| s.eq_ignore_ascii_case("signed"))
    {
        return Err(MimeContextError::Crypto(
            "message is not multipart/signed".into(),
        ));
    }

    let boundary = ct
        .attribute("boundary")
        .ok_or_else(|| MimeContextError::Crypto("missing multipart/signed boundary".into()))?;
    let micalg = ct.attribute("micalg").map(ToString::to_string);

    let (signed_bytes, sig_part_bytes) = extract_multipart_signed_parts(raw_mime, boundary)?;
    let sig_str = extract_pgp_armor_block(&sig_part_bytes).ok_or_else(|| {
        MimeContextError::Crypto("no OpenPGP signature armor found in second part".into())
    })?;

    let mut res = verify_detached_sha256(&signed_bytes, &sig_str, public_key_armored)?;
    if micalg.is_some() {
        res.micalg = micalg;
    }
    Ok(res)
}

/// Encrypt a plaintext MIME entity into an RFC 3156 §4 `multipart/encrypted` message.
pub fn encrypt_multipart_mime(
    plaintext_mime: &[u8],
    recipient_public_keys_armored: &[&str],
) -> Result<Vec<u8>, MimeContextError> {
    if recipient_public_keys_armored.is_empty() {
        return Err(MimeContextError::Crypto(
            "at least one recipient public key is required".into(),
        ));
    }

    let mut rng = rand::thread_rng();
    let mut builder = PgpMessageBuilder::from_bytes("", plaintext_mime.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);

    for armored in recipient_public_keys_armored {
        let pub_key = import_public_key(armored)?;
        if let Some(sub) = pub_key.public_subkeys.first() {
            builder
                .encrypt_to_key(&mut rng, &sub.key)
                .map_err(|e| MimeContextError::Crypto(format!("encrypt_to_key failed: {e}")))?;
        } else {
            builder
                .encrypt_to_key(&mut rng, &pub_key.primary_key)
                .map_err(|e| MimeContextError::Crypto(format!("encrypt_to_key failed: {e}")))?;
        }
    }

    let armored_ciphertext = builder
        .to_armored_string(&mut rng, ArmorOptions::default())
        .map_err(|e| MimeContextError::Crypto(format!("encryption armor failed: {e}")))?;

    let boundary = random_boundary("corvus-pgp-enc");
    let raw = format!(
        "MIME-Version: 1.0\r\n\
         Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; \
         boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: application/pgp-encrypted\r\n\
         Content-Description: PGP/MIME version identification\r\n\
         \r\n\
         Version: 1\r\n\
         --{boundary}\r\n\
         Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
         Content-Description: OpenPGP encrypted message\r\n\
         Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\
         \r\n\
         {}\r\n\
         --{boundary}--\r\n",
        normalize_to_crlf(&armored_ciphertext).trim_end()
    );

    Ok(raw.into_bytes())
}

/// Decrypt an RFC 3156 §4 `multipart/encrypted` MIME message (or raw ASCII-armored PGP message).
pub fn decrypt_multipart_mime(
    raw_mime: &[u8],
    secret_key_armored: &str,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, MimeContextError> {
    let secret_key = import_secret_key(secret_key_armored)?;
    let pw = password_from_opt(passphrase);

    let armored_payload = if let Some(parsed) = MessageParser::new().parse(raw_mime) {
        let mut found = None;
        for part in parsed.parts() {
            let decoded = part.decoded();
            if let Some(block) = extract_pgp_armor_block(&decoded)
                && block.contains("BEGIN PGP MESSAGE")
            {
                found = Some(block);
                break;
            }
        }
        found
    } else {
        None
    }
    .or_else(|| extract_pgp_armor_block(raw_mime))
    .ok_or_else(|| MimeContextError::Crypto("no OpenPGP encrypted payload found".into()))?;

    let (msg, _headers) = PgpMessage::from_string(&armored_payload)
        .map_err(|e| MimeContextError::Crypto(format!("failed to parse PGP message: {e}")))?;

    let mut decrypted = msg
        .decrypt(&pw, &secret_key)
        .map_err(|e| MimeContextError::Crypto(format!("PGP decryption failed: {e}")))?;

    let plaintext = decrypted
        .as_data_vec()
        .map_err(|e| MimeContextError::Crypto(format!("failed reading decrypted payload: {e}")))?;

    Ok(plaintext)
}

/// Inspect a raw MIME message for OpenPGP/MIME, inline PGP, or S/MIME (`.p7m`/`.p7s`) envelopes.
#[must_use]
pub fn inspect_crypto_envelope(raw_mime: &[u8]) -> CryptoEnvelopeInfo {
    let Some(parsed) = MessageParser::new().parse(raw_mime) else {
        return CryptoEnvelopeInfo {
            kind: CryptoEnvelopeKind::None,
            encrypted: false,
            signed: false,
            protocol: None,
            micalg: None,
            smime_type: None,
            content_unavailable_reason: None,
        };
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
            return CryptoEnvelopeInfo {
                kind: CryptoEnvelopeKind::PgpEncrypted,
                encrypted: true,
                signed: false,
                protocol,
                micalg,
                smime_type: None,
                content_unavailable_reason: Some("encrypted".to_string()),
            };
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
            return CryptoEnvelopeInfo {
                kind,
                encrypted: false,
                signed: true,
                protocol,
                micalg,
                smime_type: None,
                content_unavailable_reason: None,
            };
        }

        if main == "application" && (sub == "pkcs7-mime" || sub == "x-pkcs7-mime") {
            let is_signed = smime_type
                .as_deref()
                .is_some_and(|t| t.contains("signed-data"));
            let is_enveloped = smime_type
                .as_deref()
                .is_some_and(|t| t.contains("enveloped-data") || t.contains("auth-enveloped-data"));

            let (kind, encrypted, signed, reason) = if is_signed {
                (CryptoEnvelopeKind::SmimePkcs7Signed, false, true, None)
            } else if is_enveloped || smime_type.is_none() {
                (
                    CryptoEnvelopeKind::SmimePkcs7Encrypted,
                    true,
                    false,
                    Some("encrypted".to_string()),
                )
            } else {
                (CryptoEnvelopeKind::SmimePkcs7Unknown, false, false, None)
            };

            return CryptoEnvelopeInfo {
                kind,
                encrypted,
                signed,
                protocol: Some(format!("{main}/{sub}")),
                micalg,
                smime_type,
                content_unavailable_reason: reason,
            };
        }

        if main == "application" && (sub == "pkcs7-signature" || sub == "x-pkcs7-signature") {
            return CryptoEnvelopeInfo {
                kind: CryptoEnvelopeKind::SmimeSignedMultipart,
                encrypted: false,
                signed: true,
                protocol: Some(format!("{main}/{sub}")),
                micalg,
                smime_type: None,
                content_unavailable_reason: None,
            };
        }

        // Check filename fallback for `.p7m` / `.p7s`
        if let Some(name) = part.attachment_name() {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".p7m") {
                return CryptoEnvelopeInfo {
                    kind: CryptoEnvelopeKind::SmimePkcs7Encrypted,
                    encrypted: true,
                    signed: false,
                    protocol: Some("application/pkcs7-mime".to_string()),
                    micalg: None,
                    smime_type,
                    content_unavailable_reason: Some("encrypted".to_string()),
                };
            }
            if lower.ends_with(".p7s") {
                return CryptoEnvelopeInfo {
                    kind: CryptoEnvelopeKind::SmimeSignedMultipart,
                    encrypted: false,
                    signed: true,
                    protocol: Some("application/pkcs7-signature".to_string()),
                    micalg: None,
                    smime_type: None,
                    content_unavailable_reason: None,
                };
            }
        }
    }

    if let Some(block) = extract_pgp_armor_block(raw_mime)
        && block.contains("BEGIN PGP MESSAGE")
    {
        return CryptoEnvelopeInfo {
            kind: CryptoEnvelopeKind::PgpInlineEncrypted,
            encrypted: true,
            signed: false,
            protocol: Some("application/pgp-encrypted".to_string()),
            micalg: None,
            smime_type: None,
            content_unavailable_reason: Some("encrypted".to_string()),
        };
    }

    CryptoEnvelopeInfo {
        kind: CryptoEnvelopeKind::None,
        encrypted: false,
        signed: false,
        protocol: None,
        micalg: None,
        smime_type: None,
        content_unavailable_reason: None,
    }
}

fn password_from_opt(pw: Option<&str>) -> Password {
    match pw {
        Some(s) if !s.is_empty() => Password::from(s),
        _ => Password::empty(),
    }
}

fn normalize_to_crlf(s: &str) -> String {
    s.replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n")
}

fn random_boundary(prefix: &str) -> String {
    let mut buf = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut buf);
    let mut hex = String::with_capacity(24);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    format!("={prefix}-{hex}=")
}

/// Extract exact wire bytes of part 1 (signed entity) and part 2 (signature part) from
/// an RFC 3156 `multipart/signed` payload without altering line endings inside part 1.
fn extract_multipart_signed_parts(
    raw_mime: &[u8],
    boundary: &str,
) -> Result<(Vec<u8>, Vec<u8>), MimeContextError> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();

    let first_pos = find_subslice(raw_mime, delim_bytes).ok_or_else(|| {
        MimeContextError::Crypto("opening multipart/signed boundary not found".into())
    })?;
    let mut part1_start = first_pos + delim_bytes.len();
    if raw_mime.get(part1_start..part1_start + 2) == Some(b"\r\n") {
        part1_start += 2;
    } else if raw_mime.get(part1_start) == Some(&b'\n') {
        part1_start += 1;
    }

    let second_rel = find_subslice(&raw_mime[part1_start..], delim_bytes).ok_or_else(|| {
        MimeContextError::Crypto("second multipart/signed boundary not found".into())
    })?;
    let second_pos = part1_start + second_rel;

    // RFC 2046 §5.1.1: The CRLF immediately preceding the boundary delimiter belongs to the boundary.
    let mut part1_end = second_pos;
    if part1_end >= 2 && &raw_mime[part1_end - 2..part1_end] == b"\r\n" {
        part1_end -= 2;
    } else if part1_end >= 1 && raw_mime[part1_end - 1] == b'\n' {
        part1_end -= 1;
    }

    let mut part2_start = second_pos + delim_bytes.len();
    if raw_mime.get(part2_start..part2_start + 2) == Some(b"\r\n") {
        part2_start += 2;
    } else if raw_mime.get(part2_start) == Some(&b'\n') {
        part2_start += 1;
    }

    let close_delim = format!("--{boundary}--");
    let part2_end = find_subslice(&raw_mime[part2_start..], close_delim.as_bytes())
        .map(|rel| part2_start + rel)
        .unwrap_or(raw_mime.len());

    Ok((
        raw_mime[part1_start..part1_end].to_vec(),
        raw_mime[part2_start..part2_end].to_vec(),
    ))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_pgp_armor_block(bytes: &[u8]) -> Option<String> {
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
