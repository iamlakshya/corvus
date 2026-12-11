//! Pure-Rust OpenPGP/MIME (`pgp` / `rPGP`) sign, verify, encrypt, decrypt,
//! 7-bit signing canonicalizer, and S/MIME envelope inspection.
//!
//! Zero LGPL dependencies and zero `gpg` subprocesses.

mod envelope;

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
use serde::{Deserialize, Serialize};

pub use envelope::{CryptoEnvelopeInfo, CryptoEnvelopeKind, inspect_crypto_envelope};
use envelope::{
    extract_multipart_signed_parts, extract_pgp_armor_block, normalize_bytes_to_crlf,
    normalize_to_crlf, random_boundary,
};

use crate::MimeContextError;

/// Generated OpenPGP keypair in ASCII-armored form.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgpKeyPair {
    pub user_id: String,
    pub fingerprint_hex: String,
    pub public_key_armored: String,
    pub secret_key_armored: String,
}

impl std::fmt::Debug for PgpKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgpKeyPair")
            .field("user_id", &self.user_id)
            .field("fingerprint_hex", &self.fingerprint_hex)
            .field("public_key_armored", &self.public_key_armored)
            .field("secret_key_armored", &"[REDACTED]")
            .finish()
    }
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
///
/// Rejects weak hash algorithms (MD5, SHA-1, RIPEMD-160, missing/unknown) even if
/// cryptographically valid against `public_key_armored`.
pub fn verify_detached_sha256(
    data: &[u8],
    signature_armored: &str,
    public_key_armored: &str,
) -> Result<PgpVerificationResult, MimeContextError> {
    let public_key = import_public_key(public_key_armored)?;
    let (sig, _headers) = DetachedSignature::from_string(signature_armored)
        .map_err(|e| MimeContextError::Crypto(format!("invalid armored signature: {e}")))?;

    let fp = format!("{:X}", public_key.fingerprint());
    let micalg = match checked_signature_micalg(&sig) {
        Ok(alg) => alg.to_string(),
        Err(reason) => {
            let reported = sig
                .signature
                .hash_alg()
                .map(|h| format!("pgp-{}", h.to_string().to_ascii_lowercase()));
            return Ok(PgpVerificationResult {
                valid: false,
                signer_fingerprint: Some(fp),
                micalg: reported,
                error: Some(reason),
            });
        }
    };

    if sig.verify(&public_key.primary_key, data).is_ok() {
        return Ok(PgpVerificationResult {
            valid: true,
            signer_fingerprint: Some(fp),
            micalg: Some(micalg),
            error: None,
        });
    }

    for sub in &public_key.public_subkeys {
        if sig.verify(&sub.key, data).is_ok() {
            return Ok(PgpVerificationResult {
                valid: true,
                signer_fingerprint: Some(format!("{:X}", sub.key.fingerprint())),
                micalg: Some(micalg),
                error: None,
            });
        }
    }

    Ok(PgpVerificationResult {
        valid: false,
        signer_fingerprint: Some(fp),
        micalg: Some(micalg),
        error: Some("signature verification failed".to_string()),
    })
}

fn checked_signature_micalg(sig: &DetachedSignature) -> Result<&'static str, String> {
    match sig.signature.hash_alg() {
        Some(HashAlgorithm::Sha256) => Ok("pgp-sha256"),
        Some(HashAlgorithm::Sha384) => Ok("pgp-sha384"),
        Some(HashAlgorithm::Sha512) => Ok("pgp-sha512"),
        Some(HashAlgorithm::Sha224) => Ok("pgp-sha224"),
        Some(HashAlgorithm::Sha3_256) => Ok("pgp-sha3-256"),
        Some(HashAlgorithm::Sha3_512) => Ok("pgp-sha3-512"),
        Some(weak) => Err(format!(
            "rejected weak or unsupported OpenPGP hash algorithm: {weak}"
        )),
        None => Err("rejected OpenPGP signature with missing hash algorithm".to_string()),
    }
}

fn is_weak_declared_micalg(micalg: &str) -> bool {
    matches!(
        micalg.trim().to_ascii_lowercase().as_str(),
        "pgp-md5" | "md5" | "pgp-sha1" | "pgp-sha-1" | "sha1" | "sha-1" | "pgp-ripemd160"
    )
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

    let sig_crlf = normalize_to_crlf(&signature_armored);
    let sig_sep = if sig_crlf.ends_with("\r\n") {
        ""
    } else {
        "\r\n"
    };
    let raw = format!(
        "MIME-Version: 1.0\r\n\
         Content-Type: multipart/signed; micalg=\"pgp-sha256\"; \
         protocol=\"application/pgp-signature\"; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         {canonical}\r\n\
         --{boundary}\r\n\
         Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n\
         Content-Description: OpenPGP digital signature\r\n\
         Content-Disposition: attachment; filename=\"signature.asc\"\r\n\
         \r\n\
         {sig_crlf}{sig_sep}--{boundary}--\r\n"
    );

    Ok(SignedMimeEnvelope {
        boundary,
        signature_armored,
        raw_mime: raw.into_bytes(),
    })
}

/// Verify an RFC 3156 §5 `multipart/signed` MIME message against `public_key_armored`.
///
/// Normalizes signed part line endings to CRLF per RFC 3156 §5 and rejects weak hash
/// algorithms (MD5, SHA-1, RIPEMD-160) or mismatched `micalg` headers.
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
    let declared_micalg = ct
        .attribute("micalg")
        .map(|m| m.trim().to_ascii_lowercase());

    if let Some(ref declared) = declared_micalg
        && is_weak_declared_micalg(declared)
    {
        return Ok(PgpVerificationResult {
            valid: false,
            signer_fingerprint: None,
            micalg: Some(declared.clone()),
            error: Some(format!("rejected weak declared micalg: {declared}")),
        });
    }

    let (signed_bytes, sig_part_bytes) = extract_multipart_signed_parts(raw_mime, boundary)?;
    let sig_str = extract_pgp_armor_block(&sig_part_bytes).ok_or_else(|| {
        MimeContextError::Crypto("no OpenPGP signature armor found in second part".into())
    })?;

    // RFC 3156 §5: normalize line endings of the signed MIME entity to CRLF before verification.
    let canonical_signed = normalize_bytes_to_crlf(&signed_bytes);
    let mut res = verify_detached_sha256(&canonical_signed, &sig_str, public_key_armored)?;
    if res.valid
        && let (Some(declared), Some(actual)) = (declared_micalg.as_deref(), res.micalg.as_deref())
        && !declared.eq_ignore_ascii_case(actual)
    {
        res.valid = false;
        res.error = Some(format!(
            "declared micalg '{declared}' does not match signature hash '{actual}'"
        ));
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
        let enc_sub = pub_key
            .public_subkeys
            .iter()
            .find(|sub| {
                sub.signatures.iter().any(|sig| {
                    let flags = sig.key_flags();
                    flags.encrypt_comms() || flags.encrypt_storage()
                })
            })
            .or_else(|| pub_key.public_subkeys.first());

        if let Some(sub) = enc_sub {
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

    let armored_payload = MessageParser::new()
        .parse(raw_mime)
        .and_then(|parsed| {
            parsed.parts().find_map(|part| {
                extract_pgp_armor_block(&part.decoded())
                    .filter(|block| block.contains("BEGIN PGP MESSAGE"))
            })
        })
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

fn password_from_opt(pw: Option<&str>) -> Password {
    match pw {
        Some(s) if !s.is_empty() => Password::from(s),
        _ => Password::empty(),
    }
}
