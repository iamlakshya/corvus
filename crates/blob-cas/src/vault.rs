//! HKDF-SHA256 + AES-256-GCM envelope credential vault with mandatory domain-separated AAD
//! binding and zero-downtime key rotation (`KeyringVault`).
//!
//! Envelope format:
//! `enc:v1:<key_id>:<base64url_nonce>:<base64url_ciphertext>`
//!
//! Cryptographic invariants:
//! - Master key PRK is extracted once at construction using
//!   `HKDF-SHA256(salt = b"corvus.vault.v1", ikm = master_secret)` and stored in
//!   `Zeroizing<[u8; 32]>`.
//! - Per-purpose 256-bit subkeys are derived via `HKDF-Expand(prk, info = purpose)` and
//!   consumed immediately into a zeroizing `Aes256Gcm` cipher instance.
//! - Every `seal` generates a fresh 96-bit CSPRNG nonce (`OsRng`) and authenticates canonical
//!   big-endian length-prefixed AAD over `(scheme, version, key_id, account_id, purpose)`,
//!   mathematically eliminating delimiter collisions (e.g. `("a:b", "c")` vs `("a", "b:c")`),
//!   cross-account row transplants, cross-purpose substitutions, and header rewrites.
//! - Historical `retired_keys` remain decryptable for zero-downtime rotation via
//!   `needs_reencrypt()` and `rotate_envelope()`.

use std::collections::HashMap;
use std::fmt;
use std::mem::size_of;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Fixed domain-separation HKDF salt for Corvus Vault v1.
pub const VAULT_HKDF_SALT: &[u8] = b"corvus.vault.v1";

/// Envelope literal prefix.
pub const ENVELOPE_SCHEME: &str = "enc";

/// Envelope version tag.
pub const ENVELOPE_VERSION: &str = "v1";

/// AES-256-GCM nonce length in bytes (96 bits).
pub const AES_GCM_NONCE_LEN: usize = 12;

/// AES-256-GCM authentication tag length in bytes (128 bits).
pub const AES_GCM_TAG_LEN: usize = 16;

/// Master key length in bytes (256 bits).
pub const MASTER_KEY_LEN: usize = 32;

/// Errors returned by `KeyringVault` configuration, sealing, opening, and rotation operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    /// Invalid key identifier (must be non-empty `[A-Za-z0-9._-]`, max 64 chars).
    #[error("invalid vault key_id: {0}")]
    InvalidKeyId(String),

    /// Duplicate key identifier appeared in both `active_key_id` and `retired_keys`.
    #[error("duplicate key_id in retired_keys: {0}")]
    DuplicateKeyId(String),

    /// Invalid master key encoding or byte length (must be exactly 32 bytes).
    #[error("invalid master key material: {0}")]
    InvalidMasterKey(String),

    /// Invalid AAD context (`account_id` or `purpose` empty or oversized).
    #[error("invalid vault AAD context: {0}")]
    InvalidContext(String),

    /// Envelope string does not conform to `enc:v1:<key_id>:<nonce>:<ciphertext>`.
    #[error("malformed vault envelope: {0}")]
    MalformedEnvelope(String),

    /// Envelope references a `key_id` not present in the active or retired keyring.
    #[error("unknown vault key_id: {0}")]
    UnknownKeyId(String),

    /// HKDF key derivation failed.
    #[error("vault key derivation failed")]
    KeyDerivationFailed,

    /// AES-256-GCM encryption failed.
    #[error("vault encryption failed")]
    EncryptionFailed,

    /// AES-256-GCM authentication or decryption failed (corrupt ciphertext, wrong key, or AAD mismatch).
    #[error("vault decryption or AAD authentication failed")]
    DecryptionFailed,
}

/// Pre-extracted HKDF-SHA256 pseudorandom key (PRK) automatically zeroized on drop.
struct ExtractedKey {
    prk: Zeroizing<[u8; MASTER_KEY_LEN]>,
}

impl ExtractedKey {
    fn from_master_secret(master_secret: &[u8; MASTER_KEY_LEN]) -> Self {
        let (mut prk_bytes, _) = Hkdf::<Sha256>::extract(Some(VAULT_HKDF_SALT), master_secret);
        let mut prk = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        prk.copy_from_slice(prk_bytes.as_slice());
        prk_bytes.zeroize();
        Self { prk }
    }

    fn cipher_for_purpose(&self, purpose: &str) -> Result<Aes256Gcm, VaultError> {
        let hkdf = Hkdf::<Sha256>::from_prk(self.prk.as_slice())
            .map_err(|_| VaultError::KeyDerivationFailed)?;
        let mut subkey = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        hkdf.expand(purpose.as_bytes(), subkey.as_mut_slice())
            .map_err(|_| VaultError::KeyDerivationFailed)?;
        Ok(Aes256Gcm::new(subkey.as_ref().into()))
    }
}

/// Parsed structure of an `enc:v1:<key_id>:<base64url_nonce>:<base64url_ciphertext>` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedEnvelope<'a> {
    key_id: &'a str,
    nonce: [u8; AES_GCM_NONCE_LEN],
    ciphertext: Vec<u8>,
}

/// HKDF-SHA256 + AES-256-GCM credential vault supporting mandatory domain-separated AAD binding
/// and zero-downtime key rotation across retired keys.
pub struct KeyringVault {
    active_key_id: String,
    active_key: ExtractedKey,
    retired_keys: HashMap<String, ExtractedKey>,
}

impl fmt::Debug for KeyringVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyringVault")
            .field("active_key_id", &self.active_key_id)
            .field("retired_key_ids", &self.retired_key_ids())
            .finish()
    }
}

impl KeyringVault {
    /// Constructs a new `KeyringVault`, deriving and caching the HKDF-SHA256 PRK for the active
    /// key and all optional historical `retired_keys` once at construction time.
    pub fn new(
        active_key_id: impl Into<String>,
        active_master_secret: SecretBox<[u8; MASTER_KEY_LEN]>,
        retired_keys: HashMap<String, SecretBox<[u8; MASTER_KEY_LEN]>>,
    ) -> Result<Self, VaultError> {
        let active_key_id = active_key_id.into();
        validate_key_id(&active_key_id)?;

        let active_key = ExtractedKey::from_master_secret(active_master_secret.expose_secret());
        let mut retired = HashMap::with_capacity(retired_keys.len());

        for (retired_id, retired_secret) in retired_keys {
            validate_key_id(&retired_id)?;
            if retired_id == active_key_id {
                return Err(VaultError::DuplicateKeyId(retired_id));
            }
            retired.insert(
                retired_id,
                ExtractedKey::from_master_secret(retired_secret.expose_secret()),
            );
        }

        Ok(Self {
            active_key_id,
            active_key,
            retired_keys: retired,
        })
    }

    /// Convenience constructor accepting raw `[u8; 32]` master key arrays (immediately wrapped
    /// in `SecretBox`, extracted into zeroizing PRKs, and zeroized on the stack).
    pub fn from_raw_keys(
        active_key_id: impl Into<String>,
        mut active_master_secret: [u8; MASTER_KEY_LEN],
        retired_keys: HashMap<String, [u8; MASTER_KEY_LEN]>,
    ) -> Result<Self, VaultError> {
        let active_box = SecretBox::init_with_mut(|dst: &mut [u8; MASTER_KEY_LEN]| {
            dst.copy_from_slice(&active_master_secret);
        });
        active_master_secret.zeroize();

        let retired_boxes = retired_keys
            .into_iter()
            .map(|(id, mut raw)| {
                let boxed = SecretBox::init_with_mut(|dst: &mut [u8; MASTER_KEY_LEN]| {
                    dst.copy_from_slice(&raw);
                });
                raw.zeroize();
                (id, boxed)
            })
            .collect();

        Self::new(active_key_id, active_box, retired_boxes)
    }

    /// Returns the currently active key identifier used for all new `seal()` calls.
    #[must_use]
    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    /// Returns a sorted list of retired key identifiers loaded for decryption/rotation.
    #[must_use]
    pub fn retired_key_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self.retired_keys.keys().map(String::as_str).collect();
        ids.sort_unstable();
        ids
    }

    /// Encrypts `plaintext` under the active key's per-`purpose` HKDF-SHA256 subkey using
    /// AES-256-GCM with a fresh random 96-bit nonce and length-prefixed AAD binding
    /// `(scheme, version, key_id, account_id, purpose)`.
    ///
    /// Returns an envelope formatted as:
    /// `enc:v1:<key_id>:<base64url_nonce>:<base64url_ciphertext>`
    pub fn seal(
        &self,
        plaintext: &[u8],
        account_id: &str,
        purpose: &str,
    ) -> Result<String, VaultError> {
        let aad = build_aad(&self.active_key_id, account_id, purpose)?;
        let cipher = self.active_key.cipher_for_purpose(purpose)?;

        let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::EncryptionFailed)?;

        let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let ct_b64 = URL_SAFE_NO_PAD.encode(ciphertext);

        Ok(format!(
            "{ENVELOPE_SCHEME}:{ENVELOPE_VERSION}:{}:{nonce_b64}:{ct_b64}",
            self.active_key_id
        ))
    }

    /// Decrypts and authenticates an envelope against length-prefixed AAD binding
    /// `(scheme, version, key_id, account_id, purpose)`.
    ///
    /// Supports both the active key and any loaded retired key. Rejects wrong `account_id`,
    /// wrong `purpose`, unknown `key_id`, malformed envelopes, and tampered ciphertexts.
    pub fn open(
        &self,
        envelope: &str,
        account_id: &str,
        purpose: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let parsed = parse_envelope(envelope)?;
        self.open_parsed(&parsed, account_id, purpose)
    }

    /// Returns `true` if `envelope` is a valid v1 envelope sealed with a `key_id` other than the
    /// vault's current `active_key_id` (indicating it should be re-encrypted via `rotate_envelope`).
    ///
    /// Returns `false` if the envelope is already sealed under `active_key_id` or is malformed.
    #[must_use]
    pub fn needs_reencrypt(&self, envelope: &str) -> bool {
        parse_envelope(envelope).is_ok_and(|parsed| parsed.key_id != self.active_key_id)
    }

    /// Re-encrypts `envelope` under the current `active_key_id` after verifying authenticity with
    /// `(account_id, purpose)`.
    ///
    /// If `envelope` is already sealed under `active_key_id`, its authenticity is still verified
    /// and the original envelope string is returned unchanged.
    pub fn rotate_envelope(
        &self,
        envelope: &str,
        account_id: &str,
        purpose: &str,
    ) -> Result<String, VaultError> {
        let parsed = parse_envelope(envelope)?;
        let plaintext = self.open_parsed(&parsed, account_id, purpose)?;
        if parsed.key_id == self.active_key_id {
            return Ok(envelope.to_owned());
        }
        self.seal(plaintext.as_slice(), account_id, purpose)
    }

    fn key_for_id(&self, key_id: &str) -> Result<&ExtractedKey, VaultError> {
        if key_id == self.active_key_id {
            Ok(&self.active_key)
        } else {
            self.retired_keys
                .get(key_id)
                .ok_or_else(|| VaultError::UnknownKeyId(key_id.to_owned()))
        }
    }

    fn open_parsed(
        &self,
        parsed: &ParsedEnvelope<'_>,
        account_id: &str,
        purpose: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let aad = build_aad(parsed.key_id, account_id, purpose)?;
        let key = self.key_for_id(parsed.key_id)?;
        let cipher = key.cipher_for_purpose(purpose)?;
        let nonce = Nonce::from_slice(&parsed.nonce);

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: parsed.ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)?;

        Ok(Zeroizing::new(plaintext))
    }
}

/// Parses a 64-character hex string into a 32-byte `SecretBox<[u8; 32]>` master secret.
pub fn parse_master_key_hex(hex_str: &str) -> Result<SecretBox<[u8; MASTER_KEY_LEN]>, VaultError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != MASTER_KEY_LEN * 2 {
        return Err(VaultError::InvalidMasterKey(format!(
            "expected {} hex characters, got {}",
            MASTER_KEY_LEN * 2,
            trimmed.len()
        )));
    }
    let mut decode_result = Ok(());
    let secret = SecretBox::init_with_mut(|dst: &mut [u8; MASTER_KEY_LEN]| {
        decode_result = hex::decode_to_slice(trimmed, dst.as_mut_slice())
            .map_err(|err| VaultError::InvalidMasterKey(err.to_string()));
    });
    decode_result?;
    Ok(secret)
}

/// Parses a standard or URL-safe base64 string (with or without padding) into a 32-byte
/// `SecretBox<[u8; 32]>` master secret.
pub fn parse_master_key_base64(
    b64_str: &str,
) -> Result<SecretBox<[u8; MASTER_KEY_LEN]>, VaultError> {
    let trimmed = b64_str.trim().trim_end_matches('=');
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
            .map_err(|err| VaultError::InvalidMasterKey(err.to_string()))?,
    );
    if decoded.len() != MASTER_KEY_LEN {
        return Err(VaultError::InvalidMasterKey(format!(
            "expected {MASTER_KEY_LEN} decoded bytes, got {}",
            decoded.len()
        )));
    }
    Ok(SecretBox::init_with_mut(
        |dst: &mut [u8; MASTER_KEY_LEN]| {
            dst.copy_from_slice(decoded.as_slice());
        },
    ))
}

fn validate_key_id(key_id: &str) -> Result<(), VaultError> {
    if key_id.is_empty() || key_id.len() > 64 {
        return Err(VaultError::InvalidKeyId(
            "key_id must be between 1 and 64 characters".to_owned(),
        ));
    }
    if !key_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(VaultError::InvalidKeyId(
            "key_id may contain only ASCII [A-Za-z0-9._-]".to_owned(),
        ));
    }
    Ok(())
}

fn push_len_prefixed(out: &mut Vec<u8>, field: &[u8]) -> Result<(), VaultError> {
    let len = u32::try_from(field.len()).map_err(|_| {
        VaultError::InvalidContext("AAD field exceeds maximum u32 length".to_owned())
    })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

/// Builds canonical, collision-free length-prefixed AAD bytes over
/// `(ENVELOPE_SCHEME, ENVELOPE_VERSION, key_id, account_id, purpose)`.
fn build_aad(key_id: &str, account_id: &str, purpose: &str) -> Result<Vec<u8>, VaultError> {
    if account_id.is_empty() {
        return Err(VaultError::InvalidContext(
            "account_id must not be empty".to_owned(),
        ));
    }
    if purpose.is_empty() {
        return Err(VaultError::InvalidContext(
            "purpose must not be empty".to_owned(),
        ));
    }

    let capacity = ENVELOPE_SCHEME.len()
        + ENVELOPE_VERSION.len()
        + key_id.len()
        + account_id.len()
        + purpose.len()
        + 5 * size_of::<u32>();
    let mut aad = Vec::with_capacity(capacity);
    push_len_prefixed(&mut aad, ENVELOPE_SCHEME.as_bytes())?;
    push_len_prefixed(&mut aad, ENVELOPE_VERSION.as_bytes())?;
    push_len_prefixed(&mut aad, key_id.as_bytes())?;
    push_len_prefixed(&mut aad, account_id.as_bytes())?;
    push_len_prefixed(&mut aad, purpose.as_bytes())?;
    Ok(aad)
}

fn parse_envelope(envelope: &str) -> Result<ParsedEnvelope<'_>, VaultError> {
    let mut parts = envelope.splitn(6, ':');
    let (Some(scheme), Some(version), Some(key_id), Some(nonce_b64), Some(ct_b64), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(VaultError::MalformedEnvelope(
            "expected 5 ':'-delimited segments (enc:v1:<key_id>:<nonce>:<ciphertext>)".to_owned(),
        ));
    };

    if scheme != ENVELOPE_SCHEME {
        return Err(VaultError::MalformedEnvelope(format!(
            "unsupported scheme '{scheme}'"
        )));
    }
    if version != ENVELOPE_VERSION {
        return Err(VaultError::MalformedEnvelope(format!(
            "unsupported envelope version '{version}'"
        )));
    }
    validate_key_id(key_id).map_err(|err| VaultError::MalformedEnvelope(err.to_string()))?;

    let nonce_vec = URL_SAFE_NO_PAD
        .decode(nonce_b64)
        .map_err(|err| VaultError::MalformedEnvelope(format!("invalid base64url nonce: {err}")))?;
    let nonce: [u8; AES_GCM_NONCE_LEN] = nonce_vec.try_into().map_err(|bad: Vec<u8>| {
        VaultError::MalformedEnvelope(format!(
            "expected {AES_GCM_NONCE_LEN}-byte nonce, got {} bytes",
            bad.len()
        ))
    })?;

    let ciphertext = URL_SAFE_NO_PAD.decode(ct_b64).map_err(|err| {
        VaultError::MalformedEnvelope(format!("invalid base64url ciphertext: {err}"))
    })?;
    if ciphertext.len() < AES_GCM_TAG_LEN {
        return Err(VaultError::MalformedEnvelope(format!(
            "ciphertext shorter than {AES_GCM_TAG_LEN}-byte GCM tag"
        )));
    }

    Ok(ParsedEnvelope {
        key_id,
        nonce,
        ciphertext,
    })
}
