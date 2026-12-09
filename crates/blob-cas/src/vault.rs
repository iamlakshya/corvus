//! HKDF-SHA256 + AES-256-GCM envelope credential vault with mandatory AAD binding and
//! zero-downtime key rotation (`KeyringVault`).
//!
//! Envelope format:
//! `enc:v1:<key_id>:<base64url_nonce>:<base64url_ciphertext>`
//!
//! Cryptographic invariants:
//! - Master key PRK is extracted once at construction using `HKDF-SHA256(salt = b"corvus.vault.v1", ikm = master_secret)`
//!   and stored in `Zeroizing<[u8; 32]>`.
//! - Per-purpose 256-bit subkeys are derived via `HKDF-Expand(prk, info = purpose)`.
//! - Every `seal` generates a fresh 96-bit CSPRNG nonce (`OsRng`) and binds
//!   `AAD = format!("{account_id}:{purpose}")`, defeating cross-account row-transplant and
//!   cross-purpose substitution attacks.
//! - Historical `retired_keys` remain decryptable for zero-downtime rotation via
//!   `needs_reencrypt()` and `rotate_envelope()`.

use std::collections::HashMap;
use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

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

    /// Invalid AAD context (`account_id` or `purpose` empty, or `account_id` contains `:`).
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
        let (prk_bytes, _) = Hkdf::<Sha256>::extract(Some(VAULT_HKDF_SALT), master_secret);
        let mut prk = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        prk.copy_from_slice(prk_bytes.as_slice());
        Self { prk }
    }

    fn derive_subkey(&self, purpose: &str) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>, VaultError> {
        let hkdf = Hkdf::<Sha256>::from_prk(self.prk.as_slice())
            .map_err(|_| VaultError::KeyDerivationFailed)?;
        let mut subkey = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        hkdf.expand(purpose.as_bytes(), subkey.as_mut_slice())
            .map_err(|_| VaultError::KeyDerivationFailed)?;
        Ok(subkey)
    }
}

/// Parsed structure of an `enc:v1:<key_id>:<base64url_nonce>:<base64url_ciphertext>` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedEnvelope<'a> {
    key_id: &'a str,
    nonce: [u8; AES_GCM_NONCE_LEN],
    ciphertext: Vec<u8>,
}

/// HKDF-SHA256 + AES-256-GCM credential vault supporting mandatory AAD binding and
/// zero-downtime key rotation across retired keys.
pub struct KeyringVault {
    active_key_id: String,
    keys: HashMap<String, ExtractedKey>,
}

impl fmt::Debug for KeyringVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut key_ids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        key_ids.sort_unstable();
        f.debug_struct("KeyringVault")
            .field("active_key_id", &self.active_key_id)
            .field("loaded_key_ids", &key_ids)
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

        let mut keys = HashMap::with_capacity(retired_keys.len().saturating_add(1));
        let active_extracted =
            ExtractedKey::from_master_secret(active_master_secret.expose_secret());
        keys.insert(active_key_id.clone(), active_extracted);

        for (retired_id, retired_secret) in retired_keys {
            validate_key_id(&retired_id)?;
            if retired_id == active_key_id {
                return Err(VaultError::DuplicateKeyId(retired_id));
            }
            let extracted = ExtractedKey::from_master_secret(retired_secret.expose_secret());
            keys.insert(retired_id, extracted);
        }

        Ok(Self {
            active_key_id,
            keys,
        })
    }

    /// Convenience constructor accepting raw `[u8; 32]` master key arrays (immediately wrapped
    /// in `SecretBox` and extracted into zeroizing PRKs).
    pub fn from_raw_keys(
        active_key_id: impl Into<String>,
        active_master_secret: [u8; MASTER_KEY_LEN],
        retired_keys: HashMap<String, [u8; MASTER_KEY_LEN]>,
    ) -> Result<Self, VaultError> {
        let active_box = SecretBox::new(Box::new(active_master_secret));
        let retired_boxes = retired_keys
            .into_iter()
            .map(|(k, v)| (k, SecretBox::new(Box::new(v))))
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
        let mut ids: Vec<&str> = self
            .keys
            .keys()
            .map(String::as_str)
            .filter(|id| *id != self.active_key_id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Encrypts `plaintext` under the active key's per-`purpose` HKDF-SHA256 subkey using
    /// AES-256-GCM with a fresh random 96-bit nonce and mandatory AAD `"{account_id}:{purpose}"`.
    ///
    /// Returns an envelope formatted as:
    /// `enc:v1:<key_id>:<base64url_nonce>:<base64url_ciphertext>`
    pub fn seal(
        &self,
        plaintext: &[u8],
        account_id: &str,
        purpose: &str,
    ) -> Result<String, VaultError> {
        let aad = build_aad(account_id, purpose)?;
        let active_key = self
            .keys
            .get(&self.active_key_id)
            .ok_or_else(|| VaultError::UnknownKeyId(self.active_key_id.clone()))?;

        let subkey = active_key.derive_subkey(purpose)?;
        let cipher = Aes256Gcm::new_from_slice(subkey.as_slice())
            .map_err(|_| VaultError::EncryptionFailed)?;

        let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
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

    /// Decrypts and authenticates an envelope against mandatory AAD `"{account_id}:{purpose}"`.
    ///
    /// Supports both the active key and any loaded retired key. Rejects wrong `account_id`,
    /// wrong `purpose`, unknown `key_id`, malformed envelopes, and tampered ciphertexts.
    pub fn open(
        &self,
        envelope: &str,
        account_id: &str,
        purpose: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let aad = build_aad(account_id, purpose)?;
        let parsed = parse_envelope(envelope)?;

        let key = self
            .keys
            .get(parsed.key_id)
            .ok_or_else(|| VaultError::UnknownKeyId(parsed.key_id.to_owned()))?;

        let subkey = key.derive_subkey(purpose)?;
        let cipher = Aes256Gcm::new_from_slice(subkey.as_slice())
            .map_err(|_| VaultError::DecryptionFailed)?;
        let nonce = Nonce::from_slice(&parsed.nonce);

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: parsed.ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| VaultError::DecryptionFailed)?;

        Ok(Zeroizing::new(plaintext))
    }

    /// Returns `true` if `envelope` is a valid v1 envelope sealed with a `key_id` other than the
    /// vault's current `active_key_id` (indicating it should be re-encrypted via `rotate_envelope`).
    ///
    /// Returns `false` if the envelope is already sealed under `active_key_id` or is malformed.
    #[must_use]
    pub fn needs_reencrypt(&self, envelope: &str) -> bool {
        match parse_envelope(envelope) {
            Ok(parsed) => parsed.key_id != self.active_key_id,
            Err(_) => false,
        }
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
        let plaintext = self.open(envelope, account_id, purpose)?;
        if !self.needs_reencrypt(envelope) {
            return Ok(envelope.to_owned());
        }
        self.seal(plaintext.as_slice(), account_id, purpose)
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
    let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    hex::decode_to_slice(trimmed, key.as_mut_slice())
        .map_err(|err| VaultError::InvalidMasterKey(err.to_string()))?;
    Ok(SecretBox::new(Box::new(*key)))
}

/// Parses a standard or URL-safe base64 string (with or without padding) into a 32-byte
/// `SecretBox<[u8; 32]>` master secret.
pub fn parse_master_key_base64(
    b64_str: &str,
) -> Result<SecretBox<[u8; MASTER_KEY_LEN]>, VaultError> {
    let trimmed = b64_str.trim().trim_end_matches('=');
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .map_err(|err| VaultError::InvalidMasterKey(err.to_string()))?;
    let decoded = Zeroizing::new(decoded);
    if decoded.len() != MASTER_KEY_LEN {
        return Err(VaultError::InvalidMasterKey(format!(
            "expected {MASTER_KEY_LEN} decoded bytes, got {}",
            decoded.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    key.copy_from_slice(decoded.as_slice());
    Ok(SecretBox::new(Box::new(*key)))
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

fn build_aad(account_id: &str, purpose: &str) -> Result<String, VaultError> {
    if account_id.is_empty() {
        return Err(VaultError::InvalidContext(
            "account_id must not be empty".to_owned(),
        ));
    }
    if account_id.contains(':') {
        return Err(VaultError::InvalidContext(
            "account_id must not contain ':'".to_owned(),
        ));
    }
    if purpose.is_empty() {
        return Err(VaultError::InvalidContext(
            "purpose must not be empty".to_owned(),
        ));
    }
    Ok(format!("{account_id}:{purpose}"))
}

fn parse_envelope(envelope: &str) -> Result<ParsedEnvelope<'_>, VaultError> {
    let mut parts = envelope.split(':');
    let scheme = parts
        .next()
        .ok_or_else(|| VaultError::MalformedEnvelope("missing scheme".to_owned()))?;
    let version = parts
        .next()
        .ok_or_else(|| VaultError::MalformedEnvelope("missing version".to_owned()))?;
    let key_id = parts
        .next()
        .ok_or_else(|| VaultError::MalformedEnvelope("missing key_id".to_owned()))?;
    let nonce_b64 = parts
        .next()
        .ok_or_else(|| VaultError::MalformedEnvelope("missing nonce".to_owned()))?;
    let ct_b64 = parts
        .next()
        .ok_or_else(|| VaultError::MalformedEnvelope("missing ciphertext".to_owned()))?;

    if parts.next().is_some() {
        return Err(VaultError::MalformedEnvelope(
            "unexpected trailing ':' segment".to_owned(),
        ));
    }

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
    if nonce_vec.len() != AES_GCM_NONCE_LEN {
        return Err(VaultError::MalformedEnvelope(format!(
            "expected {AES_GCM_NONCE_LEN}-byte nonce, got {} bytes",
            nonce_vec.len()
        )));
    }
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    nonce.copy_from_slice(&nonce_vec);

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
