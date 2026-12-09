use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::AccountId;
use serde::{Deserialize, Serialize};

use crate::StorageResult;

/// Cryptographic binding domain for envelope-encrypted secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPurpose {
    OAuthToken,
    Password,
    WebhookSecret,
    PgpPrivateKey,
    SmimePrivateKey,
    ApiKey,
}

/// Associated Authenticated Data (AAD) bound to every sealed secret so ciphertext
/// cannot be replayed across accounts or purposes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretAad {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    pub purpose: SecretPurpose,
    pub key_name: String,
}

/// Envelope-encrypted secret representation (`enc:v1:<kid>:<nonce>:<ciphertext>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSecret {
    pub key_id: String,
    pub ciphertext: String,
}

/// Segregated port for HKDF-SHA256 + AES-256-GCM AAD credential sealing and key rotation.
#[async_trait]
pub trait SecretVaultStore: Send + Sync {
    async fn seal(&self, aad: &SecretAad, plaintext: &[u8]) -> StorageResult<SealedSecret>;
    async fn unseal(&self, aad: &SecretAad, sealed: &SealedSecret) -> StorageResult<Vec<u8>>;
    fn active_key_id(&self) -> &str;

    /// Re-encrypts `sealed` under [`Self::active_key_id`] if its `key_id` is stale.
    async fn rotate(&self, aad: &SecretAad, sealed: &SealedSecret) -> StorageResult<SealedSecret> {
        if sealed.key_id == self.active_key_id() {
            return Ok(sealed.clone());
        }
        let plaintext = self.unseal(aad, sealed).await?;
        self.seal(aad, &plaintext).await
    }
}

/// Reference-counted metadata for a SHA-256 content-addressed binary blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobMeta {
    pub sha256: String,
    pub size_bytes: u64,
    pub ref_count: u64,
    pub pinned: bool,
    pub created_at: DateTime<Utc>,
}

/// Segregated port for SHA-256 content-addressed binary attachment and raw MIME storage
/// (implemented by `LocalPosixCas` and `S3CompatibleCas` in `crates/blob-cas`).
#[async_trait]
pub trait BlobCasStore: Send + Sync {
    async fn put_bytes(&self, data: Bytes) -> StorageResult<BlobMeta>;
    async fn get_bytes(&self, sha256: &str) -> StorageResult<Option<Bytes>>;
    async fn stat(&self, sha256: &str) -> StorageResult<Option<BlobMeta>>;
    async fn increment_ref(&self, sha256: &str) -> StorageResult<u64>;
    /// Decrements the reference count, saturating at `0`.
    async fn decrement_ref(&self, sha256: &str) -> StorageResult<u64>;
    async fn set_pinned(&self, sha256: &str, pinned: bool) -> StorageResult<()>;
    async fn sweep_unreferenced(&self, older_than: DateTime<Utc>, limit: u32)
    -> StorageResult<u64>;
}
