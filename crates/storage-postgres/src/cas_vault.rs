#![forbid(unsafe_code)]

//! Adapters bridging [`blob_cas::KeyringVault`] and [`blob_cas::CasBackend`] + PostgreSQL
//! `blobs` ref-count metadata into [`storage_core::SecretVaultStore`] and
//! [`storage_core::BlobCasStore`].

use std::sync::Arc;

use async_trait::async_trait;
use blob_cas::{CasBackend, CasError, KeyringVault, Sha256Digest, VaultError};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use sqlx::postgres::PgRow;
use storage_core::{
    BlobCasStore, BlobMeta, SealedSecret, SecretAad, SecretPurpose, SecretVaultStore, StorageError,
    StorageResult,
};

use crate::{RowReader, i64_to_u64, map_sqlx_error, u64_to_i64};

/// Default per-blob size ceiling (256 MiB) enforced by [`PostgresBlobCasStore`].
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;

/// Maps [`SecretPurpose`] to its canonical domain-separation tag.
#[must_use]
pub const fn secret_purpose_tag(purpose: SecretPurpose) -> &'static str {
    match purpose {
        SecretPurpose::OAuthToken => "oauth_token",
        SecretPurpose::Password => "password",
        SecretPurpose::WebhookSecret => "webhook_secret",
        SecretPurpose::PgpPrivateKey => "pgp_private_key",
        SecretPurpose::SmimePrivateKey => "smime_private_key",
        SecretPurpose::ApiKey => "api_key",
    }
}

/// Converts a [`SecretAad`] into canonical `(account_id, purpose)` strings bound by
/// [`KeyringVault`]'s length-prefixed AAD framing.
pub fn format_vault_aad_parts(aad: &SecretAad) -> StorageResult<(String, String)> {
    let key_name = aad.key_name.trim();
    if key_name.is_empty() {
        return Err(StorageError::InvalidInput {
            detail: "secret AAD key_name must not be empty".to_owned(),
        });
    }
    let account_str = aad
        .account_id
        .map_or_else(|| "global".to_owned(), |id| id.to_string());
    let purpose_str = format!("{}:{key_name}", secret_purpose_tag(aad.purpose));
    Ok((account_str, purpose_str))
}

/// Maps a [`VaultError`] into a canonical [`StorageError`].
#[must_use]
pub fn map_vault_error(err: VaultError) -> StorageError {
    match err {
        VaultError::InvalidKeyId(_)
        | VaultError::DuplicateKeyId(_)
        | VaultError::InvalidMasterKey(_)
        | VaultError::InvalidContext(_)
        | VaultError::MalformedEnvelope(_) => StorageError::InvalidInput {
            detail: err.to_string(),
        },
        VaultError::UnknownKeyId(_) | VaultError::DecryptionFailed => {
            StorageError::PreconditionFailed {
                detail: err.to_string(),
            }
        }
        VaultError::KeyDerivationFailed | VaultError::EncryptionFailed => StorageError::Internal {
            detail: err.to_string(),
        },
    }
}

/// Maps a [`CasError`] into a canonical [`StorageError`].
#[must_use]
pub fn map_cas_error(err: CasError) -> StorageError {
    match err {
        CasError::InvalidDigest(_)
        | CasError::MaxSizeExceeded { .. }
        | CasError::InvalidConfig(_) => StorageError::InvalidInput {
            detail: err.to_string(),
        },
        CasError::BlobNotFound(digest) => StorageError::NotFound {
            entity: "blob",
            id: digest.to_hex(),
        },
        CasError::IntegrityMismatch { .. } => StorageError::Internal {
            detail: err.to_string(),
        },
        CasError::Io(_) | CasError::ObjectStore(_) => StorageError::Unavailable {
            detail: err.to_string(),
        },
    }
}

/// Adapts [`blob_cas::KeyringVault`] to [`storage_core::SecretVaultStore`].
#[derive(Clone, Debug)]
pub struct VaultStoreAdapter {
    vault: Arc<KeyringVault>,
}

impl VaultStoreAdapter {
    #[must_use]
    pub const fn new(vault: Arc<KeyringVault>) -> Self {
        Self { vault }
    }

    #[must_use]
    pub fn inner(&self) -> &KeyringVault {
        &self.vault
    }
}

#[async_trait]
impl SecretVaultStore for VaultStoreAdapter {
    async fn seal(&self, aad: &SecretAad, plaintext: &[u8]) -> StorageResult<SealedSecret> {
        let (account_str, purpose_str) = format_vault_aad_parts(aad)?;
        let ciphertext = self
            .vault
            .seal(plaintext, &account_str, &purpose_str)
            .map_err(map_vault_error)?;
        Ok(SealedSecret {
            key_id: self.vault.active_key_id().to_owned(),
            ciphertext,
        })
    }

    async fn unseal(&self, aad: &SecretAad, sealed: &SealedSecret) -> StorageResult<Vec<u8>> {
        let (account_str, purpose_str) = format_vault_aad_parts(aad)?;
        let expected_prefix = format!(
            "{}:{}:{}:",
            blob_cas::ENVELOPE_SCHEME,
            blob_cas::ENVELOPE_VERSION,
            sealed.key_id
        );
        if !sealed.ciphertext.starts_with(&expected_prefix) {
            return Err(StorageError::PreconditionFailed {
                detail: format!(
                    "sealed secret key_id '{}' does not match envelope header",
                    sealed.key_id
                ),
            });
        }
        let plaintext = self
            .vault
            .open(&sealed.ciphertext, &account_str, &purpose_str)
            .map_err(map_vault_error)?;
        Ok(plaintext.to_vec())
    }

    fn active_key_id(&self) -> &str {
        self.vault.active_key_id()
    }
}

/// Combines any [`blob_cas::CasBackend`] (`LocalPosixCas`, `ObjectStoreCas`) with the
/// PostgreSQL `blobs` reference-count & pinning table to implement [`BlobCasStore`].
#[derive(Clone)]
pub struct PostgresBlobCasStore {
    pool: PgPool,
    cas: Arc<dyn CasBackend>,
    max_blob_bytes: u64,
}

impl PostgresBlobCasStore {
    #[must_use]
    pub fn new(pool: PgPool, cas: Arc<dyn CasBackend>, max_blob_bytes: u64) -> Self {
        Self {
            pool,
            cas,
            max_blob_bytes,
        }
    }

    #[must_use]
    pub fn cas_backend(&self) -> &Arc<dyn CasBackend> {
        &self.cas
    }
}

fn row_to_blob_meta(row: &PgRow) -> StorageResult<BlobMeta> {
    let r = RowReader::new(row, "blob");
    Ok(BlobMeta {
        sha256: r.get("sha256")?,
        size_bytes: r.u64_col("size_bytes")?,
        ref_count: r.u64_col("ref_count")?,
        pinned: r.get("pinned")?,
        created_at: r.get("created_at")?,
    })
}

#[async_trait]
impl BlobCasStore for PostgresBlobCasStore {
    async fn put_bytes(&self, data: Bytes) -> StorageResult<BlobMeta> {
        let stored = self
            .cas
            .put_bytes(data, self.max_blob_bytes)
            .await
            .map_err(map_cas_error)?;
        let sha_hex = stored.digest.to_hex();
        let size_i64 = u64_to_i64(stored.size_bytes, "blobs.size_bytes")?;

        let row = sqlx::query(
            r"
            INSERT INTO blobs (sha256, size_bytes, ref_count, pinned, created_at, unreferenced_since)
            VALUES ($1, $2, 1, FALSE, $3, NULL)
            ON CONFLICT (sha256) DO UPDATE
            SET ref_count = blobs.ref_count + 1,
                unreferenced_since = NULL
            RETURNING sha256, size_bytes, ref_count, pinned, created_at
            ",
        )
        .bind(&sha_hex)
        .bind(size_i64)
        .bind(stored.stored_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "blob", &sha_hex))?;

        row_to_blob_meta(&row)
    }

    async fn get_bytes(&self, sha256: &str) -> StorageResult<Option<Bytes>> {
        let digest = Sha256Digest::from_hex(sha256).map_err(map_cas_error)?;
        match self.cas.get_bytes(&digest).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(CasError::BlobNotFound(_)) => Ok(None),
            Err(err) => Err(map_cas_error(err)),
        }
    }

    async fn stat(&self, sha256: &str) -> StorageResult<Option<BlobMeta>> {
        let digest = Sha256Digest::from_hex(sha256).map_err(map_cas_error)?;
        let sha_hex = digest.to_hex();
        let row = sqlx::query(
            "SELECT sha256, size_bytes, ref_count, pinned, created_at FROM blobs WHERE sha256 = $1",
        )
        .bind(&sha_hex)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "blob", &sha_hex))?;
        row.as_ref().map(row_to_blob_meta).transpose()
    }

    async fn increment_ref(&self, sha256: &str) -> StorageResult<u64> {
        let digest = Sha256Digest::from_hex(sha256).map_err(map_cas_error)?;
        let sha_hex = digest.to_hex();
        let ref_count: Option<i64> = sqlx::query_scalar(
            r"
            UPDATE blobs
            SET ref_count = ref_count + 1,
                unreferenced_since = NULL
            WHERE sha256 = $1
            RETURNING ref_count
            ",
        )
        .bind(&sha_hex)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "blob", &sha_hex))?;

        let count = ref_count.ok_or(StorageError::NotFound {
            entity: "blob",
            id: sha_hex,
        })?;
        i64_to_u64(count, "blobs.ref_count")
    }

    async fn decrement_ref(&self, sha256: &str) -> StorageResult<u64> {
        let digest = Sha256Digest::from_hex(sha256).map_err(map_cas_error)?;
        let sha_hex = digest.to_hex();
        let ref_count: Option<i64> = sqlx::query_scalar(
            r"
            UPDATE blobs
            SET ref_count = GREATEST(ref_count - 1, 0),
                unreferenced_since = CASE
                    WHEN GREATEST(ref_count - 1, 0) = 0 THEN COALESCE(unreferenced_since, NOW())
                    ELSE NULL
                END
            WHERE sha256 = $1
            RETURNING ref_count
            ",
        )
        .bind(&sha_hex)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "blob", &sha_hex))?;

        let count = ref_count.ok_or(StorageError::NotFound {
            entity: "blob",
            id: sha_hex,
        })?;
        i64_to_u64(count, "blobs.ref_count")
    }

    async fn set_pinned(&self, sha256: &str, pinned: bool) -> StorageResult<()> {
        let digest = Sha256Digest::from_hex(sha256).map_err(map_cas_error)?;
        let sha_hex = digest.to_hex();
        let res = sqlx::query("UPDATE blobs SET pinned = $2 WHERE sha256 = $1")
            .bind(&sha_hex)
            .bind(pinned)
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "blob", &sha_hex))?;

        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound {
                entity: "blob",
                id: sha_hex,
            });
        }
        Ok(())
    }

    async fn sweep_unreferenced(
        &self,
        older_than: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<u64> {
        if limit == 0 {
            return Ok(0);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "blob", "sweep"))?;

        // Hold FOR UPDATE SKIP LOCKED locks while deleting from the CAS backend so
        // concurrent increment_ref / set_pinned cannot race with physical deletion,
        // and any transient CAS failure leaves unswept rows in PostgreSQL for retry.
        let candidates: Vec<String> = sqlx::query_scalar(
            r"
            SELECT sha256
            FROM blobs
            WHERE ref_count = 0
              AND pinned = FALSE
              AND created_at <= $1
              AND COALESCE(unreferenced_since, created_at) <= $1
            ORDER BY COALESCE(unreferenced_since, created_at) ASC, sha256 ASC
            FOR UPDATE SKIP LOCKED
            LIMIT $2
            ",
        )
        .bind(older_than)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "blob", "sweep"))?;

        if candidates.is_empty() {
            tx.commit()
                .await
                .map_err(|e| map_sqlx_error(e, "blob", "sweep_commit"))?;
            return Ok(0);
        }

        let mut deleted_shas = Vec::with_capacity(candidates.len());
        let mut first_err: Option<StorageError> = None;
        for sha_hex in candidates {
            match Sha256Digest::from_hex(&sha_hex) {
                Ok(digest) => match self.cas.delete(&digest).await {
                    Ok(_) | Err(CasError::BlobNotFound(_)) => deleted_shas.push(sha_hex),
                    Err(err) => {
                        first_err = Some(map_cas_error(err));
                        break;
                    }
                },
                Err(_) => deleted_shas.push(sha_hex),
            }
        }

        if !deleted_shas.is_empty() {
            sqlx::query("DELETE FROM blobs WHERE sha256 = ANY($1)")
                .bind(&deleted_shas)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error(e, "blob", "sweep_delete"))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "blob", "sweep_commit"))?;

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(deleted_shas.len() as u64)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashMap;

    use core_model::AccountId;

    use super::*;

    #[tokio::test]
    async fn vault_store_adapter_seals_unseals_rotates_and_enforces_aad() {
        let mut retired = HashMap::new();
        retired.insert("k1".to_owned(), [0x11u8; 32]);
        let v1 = Arc::new(KeyringVault::from_raw_keys("k1", [0x11u8; 32], HashMap::new()).unwrap());
        let adapter_v1 = VaultStoreAdapter::new(v1);

        let aad = SecretAad {
            account_id: Some(AccountId::new_v7()),
            purpose: SecretPurpose::OAuthToken,
            key_name: "refresh_token".to_owned(),
        };

        let sealed = adapter_v1.seal(&aad, b"super-secret-token").await.unwrap();
        assert_eq!(sealed.key_id, "k1");
        let opened = adapter_v1.unseal(&aad, &sealed).await.unwrap();
        assert_eq!(opened, b"super-secret-token");

        // Cross-account AAD mismatch must fail.
        let wrong_aad = SecretAad {
            account_id: Some(AccountId::new_v7()),
            ..aad.clone()
        };
        assert!(matches!(
            adapter_v1.unseal(&wrong_aad, &sealed).await,
            Err(StorageError::PreconditionFailed { .. })
        ));

        // Tampered key_id metadata must fail.
        let tampered = SealedSecret {
            key_id: "k2".to_owned(),
            ciphertext: sealed.ciphertext.clone(),
        };
        assert!(matches!(
            adapter_v1.unseal(&aad, &tampered).await,
            Err(StorageError::PreconditionFailed { .. })
        ));

        // Zero-downtime rotation k1 -> k2.
        let v2 = Arc::new(KeyringVault::from_raw_keys("k2", [0x22u8; 32], retired).unwrap());
        let adapter_v2 = VaultStoreAdapter::new(v2);
        let rotated = adapter_v2.rotate(&aad, &sealed).await.unwrap();
        assert_eq!(rotated.key_id, "k2");
        assert_eq!(
            adapter_v2.unseal(&aad, &rotated).await.unwrap(),
            b"super-secret-token"
        );
    }

    #[test]
    fn format_vault_aad_rejects_empty_key_name() {
        let bad = SecretAad {
            account_id: None,
            purpose: SecretPurpose::ApiKey,
            key_name: "   ".to_owned(),
        };
        assert!(matches!(
            format_vault_aad_parts(&bad),
            Err(StorageError::InvalidInput { .. })
        ));
    }
}
