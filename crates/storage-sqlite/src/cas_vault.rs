use std::sync::Arc;

use async_trait::async_trait;
use blob_cas::{CasBackend, CasError, KeyringVault, Sha256Digest, VaultError};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use sqlx::{Row, SqlitePool};
use storage_core::{
    BlobCasStore, BlobMeta, SealedSecret, SecretAad, SecretPurpose, SecretVaultStore, StorageError,
    StorageResult,
};

use crate::codec::{fmt_ts, i64_to_u64, map_sqlx, parse_ts, u64_to_i64};

/// Default per-blob size ceiling (256 MiB) enforced by [`SqliteBlobCasStore`].
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;

/// Adapter implementing [`SecretVaultStore`] over [`blob_cas::KeyringVault`].
#[derive(Clone, Debug)]
pub struct VaultAdapter {
    vault: Arc<KeyringVault>,
}

impl VaultAdapter {
    #[must_use]
    pub const fn new(vault: Arc<KeyringVault>) -> Self {
        Self { vault }
    }
}

fn encode_vault_context(aad: &SecretAad) -> (String, String) {
    let account_ctx = aad
        .account_id
        .map_or_else(|| "global".to_owned(), |id| id.to_string());
    let purpose_tag = match aad.purpose {
        SecretPurpose::OAuthToken => "oauth_token",
        SecretPurpose::Password => "password",
        SecretPurpose::WebhookSecret => "webhook_secret",
        SecretPurpose::PgpPrivateKey => "pgp_private_key",
        SecretPurpose::SmimePrivateKey => "smime_private_key",
        SecretPurpose::ApiKey => "api_key",
    };
    let purpose_ctx = format!("{purpose_tag}:{}", aad.key_name);
    (account_ctx, purpose_ctx)
}

fn map_vault_err(err: VaultError) -> StorageError {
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

#[async_trait]
impl SecretVaultStore for VaultAdapter {
    async fn seal(&self, aad: &SecretAad, plaintext: &[u8]) -> StorageResult<SealedSecret> {
        let (account_ctx, purpose_ctx) = encode_vault_context(aad);
        let ciphertext = self
            .vault
            .seal(plaintext, &account_ctx, &purpose_ctx)
            .map_err(map_vault_err)?;
        Ok(SealedSecret {
            key_id: self.vault.active_key_id().to_owned(),
            ciphertext,
        })
    }

    async fn unseal(&self, aad: &SecretAad, sealed: &SealedSecret) -> StorageResult<Vec<u8>> {
        let (account_ctx, purpose_ctx) = encode_vault_context(aad);
        let plaintext = self
            .vault
            .open(&sealed.ciphertext, &account_ctx, &purpose_ctx)
            .map_err(map_vault_err)?;
        Ok(plaintext.to_vec())
    }

    fn active_key_id(&self) -> &str {
        self.vault.active_key_id()
    }

    async fn rotate(&self, aad: &SecretAad, sealed: &SealedSecret) -> StorageResult<SealedSecret> {
        let (account_ctx, purpose_ctx) = encode_vault_context(aad);
        let ciphertext = self
            .vault
            .rotate_envelope(&sealed.ciphertext, &account_ctx, &purpose_ctx)
            .map_err(map_vault_err)?;
        Ok(SealedSecret {
            key_id: self.vault.active_key_id().to_owned(),
            ciphertext,
        })
    }
}

/// Adapter implementing [`BlobCasStore`] over SQLite `blobs` ref/pin tracking + [`blob_cas::CasBackend`].
#[derive(Clone)]
pub struct SqliteBlobCasStore {
    pool: SqlitePool,
    backend: Arc<dyn CasBackend>,
    max_blob_bytes: u64,
}

impl SqliteBlobCasStore {
    #[must_use]
    pub fn new(pool: SqlitePool, backend: Arc<dyn CasBackend>, max_blob_bytes: u64) -> Self {
        Self {
            pool,
            backend,
            max_blob_bytes,
        }
    }
}

fn map_cas_err(err: CasError) -> StorageError {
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
        CasError::IntegrityMismatch { .. } | CasError::Io(_) | CasError::ObjectStore(_) => {
            StorageError::Internal {
                detail: err.to_string(),
            }
        }
    }
}

#[async_trait]
impl BlobCasStore for SqliteBlobCasStore {
    async fn put_bytes(&self, data: Bytes) -> StorageResult<BlobMeta> {
        let stored = self
            .backend
            .put_bytes(data, self.max_blob_bytes)
            .await
            .map_err(map_cas_err)?;
        let sha256 = stored.digest.to_hex();
        let size_i64 = u64_to_i64(stored.size_bytes);
        let now_str = fmt_ts(stored.stored_at);

        let row = sqlx::query(
            "INSERT INTO blobs (sha256, size_bytes, ref_count, pinned, created_at)
             VALUES (?1, ?2, 1, 0, ?3)
             ON CONFLICT(sha256) DO UPDATE SET ref_count = ref_count + 1
             RETURNING sha256, size_bytes, ref_count, pinned, created_at",
        )
        .bind(&sha256)
        .bind(size_i64)
        .bind(&now_str)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx)?;
        decode_blob_row(&row)
    }

    async fn get_bytes(&self, sha256: &str) -> StorageResult<Option<Bytes>> {
        let digest = Sha256Digest::from_hex(sha256).map_err(map_cas_err)?;
        match self.backend.get_bytes(&digest).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(CasError::BlobNotFound(_)) => Ok(None),
            Err(err) => Err(map_cas_err(err)),
        }
    }

    async fn stat(&self, sha256: &str) -> StorageResult<Option<BlobMeta>> {
        let row = sqlx::query(
            "SELECT sha256, size_bytes, ref_count, pinned, created_at FROM blobs WHERE sha256 = ?1",
        )
        .bind(sha256)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_ref().map(decode_blob_row).transpose()
    }

    async fn increment_ref(&self, sha256: &str) -> StorageResult<u64> {
        let count: Option<i64> = sqlx::query_scalar(
            "UPDATE blobs SET ref_count = ref_count + 1 WHERE sha256 = ?1 RETURNING ref_count",
        )
        .bind(sha256)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        count.map(i64_to_u64).ok_or_else(|| StorageError::NotFound {
            entity: "blob",
            id: sha256.to_owned(),
        })
    }

    async fn decrement_ref(&self, sha256: &str) -> StorageResult<u64> {
        let count: Option<i64> = sqlx::query_scalar(
            "UPDATE blobs SET ref_count = MAX(0, ref_count - 1) WHERE sha256 = ?1 RETURNING ref_count",
        )
        .bind(sha256)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        count.map(i64_to_u64).ok_or_else(|| StorageError::NotFound {
            entity: "blob",
            id: sha256.to_owned(),
        })
    }

    async fn set_pinned(&self, sha256: &str, pinned: bool) -> StorageResult<()> {
        let res = sqlx::query("UPDATE blobs SET pinned = ?2 WHERE sha256 = ?1")
            .bind(sha256)
            .bind(i32::from(pinned))
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound {
                entity: "blob",
                id: sha256.to_owned(),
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
        let candidates: Vec<String> = sqlx::query_scalar(
            "SELECT sha256 FROM blobs
             WHERE ref_count = 0 AND pinned = 0 AND created_at < ?1
             ORDER BY created_at ASC
             LIMIT ?2",
        )
        .bind(fmt_ts(older_than))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;

        let mut swept = 0u64;
        for sha256 in candidates {
            let deleted =
                sqlx::query("DELETE FROM blobs WHERE sha256 = ?1 AND ref_count = 0 AND pinned = 0")
                    .bind(&sha256)
                    .execute(&self.pool)
                    .await
                    .map_err(map_sqlx)?;
            if deleted.rows_affected() == 1 {
                if let Ok(digest) = Sha256Digest::from_hex(&sha256) {
                    let _ = self.backend.delete(&digest).await.map_err(map_cas_err)?;
                }
                swept = swept.saturating_add(1);
            }
        }
        Ok(swept)
    }
}

fn decode_blob_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<BlobMeta> {
    let created_raw: String = row.try_get("created_at").map_err(map_sqlx)?;
    let size_i64: i64 = row.try_get("size_bytes").map_err(map_sqlx)?;
    let ref_i64: i64 = row.try_get("ref_count").map_err(map_sqlx)?;
    let pinned_i32: i32 = row.try_get("pinned").map_err(map_sqlx)?;
    Ok(BlobMeta {
        sha256: row.try_get("sha256").map_err(map_sqlx)?,
        size_bytes: i64_to_u64(size_i64),
        ref_count: i64_to_u64(ref_i64),
        pinned: pinned_i32 != 0,
        created_at: parse_ts(&created_raw)?,
    })
}
