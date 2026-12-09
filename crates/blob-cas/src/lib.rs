//! Streaming O(1)-memory SHA-256 content-addressed blob storage (`LocalPosixCas`, `ObjectStoreCas`)
//! and HKDF-SHA256 + AES-256-GCM envelope credential vault (`KeyringVault`).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

pub mod hash_stream;
pub mod object_store_cas;
pub mod posix;
pub mod vault;

use std::io::Cursor;
use std::pin::Pin;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::AsyncRead;

pub use hash_stream::{
    CasError, HashingStreamResult, STREAM_CHUNK_SIZE, Sha256Digest, StoredBlobMeta, SweepReport,
    compute_sha256_bytes, stream_hash_to_writer, verify_reader_digest,
};
pub use object_store_cas::{
    DEFAULT_MULTIPART_CHUNK_SIZE, DEFAULT_OBJECT_PREFIX, MIN_MULTIPART_CHUNK_SIZE, ObjectStoreCas,
    S3CasConfig,
};
pub use posix::LocalPosixCas;
pub use vault::{
    AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN, ENVELOPE_SCHEME, ENVELOPE_VERSION, KeyringVault,
    MASTER_KEY_LEN, VAULT_HKDF_SALT, VaultError, parse_master_key_base64, parse_master_key_hex,
};

/// Unified asynchronous trait for content-addressed blob storage backends.
///
/// Implemented identically by [`LocalPosixCas`] (atomic crash-safe POSIX filesystem) and
/// [`ObjectStoreCas`] (`InMemory`, `LocalFileSystem`, AWS S3, Cloudflare R2, Garage, MinIO).
#[async_trait]
pub trait CasBackend: Send + Sync {
    /// Streams an arbitrarily large `AsyncRead` payload into CAS in O(1) memory, computing SHA-256
    /// on the fly and aborting immediately if `max_bytes` is exceeded.
    async fn put_stream<'a>(
        &'a self,
        reader: Pin<Box<dyn AsyncRead + Send + 'a>>,
        max_bytes: u64,
    ) -> Result<StoredBlobMeta, CasError>;

    /// Generic convenience wrapper around [`CasBackend::put_stream`] accepting any
    /// `R: AsyncRead + Unpin + Send`.
    async fn put_reader<R>(&self, reader: R, max_bytes: u64) -> Result<StoredBlobMeta, CasError>
    where
        R: AsyncRead + Unpin + Send,
        Self: Sized,
    {
        self.put_stream(Box::pin(reader), max_bytes).await
    }

    /// Convenience wrapper storing an in-memory [`Bytes`] buffer while enforcing `max_bytes`.
    async fn put_bytes(&self, bytes: Bytes, max_bytes: u64) -> Result<StoredBlobMeta, CasError> {
        self.put_stream(Box::pin(Cursor::new(bytes)), max_bytes)
            .await
    }

    /// Opens a streaming `AsyncRead` handle for the blob identified by `digest`.
    async fn get_reader(
        &self,
        digest: &Sha256Digest,
    ) -> Result<Pin<Box<dyn AsyncRead + Send>>, CasError>;

    /// Reads the entire blob identified by `digest` into a [`Bytes`] buffer.
    async fn get_bytes(&self, digest: &Sha256Digest) -> Result<Bytes, CasError>;

    /// Streams and verifies a stored blob against its expected SHA-256 digest in O(1) memory.
    async fn verify_blob(&self, digest: &Sha256Digest) -> Result<u64, CasError> {
        let reader = self.get_reader(digest).await?;
        verify_reader_digest(reader, digest).await
    }

    /// Returns `true` if a blob with `digest` currently exists in the store.
    async fn exists(&self, digest: &Sha256Digest) -> Result<bool, CasError>;

    /// Deletes the blob identified by `digest`.
    ///
    /// Returns `Ok(true)` if the blob existed and was deleted, or `Ok(false)` if it was absent.
    async fn delete(&self, digest: &Sha256Digest) -> Result<bool, CasError>;
}
