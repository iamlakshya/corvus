//! Cloud and S3-compatible content-addressed blob store backed by `object_store::ObjectStore`.
//!
//! Supports `object_store::memory::InMemory`, `object_store::local::LocalFileSystem`, and
//! S3-compatible object stores (AWS S3, Cloudflare R2, Deuxfleurs Garage, MinIO) via
//! `AmazonS3Builder`.
//!
//! Canonical object layout: `<prefix>/ab/cd/<64-hex-sha256>` (default prefix: `blobs`).

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use futures::{Stream, TryStreamExt};
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::memory::InMemory;
use object_store::path::Path as ObjectPath;
use object_store::{GetResult, MultipartUpload, ObjectStore, PutPayload};
use secrecy::{ExposeSecret, SecretString};
use tokio::io::{AsyncRead, ReadBuf};

use crate::CasBackend;
use crate::hash_stream::{
    BoundedChunkReader, CasError, HashingStreamResult, STAGING_DIR_NAME, STAGING_FILE_PREFIX,
    STREAM_CHUNK_SIZE, Sha256Digest, StoredBlobMeta, SweepReport, next_staging_filename,
};

/// Default object key prefix (`blobs/ab/cd/<sha256>`).
pub const DEFAULT_OBJECT_PREFIX: &str = "blobs";

/// Default multipart streaming chunk size (5 MiB — S3 minimum part size).
pub const DEFAULT_MULTIPART_CHUNK_SIZE: usize = 5 * 1024 * 1024;

/// Minimum allowed multipart chunk size (64 KiB).
pub const MIN_MULTIPART_CHUNK_SIZE: usize = STREAM_CHUNK_SIZE;

/// Configuration for connecting `ObjectStoreCas` to AWS S3, Cloudflare R2, Garage, or MinIO.
#[derive(Clone)]
pub struct S3CasConfig {
    /// Target S3 bucket name.
    pub bucket: String,
    /// Region identifier (e.g., `"us-east-1"`, `"auto"`, `"garage"`).
    pub region: String,
    /// Optional custom endpoint URL for R2, Garage, or MinIO.
    pub endpoint: Option<String>,
    /// Optional explicit access key ID (falls back to environment/IMDS when omitted).
    pub access_key_id: Option<String>,
    /// Optional explicit secret access key wrapped in `SecretString`.
    pub secret_access_key: Option<SecretString>,
    /// Permit plain HTTP endpoints (e.g., local MinIO/Garage in dev/homelab LAN).
    pub allow_http: bool,
    /// Use virtual-hosted-style URLs instead of path-style URLs.
    pub virtual_hosted_style_request: bool,
    /// Optional key prefix inside the bucket (defaults to `"blobs"`).
    pub key_prefix: String,
}

impl std::fmt::Debug for S3CasConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3CasConfig")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &self.endpoint)
            .field(
                "access_key_id",
                &self.access_key_id.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "<redacted>"),
            )
            .field("allow_http", &self.allow_http)
            .field(
                "virtual_hosted_style_request",
                &self.virtual_hosted_style_request,
            )
            .field("key_prefix", &self.key_prefix)
            .finish()
    }
}

/// Content-addressed blob store backed by any `Arc<dyn object_store::ObjectStore>`.
#[derive(Debug, Clone)]
pub struct ObjectStoreCas {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    multipart_chunk_size: usize,
}

impl ObjectStoreCas {
    /// Wraps an existing `Arc<dyn ObjectStore>` using the default `"blobs"` key prefix.
    #[must_use]
    pub fn new(store: Arc<dyn ObjectStore>) -> Self {
        Self {
            store,
            prefix: DEFAULT_OBJECT_PREFIX.to_owned(),
            multipart_chunk_size: DEFAULT_MULTIPART_CHUNK_SIZE,
        }
    }

    /// Wraps an `Arc<dyn ObjectStore>` with a custom normalized key prefix.
    pub fn with_prefix(
        store: Arc<dyn ObjectStore>,
        prefix: impl Into<String>,
    ) -> Result<Self, CasError> {
        let normalized = normalize_prefix(&prefix.into())?;
        Ok(Self {
            store,
            prefix: normalized,
            multipart_chunk_size: DEFAULT_MULTIPART_CHUNK_SIZE,
        })
    }

    /// Sets the streaming multipart part size threshold (must be at least 64 KiB).
    pub fn with_multipart_chunk_size(mut self, chunk_size: usize) -> Result<Self, CasError> {
        if chunk_size < MIN_MULTIPART_CHUNK_SIZE {
            return Err(CasError::InvalidConfig(format!(
                "multipart_chunk_size must be at least {MIN_MULTIPART_CHUNK_SIZE} bytes"
            )));
        }
        self.multipart_chunk_size = chunk_size;
        Ok(self)
    }

    /// Creates an in-memory `ObjectStoreCas` backed by `object_store::memory::InMemory`.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(Arc::new(InMemory::new()))
    }

    /// Creates an `ObjectStoreCas` backed by `object_store::local::LocalFileSystem`.
    pub fn from_local_fs(root: impl AsRef<Path>) -> Result<Self, CasError> {
        let local = LocalFileSystem::new_with_prefix(root)?;
        Ok(Self::new(Arc::new(local)))
    }

    /// Builds an S3-compatible `ObjectStoreCas` (AWS S3, Cloudflare R2, Garage, MinIO).
    pub fn from_s3_config(config: S3CasConfig) -> Result<Self, CasError> {
        if config.bucket.trim().is_empty() {
            return Err(CasError::InvalidConfig(
                "S3 bucket name must not be empty".to_owned(),
            ));
        }
        let prefix = normalize_prefix(&config.key_prefix)?;

        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(config.bucket)
            .with_region(config.region)
            .with_allow_http(config.allow_http)
            .with_virtual_hosted_style_request(config.virtual_hosted_style_request);

        if let Some(endpoint) = config.endpoint {
            builder = builder.with_endpoint(endpoint);
        }
        if let Some(access_key) = config.access_key_id {
            builder = builder.with_access_key_id(access_key);
        }
        if let Some(secret_key) = config.secret_access_key {
            builder = builder.with_secret_access_key(secret_key.expose_secret());
        }

        let s3 = builder.build()?;
        Ok(Self {
            store: Arc::new(s3),
            prefix,
            multipart_chunk_size: DEFAULT_MULTIPART_CHUNK_SIZE,
        })
    }

    /// Returns the normalized object key prefix (default `"blobs"`).
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns a reference to the underlying `object_store::ObjectStore`.
    #[must_use]
    pub fn inner_store(&self) -> &Arc<dyn ObjectStore> {
        &self.store
    }

    /// Computes the canonical object path `<prefix>/ab/cd/<64-hex-sha256>`.
    #[must_use]
    pub fn object_path(&self, digest: &Sha256Digest) -> ObjectPath {
        self.prefixed_path(&digest.relative_path())
    }

    /// Sweeps orphaned `tmp-*` staging objects under `<prefix>/.staging/` older than `older_than`.
    pub async fn sweep_orphaned_staging(
        &self,
        older_than: Duration,
    ) -> Result<SweepReport, CasError> {
        let staging_prefix = self.prefixed_path(STAGING_DIR_NAME);
        let cutoff = Utc::now()
            - chrono::Duration::from_std(older_than)
                .map_err(|err| CasError::InvalidConfig(format!("invalid sweep duration: {err}")))?;

        let mut report = SweepReport::default();
        let mut stream = self.store.list(Some(&staging_prefix));

        while let Some(meta) = stream.try_next().await? {
            if !meta
                .location
                .filename()
                .is_some_and(|name| name.starts_with(STAGING_FILE_PREFIX))
            {
                continue;
            }

            if meta.last_modified <= cutoff {
                match self.store.delete(&meta.location).await {
                    Ok(()) => report.record_removed(meta.size),
                    Err(object_store::Error::NotFound { .. }) => {}
                    Err(err) => return Err(CasError::ObjectStore(err)),
                }
            } else {
                report.record_retained();
            }
        }

        Ok(report)
    }

    fn prefixed_path(&self, suffix: &str) -> ObjectPath {
        if self.prefix.is_empty() {
            ObjectPath::from(suffix)
        } else {
            ObjectPath::from(format!("{}/{suffix}", self.prefix))
        }
    }

    fn next_staging_path(&self) -> ObjectPath {
        let rel = format!("{STAGING_DIR_NAME}/{}", next_staging_filename());
        self.prefixed_path(&rel)
    }

    async fn get_object(&self, digest: &Sha256Digest) -> Result<GetResult, CasError> {
        let path = self.object_path(digest);
        self.store.get(&path).await.map_err(|err| match err {
            object_store::Error::NotFound { .. } => CasError::BlobNotFound(*digest),
            other => CasError::ObjectStore(other),
        })
    }

    async fn promote_staged(
        &self,
        staging_path: &ObjectPath,
        final_path: &ObjectPath,
        digest: &Sha256Digest,
    ) -> Result<bool, CasError> {
        match self
            .store
            .copy_if_not_exists(staging_path, final_path)
            .await
        {
            Ok(()) => Ok(false),
            Err(object_store::Error::AlreadyExists { .. }) => Ok(true),
            Err(object_store::Error::NotImplemented) => {
                if self.exists(digest).await? {
                    Ok(true)
                } else {
                    self.store.copy(staging_path, final_path).await?;
                    Ok(false)
                }
            }
            Err(err) => Err(CasError::ObjectStore(err)),
        }
    }
}

/// Manages bounded-memory buffering and lazy multipart staging for a single `ObjectStoreCas` put.
struct MultipartStaging<'a> {
    cas: &'a ObjectStoreCas,
    part_buf: Vec<u8>,
    active: Option<(ObjectPath, Box<dyn MultipartUpload>)>,
}

impl<'a> MultipartStaging<'a> {
    fn new(cas: &'a ObjectStoreCas) -> Self {
        Self {
            cas,
            part_buf: Vec::new(),
            active: None,
        }
    }

    async fn stream_from(
        &mut self,
        reader: Pin<Box<dyn AsyncRead + Send + '_>>,
        max_bytes: u64,
    ) -> Result<HashingStreamResult, CasError> {
        let mut chunks = BoundedChunkReader::new(reader, Some(max_bytes));
        while let Some(chunk) = chunks.next_chunk().await? {
            self.push_chunk(chunk).await?;
        }
        Ok(chunks.finish())
    }

    async fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), CasError> {
        self.part_buf.extend_from_slice(chunk);
        if self.part_buf.len() >= self.cas.multipart_chunk_size {
            let upload = match self.active.as_mut() {
                Some((_, upload)) => upload,
                None => {
                    let staging_path = self.cas.next_staging_path();
                    let upload = self.cas.store.put_multipart(&staging_path).await?;
                    &mut self.active.insert((staging_path, upload)).1
                }
            };
            let payload = PutPayload::from(Bytes::from(std::mem::take(&mut self.part_buf)));
            upload.put_part(payload).await?;
        }
        Ok(())
    }

    async fn abort(mut self) {
        if let Some((_, mut upload)) = self.active.take() {
            let _ = upload.abort().await;
        }
    }

    async fn commit(
        mut self,
        digest: Sha256Digest,
        size_bytes: u64,
    ) -> Result<StoredBlobMeta, CasError> {
        let final_path = self.cas.object_path(&digest);
        let Some((staging_path, mut upload)) = self.active.take() else {
            // Single-part payload (<= multipart_chunk_size): check dedup before sending payload.
            if self.cas.exists(&digest).await? {
                return Ok(StoredBlobMeta::new(digest, size_bytes, true));
            }
            let payload = PutPayload::from(Bytes::from(self.part_buf));
            self.cas.store.put(&final_path, payload).await?;
            return Ok(StoredBlobMeta::new(digest, size_bytes, false));
        };

        if !self.part_buf.is_empty() {
            let payload = PutPayload::from(Bytes::from(self.part_buf));
            if let Err(err) = upload.put_part(payload).await {
                let _ = upload.abort().await;
                return Err(CasError::ObjectStore(err));
            }
        }

        if let Err(err) = upload.complete().await {
            let _ = upload.abort().await;
            return Err(CasError::ObjectStore(err));
        }

        let promote_result = self
            .cas
            .promote_staged(&staging_path, &final_path, &digest)
            .await;
        let _ = self.cas.store.delete(&staging_path).await;
        let deduplicated = promote_result?;

        Ok(StoredBlobMeta::new(digest, size_bytes, deduplicated))
    }
}

fn normalize_prefix(raw: &str) -> Result<String, CasError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.contains("..") || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(CasError::InvalidConfig(format!(
            "invalid object store key prefix: {raw:?}"
        )));
    }
    Ok(trimmed.to_owned())
}

#[async_trait]
impl CasBackend for ObjectStoreCas {
    async fn put_stream<'a>(
        &'a self,
        reader: Pin<Box<dyn AsyncRead + Send + 'a>>,
        max_bytes: u64,
    ) -> Result<StoredBlobMeta, CasError> {
        let mut staging = MultipartStaging::new(self);
        match staging.stream_from(reader, max_bytes).await {
            Ok(hashed) => staging.commit(hashed.digest, hashed.size_bytes).await,
            Err(err) => {
                staging.abort().await;
                Err(err)
            }
        }
    }

    async fn get_reader(
        &self,
        digest: &Sha256Digest,
    ) -> Result<Pin<Box<dyn AsyncRead + Send>>, CasError> {
        let result = self.get_object(digest).await?;
        Ok(Box::pin(StreamAsyncRead::new(result.into_stream())))
    }

    async fn get_bytes(&self, digest: &Sha256Digest) -> Result<Bytes, CasError> {
        let result = self.get_object(digest).await?;
        Ok(result.bytes().await?)
    }

    async fn exists(&self, digest: &Sha256Digest) -> Result<bool, CasError> {
        let path = self.object_path(digest);
        match self.store.head(&path).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(err) => Err(CasError::ObjectStore(err)),
        }
    }

    async fn delete(&self, digest: &Sha256Digest) -> Result<bool, CasError> {
        let path = self.object_path(digest);
        // S3 DeleteObject returns 204 even for missing keys; probe existence for consistent bool.
        if !self.exists(digest).await? {
            return Ok(false);
        }
        match self.store.delete(&path).await {
            Ok(()) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(err) => Err(CasError::ObjectStore(err)),
        }
    }
}

/// Zero-unsafe O(1)-buffered adapter converting a `Stream<Item = Result<Bytes, object_store::Error>>`
/// into a `tokio::io::AsyncRead`.
struct StreamAsyncRead<S> {
    stream: Pin<Box<S>>,
    current: Bytes,
}

impl<S> StreamAsyncRead<S> {
    fn new(stream: S) -> Self {
        Self {
            stream: Box::pin(stream),
            current: Bytes::new(),
        }
    }
}

impl<S> AsyncRead for StreamAsyncRead<S>
where
    S: Stream<Item = Result<Bytes, object_store::Error>> + Send,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        while self.current.is_empty() {
            match self.stream.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(err)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    self.current = chunk;
                }
            }
        }

        let to_copy = self.current.len().min(buf.remaining());
        let slice = self.current.split_to(to_copy);
        buf.put_slice(&slice);
        Poll::Ready(Ok(()))
    }
}
