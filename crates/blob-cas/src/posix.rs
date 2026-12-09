//! Atomic, crash-safe POSIX filesystem content-addressed blob store (`LocalPosixCas`).
//!
//! Layout under `<root>`:
//! - `<root>/.staging/tmp-<random>` — isolated staging files written prior to `datasync` and rename
//! - `<root>/<ab>/<cd>/<64-hex-sha256>` — immutable content-addressed blobs in 2-level hex fanout

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncRead;

use crate::CasBackend;
use crate::hash_stream::{
    CasError, STAGING_DIR_NAME, STAGING_FILE_PREFIX, Sha256Digest, StoredBlobMeta, SweepReport,
    next_staging_filename, stream_hash_to_writer,
};

/// Crash-safe local filesystem CAS using `.staging/` temporary writes, `sync_data` (`datasync`),
/// 2-level hex fanout (`ab/cd/<sha256>`), and atomic POSIX `rename`.
#[derive(Debug, Clone)]
pub struct LocalPosixCas {
    root: PathBuf,
    staging_dir: PathBuf,
}

impl LocalPosixCas {
    /// Opens (and initializes if needed) a `LocalPosixCas` rooted at `root`.
    ///
    /// Creates `<root>` and `<root>/.staging` if they do not already exist.
    pub async fn open(root: impl Into<PathBuf>) -> Result<Self, CasError> {
        let root = root.into();
        if root.as_os_str().is_empty() {
            return Err(CasError::InvalidConfig(
                "LocalPosixCas root path must not be empty".to_owned(),
            ));
        }

        let staging_dir = root.join(STAGING_DIR_NAME);
        fs::create_dir_all(&staging_dir).await?;

        Ok(Self { root, staging_dir })
    }

    /// Returns the root directory of this CAS store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the `.staging` directory path used for in-flight uploads.
    #[must_use]
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Computes the canonical 2-level fanout path `<root>/<ab>/<cd>/<sha256>` for `digest`.
    #[must_use]
    pub fn blob_path(&self, digest: &Sha256Digest) -> PathBuf {
        let hex_str = digest.to_hex();
        self.root
            .join(&hex_str[0..2])
            .join(&hex_str[2..4])
            .join(hex_str)
    }

    /// Removes orphaned temporary files from `<root>/.staging` whose modification age is at least
    /// `older_than`.
    ///
    /// Call this periodically or on startup to recover disk space left behind by hard crashes
    /// (`SIGKILL` / power loss) during in-flight uploads.
    pub async fn sweep_orphaned_staging(
        &self,
        older_than: Duration,
    ) -> Result<SweepReport, CasError> {
        let mut report = SweepReport::default();

        let mut entries = match fs::read_dir(&self.staging_dir).await {
            Ok(rd) => rd,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(report),
            Err(err) => return Err(CasError::Io(err)),
        };

        let now = SystemTime::now();

        while let Some(entry) = entries.next_entry().await? {
            let file_name = entry.file_name();
            if !file_name
                .to_str()
                .is_some_and(|name| name.starts_with(STAGING_FILE_PREFIX))
            {
                continue;
            }

            let meta = match entry.metadata().await {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(CasError::Io(err)),
            };
            if !meta.is_file() {
                continue;
            }

            let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            let age = now.duration_since(modified).unwrap_or(Duration::ZERO);

            if age >= older_than {
                match fs::remove_file(entry.path()).await {
                    Ok(()) => report.record_removed(meta.len()),
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(CasError::Io(err)),
                }
            } else {
                report.record_retained();
            }
        }

        Ok(report)
    }

    async fn stage_and_commit<'a>(
        &'a self,
        guard: &mut StagingFileGuard,
        reader: Pin<Box<dyn AsyncRead + Send + 'a>>,
        max_bytes: u64,
    ) -> Result<StoredBlobMeta, CasError> {
        let mut staging_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(guard.path())
            .await?;

        let stream_result = stream_hash_to_writer(reader, &mut staging_file, max_bytes).await?;
        staging_file.sync_data().await?;
        let staged_len = staging_file.metadata().await?.len();
        // Close fd prior to verifying metadata and renaming.
        drop(staging_file);

        if staged_len != stream_result.size_bytes {
            return Err(CasError::Io(std::io::Error::other(format!(
                "staged file size mismatch: expected {} bytes, found {staged_len} bytes",
                stream_result.size_bytes,
            ))));
        }

        let final_path = self.blob_path(&stream_result.digest);
        if fs::try_exists(&final_path).await? {
            return Ok(StoredBlobMeta::new(
                stream_result.digest,
                stream_result.size_bytes,
                true,
            ));
        }

        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent).await?;
        }

        fs::rename(guard.path(), &final_path).await?;
        guard.disarm();

        Ok(StoredBlobMeta::new(
            stream_result.digest,
            stream_result.size_bytes,
            false,
        ))
    }
}

/// Ensures an uncommitted staging file is deleted on error, deduplication, or future cancellation.
struct StagingFileGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    async fn cleanup(mut self) {
        if self.armed {
            self.armed = false;
            let _ = fs::remove_file(&self.path).await;
        }
    }
}

impl Drop for StagingFileGuard {
    fn drop(&mut self) {
        if self.armed {
            // Best-effort fallback if the upload future is dropped/cancelled mid-flight.
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn map_not_found(digest: &Sha256Digest, err: std::io::Error) -> CasError {
    if err.kind() == ErrorKind::NotFound {
        CasError::BlobNotFound(*digest)
    } else {
        CasError::Io(err)
    }
}

#[async_trait]
impl CasBackend for LocalPosixCas {
    async fn put_stream<'a>(
        &'a self,
        reader: Pin<Box<dyn AsyncRead + Send + 'a>>,
        max_bytes: u64,
    ) -> Result<StoredBlobMeta, CasError> {
        fs::create_dir_all(&self.staging_dir).await?;
        let mut guard = StagingFileGuard::new(self.staging_dir.join(next_staging_filename()));

        let result = self.stage_and_commit(&mut guard, reader, max_bytes).await;
        // No-op if `stage_and_commit` disarmed the guard after atomic rename; removes staging
        // file asynchronously on deduplication or any intermediate error.
        guard.cleanup().await;
        result
    }

    async fn get_reader(
        &self,
        digest: &Sha256Digest,
    ) -> Result<Pin<Box<dyn AsyncRead + Send>>, CasError> {
        let path = self.blob_path(digest);
        let file = fs::File::open(&path)
            .await
            .map_err(|err| map_not_found(digest, err))?;
        Ok(Box::pin(file))
    }

    async fn get_bytes(&self, digest: &Sha256Digest) -> Result<Bytes, CasError> {
        let path = self.blob_path(digest);
        let raw = fs::read(&path)
            .await
            .map_err(|err| map_not_found(digest, err))?;
        Ok(Bytes::from(raw))
    }

    async fn exists(&self, digest: &Sha256Digest) -> Result<bool, CasError> {
        let path = self.blob_path(digest);
        Ok(fs::try_exists(&path).await?)
    }

    async fn delete(&self, digest: &Sha256Digest) -> Result<bool, CasError> {
        let path = self.blob_path(digest);
        match fs::remove_file(&path).await {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(CasError::Io(err)),
        }
    }
}
