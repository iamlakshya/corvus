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
use chrono::Utc;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncRead;

use crate::CasBackend;
use crate::hash_stream::{
    CasError, Sha256Digest, StoredBlobMeta, SweepReport, stream_hash_to_writer,
    verify_reader_digest,
};

const STAGING_DIR_NAME: &str = ".staging";
const STAGING_FILE_PREFIX: &str = "tmp-";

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

    /// Streams and verifies an existing blob on disk against its expected SHA-256 digest.
    pub async fn verify_blob(&self, digest: &Sha256Digest) -> Result<u64, CasError> {
        let reader = self.get_reader(digest).await?;
        verify_reader_digest(reader, digest).await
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
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if !name_str.starts_with(STAGING_FILE_PREFIX) {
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
                    Ok(()) => {
                        report.removed_files = report.removed_files.saturating_add(1);
                        report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(meta.len());
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(CasError::Io(err)),
                }
            } else {
                report.retained_files = report.retained_files.saturating_add(1);
            }
        }

        Ok(report)
    }

    fn next_staging_path(&self) -> PathBuf {
        let mut random_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut random_bytes);
        let name = format!("{STAGING_FILE_PREFIX}{}", hex::encode(random_bytes));
        self.staging_dir.join(name)
    }

    async fn cleanup_staging_file(path: &Path) {
        let _ = fs::remove_file(path).await;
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
        let staging_path = self.next_staging_path();

        let mut staging_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging_path)
            .await?;

        let stream_result = match stream_hash_to_writer(reader, &mut staging_file, max_bytes).await
        {
            Ok(res) => res,
            Err(err) => {
                drop(staging_file);
                Self::cleanup_staging_file(&staging_path).await;
                return Err(err);
            }
        };

        if let Err(err) = staging_file.sync_data().await {
            drop(staging_file);
            Self::cleanup_staging_file(&staging_path).await;
            return Err(CasError::Io(err));
        }

        // Explicitly close the file descriptor prior to verifying metadata and renaming.
        drop(staging_file);

        // Verify staged file size and normalized digest before committing to the CAS tree.
        let staged_meta = match fs::metadata(&staging_path).await {
            Ok(meta) => meta,
            Err(err) => {
                Self::cleanup_staging_file(&staging_path).await;
                return Err(CasError::Io(err));
            }
        };

        if staged_meta.len() != stream_result.size_bytes {
            Self::cleanup_staging_file(&staging_path).await;
            return Err(CasError::Io(std::io::Error::other(format!(
                "staged file size mismatch: expected {} bytes, found {} bytes",
                stream_result.size_bytes,
                staged_meta.len()
            ))));
        }

        // Re-validate digest format via strict parser before using it to construct paths.
        let verified_digest = Sha256Digest::from_hex(&stream_result.digest.to_hex())?;
        let final_path = self.blob_path(&verified_digest);

        if fs::try_exists(&final_path).await? {
            Self::cleanup_staging_file(&staging_path).await;
            return Ok(StoredBlobMeta {
                digest: verified_digest,
                size_bytes: stream_result.size_bytes,
                deduplicated: true,
                stored_at: Utc::now(),
            });
        }

        if let Some(parent) = final_path.parent()
            && let Err(err) = fs::create_dir_all(parent).await
        {
            Self::cleanup_staging_file(&staging_path).await;
            return Err(CasError::Io(err));
        }

        if let Err(err) = fs::rename(&staging_path, &final_path).await {
            Self::cleanup_staging_file(&staging_path).await;
            return Err(CasError::Io(err));
        }

        Ok(StoredBlobMeta {
            digest: verified_digest,
            size_bytes: stream_result.size_bytes,
            deduplicated: false,
            stored_at: Utc::now(),
        })
    }

    async fn get_reader(
        &self,
        digest: &Sha256Digest,
    ) -> Result<Pin<Box<dyn AsyncRead + Send>>, CasError> {
        let path = self.blob_path(digest);
        let file = fs::File::open(&path).await.map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                CasError::BlobNotFound(*digest)
            } else {
                CasError::Io(err)
            }
        })?;
        Ok(Box::pin(file))
    }

    async fn get_bytes(&self, digest: &Sha256Digest) -> Result<Bytes, CasError> {
        let path = self.blob_path(digest);
        let raw = fs::read(&path).await.map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                CasError::BlobNotFound(*digest)
            } else {
                CasError::Io(err)
            }
        })?;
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
