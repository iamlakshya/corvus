//! Streaming O(1)-memory SHA-256 hashing utilities and normalized digest types.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Fixed 64 KiB chunk size used for O(1)-memory streaming reads and writes.
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Errors returned by content-addressed blob storage operations.
#[derive(Debug, Error)]
pub enum CasError {
    /// Provided SHA-256 digest string failed strict lowercase 64-hex validation.
    #[error("invalid sha256 digest: {0}")]
    InvalidDigest(String),

    /// Requested blob digest does not exist in the backing store.
    #[error("blob not found: {0}")]
    BlobNotFound(Sha256Digest),

    /// Incoming stream exceeded the caller-specified `max_bytes` limit.
    #[error("blob size exceeds maximum limit of {limit_bytes} bytes")]
    MaxSizeExceeded {
        /// Maximum allowed payload size in bytes.
        limit_bytes: u64,
    },

    /// Stored or staged content did not match its expected SHA-256 digest or byte count.
    #[error("blob integrity mismatch: expected {expected}, got {actual}")]
    IntegrityMismatch {
        /// Expected SHA-256 digest.
        expected: Sha256Digest,
        /// Actual SHA-256 digest observed.
        actual: Sha256Digest,
    },

    /// Invalid backend configuration (e.g., invalid prefix, empty bucket, or path issue).
    #[error("invalid CAS configuration: {0}")]
    InvalidConfig(String),

    /// Underlying filesystem or stream I/O failure.
    #[error("CAS I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Underlying cloud/object-store backend failure.
    #[error("object store error: {0}")]
    ObjectStore(#[from] object_store::Error),
}

/// Normalized, validated SHA-256 content digest.
///
/// Parsing strictly requires 64 lowercase hexadecimal ASCII characters (`[0-9a-f]{64}`),
/// rejecting uppercase characters, short/long strings, whitespace, and any path traversal
/// characters (`/`, `\`, `..`, NUL).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Creates a digest directly from raw 32-byte SHA-256 output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses and validates a strict lowercase 64-character hexadecimal SHA-256 digest.
    pub fn from_hex(input: &str) -> Result<Self, CasError> {
        let raw = input.as_bytes();
        if raw.len() != 64 {
            return Err(CasError::InvalidDigest(format!(
                "expected 64 lowercase hex characters, got length {}",
                raw.len()
            )));
        }

        for &b in raw {
            if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
                return Err(CasError::InvalidDigest(
                    "digest must contain only lowercase ASCII hex characters [0-9a-f]".to_owned(),
                ));
            }
        }

        let mut out = [0u8; 32];
        hex::decode_to_slice(raw, &mut out)
            .map_err(|err| CasError::InvalidDigest(err.to_string()))?;
        Ok(Self(out))
    }

    /// Returns the underlying 32 raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Returns the 2-level directory fanout prefixes `(ab, cd)` derived from the digest hex.
    #[must_use]
    pub fn fanout_prefix(&self) -> (String, String) {
        let hex_str = self.to_hex();
        (hex_str[0..2].to_owned(), hex_str[2..4].to_owned())
    }

    /// Returns the canonical relative CAS path `ab/cd/<64-hex-sha256>`.
    #[must_use]
    pub fn relative_path(&self) -> String {
        let hex_str = self.to_hex();
        format!("{}/{}/{}", &hex_str[0..2], &hex_str[2..4], hex_str)
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({})", self.to_hex())
    }
}

impl FromStr for Sha256Digest {
    type Err = CasError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Metadata returned after successfully storing or deduplicating a blob in CAS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBlobMeta {
    /// Content-addressed SHA-256 digest of the stored bytes.
    pub digest: Sha256Digest,
    /// Exact byte length of the stored blob.
    pub size_bytes: u64,
    /// `true` if an identical blob was already present and deduplicated without overwriting.
    pub deduplicated: bool,
    /// UTC timestamp when the put completed.
    pub stored_at: DateTime<Utc>,
}

/// Summary report returned by orphaned staging cleanup sweeps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReport {
    /// Number of orphaned staging files deleted.
    pub removed_files: u64,
    /// Total bytes reclaimed from deleted staging files.
    pub reclaimed_bytes: u64,
    /// Number of recent staging files retained because they are newer than `older_than`.
    pub retained_files: u64,
}

/// Output of a streaming SHA-256 pass over an `AsyncRead`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashingStreamResult {
    /// Computed SHA-256 digest of all streamed bytes.
    pub digest: Sha256Digest,
    /// Exact number of bytes read and written.
    pub size_bytes: u64,
}

/// Computes the SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn compute_sha256_bytes(data: &[u8]) -> Sha256Digest {
    let digest = Sha256::digest(data);
    Sha256Digest::from_bytes(digest.into())
}

/// Streams bytes from `reader` into `writer` in fixed 64 KiB chunks while computing SHA-256
/// and strictly enforcing `max_bytes` without buffering the full payload in memory.
pub async fn stream_hash_to_writer<R, W>(
    mut reader: R,
    writer: &mut W,
    max_bytes: u64,
) -> Result<HashingStreamResult, CasError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;

    loop {
        let read_len = reader.read(&mut buf).await?;
        if read_len == 0 {
            break;
        }

        let next_total = total
            .checked_add(read_len as u64)
            .ok_or(CasError::MaxSizeExceeded {
                limit_bytes: max_bytes,
            })?;
        if next_total > max_bytes {
            return Err(CasError::MaxSizeExceeded {
                limit_bytes: max_bytes,
            });
        }

        let chunk = &buf[..read_len];
        hasher.update(chunk);
        writer.write_all(chunk).await?;
        total = next_total;
    }

    writer.flush().await?;
    let digest_bytes: [u8; 32] = hasher.finalize().into();

    Ok(HashingStreamResult {
        digest: Sha256Digest::from_bytes(digest_bytes),
        size_bytes: total,
    })
}

/// Verifies that an `AsyncRead` stream matches the expected SHA-256 digest in O(1) memory.
pub async fn verify_reader_digest<R>(
    mut reader: R,
    expected: &Sha256Digest,
) -> Result<u64, CasError>
where
    R: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;

    loop {
        let read_len = reader.read(&mut buf).await?;
        if read_len == 0 {
            break;
        }
        hasher.update(&buf[..read_len]);
        total = total.saturating_add(read_len as u64);
    }

    let actual = Sha256Digest::from_bytes(hasher.finalize().into());
    if &actual != expected {
        return Err(CasError::IntegrityMismatch {
            expected: *expected,
            actual,
        });
    }

    Ok(total)
}
