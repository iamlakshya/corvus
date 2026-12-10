#![forbid(unsafe_code)]

//! `crates/migration-snapshots` — Foreign mail/account importers (`mboxrd`,
//! Maildir, Thunderbird, K-9 Mail `.k9s`, Apple Mail `.emlx`, `.eml`, and
//! zip-slip/zip-bomb-guarded `.zip` archives) plus portable SHA-256
//! manifest-verified DB + CAS snapshots.
//!
//! Strictly database-agnostic: operates exclusively through `storage-core`
//! traits (`StorageBundle`, `MailStore`, `AccountAndPrincipalStore`, `BlobCasStore`).

pub mod importers;
mod safe_fs;
pub mod snapshots;

use thiserror::Error;

pub use importers::{
    ImportOptions, ImportSummary, K9AccountConfig, K9Identity, K9ServerConfig, MboxrdReader,
    ParsedEmlx, RawImportMessage, ZipImportLimits, discover_thunderbird_mboxes,
    import_eml_directory, import_emlx_directory, import_maildir, import_mboxrd_file,
    import_mboxrd_reader, import_thunderbird_profile, import_zip_archive, ingest_raw_message,
    parse_emlx_bytes, parse_k9s_settings, parse_maildir_flags, validate_zip_entry_path,
};
pub use snapshots::{
    RestoreSummary, SNAPSHOT_FORMAT_VERSION, SNAPSHOT_SCHEMA_VERSION, SnapshotBlobEntry,
    SnapshotManifest, SnapshotRecord, export_snapshot, export_snapshot_with_extra_blobs,
    restore_snapshot, verify_snapshot,
};

/// Unified error returned by `migration-snapshots` importers and snapshot operations.
#[derive(Debug, Error)]
pub enum MigrationError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("storage error: {0}")]
    Storage(#[from] storage_core::StorageError),

    #[error("core engine error: {0}")]
    Core(#[from] core_model::CorvusError),

    #[error("MIME parse error: {0}")]
    Mime(#[from] mime_context::MimeContextError),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("XML parse error: {0}")]
    Xml(String),

    #[error("ZIP archive error: {0}")]
    Zip(String),

    #[error("unsafe path traversal detected: '{path}'")]
    PathTraversal { path: String },

    #[error("zip bomb safety limit exceeded: {detail}")]
    ZipBombDetected { detail: String },

    #[error("invalid import format: {0}")]
    InvalidFormat(String),

    #[error("snapshot checksum mismatch for '{target}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        target: String,
        expected: String,
        actual: String,
    },

    #[error("unsupported snapshot format version {version}")]
    UnsupportedSnapshotVersion { version: u32 },
}
