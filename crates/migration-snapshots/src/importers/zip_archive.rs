//! Hardened `.zip` archive mail importer with strict zip-slip path-traversal
//! rejection and decompressed size / compression-ratio zip-bomb protection.

use std::io::{Cursor, Read};
use std::path::{Component, Path};

use storage_core::StorageBundle;
use zip::ZipArchive;

use crate::MigrationError;
use crate::importers::clients::parse_emlx_bytes;
use crate::importers::maildir::parse_maildir_flags;
use crate::importers::mboxrd::import_mboxrd_reader;
use crate::importers::{ImportOptions, ImportSummary, RawImportMessage, ingest_raw_message};

/// Configurable safety caps enforced on every `.zip` archive import.
#[derive(Debug, Clone, Copy)]
pub struct ZipImportLimits {
    /// Maximum number of entries allowed in a single archive.
    pub max_entries: usize,
    /// Maximum uncompressed bytes allowed for any single entry.
    pub max_entry_bytes: u64,
    /// Maximum cumulative uncompressed bytes across the entire archive.
    pub max_total_bytes: u64,
    /// Maximum uncompressed-to-compressed ratio permitted once an entry exceeds
    /// `min_bytes_for_ratio_check`.
    pub max_compression_ratio: f64,
    /// Floor below which small highly-compressible text files skip ratio rejection.
    pub min_bytes_for_ratio_check: u64,
}

impl Default for ZipImportLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_entry_bytes: 50 * 1024 * 1024,
            max_total_bytes: 512 * 1024 * 1024,
            max_compression_ratio: 100.0,
            min_bytes_for_ratio_check: 64 * 1024,
        }
    }
}

/// Validates a ZIP entry path against zip-slip traversal (`..`, absolute paths,
/// Windows drive prefixes, backslashes escaping root, or NUL bytes).
pub fn validate_zip_entry_path(raw_name: &str) -> Result<(), MigrationError> {
    if raw_name.is_empty() || raw_name.contains('\0') {
        return Err(MigrationError::PathTraversal {
            path: raw_name.to_owned(),
        });
    }
    if raw_name.starts_with('/') || raw_name.starts_with('\\') {
        return Err(MigrationError::PathTraversal {
            path: raw_name.to_owned(),
        });
    }
    // Reject Windows drive prefixes like `C:\...` or `C:...` even on Unix hosts.
    let bytes = raw_name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(MigrationError::PathTraversal {
            path: raw_name.to_owned(),
        });
    }

    let normalized = raw_name.replace('\\', "/");
    for segment in normalized.split('/') {
        if segment == ".." {
            return Err(MigrationError::PathTraversal {
                path: raw_name.to_owned(),
            });
        }
    }

    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MigrationError::PathTraversal {
                    path: raw_name.to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Imports `.eml`, `.emlx`, `.mbox`, and Maildir (`cur/`/`new/`) entries from a
/// `.zip` archive while enforcing zip-slip and zip-bomb protections.
pub async fn import_zip_archive(
    storage: &StorageBundle,
    opts: &ImportOptions,
    zip_bytes: &[u8],
    limits: ZipImportLimits,
) -> Result<ImportSummary, MigrationError> {
    let mut summary = ImportSummary::new("zip_archive");
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|err| MigrationError::Zip(err.to_string()))?;

    if archive.len() > limits.max_entries {
        return Err(MigrationError::ZipBombDetected {
            detail: format!(
                "archive contains {} entries, exceeding limit of {}",
                archive.len(),
                limits.max_entries
            ),
        });
    }

    // First extract safely into bounded in-memory buffers (rejecting any path traversal
    // or zip-bomb entry BEFORE touching storage).
    let mut extracted: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_uncompressed = 0u64;

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|err| MigrationError::Zip(err.to_string()))?;
        let name = entry
            .name()
            .map_err(|err| MigrationError::Zip(err.to_string()))?
            .into_owned();
        validate_zip_entry_path(&name)?;

        if entry.is_dir() {
            continue;
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();

        if declared_size > limits.max_entry_bytes {
            return Err(MigrationError::ZipBombDetected {
                detail: format!(
                    "entry '{name}' declares {declared_size} bytes, exceeding per-entry cap of {}",
                    limits.max_entry_bytes
                ),
            });
        }

        if declared_size >= limits.min_bytes_for_ratio_check {
            check_compression_ratio(&name, declared_size, compressed_size, limits)?;
        }

        let remaining = limits.max_total_bytes.saturating_sub(total_uncompressed);
        let read_cap = limits.max_entry_bytes.min(remaining);
        let mut buf = Vec::new();
        entry
            .take(read_cap.saturating_add(1))
            .read_to_end(&mut buf)?;

        let actual_size = buf.len() as u64;
        if actual_size > read_cap {
            return Err(MigrationError::ZipBombDetected {
                detail: format!("entry '{name}' decompressed beyond safety cap ({read_cap} bytes)"),
            });
        }
        if actual_size >= limits.min_bytes_for_ratio_check {
            check_compression_ratio(&name, actual_size, compressed_size, limits)?;
        }

        total_uncompressed = total_uncompressed.saturating_add(actual_size);
        if total_uncompressed > limits.max_total_bytes {
            return Err(MigrationError::ZipBombDetected {
                detail: format!(
                    "archive total decompressed size exceeded {} bytes",
                    limits.max_total_bytes
                ),
            });
        }

        extracted.push((name, buf));
    }

    for (name, bytes) in extracted {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".mbox") || lower.ends_with(".mbx") {
            let sub = import_mboxrd_reader(storage, opts, Cursor::new(bytes), &name).await?;
            summary.merge(&sub);
        } else if lower.ends_with(".emlx") {
            match parse_emlx_bytes(&bytes) {
                Ok(parsed) => {
                    let received_at_override = parsed
                        .date_received_unix
                        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0));
                    if let Err(err) = ingest_raw_message(
                        storage,
                        opts,
                        RawImportMessage {
                            raw_mime: parsed.raw_mime,
                            keywords: parsed.keywords,
                            source_hint: name.clone(),
                            received_at_override,
                        },
                        &mut summary,
                    )
                    .await
                    {
                        summary.errors.push(format!("{name}: {err}"));
                    }
                }
                Err(err) => summary.errors.push(format!("{name}: {err}")),
            }
        } else if lower.ends_with(".eml") || is_maildir_entry(&name) {
            let filename = name.rsplit('/').next().unwrap_or(&name);
            let keywords = if is_maildir_entry(&name) {
                parse_maildir_flags(filename)
            } else {
                Vec::new()
            };
            if let Err(err) = ingest_raw_message(
                storage,
                opts,
                RawImportMessage {
                    raw_mime: bytes,
                    keywords,
                    source_hint: name.clone(),
                    received_at_override: None,
                },
                &mut summary,
            )
            .await
            {
                summary.errors.push(format!("{name}: {err}"));
            }
        }
    }

    Ok(summary)
}

fn check_compression_ratio(
    name: &str,
    uncompressed: u64,
    compressed: u64,
    limits: ZipImportLimits,
) -> Result<(), MigrationError> {
    let denom = compressed.max(1) as f64;
    let ratio = (uncompressed as f64) / denom;
    if ratio > limits.max_compression_ratio {
        return Err(MigrationError::ZipBombDetected {
            detail: format!(
                "entry '{name}' compression ratio {ratio:.1}x exceeds cap of {:.1}x",
                limits.max_compression_ratio
            ),
        });
    }
    Ok(())
}

fn is_maildir_entry(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts.len() >= 2 && matches!(parts[parts.len() - 2], "cur" | "new")
}
