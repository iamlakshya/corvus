//! Shared filesystem traversal, symlink-rejection, path-containment, and
//! bounded-read helpers used by foreign mail importers and snapshot verification.

use std::path::{Component, Path, PathBuf};

use tokio::io::AsyncReadExt;

use crate::MigrationError;

/// Maximum directory recursion depth permitted during local filesystem walks.
pub(crate) const MAX_WALK_DEPTH: usize = 64;

/// Rejects `path` if its leaf metadata indicates a symbolic link.
pub(crate) fn reject_if_symlink(path: &Path) -> Result<std::fs::Metadata, MigrationError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(MigrationError::PathTraversal {
            path: path.display().to_string(),
        });
    }
    Ok(meta)
}

/// Verifies `candidate` is not a symlink and canonicalizes within `root_canon`.
pub(crate) fn ensure_within_canonical_root(
    root_canon: &Path,
    candidate: &Path,
) -> Result<PathBuf, MigrationError> {
    reject_if_symlink(candidate)?;
    let canon = std::fs::canonicalize(candidate)?;
    if !canon.starts_with(root_canon) {
        return Err(MigrationError::PathTraversal {
            path: candidate.display().to_string(),
        });
    }
    Ok(canon)
}

/// Validates that `relative_path` contains no traversal (`..`), absolute root,
/// NUL byte, or Windows drive prefix (`C:...`), and joins it onto `root`.
pub(crate) fn resolve_safe_relative_path(
    root: &Path,
    relative_path: &str,
) -> Result<PathBuf, MigrationError> {
    validate_relative_path_str(relative_path)?;
    let normalized = relative_path.replace('\\', "/");
    let mut joined = root.to_path_buf();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => joined.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MigrationError::PathTraversal {
                    path: relative_path.to_owned(),
                });
            }
        }
    }
    Ok(joined)
}

/// Validates a relative path string (from a ZIP entry or snapshot manifest)
/// against traversal (`..`), leading slashes, NUL bytes, and Windows drive prefixes.
pub(crate) fn validate_relative_path_str(raw_name: &str) -> Result<(), MigrationError> {
    if raw_name.is_empty()
        || raw_name.contains('\0')
        || raw_name.starts_with('/')
        || raw_name.starts_with('\\')
    {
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
        // Reject Windows drive prefixes like `C:` or `D:foo` even on Unix hosts.
        let seg_bytes = segment.as_bytes();
        if seg_bytes.len() >= 2 && seg_bytes[0].is_ascii_alphabetic() && seg_bytes[1] == b':' {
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

/// Reads a regular, non-symlink file capped at `max_bytes` to prevent OOM DoS.
pub(crate) async fn read_bounded_file(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, MigrationError> {
    let meta = tokio::fs::symlink_metadata(path).await?;
    if meta.file_type().is_symlink() {
        return Err(MigrationError::PathTraversal {
            path: path.display().to_string(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(MigrationError::InvalidFormat(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(MigrationError::InvalidFormat(format!(
            "file '{}' ({} bytes) exceeds safety limit of {max_bytes} bytes",
            path.display(),
            meta.len()
        )));
    }

    let file = tokio::fs::File::open(path).await?;
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .await?;
    if buf.len() > max_bytes {
        return Err(MigrationError::InvalidFormat(format!(
            "file '{}' exceeded safety limit of {max_bytes} bytes while reading",
            path.display()
        )));
    }
    Ok(buf)
}
