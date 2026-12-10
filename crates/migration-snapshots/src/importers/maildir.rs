//! Maildir (`cur/` + `new/`) directory importer with `:2,DFPRST` flag parsing.

use std::path::{Path, PathBuf};

use core_model::Keyword;
use storage_core::StorageBundle;

use crate::MigrationError;
use crate::importers::{ImportOptions, ImportSummary, RawImportMessage, ingest_raw_message};

/// Parses standard Maildir filename info flags (`:2,DFPRST` or `;2,DFPRST` on Windows/NTFS).
///
/// Mapping:
/// - `D` -> [`Keyword::Draft`]
/// - `F` -> [`Keyword::Flagged`]
/// - `P` -> [`Keyword::Forwarded`] (Passed)
/// - `R` -> [`Keyword::Answered`] (Replied)
/// - `S` -> [`Keyword::Seen`]
/// - `T` -> `Keyword::Custom("$trashed")`
#[must_use]
pub fn parse_maildir_flags(filename: &str) -> Vec<Keyword> {
    let flags_part = filename
        .rsplit_once(":2,")
        .or_else(|| filename.rsplit_once(";2,"))
        .map(|(_, flags)| flags);

    let Some(flags) = flags_part else {
        return Vec::new();
    };

    let mut keywords = Vec::new();
    for ch in flags.chars() {
        let kw = match ch {
            'D' => Some(Keyword::Draft),
            'F' => Some(Keyword::Flagged),
            'P' => Some(Keyword::Forwarded),
            'R' => Some(Keyword::Answered),
            'S' => Some(Keyword::Seen),
            'T' => Some(Keyword::Custom("$trashed".to_owned())),
            _ => None,
        };
        if let Some(k) = kw
            && !keywords.contains(&k)
        {
            keywords.push(k);
        }
    }
    keywords
}

/// Imports all messages from a Maildir root (`cur/` and `new/`, ignoring `tmp/`).
pub async fn import_maildir(
    storage: &StorageBundle,
    opts: &ImportOptions,
    maildir_root: &Path,
) -> Result<ImportSummary, MigrationError> {
    let mut summary = ImportSummary::new("maildir");

    let mut entries: Vec<PathBuf> = Vec::new();
    for subdir in ["cur", "new"] {
        let dir = maildir_root.join(subdir);
        if !dir.is_dir() {
            continue;
        }
        let mut rd = tokio::fs::read_dir(&dir).await?;
        while let Some(entry) = rd.next_entry().await? {
            let path = entry.path();
            if path.is_file() {
                entries.push(path);
            }
        }
    }
    entries.sort();

    for path in entries {
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("maildir_msg")
            .to_owned();
        if filename.starts_with('.') {
            continue;
        }
        let keywords = parse_maildir_flags(&filename);
        let raw_mime = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(err) => {
                summary.errors.push(format!("{filename}: {err}"));
                continue;
            }
        };

        if let Err(err) = ingest_raw_message(
            storage,
            opts,
            RawImportMessage {
                raw_mime,
                keywords,
                source_hint: filename.clone(),
                received_at_override: None,
            },
            &mut summary,
        )
        .await
        {
            summary.errors.push(format!("{filename}: {err}"));
        }
    }

    Ok(summary)
}
