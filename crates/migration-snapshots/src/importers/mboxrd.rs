//! RFC 4155 `mboxrd` streaming parser with reversible `>From ` unescaping.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use storage_core::StorageBundle;

use crate::MigrationError;
use crate::importers::{ImportOptions, ImportSummary, RawImportMessage, ingest_raw_message};

/// Streaming RFC 4155 `mboxrd` message reader.
///
/// Splits messages on `From ` envelope separator lines and performs strict
/// `mboxrd` unescaping: any line matching `^>+From ` has **exactly one** leading
/// `>` removed (`>From ` -> `From `, `>>From ` -> `>From `).
pub struct MboxrdReader<R> {
    reader: R,
    pending_line: Option<Vec<u8>>,
    eof: bool,
    max_message_bytes: usize,
}

impl<R: BufRead> MboxrdReader<R> {
    #[must_use]
    pub const fn new(reader: R, max_message_bytes: usize) -> Self {
        Self {
            reader,
            pending_line: None,
            eof: false,
            max_message_bytes,
        }
    }

    /// Reads the next complete RFC 5322 message from the `mboxrd` stream, or
    /// `Ok(None)` when the stream reaches EOF.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, MigrationError> {
        if self.eof && self.pending_line.is_none() {
            return Ok(None);
        }

        // Advance to the next `From ` envelope line (or start reading directly if no leading `From `).
        let mut msg = Vec::new();
        let mut saw_any_content = false;

        loop {
            let line = match self.read_line_bytes()? {
                Some(l) => l,
                None => {
                    self.eof = true;
                    break;
                }
            };

            if is_mbox_from_separator(&line) {
                if saw_any_content {
                    // Save this separator for the next message call and finish the current message.
                    self.pending_line = Some(line);
                    break;
                }
                // Leading envelope `From ` line starts this message.
                saw_any_content = true;
                continue;
            }

            saw_any_content = true;
            let unescaped = unescape_mboxrd_line(&line);
            if msg.len().saturating_add(unescaped.len()) > self.max_message_bytes {
                return Err(MigrationError::InvalidFormat(format!(
                    "mboxrd message exceeded maximum allowed size of {} bytes",
                    self.max_message_bytes
                )));
            }
            msg.extend_from_slice(unescaped);
        }

        // RFC 4155 appends a trailing blank line before the next `From ` separator.
        trim_single_trailing_blank_line(&mut msg);

        if msg.is_empty() {
            if self.pending_line.is_some() {
                return self.next_message();
            }
            Ok(None)
        } else {
            Ok(Some(msg))
        }
    }

    fn read_line_bytes(&mut self) -> Result<Option<Vec<u8>>, MigrationError> {
        if let Some(pending) = self.pending_line.take() {
            return Ok(Some(pending));
        }
        let mut buf = Vec::new();
        // Bound every single line read to prevent OOM on newline-less multi-GB files.
        let line_cap = (self.max_message_bytes as u64).saturating_add(2);
        let n = self
            .reader
            .by_ref()
            .take(line_cap)
            .read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        if buf.len() > self.max_message_bytes {
            return Err(MigrationError::InvalidFormat(format!(
                "mboxrd line exceeded maximum allowed message size of {} bytes",
                self.max_message_bytes
            )));
        }
        Ok(Some(buf))
    }
}

/// Returns `true` if `line` is an RFC 4155 `From ` message separator.
fn is_mbox_from_separator(line: &[u8]) -> bool {
    line.starts_with(b"From ")
}

/// Applies RFC 4155 `mboxrd` unescaping: strips a single leading `>` from any
/// line matching `^>+From `.
#[must_use]
pub fn unescape_mboxrd_line(line: &[u8]) -> &[u8] {
    let mut gt_count = 0usize;
    while gt_count < line.len() && line[gt_count] == b'>' {
        gt_count += 1;
    }
    if gt_count > 0 && line[gt_count..].starts_with(b"From ") {
        &line[1..]
    } else {
        line
    }
}

fn trim_single_trailing_blank_line(buf: &mut Vec<u8>) {
    if buf.ends_with(b"\r\n\r\n") {
        buf.truncate(buf.len() - 2);
    } else if buf.ends_with(b"\n\n") {
        buf.truncate(buf.len() - 1);
    }
}

/// Streams and imports every message from an `mboxrd` reader into `storage`.
pub async fn import_mboxrd_reader<R: BufRead>(
    storage: &StorageBundle,
    opts: &ImportOptions,
    reader: R,
    source_label: &str,
) -> Result<ImportSummary, MigrationError> {
    let mut summary = ImportSummary::new("mboxrd");
    let mut parser = MboxrdReader::new(reader, opts.max_message_bytes);
    let mut idx = 0usize;

    while let Some(raw_mime) = parser.next_message()? {
        idx += 1;
        let hint = format!("{source_label}#{idx}");
        if let Err(err) = ingest_raw_message(
            storage,
            opts,
            RawImportMessage {
                raw_mime,
                keywords: Vec::new(),
                source_hint: hint.clone(),
                received_at_override: None,
            },
            &mut summary,
        )
        .await
        {
            summary.errors.push(format!("{hint}: {err}"));
        }
    }

    Ok(summary)
}

/// Streams and imports an `mboxrd` file on disk into `storage`.
pub async fn import_mboxrd_file(
    storage: &StorageBundle,
    opts: &ImportOptions,
    path: &Path,
) -> Result<ImportSummary, MigrationError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let label = path.file_name().and_then(|n| n.to_str()).unwrap_or("mbox");
    import_mboxrd_reader(storage, opts, reader, label).await
}
