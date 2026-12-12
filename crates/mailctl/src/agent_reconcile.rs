//! Session-deletion reconciler (`mailctl agent-reconcile`) that inspects local runtime
//! artifacts for bound sessions and archives mailboxes whose sessions were permanently deleted.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use futures::StreamExt;
use reqwest::Method;
use runtime_net::encode_path_segment;
use serde_json::{Value, json};

use crate::CliError;
use crate::agent_cli::AgentReconcileArgs;
use crate::agent_sessions::{BoundSession, load_session_store_locked, remove_archived_bindings};
use crate::client::{ApiClientError, CorvusClient};
use crate::connection::non_empty_env;

/// Maximum concurrent archive HTTP requests dispatched by `mailctl agent-reconcile`.
const RECONCILE_ARCHIVE_CONCURRENCY: usize = 8;

/// Checks each entry in `agent-sessions.json` and archives any mailbox whose underlying runtime
/// session files no longer exist on disk.
pub async fn run_agent_reconcile(
    args: AgentReconcileArgs,
    client: &CorvusClient,
    sessions_path: &Path,
) -> Result<Value, CliError> {
    let snapshot: BTreeMap<String, BoundSession> = load_session_store_locked(sessions_path)?;
    let checked = snapshot.len();
    let agy_home = args.agy_home.or_else(default_agy_home);
    let codex_home = args.codex_home.or_else(default_codex_home);

    let deleted: Vec<(String, String)> = snapshot
        .iter()
        .filter(|(_, entry)| {
            session_deleted_on_disk(entry, agy_home.as_deref(), codex_home.as_deref())
        })
        .map(|(key, entry)| (key.clone(), entry.mailbox_id.clone()))
        .collect();

    let mut archived_entries: Vec<(String, String)> = futures::stream::iter(deleted)
        .map(|(key, mailbox_id)| async move {
            let path = format!(
                "/v1/agent-mail/mailboxes/{}/archive",
                encode_path_segment(&mailbox_id)
            );
            match client.request_json(Method::POST, &path, None, None).await {
                Ok(_)
                | Err(ApiClientError::Problem {
                    status: 404 | 410, ..
                }) => Some((key, mailbox_id)),
                // Transient error (e.g. daemon unreachable); retain binding so next reconcile retries.
                Err(_) => None,
            }
        })
        .buffer_unordered(RECONCILE_ARCHIVE_CONCURRENCY)
        .filter_map(|item| async move { item })
        .collect()
        .await;
    archived_entries.sort();

    let remaining = if archived_entries.is_empty() {
        snapshot.len()
    } else {
        remove_archived_bindings(sessions_path, &archived_entries)?
    };

    let archived_mailbox_ids: Vec<String> = archived_entries
        .into_iter()
        .map(|(_, mailbox_id)| mailbox_id)
        .collect();

    Ok(json!({
        "checked": checked,
        "archived": archived_mailbox_ids.len(),
        "remaining": remaining,
        "archived_mailbox_ids": archived_mailbox_ids,
    }))
}

fn default_agy_home() -> Option<PathBuf> {
    non_empty_env("HOME").map(|h| PathBuf::from(h).join(".gemini").join("antigravity-cli"))
}

fn default_codex_home() -> Option<PathBuf> {
    non_empty_env("CODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| non_empty_env("HOME").map(|h| PathBuf::from(h).join(".codex")))
}

fn is_safe_session_id_segment(session_id: &str) -> bool {
    let trimmed = session_id.trim();
    !trimmed.is_empty()
        && !session_id.contains('/')
        && !session_id.contains('\\')
        && !session_id.contains('\0')
        && !session_id.contains("..")
}

/// Determines whether the local runtime session backing `entry` has been permanently deleted
/// on disk (as opposed to paused or reversibly archived).
pub(crate) fn session_deleted_on_disk(
    entry: &BoundSession,
    agy_home: Option<&Path>,
    codex_home: Option<&Path>,
) -> bool {
    match entry.runtime.as_str() {
        "agy" => agy_session_deleted_on_disk(entry, agy_home),
        "codex" => codex_session_deleted_on_disk(entry, codex_home),
        _ => entry
            .transcript_path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .is_some_and(|path| !Path::new(path).exists()),
    }
}

fn agy_session_deleted_on_disk(entry: &BoundSession, agy_home: Option<&Path>) -> bool {
    if !is_safe_session_id_segment(&entry.session_id) {
        return false;
    }

    let recorded_transcript = entry
        .transcript_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    if recorded_transcript.is_some_and(|p| Path::new(p).exists()) {
        return false;
    }

    let db_name = format!("{}.db", entry.session_id);
    let inferred_dir = recorded_transcript.and_then(|tp| ancestor_above(Path::new(tp), "brain"));
    let still_present = [agy_home, inferred_dir.as_deref()]
        .into_iter()
        .flatten()
        .any(|dir| {
            dir.join("conversations").join(&db_name).exists()
                || dir.join("brain").join(&entry.session_id).exists()
        });
    if still_present {
        return false;
    }

    recorded_transcript.is_some()
        || agy_home.is_some_and(|home| home.join("conversations").is_dir())
}

fn codex_session_deleted_on_disk(entry: &BoundSession, codex_home: Option<&Path>) -> bool {
    let Some(raw_path) = entry
        .transcript_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    else {
        return false;
    };

    let rollout_path = Path::new(raw_path);
    if rollout_path.exists() {
        return false;
    }

    if let Some(file_name) = rollout_path.file_name() {
        let inferred_home = ancestor_above(rollout_path, "sessions");
        let is_archived = [codex_home, inferred_home.as_deref()]
            .into_iter()
            .flatten()
            .any(|home| home.join("archived_sessions").join(file_name).exists());
        if is_archived {
            return false;
        }
    }

    true
}

fn ancestor_above(path: &Path, dir_name: &str) -> Option<PathBuf> {
    let mut cur = path;
    while let Some(parent) = cur.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some(dir_name) {
            return parent.parent().map(Path::to_path_buf);
        }
        cur = parent;
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn make_session(
        runtime: &str,
        session_id: &str,
        transcript_path: Option<&Path>,
    ) -> BoundSession {
        BoundSession {
            runtime: runtime.to_owned(),
            session_id: session_id.to_owned(),
            mailbox_id: format!("amx_{session_id}"),
            handle: session_id.to_owned(),
            transcript_path: transcript_path.map(|p| p.display().to_string()),
            cwd: None,
            server_url: None,
            notified_delivery_ids: Vec::new(),
        }
    }

    #[test]
    fn codex_archive_preserves_dormant_while_codex_delete_triggers_archive()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let codex_home = tmp.path().join(".codex");
        let sessions_dir = codex_home.join("sessions/2026/12/12");
        let archived_dir = codex_home.join("archived_sessions");
        std::fs::create_dir_all(&sessions_dir)?;
        std::fs::create_dir_all(&archived_dir)?;

        let archived_in_place = sessions_dir.join("rollout-codex-1.jsonl");
        std::fs::write(&archived_in_place, "{}\n")?;
        assert!(!session_deleted_on_disk(
            &make_session("codex", "codex-1", Some(&archived_in_place)),
            None,
            Some(&codex_home)
        ));

        let moved_orig = sessions_dir.join("rollout-codex-2.jsonl");
        std::fs::write(archived_dir.join("rollout-codex-2.jsonl"), "{}\n")?;
        assert!(!session_deleted_on_disk(
            &make_session("codex", "codex-2", Some(&moved_orig)),
            None,
            Some(&codex_home)
        ));

        let deleted_rollout = sessions_dir.join("rollout-codex-3.jsonl");
        assert!(session_deleted_on_disk(
            &make_session("codex", "codex-3", Some(&deleted_rollout)),
            None,
            Some(&codex_home)
        ));

        assert!(!session_deleted_on_disk(
            &make_session("codex", "codex-4", None),
            None,
            Some(&codex_home)
        ));
        Ok(())
    }

    #[test]
    fn agy_deletion_respects_conversation_db_brain_and_rejects_path_traversal()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let agy_home = tmp.path().join("antigravity-cli");
        std::fs::create_dir_all(agy_home.join("conversations"))?;

        std::fs::write(agy_home.join("conversations/agy-live.db"), b"sqlite")?;
        let missing_tp = agy_home.join("brain/agy-live/.system_generated/logs/transcript.jsonl");
        assert!(!session_deleted_on_disk(
            &make_session("agy", "agy-live", Some(&missing_tp)),
            Some(&agy_home),
            None
        ));

        let gone_tp = agy_home.join("brain/agy-gone/.system_generated/logs/transcript.jsonl");
        assert!(session_deleted_on_disk(
            &make_session("agy", "agy-gone", Some(&gone_tp)),
            Some(&agy_home),
            None
        ));

        for evil_id in [
            "../etc/passwd",
            "a/b",
            "a\\b",
            "bad\0id",
            "..",
            "foo..bar",
            "   ",
        ] {
            assert!(
                !session_deleted_on_disk(
                    &make_session("agy", evil_id, Some(&gone_tp)),
                    Some(&agy_home),
                    None
                ),
                "path traversal session_id {evil_id:?} must not be treated as deleted"
            );
        }
        Ok(())
    }
}
