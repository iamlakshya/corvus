//! Local opt-in session binding store (`<config_dir>/agent-sessions.json`, `0600` on Unix)
//! with sidecar lockfile serialization, atomic temp+rename persistence, notification
//! deduplication state, and session-deletion reconciler (`mailctl agent-reconcile`).

use std::collections::BTreeMap;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::CliError;
use crate::agent_cli::AgentReconcileArgs;
use crate::client::{ApiClientError, CorvusClient};

/// Maximum number of recently notified delivery IDs retained per bound session.
pub const MAX_NOTIFIED_DELIVERY_IDS: usize = 128;

/// Maximum acquisition retries before returning `WouldBlock`.
const LOCK_MAX_ATTEMPTS: usize = 80;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Local opt-in session binding persisted in `<config_dir>/agent-sessions.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundSession {
    pub runtime: String,
    pub session_id: String,
    pub mailbox_id: String,
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notified_delivery_ids: Vec<String>,
}

/// Returns the canonical map key `"{runtime}:{session_id}"` used in `agent-sessions.json`.
#[must_use]
pub fn session_binding_key(runtime: &str, session_id: &str) -> String {
    format!("{runtime}:{session_id}")
}

/// Returns the default local session binding file path (`$CORVUS_CONFIG_DIR/agent-sessions.json`,
/// `$XDG_CONFIG_HOME/corvus/agent-sessions.json`, or `$HOME/.config/corvus/agent-sessions.json`).
#[must_use]
pub fn default_sessions_path() -> PathBuf {
    if let Ok(dir) = std::env::var("CORVUS_CONFIG_DIR") {
        return PathBuf::from(dir).join("agent-sessions.json");
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg)
            .join("corvus")
            .join("agent-sessions.json");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".config")
            .join("corvus")
            .join("agent-sessions.json");
    }
    PathBuf::from(".corvus-agent-sessions.json")
}

/// RAII kernel-enforced OS advisory file lock guard (`<path>.lock`) serializing concurrent
/// read-modify-write updates to `agent-sessions.json`.
///
/// The persistent `<path>.lock` sidecar file is intentionally never unlinked so concurrent
/// processes always lock the same inode, eliminating stale-lock unlink TOCTOU races.
struct SessionStoreLock {
    file: std::fs::File,
}

impl SessionStoreLock {
    fn acquire(store_path: &Path) -> Result<Self, CliError> {
        Self::acquire_with_attempts(store_path, LOCK_MAX_ATTEMPTS)
    }

    fn acquire_with_attempts(store_path: &Path, max_attempts: usize) -> Result<Self, CliError> {
        if let Some(parent) = store_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let lock_path = lock_path_for(store_path);

        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path)?;

        for attempt in 0..max_attempts {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    let backoff_ms = ((attempt as u64 + 1) * 5).min(50);
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                }
                Err(std::fs::TryLockError::Error(err)) => return Err(CliError::Io(err)),
            }
        }

        Err(CliError::Io(std::io::Error::new(
            ErrorKind::WouldBlock,
            format!(
                "timed out acquiring session store lock '{}'",
                lock_path.display()
            ),
        )))
    }
}

impl Drop for SessionStoreLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn unique_temp_path_for(path: &Path) -> PathBuf {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".tmp.{pid}.{nanos}.{seq}"));
    PathBuf::from(os)
}

/// Loads the local session binding index, returning an empty map if the file does not exist.
pub fn load_session_store(path: &Path) -> Result<BTreeMap<String, BoundSession>, CliError> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(CliError::Io(err)),
    };
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    Ok(serde_json::from_str(&raw)?)
}

/// Atomically persists the local session binding index via a unique sibling temp file
/// (`0600` on Unix), `flush()` + `sync_all()`, and `rename`.
pub fn save_session_store(
    path: &Path,
    store: &BTreeMap<String, BoundSession>,
) -> Result<(), CliError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut json = serde_json::to_string_pretty(store)?;
    json.push('\n');

    let tmp_path = unique_temp_path_for(path);
    let write_res: Result<(), std::io::Error> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(json.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    Ok(())
}

/// Inserts or updates a bound session in `agent-sessions.json` under a sidecar file lock.
pub fn upsert_bound_session(path: &Path, mut session: BoundSession) -> Result<(), CliError> {
    let _lock = SessionStoreLock::acquire(path)?;
    let mut store = load_session_store(path)?;
    cap_notified_ids(&mut session.notified_delivery_ids);
    let key = session_binding_key(&session.runtime, &session.session_id);
    store.insert(key, session);
    save_session_store(path, &store)
}

/// Removes a bound session by `(runtime, session_id)` if present, under a sidecar file lock.
pub fn remove_bound_session_by_key(
    path: &Path,
    runtime: &str,
    session_id: &str,
) -> Result<bool, CliError> {
    if !path.exists() {
        return Ok(false);
    }
    let _lock = SessionStoreLock::acquire(path)?;
    let mut store = load_session_store(path)?;
    let key = session_binding_key(runtime, session_id);
    let removed = store.remove(&key).is_some();
    if removed {
        save_session_store(path, &store)?;
    }
    Ok(removed)
}

/// Removes any bound session(s) matching `mailbox_id` from `agent-sessions.json` under a sidecar lock.
pub fn remove_bound_session_by_mailbox_id(path: &Path, mailbox_id: &str) -> Result<bool, CliError> {
    if !path.exists() {
        return Ok(false);
    }
    let _lock = SessionStoreLock::acquire(path)?;
    let mut store = load_session_store(path)?;
    let before = store.len();
    store.retain(|_, entry| entry.mailbox_id != mailbox_id);
    let removed = store.len() != before;
    if removed {
        save_session_store(path, &store)?;
    }
    Ok(removed)
}

/// Updates the `notified_delivery_ids` ring buffer (capped at [`MAX_NOTIFIED_DELIVERY_IDS`])
/// for a bound session under a sidecar file lock. When `replace` is `true`, previous IDs are
/// cleared before recording `delivery_ids` (used on `SessionStart` resume/compact).
pub fn update_notified_delivery_ids(
    path: &Path,
    runtime: &str,
    session_id: &str,
    delivery_ids: &[String],
    replace: bool,
) -> Result<(), CliError> {
    if !path.exists() {
        return Ok(());
    }
    let _lock = SessionStoreLock::acquire(path)?;
    let mut store = load_session_store(path)?;
    let key = session_binding_key(runtime, session_id);
    let Some(entry) = store.get_mut(&key) else {
        return Ok(());
    };

    let mut updated = if replace {
        Vec::new()
    } else {
        entry.notified_delivery_ids.clone()
    };
    for raw_id in delivery_ids {
        let trimmed = raw_id.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !updated.iter().any(|existing| existing == trimmed) {
            updated.push(trimmed.to_owned());
        }
    }
    cap_notified_ids(&mut updated);

    if updated != entry.notified_delivery_ids {
        entry.notified_delivery_ids = updated;
        save_session_store(path, &store)?;
    }
    Ok(())
}

fn cap_notified_ids(ids: &mut Vec<String>) {
    if ids.len() > MAX_NOTIFIED_DELIVERY_IDS {
        let excess = ids.len() - MAX_NOTIFIED_DELIVERY_IDS;
        ids.drain(..excess);
    }
}

/// Checks each entry in `agent-sessions.json` and archives any mailbox whose underlying runtime
/// session files no longer exist on disk.
pub async fn run_agent_reconcile(
    args: AgentReconcileArgs,
    client: &CorvusClient,
    sessions_path: &Path,
) -> Result<Value, CliError> {
    let snapshot = if sessions_path.exists() {
        let _lock = SessionStoreLock::acquire(sessions_path)?;
        load_session_store(sessions_path)?
    } else {
        BTreeMap::new()
    };
    let checked = snapshot.len();
    let agy_home = args.agy_home.or_else(default_agy_home);
    let codex_home = args.codex_home.or_else(default_codex_home);

    let mut archived_entries: Vec<(String, String)> = Vec::new();

    for (key, entry) in &snapshot {
        if !session_deleted_on_disk(entry, agy_home.as_deref(), codex_home.as_deref()) {
            continue;
        }
        let path = format!(
            "/v1/agent-mail/mailboxes/{}/archive",
            encode_path_segment(&entry.mailbox_id)
        );
        match client.request_json(Method::POST, &path, None, None).await {
            Ok(_)
            | Err(ApiClientError::Problem {
                status: 404 | 410, ..
            }) => {
                archived_entries.push((key.clone(), entry.mailbox_id.clone()));
            }
            Err(_) => {
                // Transient error (e.g. daemon unreachable); retain binding so next reconcile retries.
            }
        }
    }

    let remaining = if archived_entries.is_empty() {
        snapshot.len()
    } else {
        let _lock = SessionStoreLock::acquire(sessions_path)?;
        let mut latest = load_session_store(sessions_path)?;
        let mut changed = false;
        for (key, archived_mailbox_id) in &archived_entries {
            if latest
                .get(key)
                .is_some_and(|e| e.mailbox_id == *archived_mailbox_id)
            {
                latest.remove(key);
                changed = true;
            }
        }
        if changed {
            save_session_store(sessions_path, &latest)?;
        }
        latest.len()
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
    std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".gemini").join("antigravity-cli"))
}

fn default_codex_home() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("CODEX_HOME")
        && !explicit.trim().is_empty()
    {
        return Some(PathBuf::from(explicit));
    }
    std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".codex"))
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
    if entry.runtime == "agy" {
        return agy_session_deleted_on_disk(entry, agy_home);
    }

    if entry.runtime == "codex" {
        return codex_session_deleted_on_disk(entry, codex_home);
    }

    match entry.transcript_path.as_deref().map(str::trim) {
        Some(path) if !path.is_empty() => !Path::new(path).exists(),
        _ => false,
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

    let transcript_exists = recorded_transcript.is_some_and(|p| Path::new(p).exists());
    let db_name = format!("{}.db", entry.session_id);
    let default_db_exists =
        agy_home.is_some_and(|home| home.join("conversations").join(&db_name).exists());
    let default_brain_exists =
        agy_home.is_some_and(|home| home.join("brain").join(&entry.session_id).exists());

    let inferred_dir = recorded_transcript.and_then(|tp| infer_agy_app_dir(Path::new(tp)));
    let inferred_db_exists = inferred_dir
        .as_deref()
        .is_some_and(|dir| dir.join("conversations").join(&db_name).exists());
    let inferred_brain_exists = inferred_dir
        .as_deref()
        .is_some_and(|dir| dir.join("brain").join(&entry.session_id).exists());

    if transcript_exists
        || default_db_exists
        || default_brain_exists
        || inferred_db_exists
        || inferred_brain_exists
    {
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
        let in_default_archive =
            codex_home.is_some_and(|home| home.join("archived_sessions").join(file_name).exists());
        let in_inferred_archive = infer_codex_home(rollout_path)
            .is_some_and(|home| home.join("archived_sessions").join(file_name).exists());
        if in_default_archive || in_inferred_archive {
            return false;
        }
    }

    true
}

fn infer_agy_app_dir(transcript_path: &Path) -> Option<PathBuf> {
    let mut cur = transcript_path;
    while let Some(parent) = cur.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some("brain") {
            return parent.parent().map(Path::to_path_buf);
        }
        cur = parent;
    }
    None
}

fn infer_codex_home(transcript_path: &Path) -> Option<PathBuf> {
    let mut cur = transcript_path;
    while let Some(parent) = cur.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some("sessions") {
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
        let entry_in_place = make_session("codex", "codex-1", Some(&archived_in_place));
        assert!(!session_deleted_on_disk(
            &entry_in_place,
            None,
            Some(&codex_home)
        ));

        let moved_orig = sessions_dir.join("rollout-codex-2.jsonl");
        let moved_dest = archived_dir.join("rollout-codex-2.jsonl");
        std::fs::write(&moved_dest, "{}\n")?;
        let entry_moved = make_session("codex", "codex-2", Some(&moved_orig));
        assert!(!session_deleted_on_disk(
            &entry_moved,
            None,
            Some(&codex_home)
        ));

        let deleted_rollout = sessions_dir.join("rollout-codex-3.jsonl");
        let entry_deleted = make_session("codex", "codex-3", Some(&deleted_rollout));
        assert!(session_deleted_on_disk(
            &entry_deleted,
            None,
            Some(&codex_home)
        ));

        let entry_unknown = make_session("codex", "codex-4", None);
        assert!(!session_deleted_on_disk(
            &entry_unknown,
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
        let live_entry = make_session("agy", "agy-live", Some(&missing_tp));
        assert!(!session_deleted_on_disk(&live_entry, Some(&agy_home), None));

        let gone_tp = agy_home.join("brain/agy-gone/.system_generated/logs/transcript.jsonl");
        let gone_entry = make_session("agy", "agy-gone", Some(&gone_tp));
        assert!(session_deleted_on_disk(&gone_entry, Some(&agy_home), None));

        // Path traversal payloads must safely return `false` without traversing.
        for evil_id in [
            "../etc/passwd",
            "a/b",
            "a\\b",
            "bad\0id",
            "..",
            "foo..bar",
            "   ",
        ] {
            let evil_entry = make_session("agy", evil_id, Some(&gone_tp));
            assert!(
                !session_deleted_on_disk(&evil_entry, Some(&agy_home), None),
                "path traversal session_id {evil_id:?} must not be treated as deleted"
            );
        }
        Ok(())
    }

    #[test]
    fn concurrent_upserts_and_notified_ids_preserve_all_entries_atomically()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let store_path = tmp.path().join("agent-sessions.json");

        std::thread::scope(|s| {
            for idx in 0..12 {
                let p = store_path.clone();
                s.spawn(move || {
                    let sess = make_session("claude", &format!("sess-{idx}"), None);
                    upsert_bound_session(&p, sess).unwrap();
                });
            }
        });

        let loaded = load_session_store(&store_path)?;
        assert_eq!(loaded.len(), 12, "all 12 concurrent upserts must survive");

        // Verify no leftover temp files remain and the persistent `.lock` file is retained.
        let mut leftover: Vec<_> = std::fs::read_dir(tmp.path())?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        leftover.sort();
        assert_eq!(
            leftover,
            vec!["agent-sessions.json", "agent-sessions.json.lock"]
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&store_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let lock_mode = std::fs::metadata(lock_path_for(&store_path))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(lock_mode, 0o600);
        }

        // Verify notified_delivery_ids deduplicates, caps at 128, and resets when replace=true.
        let batch: Vec<String> = (0..150).map(|i| format!("adl_{i:03}")).collect();
        update_notified_delivery_ids(&store_path, "claude", "sess-0", &batch, false)?;
        let loaded = load_session_store(&store_path)?;
        let ids = &loaded["claude:sess-0"].notified_delivery_ids;
        assert_eq!(ids.len(), MAX_NOTIFIED_DELIVERY_IDS);
        assert_eq!(ids.first().map(String::as_str), Some("adl_022"));
        assert_eq!(ids.last().map(String::as_str), Some("adl_149"));

        update_notified_delivery_ids(
            &store_path,
            "claude",
            "sess-0",
            &["adl_fresh".to_owned()],
            true,
        )?;
        let loaded = load_session_store(&store_path)?;
        assert_eq!(
            loaded["claude:sess-0"].notified_delivery_ids,
            vec!["adl_fresh".to_owned()]
        );
        Ok(())
    }

    #[test]
    fn upsert_bound_session_refuses_to_wipe_corrupt_or_unreadable_store()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let store_path = tmp.path().join("agent-sessions.json");
        let corrupt = "{\"claude:existing\": {\"broken\": ";
        std::fs::write(&store_path, corrupt)?;

        let err = upsert_bound_session(&store_path, make_session("claude", "new-sess", None))
            .expect_err("corrupt agent-sessions.json must fail rather than silently wipe");
        assert!(
            matches!(err, CliError::Json(_)),
            "expected CliError::Json, got {err:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&store_path)?,
            corrupt,
            "corrupt file contents must be preserved untouched on disk"
        );

        // Unreadable store path (directory instead of regular file) must also return Err.
        let dir_as_store = tmp.path().join("store-dir");
        std::fs::create_dir(&dir_as_store)?;
        let io_err = upsert_bound_session(&dir_as_store, make_session("claude", "new-sess", None))
            .expect_err("unreadable agent-sessions.json must fail");
        assert!(
            matches!(io_err, CliError::Io(_)),
            "expected CliError::Io, got {io_err:?}"
        );
        Ok(())
    }

    #[test]
    fn session_store_lock_enforces_os_mutual_exclusion_and_persists_lock_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let store_path = tmp.path().join("agent-sessions.json");
        let lock_path = lock_path_for(&store_path);

        let guard = SessionStoreLock::acquire(&store_path)?;
        #[cfg(unix)]
        let initial_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&lock_path)?.ino()
        };

        // Another thread cannot acquire while `guard` is held and fails with WouldBlock after bounded retries.
        let p_try = store_path.clone();
        let blocked_res =
            std::thread::spawn(move || SessionStoreLock::acquire_with_attempts(&p_try, 3))
                .join()
                .unwrap();
        let err = blocked_res
            .err()
            .expect("second lock acquisition must time out while held");
        assert!(
            matches!(err, CliError::Io(ref io_err) if io_err.kind() == ErrorKind::WouldBlock),
            "expected WouldBlock timeout, got {err:?}"
        );

        // A waiter thread blocks until `guard` is dropped, then acquires immediately.
        let (tx, rx) = std::sync::mpsc::channel();
        let p_wait = store_path.clone();
        let waiter = std::thread::spawn(move || {
            let _g2 = SessionStoreLock::acquire(&p_wait).unwrap();
            tx.send(()).unwrap();
        });
        std::thread::sleep(Duration::from_millis(30));
        assert!(
            rx.try_recv().is_err(),
            "waiter must not acquire lock before holder drops it"
        );
        drop(guard);
        rx.recv_timeout(Duration::from_secs(2))?;
        waiter.join().unwrap();

        // Persistent `.lock` file must remain on disk with the exact same inode.
        assert!(
            lock_path.exists(),
            "persistent .lock file must never be unlinked"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&lock_path)?.ino(), initial_ino);
        }
        Ok(())
    }
}
