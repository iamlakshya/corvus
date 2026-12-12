//! Local opt-in session binding store (`<config_dir>/agent-sessions.json`, `0600` on Unix)
//! with sidecar lockfile serialization, atomic temp+rename persistence, and notification
//! deduplication state.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::CliError;
pub use crate::agent_reconcile::run_agent_reconcile;
use crate::connection::default_config_file;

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
    default_config_file("agent-sessions.json", ".corvus-agent-sessions.json")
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

/// Loads the local session binding index under the sidecar lock when the store file exists.
pub(crate) fn load_session_store_locked(
    path: &Path,
) -> Result<BTreeMap<String, BoundSession>, CliError> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let _lock = SessionStoreLock::acquire(path)?;
    load_session_store(path)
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

fn mutate_session_store<T: Default>(
    path: &Path,
    create_if_missing: bool,
    mutate: impl FnOnce(&mut BTreeMap<String, BoundSession>) -> (T, bool),
) -> Result<T, CliError> {
    if !create_if_missing && !path.exists() {
        return Ok(T::default());
    }
    let _lock = SessionStoreLock::acquire(path)?;
    let mut store = load_session_store(path)?;
    let (result, changed) = mutate(&mut store);
    if changed {
        save_session_store(path, &store)?;
    }
    Ok(result)
}

/// Inserts or updates a bound session in `agent-sessions.json` under a sidecar file lock.
pub fn upsert_bound_session(path: &Path, mut session: BoundSession) -> Result<(), CliError> {
    mutate_session_store(path, true, |store| {
        cap_notified_ids(&mut session.notified_delivery_ids);
        let key = session_binding_key(&session.runtime, &session.session_id);
        store.insert(key, session);
        ((), true)
    })
}

/// Removes a bound session by `(runtime, session_id)` if present, under a sidecar file lock.
pub fn remove_bound_session_by_key(
    path: &Path,
    runtime: &str,
    session_id: &str,
) -> Result<bool, CliError> {
    mutate_session_store(path, false, |store| {
        let key = session_binding_key(runtime, session_id);
        let removed = store.remove(&key).is_some();
        (removed, removed)
    })
}

/// Removes any bound session(s) matching `mailbox_id` from `agent-sessions.json` under a sidecar lock.
pub fn remove_bound_session_by_mailbox_id(path: &Path, mailbox_id: &str) -> Result<bool, CliError> {
    mutate_session_store(path, false, |store| {
        let before = store.len();
        store.retain(|_, entry| entry.mailbox_id != mailbox_id);
        let removed = store.len() != before;
        (removed, removed)
    })
}

/// Removes archived `(key, mailbox_id)` bindings that still match and returns the remaining count.
pub(crate) fn remove_archived_bindings(
    path: &Path,
    archived: &[(String, String)],
) -> Result<usize, CliError> {
    mutate_session_store(path, false, |latest| {
        let mut changed = false;
        for (key, archived_mailbox_id) in archived {
            if latest
                .get(key)
                .is_some_and(|e| e.mailbox_id == *archived_mailbox_id)
            {
                latest.remove(key);
                changed = true;
            }
        }
        (latest.len(), changed)
    })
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
    mutate_session_store(path, false, |store| {
        let key = session_binding_key(runtime, session_id);
        let Some(entry) = store.get_mut(&key) else {
            return ((), false);
        };
        let mut updated = if replace {
            Vec::new()
        } else {
            entry.notified_delivery_ids.clone()
        };
        for raw_id in delivery_ids {
            let trimmed = raw_id.trim();
            if !trimmed.is_empty() && !updated.iter().any(|existing| existing == trimmed) {
                updated.push(trimmed.to_owned());
            }
        }
        cap_notified_ids(&mut updated);
        if updated != entry.notified_delivery_ids {
            entry.notified_delivery_ids = updated;
            ((), true)
        } else {
            ((), false)
        }
    })
}

fn cap_notified_ids(ids: &mut Vec<String>) {
    if ids.len() > MAX_NOTIFIED_DELIVERY_IDS {
        let excess = ids.len() - MAX_NOTIFIED_DELIVERY_IDS;
        ids.drain(..excess);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn make_session(runtime: &str, session_id: &str) -> BoundSession {
        BoundSession {
            runtime: runtime.to_owned(),
            session_id: session_id.to_owned(),
            mailbox_id: format!("amx_{session_id}"),
            handle: session_id.to_owned(),
            transcript_path: None,
            cwd: None,
            server_url: None,
            notified_delivery_ids: Vec::new(),
        }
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
                    upsert_bound_session(&p, make_session("claude", &format!("sess-{idx}")))
                        .unwrap();
                });
            }
        });

        let loaded = load_session_store(&store_path)?;
        assert_eq!(loaded.len(), 12, "all 12 concurrent upserts must survive");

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

        let err = upsert_bound_session(&store_path, make_session("claude", "new-sess"))
            .expect_err("corrupt agent-sessions.json must fail rather than silently wipe");
        assert!(matches!(err, CliError::Json(_)));
        assert_eq!(std::fs::read_to_string(&store_path)?, corrupt);

        let dir_as_store = tmp.path().join("store-dir");
        std::fs::create_dir(&dir_as_store)?;
        let io_err = upsert_bound_session(&dir_as_store, make_session("claude", "new-sess"))
            .expect_err("unreadable agent-sessions.json must fail");
        assert!(matches!(io_err, CliError::Io(_)));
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

        let p_try = store_path.clone();
        let blocked_res =
            std::thread::spawn(move || SessionStoreLock::acquire_with_attempts(&p_try, 3))
                .join()
                .unwrap();
        let err = blocked_res
            .err()
            .expect("second lock acquisition must time out while held");
        assert!(matches!(
            err,
            CliError::Io(ref io_err) if io_err.kind() == ErrorKind::WouldBlock
        ));

        let (tx, rx) = std::sync::mpsc::channel();
        let p_wait = store_path.clone();
        let waiter = std::thread::spawn(move || {
            let _g2 = SessionStoreLock::acquire(&p_wait).unwrap();
            tx.send(()).unwrap();
        });
        std::thread::sleep(Duration::from_millis(30));
        assert!(rx.try_recv().is_err());
        drop(guard);
        rx.recv_timeout(Duration::from_secs(2))?;
        waiter.join().unwrap();

        assert!(lock_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(std::fs::metadata(&lock_path)?.ino(), initial_ino);
        }
        Ok(())
    }
}
