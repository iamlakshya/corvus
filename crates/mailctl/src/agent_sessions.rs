//! Local opt-in session binding store (`<config_dir>/agent-sessions.json`, `0600` on Unix)
//! and session-deletion reconciler (`mailctl agent-reconcile`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::CliError;
use crate::agent_cli::AgentReconcileArgs;
use crate::client::{ApiClientError, CorvusClient};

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

/// Loads the local session binding index, returning an empty map if the file does not exist.
pub fn load_session_store(path: &Path) -> Result<BTreeMap<String, BoundSession>, CliError> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = std::fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    Ok(serde_json::from_str(&raw)?)
}

/// Persists the local session binding index with `0600` permissions on Unix platforms.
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

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(json.as_bytes())?;
    file.flush()?;
    Ok(())
}

/// Inserts or updates a bound session in `agent-sessions.json`.
pub fn upsert_bound_session(path: &Path, session: BoundSession) -> Result<(), CliError> {
    let mut store = load_session_store(path).unwrap_or_default();
    let key = session_binding_key(&session.runtime, &session.session_id);
    store.insert(key, session);
    save_session_store(path, &store)
}

/// Removes a bound session by `(runtime, session_id)` if present.
pub fn remove_bound_session_by_key(
    path: &Path,
    runtime: &str,
    session_id: &str,
) -> Result<bool, CliError> {
    if !path.exists() {
        return Ok(false);
    }
    let mut store = load_session_store(path)?;
    let key = session_binding_key(runtime, session_id);
    let removed = store.remove(&key).is_some();
    if removed {
        save_session_store(path, &store)?;
    }
    Ok(removed)
}

/// Removes any bound session(s) matching `mailbox_id` from `agent-sessions.json`.
pub fn remove_bound_session_by_mailbox_id(path: &Path, mailbox_id: &str) -> Result<bool, CliError> {
    if !path.exists() {
        return Ok(false);
    }
    let mut store = load_session_store(path)?;
    let before = store.len();
    store.retain(|_, entry| entry.mailbox_id != mailbox_id);
    let removed = store.len() != before;
    if removed {
        save_session_store(path, &store)?;
    }
    Ok(removed)
}

/// Checks each entry in `agent-sessions.json` and archives any mailbox whose underlying runtime
/// session files no longer exist on disk.
pub async fn run_agent_reconcile(
    args: AgentReconcileArgs,
    client: &CorvusClient,
    sessions_path: &Path,
) -> Result<Value, CliError> {
    let mut store = load_session_store(sessions_path)?;
    let checked = store.len();
    let agy_home = args.agy_home.or_else(default_agy_home);

    let mut keys_to_remove: Vec<String> = Vec::new();
    let mut archived_mailbox_ids: Vec<String> = Vec::new();

    for (key, entry) in &store {
        if !session_deleted_on_disk(entry, agy_home.as_deref()) {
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
                keys_to_remove.push(key.clone());
                archived_mailbox_ids.push(entry.mailbox_id.clone());
            }
            Err(_) => {
                // Transient error (e.g. daemon unreachable); retain binding so next reconcile retries.
            }
        }
    }

    if !keys_to_remove.is_empty() {
        for key in &keys_to_remove {
            store.remove(key);
        }
        save_session_store(sessions_path, &store)?;
    }

    Ok(json!({
        "checked": checked,
        "archived": archived_mailbox_ids.len(),
        "remaining": store.len(),
        "archived_mailbox_ids": archived_mailbox_ids,
    }))
}

fn default_agy_home() -> Option<PathBuf> {
    std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".gemini").join("antigravity-cli"))
}

fn session_deleted_on_disk(entry: &BoundSession, agy_home: Option<&Path>) -> bool {
    if entry.runtime == "agy" {
        let transcript_exists = entry
            .transcript_path
            .as_deref()
            .is_some_and(|p| Path::new(p).exists());
        let db_name = format!("{}.db", entry.session_id);
        let default_db_exists = agy_home
            .map(|home| home.join("conversations").join(&db_name).exists())
            .unwrap_or(false);
        let inferred_db_exists = entry
            .transcript_path
            .as_deref()
            .and_then(|tp| infer_agy_app_dir(Path::new(tp)))
            .is_some_and(|dir| dir.join("conversations").join(&db_name).exists());

        return !transcript_exists && !default_db_exists && !inferred_db_exists;
    }

    match entry.transcript_path.as_deref() {
        Some(path) if !path.trim().is_empty() => !Path::new(path).exists(),
        _ => false,
    }
}

/// If `transcript_path` looks like `<appDataDir>/brain/<id>/...`, returns `<appDataDir>`.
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
