//! Identity resolution, `--code-ref` / `--text-file` parsing, timestamp formatting,
//! and URL/token validation helpers for `mailctl agent`.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use runtime_net::http_util::{parse_http_base_url, validate_auth_token};
use serde_json::{Map, Value, json};

use crate::agent_cli::AgentRuntimeArg;
use crate::agent_hook::{BoundSession, load_session_store, session_binding_key};
use crate::{CliError, non_empty_env};

/// Maximum UTF-8 bytes read from stdin when `--text-file -` is passed (16 MiB).
const MAX_STDIN_TEXT_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) fn resolve_active_mailbox_id(
    explicit: Option<String>,
    sessions_path: &Path,
) -> Result<String, CliError> {
    let env_mailbox = non_empty_env("CORVUS_AGENT_MAILBOX");
    let env_runtime = non_empty_env("CORVUS_AGENT_RUNTIME");
    let env_session_id = non_empty_env("CORVUS_AGENT_SESSION_ID");
    let cwd = std::env::current_dir().ok();
    let store = load_session_store(sessions_path).unwrap_or_default();
    resolve_mailbox_id_from(
        explicit.as_deref(),
        env_mailbox.as_deref(),
        env_runtime.as_deref(),
        env_session_id.as_deref(),
        cwd.as_deref(),
        &store,
    )
}

pub(crate) fn resolve_mailbox_id_from(
    explicit: Option<&str>,
    env_mailbox: Option<&str>,
    env_runtime: Option<&str>,
    env_session_id: Option<&str>,
    cwd: Option<&Path>,
    store: &BTreeMap<String, BoundSession>,
) -> Result<String, CliError> {
    if let Some(id) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(id.to_owned());
    }
    if let Some(id) = env_mailbox.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(id.to_owned());
    }
    if let (Some(rt), Some(sid)) = (
        env_runtime.map(str::trim).filter(|s| !s.is_empty()),
        env_session_id.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        let key = session_binding_key(&rt.to_ascii_lowercase(), sid);
        if let Some(entry) = store.get(&key) {
            return Ok(entry.mailbox_id.clone());
        }
        return Err(CliError::Usage(format!(
            "no bound Agent Mail mailbox found for session '{key}'; run `mailctl agent enable --handle <handle>` or pass an explicit mailbox ID"
        )));
    }
    if let Some(current_dir) = cwd {
        let matches: Vec<&BoundSession> = store
            .values()
            .filter(|entry| {
                entry
                    .cwd
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some_and(|entry_cwd| paths_match(Path::new(entry_cwd), current_dir))
            })
            .collect();
        match matches.as_slice() {
            [only] => return Ok(only.mailbox_id.clone()),
            [] => {}
            many => {
                let ids: Vec<String> = many
                    .iter()
                    .map(|e| format!("@{} ({})", e.handle, e.mailbox_id))
                    .collect();
                return Err(CliError::Usage(format!(
                    "multiple bound Agent Mail sessions match '{}': {}; pass an explicit mailbox ID or set CORVUS_AGENT_MAILBOX",
                    current_dir.display(),
                    ids.join(", ")
                )));
            }
        }
    }
    Err(CliError::Usage(
        "no active Agent Mail mailbox found; pass an explicit mailbox ID, set CORVUS_AGENT_MAILBOX, or run `mailctl agent enable`".to_owned(),
    ))
}

fn paths_match(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub(crate) fn resolve_enable_runtime(
    explicit: Option<AgentRuntimeArg>,
) -> Result<&'static str, CliError> {
    if let Some(rt) = explicit {
        return Ok(rt.as_str());
    }
    if let Some(raw_env) = non_empty_env("CORVUS_AGENT_RUNTIME") {
        let parsed = AgentRuntimeArg::from_str(&raw_env, true).map_err(|_| {
            CliError::Usage(format!(
                "invalid CORVUS_AGENT_RUNTIME '{raw_env}'; expected one of agy, claude, codex, a2a_remote, custom"
            ))
        })?;
        return Ok(parsed.as_str());
    }
    Ok("custom")
}

pub(crate) fn read_text_file_or_stdin(path: &Path) -> Result<String, CliError> {
    if path == Path::new("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .take(MAX_STDIN_TEXT_BYTES + 1)
            .read_to_end(&mut buf)?;
        if (buf.len() as u64) > MAX_STDIN_TEXT_BYTES {
            return Err(CliError::Usage(format!(
                "--text-file - input exceeded maximum size of {MAX_STDIN_TEXT_BYTES} bytes"
            )));
        }
        String::from_utf8(buf).map_err(|err| {
            CliError::Usage(format!("--text-file - stdin is not valid UTF-8: {err}"))
        })
    } else {
        Ok(std::fs::read_to_string(path)?)
    }
}

/// Parses `--code-ref <path>`, `<path>:<line>`, or `<path>:<start>-<end>` into an
/// `AgentMessagePartDto::CodeRef` JSON object.
pub(crate) fn parse_code_ref(raw: &str) -> Result<Value, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage(
            "--code-ref must not be empty; expected <path>[:<start>[-<end>]]".to_owned(),
        ));
    }

    let (path, start_line, end_line) = if let Some((left, right)) = trimmed.rsplit_once(':') {
        let is_windows_drive = left.len() == 1
            && left.chars().all(|c| c.is_ascii_alphabetic())
            && (right.starts_with('\\') || right.starts_with('/'));
        if is_windows_drive {
            (trimmed, None, None)
        } else {
            let path_part = left.trim();
            if path_part.is_empty() {
                return Err(CliError::Usage(format!(
                    "invalid --code-ref '{raw}': path before ':' must not be empty"
                )));
            }
            let (start, end) = parse_line_range(right.trim(), raw)?;
            (path_part, Some(start), Some(end))
        }
    } else {
        (trimmed, None, None)
    };

    let mut obj = Map::new();
    obj.insert("type".to_owned(), Value::String("code_ref".to_owned()));
    obj.insert("path".to_owned(), Value::String(path.to_owned()));
    if let Some(start) = start_line {
        obj.insert("start_line".to_owned(), json!(start));
    }
    if let Some(end) = end_line {
        obj.insert("end_line".to_owned(), json!(end));
    }
    Ok(Value::Object(obj))
}

fn parse_line_range(spec: &str, raw: &str) -> Result<(u32, u32), CliError> {
    if spec.is_empty() {
        return Err(CliError::Usage(format!(
            "invalid --code-ref '{raw}': empty line range after ':'"
        )));
    }
    if let Some((start_str, end_str)) = spec.split_once('-') {
        let start = start_str.parse::<u32>().map_err(|_| {
            CliError::Usage(format!(
                "invalid --code-ref '{raw}': start line '{start_str}' is not a positive integer"
            ))
        })?;
        let end = end_str.parse::<u32>().map_err(|_| {
            CliError::Usage(format!(
                "invalid --code-ref '{raw}': end line '{end_str}' is not a positive integer"
            ))
        })?;
        if start == 0 || end == 0 {
            return Err(CliError::Usage(format!(
                "invalid --code-ref '{raw}': line numbers must be >= 1"
            )));
        }
        if end < start {
            return Err(CliError::Usage(format!(
                "invalid --code-ref '{raw}': end line {end} is smaller than start line {start}"
            )));
        }
        Ok((start, end))
    } else {
        let line = spec.parse::<u32>().map_err(|_| {
            CliError::Usage(format!(
                "invalid --code-ref '{raw}': line spec '{spec}' must be <line> or <start>-<end>"
            ))
        })?;
        if line == 0 {
            return Err(CliError::Usage(format!(
                "invalid --code-ref '{raw}': line number must be >= 1"
            )));
        }
        Ok((line, line))
    }
}

pub(crate) fn validate_remote_agent_url(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    let _ = parse_http_base_url(trimmed).map_err(|err| CliError::Usage(err.to_string()))?;
    Ok(trimmed.to_owned())
}

pub(crate) fn read_optional_bearer_token_file(
    path: Option<&Path>,
) -> Result<Option<String>, CliError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let content = std::fs::read_to_string(path)?;
    let trimmed = content.trim().to_owned();
    if trimmed.is_empty() {
        return Err(CliError::Usage(format!(
            "bearer token file '{}' is empty",
            path.display()
        )));
    }
    validate_auth_token("bearer token", &trimmed)
        .map_err(|err| CliError::Usage(err.to_string()))?;
    Ok(Some(trimmed))
}

pub(crate) fn rfc3339_after_secs(delta_secs: u64, flag: &str) -> Result<String, CliError> {
    if delta_secs == 0 {
        return Err(CliError::Usage(format!(
            "{flag} must be greater than 0 seconds"
        )));
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| CliError::Usage(format!("system clock before UNIX epoch: {err}")))?
        .as_secs();
    let target = now_secs
        .checked_add(delta_secs)
        .ok_or_else(|| CliError::Usage(format!("{flag} exceeds supported timestamp range")))?;
    Ok(format_unix_rfc3339(target))
}

pub(crate) fn format_unix_rfc3339(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use serde_json::json;

    use super::{format_unix_rfc3339, parse_code_ref, resolve_mailbox_id_from, rfc3339_after_secs};
    use crate::agent_sessions::{BoundSession, session_binding_key};

    fn bound(rt: &str, sid: &str, mbx: &str, cwd: &str) -> BoundSession {
        BoundSession {
            runtime: rt.to_owned(),
            session_id: sid.to_owned(),
            mailbox_id: mbx.to_owned(),
            handle: sid.to_owned(),
            transcript_path: None,
            cwd: Some(cwd.to_owned()),
            server_url: None,
            notified_delivery_ids: Vec::new(),
        }
    }

    #[test]
    fn formats_known_utc_timestamps_and_rejects_zero_ttl() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_709_208_000), "2024-02-29T12:00:00Z");
        assert_eq!(format_unix_rfc3339(1_735_689_599), "2024-12-31T23:59:59Z");
        assert!(rfc3339_after_secs(0, "--ttl-secs").is_err());
        assert!(rfc3339_after_secs(0, "--ack-deadline-secs").is_err());
        assert!(rfc3339_after_secs(60, "--ttl-secs").is_ok());
    }

    #[test]
    fn parses_valid_and_invalid_code_refs() {
        assert_eq!(
            parse_code_ref("src/lib.rs").unwrap(),
            json!({ "type": "code_ref", "path": "src/lib.rs" })
        );
        assert_eq!(
            parse_code_ref("src/lib.rs:42").unwrap(),
            json!({ "type": "code_ref", "path": "src/lib.rs", "start_line": 42, "end_line": 42 })
        );
        assert_eq!(
            parse_code_ref("crates/mailctl/src/agent.rs:10-25").unwrap(),
            json!({
                "type": "code_ref",
                "path": "crates/mailctl/src/agent.rs",
                "start_line": 10,
                "end_line": 25
            })
        );
        assert_eq!(
            parse_code_ref("C:\\repo\\lib.rs").unwrap(),
            json!({ "type": "code_ref", "path": "C:\\repo\\lib.rs" })
        );
        for invalid in [
            "",
            ":10-20",
            "src/lib.rs:",
            "src/lib.rs:0",
            "src/lib.rs:0-5",
            "src/lib.rs:20-10",
            "src/lib.rs:abc",
        ] {
            assert!(parse_code_ref(invalid).is_err());
        }
    }

    #[test]
    fn resolves_active_mailbox_with_strict_precedence_and_ambiguity_guards() {
        let mut store = BTreeMap::new();
        store.insert(
            session_binding_key("claude", "s1"),
            bound("claude", "s1", "amx_s1", "/work/repo-a"),
        );
        store.insert(
            session_binding_key("agy", "s2"),
            bound("agy", "s2", "amx_s2", "/work/repo-shared"),
        );
        store.insert(
            session_binding_key("codex", "s3"),
            bound("codex", "s3", "amx_s3", "/work/repo-shared"),
        );

        assert_eq!(
            resolve_mailbox_id_from(
                Some("amx_explicit"),
                Some("amx_env"),
                Some("claude"),
                Some("s1"),
                Some(Path::new("/work/repo-a")),
                &store
            )
            .unwrap(),
            "amx_explicit"
        );
        assert_eq!(
            resolve_mailbox_id_from(
                None,
                Some("amx_env"),
                Some("claude"),
                Some("s1"),
                Some(Path::new("/work/repo-a")),
                &store
            )
            .unwrap(),
            "amx_env"
        );
        assert_eq!(
            resolve_mailbox_id_from(
                None,
                None,
                Some("claude"),
                Some("s1"),
                Some(Path::new("/work/repo-shared")),
                &store
            )
            .unwrap(),
            "amx_s1"
        );
        assert!(
            resolve_mailbox_id_from(
                None,
                None,
                Some("claude"),
                Some("unbound"),
                Some(Path::new("/work/repo-a")),
                &store
            )
            .is_err()
        );
        assert_eq!(
            resolve_mailbox_id_from(
                None,
                None,
                None,
                None,
                Some(Path::new("/work/repo-a")),
                &store
            )
            .unwrap(),
            "amx_s1"
        );
        assert!(
            resolve_mailbox_id_from(
                None,
                None,
                None,
                None,
                Some(Path::new("/work/repo-shared")),
                &store
            )
            .is_err()
        );
        assert!(
            resolve_mailbox_id_from(
                None,
                None,
                None,
                None,
                Some(Path::new("/work/other")),
                &store
            )
            .is_err()
        );
    }
}
