//! Identity resolution, channel selector parsing, `--code-ref` / `--text-file` parsing,
//! timestamp formatting, and URL/token validation helpers for `mailctl agent`.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use chrono::{SecondsFormat, TimeDelta, Utc};
use clap::ValueEnum;
use runtime_net::http_util::validate_auth_token;
use serde::Serialize;
use serde_json::Value;

use crate::CliError;
use crate::agent_cli::AgentRuntimeArg;
use crate::agent_sessions::{BoundSession, load_session_store, session_binding_key};
use crate::connection::{non_empty_env, read_secret_file};

/// Maximum UTF-8 bytes read from stdin when `--text-file -` is passed (16 MiB).
const MAX_STDIN_TEXT_BYTES: u64 = 16 * 1024 * 1024;

/// Parsed Agent Mail channel target (`ach_...` ID or normalized `#slug` / `slug`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChannelSelector {
    Id(String),
    Slug(String),
}

impl ChannelSelector {
    /// Parses a channel selector, rejecting empty strings and bare `#` prefixes.
    pub(crate) fn parse(raw: &str) -> Result<Self, CliError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CliError::Usage(
                "channel selector must not be empty".to_owned(),
            ));
        }
        if trimmed.starts_with("ach_") {
            return Ok(Self::Id(trimmed.to_owned()));
        }
        let slug = trimmed.trim_start_matches('#').trim();
        if slug.is_empty() {
            return Err(CliError::Usage("channel slug must not be empty".to_owned()));
        }
        Ok(Self::Slug(slug.to_owned()))
    }
}

pub(crate) fn resolve_active_mailbox_id(
    explicit: Option<String>,
    sessions_path: &Path,
) -> Result<String, CliError> {
    let env_mailbox = non_empty_env("CORVUS_AGENT_MAILBOX");
    let env_runtime = non_empty_env("CORVUS_AGENT_RUNTIME");
    let env_session_id = non_empty_env("CORVUS_AGENT_SESSION_ID");
    let cwd = std::env::current_dir().ok();
    let store = load_session_store(sessions_path)?;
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

#[derive(Serialize)]
struct CodeRefPart<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_line: Option<u32>,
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

    Ok(serde_json::to_value(CodeRefPart {
        kind: "code_ref",
        path,
        start_line,
        end_line,
    })?)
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

pub(crate) fn read_optional_bearer_token_file(
    path: Option<&Path>,
) -> Result<Option<String>, CliError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let trimmed = read_secret_file(path, "bearer token")?;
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
    let delta_i64 = i64::try_from(delta_secs)
        .map_err(|_| CliError::Usage(format!("{flag} exceeds supported timestamp range")))?;
    let delta = TimeDelta::try_seconds(delta_i64)
        .ok_or_else(|| CliError::Usage(format!("{flag} exceeds supported timestamp range")))?;
    let target = Utc::now()
        .checked_add_signed(delta)
        .ok_or_else(|| CliError::Usage(format!("{flag} exceeds supported timestamp range")))?;
    Ok(target.to_rfc3339_opts(SecondsFormat::Secs, true))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use serde_json::json;

    use super::{
        ChannelSelector, parse_code_ref, resolve_active_mailbox_id, resolve_mailbox_id_from,
        rfc3339_after_secs,
    };
    use crate::CliError;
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
    fn channel_selector_parses_ids_slugs_and_rejects_empty_or_bare_hash() {
        assert_eq!(
            ChannelSelector::parse("ach_01").unwrap(),
            ChannelSelector::Id("ach_01".to_owned())
        );
        assert_eq!(
            ChannelSelector::parse("#build").unwrap(),
            ChannelSelector::Slug("build".to_owned())
        );
        assert_eq!(
            ChannelSelector::parse("  build  ").unwrap(),
            ChannelSelector::Slug("build".to_owned())
        );
        for invalid in ["", "   ", "#", "###", "#   "] {
            assert!(ChannelSelector::parse(invalid).is_err());
        }
    }

    #[test]
    fn resolve_active_mailbox_id_propagates_corrupt_session_store_json_error()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let sessions = tmp.path().join("agent-sessions.json");
        std::fs::write(&sessions, "{corrupt")?;
        let err = resolve_active_mailbox_id(None, &sessions).unwrap_err();
        assert!(matches!(err, CliError::Json(_)));
        Ok(())
    }

    #[test]
    fn rfc3339_after_secs_formats_utc_and_rejects_invalid_deltas() {
        assert!(rfc3339_after_secs(0, "--ttl-secs").is_err());
        assert!(rfc3339_after_secs(0, "--ack-deadline-secs").is_err());
        assert!(rfc3339_after_secs(u64::MAX, "--ttl-secs").is_err());
        let ts = rfc3339_after_secs(60, "--ttl-secs").unwrap();
        assert!(ts.ends_with('Z'));
        assert!(chrono::DateTime::parse_from_rfc3339(&ts).is_ok());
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
