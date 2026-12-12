//! Shared connection resolution, secret file loading, config paths, URL normalization,
//! query building, and broken-pipe-safe CLI output helpers.

use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use runtime_net::http_util::parse_http_base_url;

use crate::CliError;
use crate::agent_sessions::default_sessions_path;
use crate::client::{ApiClientError, EXIT_OK};
use crate::oauth::load_credentials;

/// Default `corvusd` HTTP base URL when no CLI flag, env var, or saved credential specifies one.
pub const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8080";

/// Connection inputs shared by top-level CLI commands and lifecycle hooks.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionOptions<'a> {
    pub creds_path: &'a Path,
    pub url: Option<&'a str>,
    pub token: Option<&'a str>,
    pub token_file: Option<&'a Path>,
}

impl ConnectionOptions<'_> {
    /// Resolves the target server URL from CLI flags, `CORVUS_URL`, saved credentials
    /// (best-effort), and [`DEFAULT_SERVER_URL`] without touching `--token-file`.
    #[must_use]
    pub fn resolve_server_url(&self) -> String {
        let saved_url = load_credentials(self.creds_path)
            .ok()
            .flatten()
            .and_then(|c| c.server_url)
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty());
        resolve_server_url_with_fallback(
            self.url,
            non_empty_env("CORVUS_URL").as_deref(),
            None,
            saved_url.as_deref(),
        )
    }

    /// Resolves `(server_url, optional_bearer_token)` using the standard precedence chain.
    pub(crate) fn resolve(&self) -> Result<(String, Option<String>), CliError> {
        self.resolve_with_fallback(None)
    }

    /// Resolves `(server_url, optional_bearer_token)` with an optional `fallback_url`
    /// evaluated after `CORVUS_URL` and before saved credentials.
    pub(crate) fn resolve_with_fallback(
        &self,
        fallback_url: Option<&str>,
    ) -> Result<(String, Option<String>), CliError> {
        resolve_connection_with_fallback(
            self.url,
            fallback_url,
            self.token,
            self.token_file,
            self.creds_path,
        )
    }
}

/// Returns the trimmed value of environment variable `name` if set and non-empty.
pub(crate) fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Resolves a default Corvus config file path across `$CORVUS_CONFIG_DIR`, `$XDG_CONFIG_HOME`,
/// `$HOME/.config/corvus`, and a local dotfile fallback, ignoring empty/whitespace env vars.
#[must_use]
pub(crate) fn default_config_file(filename: &str, fallback_dotfile: &str) -> PathBuf {
    if let Some(dir) = non_empty_env("CORVUS_CONFIG_DIR") {
        return PathBuf::from(dir).join(filename);
    }
    if let Some(xdg) = non_empty_env("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("corvus").join(filename);
    }
    if let Some(home) = non_empty_env("HOME") {
        return PathBuf::from(home)
            .join(".config")
            .join("corvus")
            .join(filename);
    }
    PathBuf::from(fallback_dotfile)
}

/// Validates an HTTP(S) base URL and strips any trailing `/`.
pub(crate) fn normalize_http_base_url(raw: &str) -> Result<String, ApiClientError> {
    let parsed = parse_http_base_url(raw.trim())
        .map_err(|err| ApiClientError::InvalidInput(err.to_string()))?;
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

/// Reads a UTF-8 secret file, trims surrounding whitespace, and rejects empty files.
pub(crate) fn read_secret_file(path: &Path, label: &str) -> Result<String, CliError> {
    let content = std::fs::read_to_string(path)?;
    let trimmed = content.trim().to_owned();
    if trimmed.is_empty() {
        return Err(CliError::Usage(format!(
            "{label} file '{}' is empty",
            path.display()
        )));
    }
    Ok(trimmed)
}

/// Resolves the server URL in strict precedence order: CLI flag > env var > fallback > saved > default.
pub(crate) fn resolve_server_url_with_fallback(
    cli_url: Option<&str>,
    env_url: Option<&str>,
    fallback_url: Option<&str>,
    saved_url: Option<&str>,
) -> String {
    cli_url
        .or(env_url)
        .or(fallback_url)
        .or(saved_url)
        .unwrap_or(DEFAULT_SERVER_URL)
        .to_owned()
}

/// Resolves a Bearer token in strict precedence order: CLI flag > `--token-file` > env var > saved.
pub(crate) fn resolve_token(
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
    env_token: Option<&str>,
    saved_token: Option<&str>,
) -> Result<Option<String>, CliError> {
    if let Some(tok) = cli_token {
        return Ok(Some(tok.to_owned()));
    }
    if let Some(path) = cli_token_file {
        return Ok(Some(read_secret_file(path, "token")?));
    }
    if let Some(tok) = env_token {
        return Ok(Some(tok.to_owned()));
    }
    Ok(saved_token.map(str::to_owned))
}

/// Loads saved credentials and resolves both server URL and optional Bearer token.
pub(crate) fn resolve_connection_with_fallback(
    cli_url: Option<&str>,
    fallback_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
    creds_path: &Path,
) -> Result<(String, Option<String>), CliError> {
    let saved = load_credentials(creds_path)?;
    let url = resolve_server_url_with_fallback(
        cli_url,
        non_empty_env("CORVUS_URL").as_deref(),
        fallback_url,
        saved.as_ref().and_then(|c| c.server_url.as_deref()),
    );
    let token = resolve_token(
        cli_token,
        cli_token_file,
        non_empty_env("CORVUS_TOKEN").as_deref(),
        saved.as_ref().and_then(|c| c.bearer_token.as_deref()),
    )?;
    Ok((url, token))
}

/// Resolves the `agent-sessions.json` path from explicit override, sibling of explicit credentials
/// file, or the default config directory.
pub(crate) fn resolve_sessions_path(
    explicit: Option<PathBuf>,
    creds_file: Option<&Path>,
) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(creds) = creds_file
        && let Some(parent) = creds.parent()
        && !parent.as_os_str().is_empty()
    {
        return parent.join("agent-sessions.json");
    }
    default_sessions_path()
}

/// Appends optional URL-encoded query parameters to `path`.
pub(crate) fn build_path_with_query(path: &str, params: &[(&str, Option<&str>)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    let mut has_any = false;
    for &(key, val) in params {
        if let Some(v) = val {
            ser.append_pair(key, v);
            has_any = true;
        }
    }
    if has_any {
        format!("{path}?{}", ser.finish())
    } else {
        path.to_owned()
    }
}

/// Writes `text` (ensuring a trailing `\n` for non-empty output) and flushes `out`,
/// treating `BrokenPipe` cleanly as [`EXIT_OK`].
pub(crate) fn write_output_line(out: &mut dyn Write, text: &str) -> Result<u8, CliError> {
    let write_res = out
        .write_all(text.as_bytes())
        .and_then(|()| {
            if !text.is_empty() && !text.ends_with('\n') {
                out.write_all(b"\n")
            } else {
                Ok(())
            }
        })
        .and_then(|()| out.flush());
    match write_res {
        Ok(()) => Ok(EXIT_OK),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(EXIT_OK),
        Err(err) => Err(CliError::Io(err)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn precedence_gives_explicit_flags_priority_over_env_and_saved_creds()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            resolve_server_url_with_fallback(
                Some("http://127.0.0.1:8080"),
                Some("https://env.example.com"),
                Some("https://bound.example.com"),
                Some("https://saved.example.com"),
            ),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            resolve_server_url_with_fallback(
                None,
                Some("https://env.example.com"),
                Some("https://bound.example.com"),
                Some("https://saved.example.com"),
            ),
            "https://env.example.com"
        );

        let dir = tempfile::tempdir()?;
        let token_path = dir.path().join("tok.txt");
        std::fs::write(&token_path, "cvk_from_file\n")?;
        let tok = resolve_token(
            None,
            Some(&token_path),
            Some("cvk_from_env"),
            Some("cvk_from_saved"),
        )?;
        assert_eq!(tok.as_deref(), Some("cvk_from_file"));

        let empty_path = dir.path().join("empty.txt");
        std::fs::write(&empty_path, "   \n")?;
        assert!(read_secret_file(&empty_path, "token").is_err());
        assert_eq!(
            normalize_http_base_url("https://corvus.example.com///")?,
            "https://corvus.example.com"
        );
        Ok(())
    }
}
