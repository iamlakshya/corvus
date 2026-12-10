//! 3-path OAuth PKCE helper (loopback callback server, manual URL paste-back, headless
//! device/relay instructions) and restricted-permission local credential storage.

use std::path::{Path, PathBuf};
use std::time::Duration;

use runtime_net::oauth_broker::{
    AuthorizationUrlParams, OAuthCallbackResult, build_authorization_url, generate_oauth_state,
    generate_oidc_nonce, generate_pkce_s256, parse_callback_url,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

/// Errors returned by OAuth flows or credential storage.
#[derive(Debug, Error)]
pub enum OAuthHelperError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("OAuth protocol error: {0}")]
    OAuth(#[from] runtime_net::NetError),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("callback timed out waiting for browser redirect")]
    CallbackTimeout,
    #[error("invalid OAuth input: {0}")]
    InvalidInput(String),
}

/// Stored local CLI credentials persisted to `~/.config/corvus/credentials.json` (`0600`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredentials {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
}

/// Returns the default credentials file path (`$CORVUS_CONFIG_DIR/credentials.json` or
/// `$XDG_CONFIG_HOME/corvus/credentials.json` or `$HOME/.config/corvus/credentials.json`).
#[must_use]
pub fn default_credentials_path() -> PathBuf {
    if let Ok(dir) = std::env::var("CORVUS_CONFIG_DIR") {
        return PathBuf::from(dir).join("credentials.json");
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("corvus").join("credentials.json");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".config")
            .join("corvus")
            .join("credentials.json");
    }
    PathBuf::from(".corvus-credentials.json")
}

/// Loads stored credentials from `path` if the file exists.
pub fn load_credentials(path: &Path) -> Result<Option<StoredCredentials>, OAuthHelperError> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)?;
    let creds = serde_json::from_str(&raw)?;
    Ok(Some(creds))
}

/// Saves credentials to `path` with `0600` permissions on Unix platforms.
pub fn save_credentials(path: &Path, creds: &StoredCredentials) -> Result<(), OAuthHelperError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut json = serde_json::to_string_pretty(creds)?;
    json.push('\n');
    std::fs::write(path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Prepared PKCE S256 OAuth authorization session returned by all 3 OAuth paths.
#[derive(Debug, Clone, Serialize)]
pub struct PreparedOAuthFlow {
    pub mode: String,
    pub authorization_url: String,
    pub redirect_uri: String,
    pub state: String,
    pub code_challenge: String,
    pub instructions: String,
}

/// Builds a PKCE S256 OAuth authorization URL for any of the 3 paths (`loopback`, `manual`, `headless`).
pub fn prepare_pkce_flow(
    mode: &str,
    auth_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
) -> Result<(PreparedOAuthFlow, String), OAuthHelperError> {
    let _auth_url = Url::parse(auth_endpoint)
        .map_err(|e| OAuthHelperError::InvalidInput(format!("invalid auth_endpoint: {e}")))?;
    let _redirect = Url::parse(redirect_uri)
        .map_err(|e| OAuthHelperError::InvalidInput(format!("invalid redirect_uri: {e}")))?;
    let pkce = generate_pkce_s256();
    let state = generate_oauth_state();
    let nonce = generate_oidc_nonce();
    let scope_refs: Vec<&str> = scopes.iter().map(String::as_str).collect();

    let params = AuthorizationUrlParams {
        authorization_endpoint: auth_endpoint,
        client_id,
        redirect_uri,
        scopes: &scope_refs,
        state: &state,
        nonce: Some(&nonce),
        pkce_challenge: &pkce.challenge,
        login_hint: None,
        prompt: None,
        include_granted_scopes: None,
        access_type: None,
    };
    let built_url = build_authorization_url(&params)?;
    let instructions = match mode {
        "loopback" => "Open authorization_url in your browser; mailctl will capture the loopback redirect automatically.".to_owned(),
        "manual" => "Open authorization_url in any browser, approve access, and pass the final redirected URL to --callback-url.".to_owned(),
        _ => "Open authorization_url on a trusted device with a browser or configure an HTTPS relay callback, then store the issued Corvus Bearer token via `mailctl auth set-token`.".to_owned(),
    };

    Ok((
        PreparedOAuthFlow {
            mode: mode.to_owned(),
            authorization_url: built_url.to_string(),
            redirect_uri: redirect_uri.to_owned(),
            state,
            code_challenge: pkce.challenge,
            instructions,
        },
        pkce.verifier,
    ))
}

/// Validates a pasted manual redirect URL against the expected CSRF `state` token.
pub fn parse_manual_callback(
    callback_url: &str,
    expected_state: &str,
) -> Result<OAuthCallbackResult, OAuthHelperError> {
    Ok(parse_callback_url(callback_url, expected_state)?)
}

/// Binds an ephemeral loopback listener (`127.0.0.1:0`) and awaits a single OAuth redirect GET
/// request within `timeout`, returning the parsed authorization code and CSRF state.
pub async fn await_loopback_callback(
    listener: TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<OAuthCallbackResult, OAuthHelperError> {
    let local_addr = listener.local_addr()?;
    let accept_res = tokio::time::timeout(timeout, listener.accept())
        .await
        .map_err(|_| OAuthHelperError::CallbackTimeout)?;
    let (mut stream, _) = accept_res?;

    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    let req_text = String::from_utf8_lossy(&buf[..n]);
    let request_target = req_text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or_else(|| {
            OAuthHelperError::InvalidInput("malformed HTTP callback request".to_owned())
        })?;

    let full_url = format!("http://{local_addr}{request_target}");
    let parsed = parse_callback_url(&full_url, expected_state);

    let (status_line, body) = match &parsed {
        Ok(_) => (
            "HTTP/1.1 200 OK",
            "Corvus authorization complete. You may close this browser tab.",
        ),
        Err(_) => (
            "HTTP/1.1 400 Bad Request",
            "Corvus authorization failed: invalid callback parameters or state mismatch.",
        ),
    };
    let response = format!(
        "{status_line}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;

    Ok(parsed?)
}
