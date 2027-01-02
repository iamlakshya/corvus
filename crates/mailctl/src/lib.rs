#![forbid(unsafe_code)]

//! `crates/mailctl` — Corvus operator & automation CLI.
//!
//! Strictly database-agnostic: talks exclusively to the `corvusd` HTTP/SSE API.

pub mod cli;
pub mod client;
pub mod connection;
pub mod format;
mod gmail;
mod handlers;
pub mod jq;
pub mod mcp_bridge;
pub mod oauth;
mod sse;

use std::io::Write;

use clap::CommandFactory;
use clap_complete::generate;
use reqwest::Method;
use serde_json::{Value, json};
use thiserror::Error;

pub use cli::{
    AccountsCommand, ApprovalsCommand, AuthCommand, Cli, Command, DraftCommand, EventsCommand,
    GmailCommand, MailCommand, OAuthMode, PolicyCommand, RedactedString, SendArgs, TriageAction,
    WebhooksCommand,
};
pub use client::{
    ApiClientError, CorvusClient, EXIT_AUTH_OR_POLICY, EXIT_CONFLICT_OR_RATE_LIMIT, EXIT_NOT_FOUND,
    EXIT_OK, EXIT_SERVER_OR_TRANSPORT, EXIT_USAGE_OR_VALIDATION,
};
pub use connection::ConnectionOptions;
pub use format::{OutputFormat, render_value, render_values};
pub use jq::{JqError, eval_jq};
pub use mcp_bridge::{run_mcp_stdio_bridge, run_mcp_stdio_bridge_on_io};
pub use oauth::{
    OAuthHelperError, PreparedOAuthFlow, StoredCredentials, await_loopback_callback,
    default_credentials_path, load_credentials, parse_manual_callback, prepare_pkce_flow,
    save_credentials,
};

/// Top-level CLI execution error with deterministic POSIX exit code mapping.
#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    Client(#[from] ApiClientError),
    #[error(transparent)]
    Jq(#[from] JqError),
    #[error(transparent)]
    OAuth(#[from] OAuthHelperError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("usage error: {0}")]
    Usage(String),
}

impl CliError {
    /// Returns the deterministic POSIX exit code for this failure.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Client(err) => err.exit_code(),
            Self::Jq(_) | Self::Usage(_) => EXIT_USAGE_OR_VALIDATION,
            Self::OAuth(_) | Self::Io(_) | Self::Json(_) => EXIT_SERVER_OR_TRANSPORT,
        }
    }
}

pub(crate) enum CommandOutcome {
    Done,
    Json(Value),
}

fn connect_client(conn: ConnectionOptions<'_>) -> Result<(String, CorvusClient), CliError> {
    let (resolved_url, resolved_token) = conn.resolve()?;
    let client = CorvusClient::new(resolved_url.clone(), resolved_token)?;
    Ok((resolved_url, client))
}

/// Executes a parsed [`Cli`] command, writing formatted (and optionally `--jq` filtered) output to `out`.
pub async fn run_cli(cli: Cli, out: &mut dyn Write) -> Result<u8, CliError> {
    let Cli {
        url,
        token,
        token_file,
        credentials_file,
        output,
        jq,
        command,
    } = cli;
    let creds_path = credentials_file.unwrap_or_else(default_credentials_path);
    let conn = ConnectionOptions {
        creds_path: &creds_path,
        url: url.as_deref(),
        token: token.as_deref(),
        token_file: token_file.as_deref(),
    };

    let outcome = match command {
        Command::Completion { shell } => {
            let mut cmd = Cli::command();
            generate(shell, &mut cmd, "mailctl", out);
            CommandOutcome::Done
        }
        Command::Auth {
            action: AuthCommand::SetToken { bearer_token },
        } => CommandOutcome::Json(handlers::handle_auth_set_token(bearer_token, conn)?),
        Command::Auth {
            action:
                AuthCommand::Login {
                    mode,
                    auth_endpoint,
                    client_id,
                    redirect_uri,
                    scopes,
                    callback_url,
                    expected_state,
                    timeout_secs,
                },
        } => CommandOutcome::Json(
            handlers::handle_auth_login(handlers::AuthLoginParams {
                mode,
                auth_endpoint,
                client_id,
                redirect_uri,
                scopes,
                callback_url,
                expected_state,
                timeout_secs,
            })
            .await?,
        ),
        Command::Auth {
            action: AuthCommand::Whoami,
        } => {
            let (_, client) = connect_client(conn)?;
            CommandOutcome::Json(
                client
                    .request_json(Method::GET, "/v1/capabilities", None, None)
                    .await?,
            )
        }
        Command::Mcp => {
            let (resolved_url, resolved_token) = conn.resolve()?;
            mcp_bridge::run_mcp_stdio_bridge(&resolved_url, resolved_token.as_deref()).await?;
            CommandOutcome::Done
        }
        Command::Events {
            action:
                EventsCommand::Watch {
                    after_seq,
                    account,
                    event_types,
                    max_events,
                },
        } => {
            let (_, client) = connect_client(conn)?;
            let _ = client
                .watch_events(
                    after_seq,
                    account.as_deref(),
                    event_types.as_deref(),
                    max_events,
                    out,
                )
                .await?;
            CommandOutcome::Done
        }
        Command::Status => {
            let (_, client) = connect_client(conn)?;
            let healthz = client
                .request_json(Method::GET, "/healthz", None, None)
                .await?;
            let readyz = client
                .request_json(Method::GET, "/readyz", None, None)
                .await?;
            CommandOutcome::Json(json!({ "healthz": healthz, "readyz": readyz }))
        }
        Command::Policy { action } => {
            let (_, client) = connect_client(conn)?;
            CommandOutcome::Json(handlers::handle_policy(action, &client).await?)
        }
        Command::Accounts { action } => {
            let (_, client) = connect_client(conn)?;
            CommandOutcome::Json(handlers::handle_accounts(action, &client).await?)
        }
        Command::Gmail { action } => {
            let (_, client) = connect_client(conn)?;
            CommandOutcome::Json(gmail::handle_gmail(action, &client).await?)
        }
        Command::Mail { action } => {
            let (_, client) = connect_client(conn)?;
            CommandOutcome::Json(handlers::handle_mail(action, &client).await?)
        }
        Command::Approvals { action } => {
            let (_, client) = connect_client(conn)?;
            CommandOutcome::Json(handlers::handle_approvals(action, &client).await?)
        }
        Command::Webhooks { action } => {
            let (_, client) = connect_client(conn)?;
            CommandOutcome::Json(handlers::handle_webhooks(action, &client).await?)
        }
    };

    let value = match outcome {
        CommandOutcome::Done => return Ok(EXIT_OK),
        CommandOutcome::Json(value) => value,
    };
    let projected = match jq.as_deref() {
        Some(expr) => eval_jq(expr, &value)?,
        None => vec![value],
    };
    let rendered = render_values(&projected, output)?;
    connection::write_output_line(out, &rendered)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[test]
    fn webhook_create_target_url_does_not_shadow_global_server_url()
    -> Result<(), Box<dyn std::error::Error>> {
        let parsed = Cli::try_parse_from([
            "mailctl",
            "--url",
            "http://127.0.0.1:8080",
            "webhooks",
            "create",
            "--target-url",
            "https://hooks.example.com/corvus",
            "--event",
            "message.sent",
        ])?;

        assert_eq!(parsed.url.as_deref(), Some("http://127.0.0.1:8080"));
        match parsed.command {
            Command::Webhooks {
                action: WebhooksCommand::Create { target_url, .. },
            } => assert_eq!(target_url, "https://hooks.example.com/corvus"),
            other => return Err(format!("unexpected command: {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn gmail_and_account_sync_commands_parse_cleanly() -> Result<(), Box<dyn std::error::Error>> {
        let parsed = Cli::try_parse_from([
            "mailctl",
            "gmail",
            "connect",
            "acc_123",
            "--client-id",
            "cid.apps.googleusercontent.com",
            "--auth-code",
            "code_xyz",
            "--redirect-uri",
            "http://127.0.0.1:8787/callback",
            "--code-verifier",
            "verifier_abc",
        ])?;
        assert!(matches!(
            parsed.command,
            Command::Gmail {
                action: GmailCommand::Connect { .. }
            }
        ));
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("code_xyz") && !dbg.contains("verifier_abc"));

        let sync_cmd = Cli::try_parse_from(["mailctl", "accounts", "sync", "acc_123"])?;
        assert!(matches!(
            sync_cmd.command,
            Command::Accounts {
                action: AccountsCommand::Sync { .. }
            }
        ));
        Ok(())
    }
}
