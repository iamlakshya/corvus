#![forbid(unsafe_code)]

//! `crates/mailctl` — Corvus operator & automation CLI.
//!
//! Strictly database-agnostic: talks exclusively to the `corvusd` HTTP/SSE API.

pub mod cli;
pub mod client;
pub mod format;
pub mod jq;
pub mod oauth;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::CommandFactory;
use clap_complete::generate;
use reqwest::Method;
use runtime_net::encode_path_segment;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpListener;

pub use cli::{
    AccountsCommand, ApprovalsCommand, AuthCommand, Cli, Command, DraftCommand, EventsCommand,
    MailCommand, OAuthMode, PolicyCommand, SendArgs, TriageAction, WebhooksCommand,
};
pub use client::{
    ApiClientError, CorvusClient, EXIT_AUTH_OR_POLICY, EXIT_CONFLICT_OR_RATE_LIMIT, EXIT_NOT_FOUND,
    EXIT_OK, EXIT_SERVER_OR_TRANSPORT, EXIT_USAGE_OR_VALIDATION,
};
pub use format::{OutputFormat, render_value, render_values};
pub use jq::{JqError, eval_jq};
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

/// Executes a parsed [`Cli`] command, writing formatted (and optionally `--jq` filtered) output to `out`.
pub async fn run_cli(cli: Cli, out: &mut dyn Write) -> Result<u8, CliError> {
    let creds_path = cli
        .credentials_file
        .clone()
        .unwrap_or_else(default_credentials_path);

    if let Command::Completion { shell } = cli.command {
        let mut cmd = Cli::command();
        generate(shell, &mut cmd, "mailctl", out);
        return Ok(EXIT_OK);
    }

    let (resolved_url, resolved_token) = resolve_connection(&cli, &creds_path)?;
    let client = CorvusClient::new(resolved_url.clone(), resolved_token.clone())?;

    if let Command::Events {
        action:
            EventsCommand::Watch {
                after_seq,
                account,
                event_types,
                max_events,
            },
    } = cli.command
    {
        let _ = client
            .watch_events(
                after_seq,
                account.as_deref(),
                event_types.as_deref(),
                max_events,
                out,
            )
            .await?;
        return Ok(EXIT_OK);
    }

    let fallback_token = cli.token.clone();
    let fallback_token_file = cli.token_file.clone();
    let value = dispatch_command(
        cli.command,
        &client,
        &resolved_url,
        &creds_path,
        fallback_token,
        fallback_token_file,
    )
    .await?;
    let projected = match cli.jq.as_deref() {
        Some(expr) => eval_jq(expr, &value)?,
        None => vec![value],
    };
    let rendered = render_values(&projected, cli.output)?;
    match out
        .write_all(rendered.as_bytes())
        .and_then(|()| out.flush())
    {
        Ok(()) => Ok(EXIT_OK),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(EXIT_OK),
        Err(err) => Err(CliError::Io(err)),
    }
}

async fn dispatch_command(
    command: Command,
    client: &CorvusClient,
    resolved_url: &str,
    creds_path: &Path,
    fallback_token: Option<String>,
    fallback_token_file: Option<PathBuf>,
) -> Result<Value, CliError> {
    match command {
        Command::Auth { action } => {
            handle_auth(
                action,
                client,
                resolved_url,
                creds_path,
                fallback_token,
                fallback_token_file,
            )
            .await
        }
        Command::Status => {
            let healthz = client
                .request_json(Method::GET, "/healthz", None, None)
                .await?;
            let readyz = client
                .request_json(Method::GET, "/readyz", None, None)
                .await?;
            Ok(json!({ "healthz": healthz, "readyz": readyz }))
        }
        Command::Policy { action } => match action {
            PolicyCommand::Get => Ok(client
                .request_json(Method::GET, "/v1/policy", None, None)
                .await?),
            PolicyCommand::Set {
                preset,
                allow_extra,
                forbid,
            } => {
                let body = json!({
                    "preset": preset,
                    "allow_extra": allow_extra,
                    "forbid": forbid,
                });
                Ok(client
                    .request_json(Method::PUT, "/v1/policy", Some(&body), None)
                    .await?)
            }
        },
        Command::Accounts { action } => Ok(handle_accounts(action, client).await?),
        Command::Mail { action } => Ok(handle_mail(action, client).await?),
        Command::Approvals { action } => Ok(handle_approvals(action, client).await?),
        Command::Webhooks { action } => Ok(handle_webhooks(action, client).await?),
        Command::Events { .. } | Command::Completion { .. } => Ok(Value::Null),
    }
}

async fn handle_auth(
    action: AuthCommand,
    client: &CorvusClient,
    resolved_url: &str,
    creds_path: &Path,
    fallback_token: Option<String>,
    fallback_token_file: Option<PathBuf>,
) -> Result<Value, CliError> {
    match action {
        AuthCommand::Whoami => Ok(client
            .request_json(Method::GET, "/v1/capabilities", None, None)
            .await?),
        AuthCommand::SetToken { bearer_token } => {
            let raw = bearer_token
                .or(fallback_token)
                .or_else(|| {
                    fallback_token_file
                        .as_ref()
                        .and_then(|p| std::fs::read_to_string(p).ok())
                        .map(|s| s.trim().to_owned())
                })
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CliError::Usage(
                        "provide --bearer-token, --token, --token-file, or CORVUS_TOKEN".to_owned(),
                    )
                })?;

            save_credentials(
                creds_path,
                &StoredCredentials {
                    server_url: Some(resolved_url.to_owned()),
                    bearer_token: Some(raw),
                },
            )?;
            Ok(json!({
                "saved": true,
                "credentials_file": creds_path.display().to_string(),
                "server_url": resolved_url,
            }))
        }
        AuthCommand::Login {
            mode,
            auth_endpoint,
            client_id,
            redirect_uri,
            scopes,
            callback_url,
            expected_state,
            timeout_secs,
        } => {
            if let Some(cb) = callback_url {
                let state = expected_state.ok_or_else(|| {
                    CliError::Usage("--expected-state is required with --callback-url".to_owned())
                })?;
                let parsed = parse_manual_callback(&cb, &state)?;
                return Ok(json!({
                    "mode": "manual",
                    "code": parsed.code,
                    "state": parsed.state,
                }));
            }

            match mode {
                OAuthMode::Loopback => {
                    let listener = TcpListener::bind("127.0.0.1:0").await?;
                    let local_addr = listener.local_addr()?;
                    let loopback_uri = format!("http://{local_addr}/callback");
                    let (prepared, _verifier) = prepare_pkce_flow(
                        "loopback",
                        &auth_endpoint,
                        &client_id,
                        &loopback_uri,
                        &scopes,
                    )?;
                    let cb = await_loopback_callback(
                        listener,
                        &prepared.state,
                        Duration::from_secs(timeout_secs),
                    )
                    .await?;
                    Ok(json!({
                        "mode": "loopback",
                        "authorization_url": prepared.authorization_url,
                        "redirect_uri": prepared.redirect_uri,
                        "code": cb.code,
                        "state": cb.state,
                    }))
                }
                OAuthMode::Manual | OAuthMode::Headless => {
                    let mode_name = if mode == OAuthMode::Manual {
                        "manual"
                    } else {
                        "headless"
                    };
                    let (prepared, _verifier) = prepare_pkce_flow(
                        mode_name,
                        &auth_endpoint,
                        &client_id,
                        &redirect_uri,
                        &scopes,
                    )?;
                    Ok(serde_json::to_value(prepared)?)
                }
            }
        }
    }
}

async fn handle_accounts(
    action: AccountsCommand,
    client: &CorvusClient,
) -> Result<Value, ApiClientError> {
    match action {
        AccountsCommand::List { profile_id } => {
            let path =
                build_path_with_query("/v1/accounts", &[("profile_id", profile_id.as_deref())]);
            client.request_json(Method::GET, &path, None, None).await
        }
        AccountsCommand::Get { id } => {
            let path = format!("/v1/accounts/{}", encode_path_segment(&id));
            client.request_json(Method::GET, &path, None, None).await
        }
        AccountsCommand::Create {
            display_name,
            email,
            provider_hint,
            preset,
        } => {
            let mut body = json!({
                "display_name": display_name,
                "primary_email": email,
                "provider_hint": provider_hint,
            });
            if let Some(p) = preset {
                body["policy"] = json!({ "preset": p, "allow_extra": [], "forbid": [] });
            }
            client
                .request_json(Method::POST, "/v1/accounts", Some(&body), None)
                .await
        }
        AccountsCommand::Delete { id } => {
            let path = format!("/v1/accounts/{}", encode_path_segment(&id));
            client.request_json(Method::DELETE, &path, None, None).await
        }
    }
}

async fn handle_mail(action: MailCommand, client: &CorvusClient) -> Result<Value, ApiClientError> {
    match action {
        MailCommand::List {
            account,
            container,
            threads,
            limit,
        } => {
            let resource = if threads { "threads" } else { "messages" };
            let limit_str = limit.map(|l| l.to_string());
            let path = build_path_with_query(
                &format!("/v1/accounts/{}/{resource}", encode_path_segment(&account)),
                &[
                    ("container_id", container.as_deref()),
                    ("limit", limit_str.as_deref()),
                ],
            );
            client.request_json(Method::GET, &path, None, None).await
        }
        MailCommand::Read {
            account,
            message_id,
        } => {
            let path = format!(
                "/v1/accounts/{}/messages/{}",
                encode_path_segment(&account),
                encode_path_segment(&message_id)
            );
            client.request_json(Method::GET, &path, None, None).await
        }
        MailCommand::Context { account, thread_id } => {
            let path = format!(
                "/v1/accounts/{}/threads/{}/context",
                encode_path_segment(&account),
                encode_path_segment(&thread_id)
            );
            client.request_json(Method::GET, &path, None, None).await
        }
        MailCommand::Send(args) => {
            let to: Vec<Value> = args
                .to
                .into_iter()
                .map(|a| json!({ "address": a }))
                .collect();
            let cc: Vec<Value> = args
                .cc
                .into_iter()
                .map(|a| json!({ "address": a }))
                .collect();
            let body = json!({
                "to": to,
                "cc": cc,
                "subject": args.subject,
                "body_markdown": args.body,
                "undo_send_secs": args.undo_send_secs,
            });
            let path = format!(
                "/v1/accounts/{}/messages/send",
                encode_path_segment(&args.account)
            );
            client
                .request_json(
                    Method::POST,
                    &path,
                    Some(&body),
                    args.idempotency_key.as_deref(),
                )
                .await
        }
        MailCommand::Reply {
            account,
            message_id,
            body,
            reply_all,
            idempotency_key,
        } => {
            let payload = json!({
                "reply_all": reply_all,
                "body_markdown": body,
            });
            let path = format!(
                "/v1/accounts/{}/messages/{}/reply",
                encode_path_segment(&account),
                encode_path_segment(&message_id)
            );
            client
                .request_json(
                    Method::POST,
                    &path,
                    Some(&payload),
                    idempotency_key.as_deref(),
                )
                .await
        }
        MailCommand::Draft { action } => handle_draft(action, client).await,
        MailCommand::Triage {
            account,
            message_id,
            action,
        } => {
            let (method, suffix, payload) = match action {
                TriageAction::Read => (Method::POST, "read", Some(json!({ "read": true }))),
                TriageAction::Unread => (Method::POST, "read", Some(json!({ "read": false }))),
                TriageAction::Star => (Method::POST, "star", Some(json!({ "starred": true }))),
                TriageAction::Unstar => (Method::POST, "star", Some(json!({ "starred": false }))),
                TriageAction::Archive => (Method::POST, "archive", None),
                TriageAction::Trash => (Method::POST, "trash", None),
                TriageAction::Spam => (Method::POST, "spam", None),
                TriageAction::Purge => (Method::DELETE, "purge", None),
            };
            let path = format!(
                "/v1/accounts/{}/messages/{}/{suffix}",
                encode_path_segment(&account),
                encode_path_segment(&message_id)
            );
            client
                .request_json(method, &path, payload.as_ref(), None)
                .await
        }
        MailCommand::Undo { audit_id } => {
            let path = format!("/v1/audit/{}/undo", encode_path_segment(&audit_id));
            client.request_json(Method::POST, &path, None, None).await
        }
    }
}

async fn handle_draft(
    action: DraftCommand,
    client: &CorvusClient,
) -> Result<Value, ApiClientError> {
    match action {
        DraftCommand::List { account } => {
            let path = format!("/v1/accounts/{}/drafts", encode_path_segment(&account));
            client.request_json(Method::GET, &path, None, None).await
        }
        DraftCommand::Create {
            account,
            to,
            subject,
            body,
        } => {
            let recipients: Vec<Value> = to.into_iter().map(|a| json!({ "address": a })).collect();
            let payload = json!({
                "to": recipients,
                "subject": subject,
                "body_markdown": body,
            });
            let path = format!("/v1/accounts/{}/drafts", encode_path_segment(&account));
            client
                .request_json(Method::POST, &path, Some(&payload), None)
                .await
        }
        DraftCommand::Update {
            account,
            draft_id,
            subject,
            body,
        } => {
            let payload = json!({
                "subject": subject,
                "body_markdown": body,
            });
            let path = format!(
                "/v1/accounts/{}/drafts/{}",
                encode_path_segment(&account),
                encode_path_segment(&draft_id)
            );
            client
                .request_json(Method::PATCH, &path, Some(&payload), None)
                .await
        }
        DraftCommand::Delete { account, draft_id } => {
            let path = format!(
                "/v1/accounts/{}/drafts/{}",
                encode_path_segment(&account),
                encode_path_segment(&draft_id)
            );
            client.request_json(Method::DELETE, &path, None, None).await
        }
        DraftCommand::Send {
            account,
            draft_id,
            idempotency_key,
        } => {
            let path = format!(
                "/v1/accounts/{}/drafts/{}/send",
                encode_path_segment(&account),
                encode_path_segment(&draft_id)
            );
            client
                .request_json(
                    Method::POST,
                    &path,
                    Some(&json!({})),
                    idempotency_key.as_deref(),
                )
                .await
        }
    }
}

async fn handle_approvals(
    action: ApprovalsCommand,
    client: &CorvusClient,
) -> Result<Value, ApiClientError> {
    match action {
        ApprovalsCommand::List { status, account } => {
            let path = build_path_with_query(
                "/v1/approvals",
                &[
                    ("status", status.as_deref()),
                    ("account_id", account.as_deref()),
                ],
            );
            client.request_json(Method::GET, &path, None, None).await
        }
        ApprovalsCommand::Approve { id, note } => {
            let path = format!("/v1/approvals/{}/approve", encode_path_segment(&id));
            client
                .request_json(
                    Method::POST,
                    &path,
                    Some(&json!({ "review_note": note })),
                    None,
                )
                .await
        }
        ApprovalsCommand::Reject { id, note } => {
            let path = format!("/v1/approvals/{}/reject", encode_path_segment(&id));
            client
                .request_json(
                    Method::POST,
                    &path,
                    Some(&json!({ "review_note": note })),
                    None,
                )
                .await
        }
    }
}

async fn handle_webhooks(
    action: WebhooksCommand,
    client: &CorvusClient,
) -> Result<Value, ApiClientError> {
    match action {
        WebhooksCommand::List => {
            client
                .request_json(Method::GET, "/v1/webhooks", None, None)
                .await
        }
        WebhooksCommand::Create {
            url,
            events,
            accounts,
            mode,
            filter,
        } => {
            let payload = json!({
                "url": url,
                "event_types": events,
                "account_ids": accounts,
                "payload_mode": mode,
                "filter_expr": filter,
                "enabled": true,
            });
            client
                .request_json(Method::POST, "/v1/webhooks", Some(&payload), None)
                .await
        }
        WebhooksCommand::Delete { id } => {
            let path = format!("/v1/webhooks/{}", encode_path_segment(&id));
            client.request_json(Method::DELETE, &path, None, None).await
        }
        WebhooksCommand::RotateSecret { id } => {
            let path = format!("/v1/webhooks/{}/rotate-secret", encode_path_segment(&id));
            client.request_json(Method::POST, &path, None, None).await
        }
    }
}

fn build_path_with_query(path: &str, params: &[(&str, Option<&str>)]) -> String {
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

fn resolve_connection(cli: &Cli, creds_path: &Path) -> Result<(String, Option<String>), CliError> {
    let saved = load_credentials(creds_path)?;
    let url = if cli.url != "http://127.0.0.1:8080" {
        cli.url.clone()
    } else {
        saved
            .as_ref()
            .and_then(|c| c.server_url.clone())
            .unwrap_or_else(|| cli.url.clone())
    };

    let token = if let Some(tok) = &cli.token {
        Some(tok.clone())
    } else if let Some(path) = &cli.token_file {
        let content = std::fs::read_to_string(path)?;
        let trimmed = content.trim().to_owned();
        (!trimmed.is_empty()).then_some(trimmed)
    } else {
        saved.and_then(|c| c.bearer_token)
    };

    Ok((url, token))
}
