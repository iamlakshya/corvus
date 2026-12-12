#![forbid(unsafe_code)]

//! `crates/mailctl` — Corvus operator & automation CLI.
//!
//! Strictly database-agnostic: talks exclusively to the `corvusd` HTTP/SSE API.

mod agent;
pub mod agent_cli;
mod agent_helpers;
pub mod agent_hook;
mod agent_hook_format;
pub mod agent_sessions;
pub mod cli;
pub mod client;
pub mod format;
mod gmail;
pub mod jq;
pub mod mcp_bridge;
pub mod oauth;
pub mod plugin_install;
pub mod spotlight;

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

pub use agent_cli::{
    AgentA2aCommand, AgentA2aSendArgs, AgentChannelCommand, AgentCommand, AgentEnableArgs,
    AgentHookArgs, AgentHookEvent, AgentReconcileArgs, AgentRuntimeArg, AgentSendArgs,
    PluginCommand, PluginScope, PluginTarget,
};
pub use agent_hook::{
    BoundSession, default_sessions_path, format_context_injection, format_passive_unread_summary,
    format_resume_digest_summary, load_session_store, remove_bound_session_by_key,
    remove_bound_session_by_mailbox_id, run_agent_hook_with_input, run_agent_reconcile,
    save_session_store, session_binding_key, update_notified_delivery_ids, upsert_bound_session,
};
pub use cli::{
    AccountsCommand, ApprovalsCommand, AuthCommand, Cli, Command, DraftCommand, EventsCommand,
    GmailCommand, MailCommand, OAuthMode, PolicyCommand, SendArgs, TriageAction, WebhooksCommand,
};
pub use client::{
    ApiClientError, CorvusClient, EXIT_AUTH_OR_POLICY, EXIT_CONFLICT_OR_RATE_LIMIT, EXIT_GONE,
    EXIT_NOT_FOUND, EXIT_OK, EXIT_SERVER_OR_TRANSPORT, EXIT_USAGE_OR_VALIDATION,
};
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

/// Executes a parsed [`Cli`] command, writing formatted (and optionally `--jq` filtered) output to `out`.
pub async fn run_cli(cli: Cli, out: &mut dyn Write) -> Result<u8, CliError> {
    let Cli {
        url,
        token,
        token_file,
        credentials_file,
        output,
        jq,
        spotlight,
        no_spotlight,
        command,
    } = cli;
    let spotlight_enabled = spotlight::resolve_spotlight_enabled(spotlight, no_spotlight);
    let explicit_creds_file = credentials_file.clone();
    let creds_path = credentials_file.unwrap_or_else(default_credentials_path);

    if let Command::Completion { shell } = command {
        let mut cmd = Cli::command();
        generate(shell, &mut cmd, "mailctl", out);
        return Ok(EXIT_OK);
    }

    if let Command::AgentHook(args) = command {
        let sessions_path =
            resolve_sessions_path(args.sessions_file.clone(), explicit_creds_file.as_deref());
        return agent_hook::run_agent_hook(
            args,
            &sessions_path,
            &creds_path,
            url.as_deref(),
            token.as_deref(),
            token_file.as_deref(),
            out,
        )
        .await;
    }

    let value = match command {
        Command::Auth {
            action: action @ (AuthCommand::SetToken { .. } | AuthCommand::Login { .. }),
        } => {
            handle_offline_auth(
                action,
                url.as_deref(),
                token.as_deref(),
                token_file.as_deref(),
                &creds_path,
            )
            .await?
        }
        Command::Plugin { action } => {
            let saved_url = load_credentials(&creds_path)
                .ok()
                .flatten()
                .and_then(|c| c.server_url)
                .filter(|u| !u.is_empty());
            let default_url = resolve_server_url(
                url.as_deref(),
                non_empty_env("CORVUS_URL").as_deref(),
                saved_url.as_deref(),
            );
            plugin_install::handle_plugin(action, &default_url)?
        }
        command => {
            let (resolved_url, resolved_token) = resolve_connection(
                url.as_deref(),
                token.as_deref(),
                token_file.as_deref(),
                &creds_path,
            )?;

            if let Command::Mcp { runtime } = command {
                mcp_bridge::run_mcp_stdio_bridge(&resolved_url, resolved_token.as_deref(), runtime)
                    .await?;
                return Ok(EXIT_OK);
            }

            let client = CorvusClient::new(resolved_url.clone(), resolved_token)?;

            if let Command::Events {
                action:
                    EventsCommand::Watch {
                        after_seq,
                        account,
                        event_types,
                        max_events,
                    },
            } = command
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

            if let Command::Agent {
                action:
                    AgentCommand::Watch {
                        mailbox_id,
                        swarm_id,
                        after_seq,
                        max_events,
                    },
            } = command
            {
                let watch_spotlight =
                    spotlight_enabled.then_some(spotlight::SpotlightTarget::ExternalJson);
                let _ = client
                    .watch_agent_events_with_spotlight(
                        mailbox_id.as_deref(),
                        swarm_id.as_deref(),
                        after_seq,
                        max_events,
                        watch_spotlight,
                        out,
                    )
                    .await?;
                return Ok(EXIT_OK);
            }

            let sessions_path = resolve_sessions_path(None, explicit_creds_file.as_deref());
            dispatch_command(
                command,
                &client,
                &resolved_url,
                &sessions_path,
                spotlight_enabled,
            )
            .await?
        }
    };
    let projected = match jq.as_deref() {
        Some(expr) => eval_jq(expr, &value)?,
        None => vec![value],
    };
    let rendered = render_values(&projected, output)?;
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
    server_url: &str,
    sessions_path: &Path,
    spotlight_enabled: bool,
) -> Result<Value, CliError> {
    match command {
        Command::Auth {
            action: AuthCommand::Whoami,
        } => Ok(client
            .request_json(Method::GET, "/v1/capabilities", None, None)
            .await?),
        Command::Auth { .. } => Ok(Value::Null),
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
        Command::Gmail { action } => gmail::handle_gmail(action, client).await,
        Command::Mail { action } => Ok(handle_mail(action, client).await?),
        Command::Approvals { action } => Ok(handle_approvals(action, client).await?),
        Command::Webhooks { action } => Ok(handle_webhooks(action, client).await?),
        Command::Agent { action } => {
            agent::handle_agent(action, client, server_url, sessions_path, spotlight_enabled).await
        }
        Command::AgentReconcile(args) => {
            let effective_path = args
                .sessions_file
                .clone()
                .unwrap_or_else(|| sessions_path.to_path_buf());
            agent_hook::run_agent_reconcile(args, client, &effective_path).await
        }
        Command::AgentHook(_)
        | Command::Plugin { .. }
        | Command::Mcp { .. }
        | Command::Events { .. }
        | Command::Completion { .. } => Ok(Value::Null),
    }
}

async fn handle_offline_auth(
    action: AuthCommand,
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
    creds_path: &Path,
) -> Result<Value, CliError> {
    match action {
        AuthCommand::Whoami => Ok(Value::Null),
        AuthCommand::SetToken { bearer_token } => {
            let env_token = non_empty_env("CORVUS_TOKEN");
            let raw = if let Some(tok) = bearer_token {
                Some(tok)
            } else if let Some(tok) = cli_token {
                Some(tok.to_owned())
            } else if let Some(path) = cli_token_file {
                Some(std::fs::read_to_string(path)?.trim().to_owned())
            } else {
                env_token
            }
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CliError::Usage(
                    "provide --bearer-token, --token, --token-file, or CORVUS_TOKEN".to_owned(),
                )
            })?;

            runtime_net::http_util::validate_auth_token("bearer token", &raw)
                .map_err(|err| CliError::Usage(err.to_string()))?;

            let stored_url = load_credentials(creds_path)
                .ok()
                .flatten()
                .and_then(|c| c.server_url)
                .filter(|u| !u.is_empty());
            let candidate_url = resolve_server_url(
                cli_url,
                non_empty_env("CORVUS_URL").as_deref(),
                stored_url.as_deref(),
            );
            let parsed_url = runtime_net::http_util::parse_http_base_url(candidate_url.trim())
                .map_err(|err| CliError::Usage(err.to_string()))?;
            let resolved_url = parsed_url.as_str().trim_end_matches('/').to_owned();

            save_credentials(
                creds_path,
                &StoredCredentials {
                    server_url: Some(resolved_url.clone()),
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
        AccountsCommand::Sync { id } => {
            let path = format!("/v1/accounts/{}/sync", encode_path_segment(&id));
            client.request_json(Method::POST, &path, None, None).await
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
            target_url,
            events,
            accounts,
            mode,
            filter,
        } => {
            let payload = json!({
                "url": target_url,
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

const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8080";

pub(crate) fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn resolve_server_url(
    cli_url: Option<&str>,
    env_url: Option<&str>,
    saved_url: Option<&str>,
) -> String {
    resolve_server_url_with_fallback(cli_url, env_url, None, saved_url)
}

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

fn resolve_token(
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
    env_token: Option<&str>,
    saved_token: Option<&str>,
) -> Result<Option<String>, CliError> {
    if let Some(tok) = cli_token {
        return Ok(Some(tok.to_owned()));
    }
    if let Some(path) = cli_token_file {
        let content = std::fs::read_to_string(path)?;
        let trimmed = content.trim().to_owned();
        return Ok((!trimmed.is_empty()).then_some(trimmed));
    }
    if let Some(tok) = env_token {
        return Ok(Some(tok.to_owned()));
    }
    Ok(saved_token.map(str::to_owned))
}

pub(crate) fn resolve_connection(
    cli_url: Option<&str>,
    cli_token: Option<&str>,
    cli_token_file: Option<&Path>,
    creds_path: &Path,
) -> Result<(String, Option<String>), CliError> {
    resolve_connection_with_fallback(cli_url, None, cli_token, cli_token_file, creds_path)
}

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

fn resolve_sessions_path(explicit: Option<PathBuf>, creds_file: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    if let Some(creds) = creds_file
        && let Some(parent) = creds.parent()
        && !parent.as_os_str().is_empty()
    {
        return parent.join("agent-sessions.json");
    }
    agent_hook::default_sessions_path()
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
    fn precedence_gives_explicit_flags_priority_over_env_and_saved_creds()
    -> Result<(), Box<dyn std::error::Error>> {
        // Explicit --url http://127.0.0.1:8080 overrides saved URL.
        assert_eq!(
            resolve_server_url(
                Some("http://127.0.0.1:8080"),
                Some("https://env.example.com"),
                Some("https://saved.example.com"),
            ),
            "http://127.0.0.1:8080"
        );
        // Env overrides saved URL when CLI flag is absent.
        assert_eq!(
            resolve_server_url(
                None,
                Some("https://env.example.com"),
                Some("https://saved.example.com"),
            ),
            "https://env.example.com"
        );
        // Explicit --token-file overrides CORVUS_TOKEN env var.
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
