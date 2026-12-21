//! Core REST and offline OAuth command handlers for `mailctl` (`auth`, `policy`,
//! `accounts`, `mail`, `draft`, `approvals`, and `webhooks`).

use std::time::Duration;

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::CliError;
use crate::cli::{
    AccountsCommand, ApprovalsCommand, DraftCommand, MailCommand, OAuthMode, PolicyCommand,
    RedactedString, TriageAction, WebhooksCommand,
};
use crate::client::{ApiClientError, CorvusClient};
use crate::connection::{
    ConnectionOptions, build_path_with_query, non_empty_env, normalize_http_base_url, resolve_token,
};
use crate::oauth::{
    StoredCredentials, await_loopback_callback, parse_manual_callback, prepare_pkce_flow,
    save_credentials,
};

/// Parameters for `mailctl auth login`.
pub(crate) struct AuthLoginParams {
    pub mode: OAuthMode,
    pub auth_endpoint: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub callback_url: Option<RedactedString>,
    pub expected_state: Option<String>,
    pub timeout_secs: u64,
}

pub(crate) fn handle_auth_set_token(
    bearer_token: Option<RedactedString>,
    conn: ConnectionOptions<'_>,
) -> Result<Value, CliError> {
    let raw = resolve_token(
        bearer_token.as_deref().or(conn.token),
        conn.token_file,
        non_empty_env("CORVUS_TOKEN").as_deref(),
        None,
    )?
    .filter(|s| !s.is_empty())
    .ok_or_else(|| {
        CliError::Usage("provide --bearer-token, --token, --token-file, or CORVUS_TOKEN".to_owned())
    })?;

    runtime_net::http_util::validate_auth_token("bearer token", &raw)
        .map_err(|err| CliError::Usage(err.to_string()))?;

    let resolved_url = normalize_http_base_url(&conn.resolve_server_url())?;
    save_credentials(
        conn.creds_path,
        &StoredCredentials {
            server_url: Some(resolved_url.clone()),
            bearer_token: Some(raw),
        },
    )?;
    Ok(json!({
        "saved": true,
        "credentials_file": conn.creds_path.display().to_string(),
        "server_url": resolved_url,
    }))
}

pub(crate) async fn handle_auth_login(params: AuthLoginParams) -> Result<Value, CliError> {
    if let Some(cb) = params.callback_url {
        let state = params.expected_state.ok_or_else(|| {
            CliError::Usage("--expected-state is required with --callback-url".to_owned())
        })?;
        let parsed = parse_manual_callback(&cb, &state)?;
        return Ok(json!({
            "mode": "manual",
            "code": parsed.code,
            "state": parsed.state,
        }));
    }

    match params.mode {
        OAuthMode::Loopback => {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let local_addr = listener.local_addr()?;
            let loopback_uri = format!("http://{local_addr}/callback");
            let (prepared, _verifier) = prepare_pkce_flow(
                "loopback",
                &params.auth_endpoint,
                &params.client_id,
                &loopback_uri,
                &params.scopes,
            )?;
            let cb = await_loopback_callback(
                listener,
                &prepared.state,
                Duration::from_secs(params.timeout_secs),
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
            let mode_name = if params.mode == OAuthMode::Manual {
                "manual"
            } else {
                "headless"
            };
            let (prepared, _verifier) = prepare_pkce_flow(
                mode_name,
                &params.auth_endpoint,
                &params.client_id,
                &params.redirect_uri,
                &params.scopes,
            )?;
            Ok(serde_json::to_value(prepared)?)
        }
    }
}

pub(crate) async fn handle_policy(
    action: PolicyCommand,
    client: &CorvusClient,
) -> Result<Value, ApiClientError> {
    match action {
        PolicyCommand::Get => {
            client
                .request_json(Method::GET, "/v1/policy", None, None)
                .await
        }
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
            client
                .request_json(Method::PUT, "/v1/policy", Some(&body), None)
                .await
        }
    }
}

pub(crate) async fn handle_accounts(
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
        AccountsCommand::Discover {
            email,
            offline_only,
        } => {
            let body = json!({
                "email": email,
                "offline_only": offline_only,
            });
            client
                .request_json(Method::POST, "/v1/providers/discover", Some(&body), None)
                .await
        }
    }
}

pub(crate) async fn handle_mail(
    action: MailCommand,
    client: &CorvusClient,
) -> Result<Value, ApiClientError> {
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
            let mut body = json!({
                "to": to,
                "cc": cc,
                "subject": args.subject,
                "body_markdown": args.body,
                "undo_send_secs": args.undo_send_secs,
            });
            if args.cancel_if_replied {
                body["cancel_if_replied"] = json!(true);
            }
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
            cancel_if_replied,
        } => {
            let mut payload = json!({
                "reply_all": reply_all,
                "body_markdown": body,
            });
            if cancel_if_replied {
                payload["cancel_if_replied"] = json!(true);
            }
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
            cancel_if_replied,
        } => {
            let mut payload = json!({});
            if cancel_if_replied {
                payload["cancel_if_replied"] = json!(true);
            }
            let path = format!(
                "/v1/accounts/{}/drafts/{}/send",
                encode_path_segment(&account),
                encode_path_segment(&draft_id)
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
    }
}

pub(crate) async fn handle_approvals(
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

pub(crate) async fn handle_webhooks(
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
