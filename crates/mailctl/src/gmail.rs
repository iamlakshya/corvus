//! Gmail OAuth 2.0 and REST enrollment command handlers for `mailctl`.

use std::path::Path;

use reqwest::Method;
use runtime_net::encode_path_segment;
use serde_json::{Value, json};

use crate::CliError;
use crate::cli::GmailCommand;
use crate::client::CorvusClient;

/// Dispatches `mailctl gmail <subcommand>` over the `corvusd` HTTP REST API.
pub(crate) async fn handle_gmail(
    action: GmailCommand,
    client: &CorvusClient,
) -> Result<Value, CliError> {
    match action {
        GmailCommand::AuthUrl {
            client_id,
            redirect_uri,
            scopes,
            login_hint,
        } => {
            let body = json!({
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scopes": scopes,
                "login_hint": login_hint,
            });
            Ok(client
                .request_json(
                    Method::POST,
                    "/v1/providers/google/oauth/start",
                    Some(&body),
                    None,
                )
                .await?)
        }
        GmailCommand::Connect {
            account_id,
            client_id,
            client_secret,
            client_secret_file,
            auth_code,
            redirect_uri,
            code_verifier,
            refresh_token,
            refresh_token_file,
            scopes,
            user_id,
            no_verify,
            no_sync,
        } => {
            let resolved_secret =
                resolve_optional_secret(client_secret, client_secret_file.as_deref())?;
            let resolved_refresh =
                resolve_optional_secret(refresh_token, refresh_token_file.as_deref())?;

            let body = json!({
                "client_id": client_id,
                "client_secret": resolved_secret,
                "auth_code": auth_code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
                "refresh_token": resolved_refresh,
                "scopes": scopes,
                "user_id": user_id,
                "verify": !no_verify,
                "sync_now": !no_sync,
            });
            let path = format!(
                "/v1/accounts/{}/gmail/connect",
                encode_path_segment(&account_id)
            );
            Ok(client
                .request_json(Method::POST, &path, Some(&body), None)
                .await?)
        }
        GmailCommand::Disconnect {
            account_id,
            revoke_remote,
        } => {
            let suffix = if revoke_remote {
                "?revoke_remote=true"
            } else {
                ""
            };
            let path = format!(
                "/v1/accounts/{}/gmail/disconnect{suffix}",
                encode_path_segment(&account_id)
            );
            Ok(client
                .request_json(Method::DELETE, &path, None, None)
                .await?)
        }
        GmailCommand::Watch {
            account_id,
            topic_name,
            label_ids,
            label_filter_behavior,
        } => {
            let body = json!({
                "topic_name": topic_name,
                "label_ids": label_ids,
                "label_filter_behavior": label_filter_behavior,
            });
            let path = format!(
                "/v1/accounts/{}/gmail/watch",
                encode_path_segment(&account_id)
            );
            Ok(client
                .request_json(Method::POST, &path, Some(&body), None)
                .await?)
        }
    }
}

fn resolve_optional_secret(
    inline: Option<String>,
    file_path: Option<&Path>,
) -> Result<Option<String>, CliError> {
    if let Some(path) = file_path {
        let content = std::fs::read_to_string(path)?;
        let trimmed = content.trim().to_owned();
        if trimmed.is_empty() {
            return Err(CliError::Usage(format!(
                "secret file '{}' is empty",
                path.display()
            )));
        }
        return Ok(Some(trimmed));
    }
    Ok(inline
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}
