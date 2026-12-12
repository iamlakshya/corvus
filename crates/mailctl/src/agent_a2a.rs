//! Command handlers for `mailctl agent a2a <discover|send>` over the `corvusd` A2A v1.0 proxy.

use reqwest::Method;
use serde::Serialize;
use serde_json::Value;

use crate::CliError;
use crate::agent_cli::{AgentA2aCommand, AgentA2aSendArgs};
use crate::agent_helpers::read_optional_bearer_token_file;
use crate::client::CorvusClient;
use crate::connection::normalize_http_base_url;
use crate::spotlight::{SpotlightTarget, spotlight_agent_json_output};

#[derive(Serialize)]
struct A2aDiscoverRequest {
    agent_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    bearer_token: Option<String>,
}

#[derive(Serialize)]
struct A2aSendRequest {
    agent_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_mailbox_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    context_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bearer_token: Option<String>,
}

pub(crate) async fn handle_a2a(
    action: AgentA2aCommand,
    client: &CorvusClient,
    spotlight_enabled: bool,
) -> Result<Value, CliError> {
    let resp = match action {
        AgentA2aCommand::Discover {
            agent_url,
            bearer_token_file,
        } => {
            let req = A2aDiscoverRequest {
                agent_url: normalize_http_base_url(&agent_url)?,
                bearer_token: read_optional_bearer_token_file(bearer_token_file.as_deref())?,
            };
            let payload = serde_json::to_value(&req)?;
            client
                .request_json(
                    Method::POST,
                    "/v1/agent-mail/a2a/discover",
                    Some(&payload),
                    None,
                )
                .await?
        }
        AgentA2aCommand::Send(args) => handle_a2a_send(*args, client).await?,
    };
    Ok(if spotlight_enabled {
        spotlight_agent_json_output(resp, SpotlightTarget::ExternalJson)
    } else {
        resp
    })
}

async fn handle_a2a_send(args: AgentA2aSendArgs, client: &CorvusClient) -> Result<Value, CliError> {
    let agent_url = normalize_http_base_url(&args.agent_url)?;
    let data = args
        .data_json
        .as_deref()
        .map(|raw| {
            serde_json::from_str::<Value>(raw)
                .map_err(|err| CliError::Usage(format!("invalid --data-json payload: {err}")))
        })
        .transpose()?;

    let has_text = args
        .text
        .as_deref()
        .is_some_and(|text| !text.trim().is_empty());
    if !has_text && data.is_none() {
        return Err(CliError::Usage(
            "provide --text and/or --data-json for `mailctl agent a2a send`".to_owned(),
        ));
    }

    let req = A2aSendRequest {
        agent_url,
        sender_mailbox_id: args.sender_mailbox_id,
        text: args.text,
        data,
        context_id: args.context_id,
        task_id: args.task_id,
        bearer_token: read_optional_bearer_token_file(args.bearer_token_file.as_deref())?,
    };
    let payload = serde_json::to_value(&req)?;
    Ok(client
        .request_json(
            Method::POST,
            "/v1/agent-mail/a2a/send",
            Some(&payload),
            None,
        )
        .await?)
}
