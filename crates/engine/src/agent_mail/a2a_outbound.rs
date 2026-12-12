//! Canonical outbound Google A2A v1.0 gateway shared by HTTP routes and MCP tools.
//!
//! Enforces workspace permissions (`AGENT_MAIL_DISCOVER` / `AGENT_MAIL_SEND`), active principal,
//! optional owned non-archived sender mailbox verification, HTTPS-by-default SSRF policy via
//! [`runtime_net::IpPolicy::verify_https_or_allowlisted`], `a2a-version: 1.0`, explicit 30s
//! timeout, redirect denial (`a2a.redirect_blocked`), bounded response reading, and audit logging.

use std::time::Duration;

use chrono::Utc;
use core_model::{AgentMailboxId, AgentMailboxStatus, CorvusError, PermissionSet, PolicyLayerKind};
use reqwest::Method;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use runtime_net::{
    HttpUtilError, NetError, OutboundUrlError, SsrfSafeHttpClient, build_bearer_auth_header_value,
    parse_http_base_url, read_bounded_bytes, read_truncated_bytes, strip_control_chars,
};
use serde_json::{Map, Value, json};
use url::Url;
use uuid::Uuid;

use crate::audit::{AuditRecord, append_audit};

use super::{ScopedAgentMail, mailbox_archived_error};

/// Corvus A2A extension URI carrying local mailbox provenance on outbound sends.
pub const A2A_MAILBOX_EXTENSION_URI: &str = "https://corvus.dev/a2a/extensions/agent-mailbox/v1";

/// Hard response size ceiling for remote A2A Agent Card discovery (1 MiB).
pub const MAX_A2A_DISCOVER_BYTES: usize = 1024 * 1024;

/// Hard response size ceiling for remote A2A `message:send` responses (4 MiB).
pub const MAX_A2A_SEND_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const MAX_REMOTE_ERROR_SNIPPET_BYTES: usize = 2048;
const A2A_OUTBOUND_TIMEOUT: Duration = Duration::from_secs(30);
const A2A_VERSION_HEADER: HeaderName = HeaderName::from_static("a2a-version");
const A2A_VERSION_VALUE: HeaderValue = HeaderValue::from_static("1.0");

/// Input payload for [`ScopedAgentMail::discover_remote_a2a`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteA2aDiscoverInput {
    pub agent_url: String,
    pub bearer_token: Option<String>,
}

/// Input payload for [`ScopedAgentMail::send_remote_a2a`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteA2aSendInput {
    pub agent_url: String,
    pub sender_mailbox_id: Option<AgentMailboxId>,
    pub text: Option<String>,
    pub data: Option<Value>,
    pub context_id: Option<String>,
    pub task_id: Option<String>,
    pub return_immediately: Option<bool>,
    pub bearer_token: Option<String>,
}

/// Canonical response returned by [`ScopedAgentMail::discover_remote_a2a`] and
/// [`ScopedAgentMail::send_remote_a2a`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteA2aResponse {
    pub endpoint_url: String,
    pub status_code: u16,
    pub payload: Value,
}

impl ScopedAgentMail<'_> {
    /// Discovers a remote Google A2A v1.0 Agent Card through the SSRF-hardened runtime client
    /// (or an explicit test `client_override`), bounding response size to 1 MiB and recording
    /// an audit entry (`agent_mail.a2a.discover`).
    pub async fn discover_remote_a2a(
        &self,
        input: RemoteA2aDiscoverInput,
        client_override: Option<&reqwest::Client>,
    ) -> Result<RemoteA2aResponse, CorvusError> {
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_DISCOVER,
            "agent_mail.a2a.discover",
            "a2a_remote",
            Some(input.agent_url.trim()),
        )
        .await?;

        let card_url = resolve_agent_card_url(&input.agent_url)?;
        let auth_header = build_optional_bearer_header(input.bearer_token.as_deref())?;

        let response = execute_a2a_json_request(
            Method::GET,
            &card_url,
            None,
            auth_header,
            MAX_A2A_DISCOVER_BYTES,
            client_override,
            self.workspace.engine().runtime().http_client(),
        )
        .await?;

        let _ = append_audit(
            self.workspace.storage(),
            AuditRecord {
                principal: self.workspace.principal(),
                account_id: None,
                operation: "agent_mail.a2a.discover",
                resource_kind: "a2a_remote",
                resource_id: Some(&response.endpoint_url),
                allowed: true,
                violated_layer: None,
                required_capability: Some("agent_mail:discover"),
                undo_op: None,
                occurred_at: Utc::now(),
            },
        )
        .await?;

        Ok(response)
    }

    /// Sends a compliant Google A2A v1.0 HTTP+JSON `message:send` request through the
    /// SSRF-hardened runtime client (or an explicit test `client_override`), verifying any
    /// supplied `sender_mailbox_id` ownership/non-archived status, bounding response size
    /// to 4 MiB, and recording an audit entry (`agent_mail.a2a.send`).
    pub async fn send_remote_a2a(
        &self,
        input: RemoteA2aSendInput,
        client_override: Option<&reqwest::Client>,
    ) -> Result<RemoteA2aResponse, CorvusError> {
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_SEND,
            "agent_mail.a2a.send",
            "a2a_remote",
            Some(input.agent_url.trim()),
        )
        .await?;

        let mut parts = Vec::new();
        if let Some(text) = input.text.as_deref().filter(|s| !s.is_empty()) {
            parts.push(json!({
                "text": text,
                "mediaType": "text/plain",
            }));
        }
        if let Some(data) = input.data.filter(|v| !v.is_null()) {
            parts.push(json!({
                "data": data,
                "mediaType": "application/json",
            }));
        }
        if parts.is_empty() {
            return Err(CorvusError::Validation {
                code: "a2a.empty_parts".to_owned(),
                detail: "outbound A2A send must supply at least one of 'text' or 'data'".to_owned(),
            });
        }

        let sender_metadata = match input.sender_mailbox_id {
            Some(mailbox_id) => {
                let mailbox = self
                    .load_owned_mailbox(mailbox_id, "agent_mail.a2a.send")
                    .await?;
                if mailbox.status == AgentMailboxStatus::Archived {
                    return Err(mailbox_archived_error(&mailbox));
                }
                Some(json!({
                    A2A_MAILBOX_EXTENSION_URI: {
                        "sender_handle": mailbox.handle,
                        "origin_mailbox_id": mailbox.id.to_string(),
                    }
                }))
            }
            None => None,
        };

        let send_url = resolve_message_send_url(&input.agent_url)?;
        let auth_header = build_optional_bearer_header(input.bearer_token.as_deref())?;

        let mut msg_obj = Map::new();
        msg_obj.insert(
            "messageId".to_owned(),
            Value::String(format!("a2a_{}", Uuid::now_v7())),
        );
        msg_obj.insert("role".to_owned(), Value::String("ROLE_USER".to_owned()));
        msg_obj.insert("parts".to_owned(), Value::Array(parts));
        if let Some(ctx) = trim_opt_str(input.context_id.as_deref()) {
            msg_obj.insert("contextId".to_owned(), Value::String(ctx));
        }
        if let Some(tid) = trim_opt_str(input.task_id.as_deref()) {
            msg_obj.insert("taskId".to_owned(), Value::String(tid));
        }

        let mut body_obj = Map::new();
        body_obj.insert("message".to_owned(), Value::Object(msg_obj));
        if let Some(return_immediately) = input.return_immediately {
            body_obj.insert(
                "configuration".to_owned(),
                json!({ "returnImmediately": return_immediately }),
            );
        }
        if let Some(meta) = sender_metadata {
            body_obj.insert("metadata".to_owned(), meta);
        }

        let body_bytes =
            serde_json::to_vec(&Value::Object(body_obj)).map_err(|err| CorvusError::Internal {
                detail: format!("failed to serialize outbound A2A request payload: {err}"),
            })?;

        let response = execute_a2a_json_request(
            Method::POST,
            &send_url,
            Some(body_bytes),
            auth_header,
            MAX_A2A_SEND_RESPONSE_BYTES,
            client_override,
            self.workspace.engine().runtime().http_client(),
        )
        .await?;

        let _ = append_audit(
            self.workspace.storage(),
            AuditRecord {
                principal: self.workspace.principal(),
                account_id: None,
                operation: "agent_mail.a2a.send",
                resource_kind: "a2a_remote",
                resource_id: Some(&response.endpoint_url),
                allowed: true,
                violated_layer: None,
                required_capability: Some("agent_mail:send"),
                undo_op: None,
                occurred_at: Utc::now(),
            },
        )
        .await?;

        Ok(response)
    }
}

async fn execute_a2a_json_request(
    method: Method,
    url: &Url,
    json_body: Option<Vec<u8>>,
    auth_header: Option<HeaderValue>,
    max_bytes: usize,
    client_override: Option<&reqwest::Client>,
    runtime_client: &SsrfSafeHttpClient,
) -> Result<RemoteA2aResponse, CorvusError> {
    let mut builder = match client_override {
        Some(client) => client.request(method, url.clone()),
        None => {
            verify_outbound_a2a_url(runtime_client, url)?;
            runtime_client
                .request(method, url)
                .map_err(map_net_err_to_corvus)?
        }
    };

    builder = builder
        .timeout(A2A_OUTBOUND_TIMEOUT)
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .header(A2A_VERSION_HEADER, A2A_VERSION_VALUE);
    if let Some(header_val) = auth_header {
        builder = builder.header(AUTHORIZATION, header_val);
    }
    if let Some(body) = json_body {
        builder = builder
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(body);
    }

    let response = builder
        .send()
        .await
        .map_err(|err| CorvusError::BadGateway {
            code: "a2a.remote_transport_error".to_owned(),
            detail: format!("remote A2A HTTP request failed: {}", err.without_url()),
            retryable: true,
        })?;

    let status = response.status();
    if status.is_redirection() {
        return Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Instance,
            code: "a2a.redirect_blocked".to_owned(),
            required_capability: None,
            detail: format!(
                "remote A2A endpoint returned HTTP {} redirect; redirects are disabled by SSRF policy",
                status.as_u16()
            ),
            remediation: Some(
                "Target the final canonical HTTPS A2A endpoint directly without HTTP redirects."
                    .to_owned(),
            ),
        });
    }

    if !status.is_success() {
        let snippet_bytes = read_truncated_bytes(response, MAX_REMOTE_ERROR_SNIPPET_BYTES).await;
        let snippet = strip_control_chars(&String::from_utf8_lossy(&snippet_bytes));
        let detail = if snippet.trim().is_empty() {
            format!("remote A2A endpoint returned HTTP {}", status.as_u16())
        } else {
            format!(
                "remote A2A endpoint returned HTTP {}: {}",
                status.as_u16(),
                snippet.trim()
            )
        };
        return Err(CorvusError::BadGateway {
            code: "a2a.remote_error".to_owned(),
            detail,
            retryable: status.is_server_error() || status.as_u16() == 429,
        });
    }

    let bytes = read_bounded_bytes(response, max_bytes)
        .await
        .map_err(|err| match err {
            HttpUtilError::ResponseTooLarge { limit } => CorvusError::BadGateway {
                code: "a2a.remote_response_too_large".to_owned(),
                detail: format!(
                    "remote A2A response exceeded maximum allowed size of {limit} bytes"
                ),
                retryable: false,
            },
            other => CorvusError::BadGateway {
                code: "a2a.remote_transport_error".to_owned(),
                detail: format!("failed to read remote A2A response body: {other}"),
                retryable: true,
            },
        })?;

    let payload: Value = serde_json::from_slice(&bytes).map_err(|err| CorvusError::BadGateway {
        code: "a2a.invalid_remote_response".to_owned(),
        detail: format!("remote A2A agent returned malformed JSON response: {err}"),
        retryable: false,
    })?;
    if !payload.is_object() {
        return Err(CorvusError::BadGateway {
            code: "a2a.invalid_remote_response".to_owned(),
            detail: "remote A2A response must be a JSON object".to_owned(),
            retryable: false,
        });
    }

    Ok(RemoteA2aResponse {
        endpoint_url: url.to_string(),
        status_code: status.as_u16(),
        payload,
    })
}

fn verify_outbound_a2a_url(
    runtime_client: &SsrfSafeHttpClient,
    url: &Url,
) -> Result<(), CorvusError> {
    runtime_client
        .policy()
        .verify_https_or_allowlisted(url)
        .map_err(|err| match err {
            OutboundUrlError::HttpsRequired { .. } => CorvusError::Validation {
                code: "a2a.https_required".to_owned(),
                detail: "remote A2A URL must use https:// unless host is explicitly allowlisted"
                    .to_owned(),
            },
            OutboundUrlError::UnsupportedScheme { scheme } => CorvusError::Validation {
                code: "a2a.invalid_agent_url".to_owned(),
                detail: format!("unsupported remote A2A URL scheme '{scheme}'; expected https://"),
            },
            OutboundUrlError::SsrfBlocked(net_err) => map_net_err_to_corvus(net_err),
        })
}

fn map_net_err_to_corvus(err: NetError) -> CorvusError {
    match err {
        NetError::SsrfBlocked { reason } => CorvusError::Validation {
            code: "a2a.ssrf_blocked".to_owned(),
            detail: format!("remote A2A URL rejected by SSRF policy: {reason}"),
        },
        other => CorvusError::Validation {
            code: "a2a.invalid_agent_url".to_owned(),
            detail: other.to_string(),
        },
    }
}

fn resolve_agent_card_url(raw: &str) -> Result<Url, CorvusError> {
    let mut url = parse_http_base_url(raw.trim()).map_err(|err| CorvusError::Validation {
        code: "a2a.invalid_agent_url".to_owned(),
        detail: err.to_string(),
    })?;
    url.set_fragment(None);
    if !url.path().to_ascii_lowercase().ends_with(".json") {
        let base_path = url.path().trim_end_matches('/').to_owned();
        url.set_path(&format!("{base_path}/.well-known/agent-card.json"));
        url.set_query(None);
    }
    Ok(url)
}

fn resolve_message_send_url(raw: &str) -> Result<Url, CorvusError> {
    let mut url = parse_http_base_url(raw.trim()).map_err(|err| CorvusError::Validation {
        code: "a2a.invalid_agent_url".to_owned(),
        detail: err.to_string(),
    })?;
    url.set_fragment(None);
    let base_path = url.path().trim_end_matches('/').to_owned();
    if !base_path.ends_with("/message:send") {
        url.set_path(&format!("{base_path}/message:send"));
        url.set_query(None);
    }
    Ok(url)
}

fn build_optional_bearer_header(raw: Option<&str>) -> Result<Option<HeaderValue>, CorvusError> {
    let Some(token) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    build_bearer_auth_header_value(token)
        .map(Some)
        .map_err(|err| CorvusError::Validation {
            code: "a2a.invalid_bearer_token".to_owned(),
            detail: err.to_string(),
        })
}

fn trim_opt_str(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{resolve_agent_card_url, resolve_message_send_url};

    #[test]
    fn resolve_urls_append_canonical_a2a_suffixes_without_duplication() {
        assert_eq!(
            resolve_agent_card_url("https://peer.example/a2a/agents/worker")
                .unwrap()
                .as_str(),
            "https://peer.example/a2a/agents/worker/.well-known/agent-card.json"
        );
        assert_eq!(
            resolve_agent_card_url("https://peer.example/custom/card.json")
                .unwrap()
                .as_str(),
            "https://peer.example/custom/card.json"
        );
        assert_eq!(
            resolve_message_send_url("https://peer.example/a2a/agents/worker/")
                .unwrap()
                .as_str(),
            "https://peer.example/a2a/agents/worker/message:send"
        );
        assert_eq!(
            resolve_message_send_url("https://peer.example/a2a/agents/worker/message:send")
                .unwrap()
                .as_str(),
            "https://peer.example/a2a/agents/worker/message:send"
        );
        assert!(resolve_agent_card_url("ftp://peer.example").is_err());
        assert!(resolve_message_send_url("https://user:pass@peer.example").is_err());
    }
}
