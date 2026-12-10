//! Microsoft Graph Message Rules (`/me/mailFolders/inbox/messageRules`) &
//! Automatic Replies (`/me/mailboxSettings`) [`engine::ServerRulesDriver`].

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, Utc};
use core_model::{AutoReplyConfig, MailRule, RuleId};
use engine::{DriverCtx, DriverError, DriverResult, ServerRulesCapabilities, ServerRulesDriver};
use reqwest::Method;
use reqwest::header::CONTENT_TYPE;
use serde::{Deserialize, Serialize};
use serde_json::json;
use storage_core::ServerRuleMirror;
use url::Url;

use crate::compiler::{
    CompiledServerRules, GraphMessageRulePayload, GraphRuleActions, GraphRuleConditions,
    OffloadNameMap, OffloadTarget, compile_longest_prefix,
};
use crate::transport::{
    HttpAuth, MAX_HTTP_RESPONSE_BYTES, RulesHttpTransport, check_cancelled, deterministic_rule_id,
    encode_safe_path_segment, join_base_url, map_http_status_with_headers, send_bounded,
    sha256_hex, validate_same_origin_url,
};

/// Maximum `@odata.nextLink` pagination pages followed while listing Graph message rules.
const MAX_GRAPH_RULE_PAGES: usize = 32;

/// Configuration for [`GraphRulesDriver`].
#[derive(Debug, Clone)]
pub struct GraphRulesConfig {
    /// Microsoft Graph base URL (default `https://graph.microsoft.com`).
    pub base_url: Url,
    pub auth: HttpAuth,
    pub name_map: OffloadNameMap,
    pub transport: RulesHttpTransport,
}

impl GraphRulesConfig {
    #[must_use]
    pub fn new(base_url: Url, auth: HttpAuth) -> Self {
        Self {
            base_url,
            auth,
            name_map: OffloadNameMap::default(),
            transport: RulesHttpTransport::RuntimeSsrf,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteGraphRule {
    #[serde(default)]
    id: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    sequence: u32,
    #[serde(default)]
    is_enabled: bool,
    #[serde(default)]
    conditions: GraphRuleConditions,
    #[serde(default)]
    actions: GraphRuleActions,
}

#[derive(Debug, Clone, Deserialize)]
struct GraphRuleListResponse {
    #[serde(default)]
    value: Vec<RemoteGraphRule>,
    #[serde(rename = "@odata.nextLink", default)]
    next_link: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphDateTimeZone {
    date_time: String,
    time_zone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphAutoRepliesSetting {
    #[serde(default)]
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_audience: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scheduled_start_date_time: Option<GraphDateTimeZone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scheduled_end_date_time: Option<GraphDateTimeZone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    internal_reply_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_reply_message: Option<String>,
}

/// Microsoft Graph `messageRules` & `automaticRepliesSetting` [`ServerRulesDriver`].
#[derive(Debug, Clone)]
pub struct GraphRulesDriver {
    config: GraphRulesConfig,
}

impl GraphRulesDriver {
    #[must_use]
    pub const fn new(config: GraphRulesConfig) -> Self {
        Self { config }
    }

    /// Lists inbox message rules via `GET /v1.0/me/mailFolders/inbox/messageRules`,
    /// following same-origin `@odata.nextLink` pages within [`MAX_GRAPH_RULE_PAGES`].
    pub async fn list_raw_rules(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<Vec<(String, GraphMessageRulePayload)>> {
        let mut next_url = Some(join_base_url(
            &self.config.base_url,
            "v1.0/me/mailFolders/inbox/messageRules",
        )?);
        let mut visited = HashSet::new();
        let mut all_rules = Vec::new();
        let mut pages = 0usize;

        while let Some(url) = next_url.take() {
            check_cancelled(ctx)?;
            pages += 1;
            if pages > MAX_GRAPH_RULE_PAGES {
                return Err(DriverError::Transport {
                    detail: format!(
                        "Graph messageRules pagination exceeded maximum page bound ({MAX_GRAPH_RULE_PAGES})"
                    ),
                });
            }
            if !visited.insert(url.as_str().to_owned()) {
                return Err(DriverError::Transport {
                    detail: "Graph messageRules pagination cycle detected on @odata.nextLink"
                        .to_owned(),
                });
            }

            let req = self
                .config
                .transport
                .prepare_request(ctx, Method::GET, &url)?;
            let authed = self.config.auth.apply(req)?;
            let (status, headers, bytes) =
                send_bounded(authed, MAX_HTTP_RESPONSE_BYTES, "Graph list messageRules").await?;
            if !status.is_success() {
                return Err(map_http_status_with_headers(
                    status,
                    &headers,
                    &bytes,
                    "graph_rule",
                    "list",
                ));
            }
            let parsed: GraphRuleListResponse =
                serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                    detail: format!("invalid Graph messageRules list JSON: {err}"),
                })?;

            all_rules.extend(parsed.value.into_iter().map(|r| {
                (
                    r.id,
                    GraphMessageRulePayload {
                        rule_id: None,
                        display_name: r.display_name,
                        sequence: r.sequence,
                        is_enabled: r.is_enabled,
                        conditions: r.conditions,
                        actions: r.actions,
                    },
                )
            }));

            if let Some(raw_next) = parsed.next_link {
                let candidate = Url::parse(&raw_next).map_err(|err| DriverError::InvalidInput {
                    detail: format!("invalid Graph @odata.nextLink URL: {err}"),
                })?;
                validate_same_origin_url(&self.config.base_url, &candidate)?;
                self.config.transport.validate_url(ctx, &candidate)?;
                next_url = Some(candidate);
            }
        }
        Ok(all_rules)
    }

    /// Creates a Graph inbox rule via `POST /v1.0/me/mailFolders/inbox/messageRules`.
    pub async fn create_rule(
        &self,
        ctx: &DriverCtx,
        payload: &GraphMessageRulePayload,
    ) -> DriverResult<String> {
        check_cancelled(ctx)?;
        let url = join_base_url(
            &self.config.base_url,
            "v1.0/me/mailFolders/inbox/messageRules",
        )?;
        let body_bytes = serde_json::to_vec(payload).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize Graph rule: {err}"),
        })?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::POST, &url)?;
        let authed = self
            .config
            .auth
            .apply(req)?
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes);
        let (status, headers, bytes) =
            send_bounded(authed, MAX_HTTP_RESPONSE_BYTES, "Graph create messageRule").await?;
        if !status.is_success() {
            return Err(map_http_status_with_headers(
                status,
                &headers,
                &bytes,
                "graph_rule",
                "create",
            ));
        }
        let created: RemoteGraphRule =
            serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                detail: format!("invalid Graph create rule response: {err}"),
            })?;
        Ok(created.id)
    }

    /// Updates a Graph inbox rule via `PATCH /v1.0/me/mailFolders/inbox/messageRules/{id}`.
    pub async fn patch_rule(
        &self,
        ctx: &DriverCtx,
        rule_id: &str,
        payload: &GraphMessageRulePayload,
    ) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let safe_id = encode_safe_path_segment("graph_rule", rule_id)?;
        let path = format!("v1.0/me/mailFolders/inbox/messageRules/{safe_id}");
        let url = join_base_url(&self.config.base_url, &path)?;
        let body_bytes = serde_json::to_vec(payload).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize Graph rule patch: {err}"),
        })?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::PATCH, &url)?;
        let authed = self
            .config
            .auth
            .apply(req)?
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes);
        let (status, headers, bytes) =
            send_bounded(authed, MAX_HTTP_RESPONSE_BYTES, "Graph patch messageRule").await?;
        if !status.is_success() {
            return Err(map_http_status_with_headers(
                status,
                &headers,
                &bytes,
                "graph_rule",
                rule_id,
            ));
        }
        Ok(())
    }

    /// Deletes a Graph inbox rule via `DELETE /v1.0/me/mailFolders/inbox/messageRules/{id}`.
    pub async fn delete_rule(&self, ctx: &DriverCtx, rule_id: &str) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let safe_id = encode_safe_path_segment("graph_rule", rule_id)?;
        let path = format!("v1.0/me/mailFolders/inbox/messageRules/{safe_id}");
        let url = join_base_url(&self.config.base_url, &path)?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::DELETE, &url)?;
        let authed = self.config.auth.apply(req)?;
        let (status, headers, bytes) =
            send_bounded(authed, MAX_HTTP_RESPONSE_BYTES, "Graph delete messageRule").await?;
        if !status.is_success() {
            return Err(map_http_status_with_headers(
                status,
                &headers,
                &bytes,
                "graph_rule",
                rule_id,
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl ServerRulesDriver for GraphRulesDriver {
    fn capabilities(&self) -> ServerRulesCapabilities {
        ServerRulesCapabilities {
            supports_rule_offload: true,
            supports_raw_sieve: false,
            supports_auto_reply: true,
        }
    }

    async fn list_server_rules(&self, ctx: &DriverCtx) -> DriverResult<Vec<ServerRuleMirror>> {
        let rules = self.list_raw_rules(ctx).await?;
        let now = Utc::now();
        let mut mirrors = Vec::with_capacity(rules.len());
        for (remote_id, payload) in rules {
            let encoded = serde_json::to_vec(&payload).unwrap_or_default();
            let hash = sha256_hex(&encoded);
            mirrors.push(ServerRuleMirror {
                account_id: ctx.account_id,
                rule_id: deterministic_rule_id("graph", &remote_id),
                remote_rule_id: remote_id,
                synced_hash: hash,
                synced_at: now,
            });
        }
        Ok(mirrors)
    }

    async fn sync_server_rules(
        &self,
        ctx: &DriverCtx,
        rules: &[MailRule],
    ) -> DriverResult<Vec<ServerRuleMirror>> {
        let partition = compile_longest_prefix(
            rules,
            self.capabilities(),
            &OffloadTarget::GraphMessageRules,
            &self.config.name_map,
        )
        .map_err(|err| DriverError::InvalidInput {
            detail: err.to_string(),
        })?;

        let CompiledServerRules::Graph(payloads) = partition.compiled else {
            return Ok(Vec::new());
        };

        let existing = self.list_raw_rules(ctx).await?;
        let mut by_name: HashMap<String, String> = existing
            .into_iter()
            .map(|(id, p)| (p.display_name, id))
            .collect();

        let mut mirrors = Vec::with_capacity(payloads.len());
        let now = Utc::now();

        for payload in payloads {
            let serialized = serde_json::to_vec(&payload).unwrap_or_default();
            let hash = sha256_hex(&serialized);
            let rule_id = payload.rule_id.unwrap_or_else(RuleId::new_v7);

            let remote_id = if let Some(existing_id) = by_name.remove(&payload.display_name) {
                self.patch_rule(ctx, &existing_id, &payload).await?;
                existing_id
            } else {
                self.create_rule(ctx, &payload).await?
            };

            mirrors.push(ServerRuleMirror {
                account_id: ctx.account_id,
                rule_id,
                remote_rule_id: remote_id,
                synced_hash: hash,
                synced_at: now,
            });
        }
        Ok(mirrors)
    }

    async fn get_auto_reply(&self, ctx: &DriverCtx) -> DriverResult<Option<AutoReplyConfig>> {
        check_cancelled(ctx)?;
        let url = join_base_url(
            &self.config.base_url,
            "v1.0/me/mailboxSettings/automaticRepliesSetting",
        )?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::GET, &url)?;
        let authed = self.config.auth.apply(req)?;
        let (status, headers, bytes) = send_bounded(
            authed,
            MAX_HTTP_RESPONSE_BYTES,
            "Graph get automaticRepliesSetting",
        )
        .await?;
        if !status.is_success() {
            return Err(map_http_status_with_headers(
                status,
                &headers,
                &bytes,
                "graph_ooo",
                "me",
            ));
        }
        let setting: GraphAutoRepliesSetting =
            serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                detail: format!("invalid Graph automaticRepliesSetting JSON: {err}"),
            })?;

        let enabled = !setting.status.eq_ignore_ascii_case("disabled");
        let ext_aud = setting.external_audience.as_deref().unwrap_or("all");
        let internal_only = ext_aud.eq_ignore_ascii_case("none");
        let contacts_only = ext_aud.eq_ignore_ascii_case("contactsOnly");

        let body = setting
            .external_reply_message
            .clone()
            .filter(|s| !s.is_empty())
            .or(setting.internal_reply_message)
            .unwrap_or_default();

        Ok(Some(AutoReplyConfig {
            account_id: ctx.account_id,
            enabled,
            subject: "Automatic reply".to_owned(),
            body_text: body,
            body_html: None,
            starts_at: setting
                .scheduled_start_date_time
                .as_ref()
                .and_then(|dt| parse_graph_datetime(&dt.date_time)),
            ends_at: setting
                .scheduled_end_date_time
                .as_ref()
                .and_then(|dt| parse_graph_datetime(&dt.date_time)),
            contacts_only,
            internal_only,
            min_interval_days: 1,
            saved_at: Utc::now(),
        }))
    }

    async fn set_auto_reply(&self, ctx: &DriverCtx, config: &AutoReplyConfig) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let url = join_base_url(&self.config.base_url, "v1.0/me/mailboxSettings")?;
        let status_str = if !config.enabled {
            "disabled"
        } else if config.starts_at.is_some() || config.ends_at.is_some() {
            "scheduled"
        } else {
            "alwaysEnabled"
        };
        let external_audience = if config.internal_only {
            "none"
        } else if config.contacts_only {
            "contactsOnly"
        } else {
            "all"
        };
        let reply_content = config
            .body_html
            .clone()
            .unwrap_or_else(|| config.body_text.clone());

        let setting = GraphAutoRepliesSetting {
            status: status_str.to_owned(),
            external_audience: Some(external_audience.to_owned()),
            scheduled_start_date_time: config.starts_at.map(|dt| GraphDateTimeZone {
                date_time: dt.format("%Y-%m-%dT%H:%M:%S").to_string(),
                time_zone: "UTC".to_owned(),
            }),
            scheduled_end_date_time: config.ends_at.map(|dt| GraphDateTimeZone {
                date_time: dt.format("%Y-%m-%dT%H:%M:%S").to_string(),
                time_zone: "UTC".to_owned(),
            }),
            internal_reply_message: Some(reply_content.clone()),
            external_reply_message: Some(if config.internal_only {
                String::new()
            } else {
                reply_content
            }),
        };

        let body_bytes = serde_json::to_vec(&json!({ "automaticRepliesSetting": setting }))
            .map_err(|err| DriverError::InvalidInput {
                detail: format!("failed to serialize Graph mailboxSettings: {err}"),
            })?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::PATCH, &url)?;
        let authed = self
            .config
            .auth
            .apply(req)?
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes);
        let (status, headers, bytes) = send_bounded(
            authed,
            MAX_HTTP_RESPONSE_BYTES,
            "Graph patch mailboxSettings",
        )
        .await?;
        if !status.is_success() {
            return Err(map_http_status_with_headers(
                status,
                &headers,
                &bytes,
                "graph_ooo",
                "me",
            ));
        }
        Ok(())
    }
}

fn parse_graph_datetime(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    let trimmed = raw.split('.').next().unwrap_or(raw);
    NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S")
        .ok()
        .map(|naive| naive.and_utc())
}
