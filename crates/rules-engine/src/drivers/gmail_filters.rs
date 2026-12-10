//! Gmail Filters (`users/me/settings/filters`) & Vacation Settings
//! (`users/me/settings/vacation`) [`engine::ServerRulesDriver`].

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use core_model::{AutoReplyConfig, MailRule, RuleId};
use engine::{DriverCtx, DriverError, DriverResult, ServerRulesCapabilities, ServerRulesDriver};
use reqwest::Method;
use reqwest::header::CONTENT_TYPE;
use serde::{Deserialize, Serialize};
use storage_core::ServerRuleMirror;
use url::Url;
use uuid::Uuid;

use crate::compiler::{
    CompiledServerRules, GmailFilterAction, GmailFilterCriteria, GmailFilterPayload,
    OffloadNameMap, OffloadTarget, compile_longest_prefix,
};
use crate::transport::{
    HttpAuth, RulesHttpTransport, check_cancelled, encode_path_segment, join_base_url,
    map_http_status, sha256_hex,
};

/// Configuration for [`GmailFiltersDriver`].
#[derive(Debug, Clone)]
pub struct GmailFiltersConfig {
    /// Base Gmail API URL (default `https://gmail.googleapis.com`).
    pub base_url: Url,
    pub auth: HttpAuth,
    pub name_map: OffloadNameMap,
    pub transport: RulesHttpTransport,
}

impl GmailFiltersConfig {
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
struct RemoteGmailFilter {
    #[serde(default)]
    id: String,
    #[serde(default)]
    criteria: GmailFilterCriteria,
    #[serde(default)]
    action: GmailFilterAction,
}

#[derive(Debug, Clone, Deserialize)]
struct ListFiltersResponse {
    #[serde(default)]
    filter: Vec<RemoteGmailFilter>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailVacationSettings {
    #[serde(default)]
    enable_auto_reply: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response_body_plain_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response_body_html: Option<String>,
    #[serde(default)]
    restrict_to_contacts: bool,
    #[serde(default)]
    restrict_to_domain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    end_time: Option<String>,
}

/// Gmail REST API `users/me/settings/{filters,vacation}` [`ServerRulesDriver`].
#[derive(Debug, Clone)]
pub struct GmailFiltersDriver {
    config: GmailFiltersConfig,
}

impl GmailFiltersDriver {
    #[must_use]
    pub const fn new(config: GmailFiltersConfig) -> Self {
        Self { config }
    }

    /// Lists raw Gmail filter IDs and payloads via `GET users/me/settings/filters`.
    pub async fn list_raw_filters(
        &self,
        ctx: &DriverCtx,
    ) -> DriverResult<Vec<(String, GmailFilterPayload)>> {
        check_cancelled(ctx)?;
        let url = join_base_url(&self.config.base_url, "gmail/v1/users/me/settings/filters")?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::GET, &url)?;
        let resp =
            self.config
                .auth
                .apply(req)?
                .send()
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("Gmail list filters failed: {err}"),
                })?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("Gmail list filters read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &body, "gmail_filter", "list"));
        }
        let parsed: ListFiltersResponse =
            serde_json::from_slice(&body).map_err(|err| DriverError::Transport {
                detail: format!("invalid Gmail list filters JSON: {err}"),
            })?;
        Ok(parsed
            .filter
            .into_iter()
            .map(|f| {
                (
                    f.id,
                    GmailFilterPayload {
                        rule_id: None,
                        criteria: f.criteria,
                        action: f.action,
                    },
                )
            })
            .collect())
    }

    /// Creates a Gmail filter via `POST users/me/settings/filters`.
    pub async fn create_filter(
        &self,
        ctx: &DriverCtx,
        payload: &GmailFilterPayload,
    ) -> DriverResult<String> {
        check_cancelled(ctx)?;
        let url = join_base_url(&self.config.base_url, "gmail/v1/users/me/settings/filters")?;
        let body_bytes = serde_json::to_vec(payload).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize Gmail filter: {err}"),
        })?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::POST, &url)?;
        let resp = self
            .config
            .auth
            .apply(req)?
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Gmail create filter failed: {err}"),
            })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("Gmail create filter read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &bytes, "gmail_filter", "create"));
        }
        let created: RemoteGmailFilter =
            serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                detail: format!("invalid Gmail create filter response: {err}"),
            })?;
        Ok(created.id)
    }

    /// Deletes a Gmail filter via `DELETE users/me/settings/filters/{id}`.
    pub async fn delete_filter(&self, ctx: &DriverCtx, filter_id: &str) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let path = format!(
            "gmail/v1/users/me/settings/filters/{}",
            encode_path_segment(filter_id)
        );
        let url = join_base_url(&self.config.base_url, &path)?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::DELETE, &url)?;
        let resp =
            self.config
                .auth
                .apply(req)?
                .send()
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("Gmail delete filter failed: {err}"),
                })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("Gmail delete filter read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &bytes, "gmail_filter", filter_id));
        }
        Ok(())
    }
}

#[async_trait]
impl ServerRulesDriver for GmailFiltersDriver {
    fn capabilities(&self) -> ServerRulesCapabilities {
        ServerRulesCapabilities {
            supports_rule_offload: true,
            supports_raw_sieve: false,
            supports_auto_reply: true,
        }
    }

    async fn list_server_rules(&self, ctx: &DriverCtx) -> DriverResult<Vec<ServerRuleMirror>> {
        let filters = self.list_raw_filters(ctx).await?;
        let now = Utc::now();
        let mut mirrors = Vec::with_capacity(filters.len());
        for (remote_id, payload) in filters {
            let encoded = serde_json::to_vec(&payload).unwrap_or_default();
            let hash = sha256_hex(&encoded);
            let synthetic_rule_id = deterministic_rule_id("gmail", &remote_id);
            mirrors.push(ServerRuleMirror {
                account_id: ctx.account_id,
                rule_id: synthetic_rule_id,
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
            &OffloadTarget::GmailFilters,
            &self.config.name_map,
        )
        .map_err(|err| DriverError::InvalidInput {
            detail: err.to_string(),
        })?;

        let CompiledServerRules::Gmail(payloads) = partition.compiled else {
            return Ok(Vec::new());
        };

        let existing = self.list_raw_filters(ctx).await?;
        let mut mirrors = Vec::with_capacity(payloads.len());
        let now = Utc::now();

        for payload in payloads {
            let serialized = serde_json::to_vec(&payload).unwrap_or_default();
            let hash = sha256_hex(&serialized);
            let rule_id = payload.rule_id.unwrap_or_else(RuleId::new_v7);

            // Re-use identical existing filter if present to stay idempotent.
            let existing_match = existing.iter().find(|(_, existing_payload)| {
                existing_payload.criteria == payload.criteria
                    && existing_payload.action == payload.action
            });

            let remote_id = if let Some((id, _)) = existing_match {
                id.clone()
            } else {
                self.create_filter(ctx, &payload).await?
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
        let url = join_base_url(&self.config.base_url, "gmail/v1/users/me/settings/vacation")?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::GET, &url)?;
        let resp =
            self.config
                .auth
                .apply(req)?
                .send()
                .await
                .map_err(|err| DriverError::Transport {
                    detail: format!("Gmail get vacation failed: {err}"),
                })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("Gmail get vacation read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &bytes, "gmail_vacation", "me"));
        }
        let settings: GmailVacationSettings =
            serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                detail: format!("invalid Gmail vacation JSON: {err}"),
            })?;
        Ok(Some(AutoReplyConfig {
            account_id: ctx.account_id,
            enabled: settings.enable_auto_reply,
            subject: settings.response_subject.unwrap_or_default(),
            body_text: settings.response_body_plain_text.unwrap_or_default(),
            body_html: settings.response_body_html,
            starts_at: settings.start_time.as_deref().and_then(parse_epoch_millis),
            ends_at: settings.end_time.as_deref().and_then(parse_epoch_millis),
            contacts_only: settings.restrict_to_contacts,
            internal_only: settings.restrict_to_domain,
            min_interval_days: 4,
            saved_at: Utc::now(),
        }))
    }

    async fn set_auto_reply(&self, ctx: &DriverCtx, config: &AutoReplyConfig) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let url = join_base_url(&self.config.base_url, "gmail/v1/users/me/settings/vacation")?;
        let settings = GmailVacationSettings {
            enable_auto_reply: config.enabled,
            response_subject: Some(config.subject.clone()),
            response_body_plain_text: Some(config.body_text.clone()),
            response_body_html: config.body_html.clone(),
            restrict_to_contacts: config.contacts_only,
            restrict_to_domain: config.internal_only,
            start_time: config.starts_at.map(|dt| dt.timestamp_millis().to_string()),
            end_time: config.ends_at.map(|dt| dt.timestamp_millis().to_string()),
        };
        let body_bytes =
            serde_json::to_vec(&settings).map_err(|err| DriverError::InvalidInput {
                detail: format!("failed to serialize Gmail vacation settings: {err}"),
            })?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::PUT, &url)?;
        let resp = self
            .config
            .auth
            .apply(req)?
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("Gmail put vacation failed: {err}"),
            })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("Gmail put vacation read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &bytes, "gmail_vacation", "me"));
        }
        Ok(())
    }
}

fn parse_epoch_millis(raw: &str) -> Option<DateTime<Utc>> {
    let millis = raw.trim().parse::<i64>().ok()?;
    Utc.timestamp_millis_opt(millis).single()
}

fn deterministic_rule_id(namespace: &str, remote_id: &str) -> RuleId {
    let hex = sha256_hex(format!("{namespace}:{remote_id}").as_bytes());
    let mut bytes = [0u8; 16];
    for (idx, chunk) in hex.as_bytes()[..32].as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).unwrap_or("00");
        bytes[idx] = u8::from_str_radix(pair, 16).unwrap_or(0);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    RuleId::from_uuid(Uuid::from_bytes(bytes))
}
