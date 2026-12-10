//! JMAP Sieve (RFC 9661) and VacationResponse (RFC 8621) [`engine::ServerRulesDriver`].
//!
//! Supports:
//! - `SieveScript/get` (list & inspect scripts)
//! - `SieveScript/set` with `onSuccessActivateScript` (atomic upload/update + activation)
//! - `SieveScript/validate` (server-side Sieve syntax validation)
//! - `VacationResponse/get` & `VacationResponse/set` (singleton OOO auto-reply)

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{AutoReplyConfig, MailRule, RuleId};
use engine::{DriverCtx, DriverError, DriverResult, ServerRulesCapabilities, ServerRulesDriver};
use reqwest::Method;
use reqwest::header::CONTENT_TYPE;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use storage_core::ServerRuleMirror;
use url::Url;

use crate::compiler::{
    CompiledServerRules, OffloadNameMap, OffloadTarget, SieveExtensionProfile,
    compile_longest_prefix,
};
use crate::transport::{
    HttpAuth, RulesHttpTransport, check_cancelled, encode_path_segment, map_http_status, sha256_hex,
};

/// RFC 8620 core capability URN.
pub const JMAP_CORE_URN: &str = "urn:ietf:params:jmap:core";
/// RFC 8621 mail capability URN.
pub const JMAP_MAIL_URN: &str = "urn:ietf:params:jmap:mail";
/// RFC 8621 vacation response capability URN.
pub const JMAP_VACATION_URN: &str = "urn:ietf:params:jmap:vacationresponse";
/// RFC 9661 JMAP Sieve capability URN.
pub const JMAP_SIEVE_URN: &str = "urn:ietf:params:jmap:sieve";

/// Configuration for [`JmapSieveDriver`].
#[derive(Debug, Clone)]
pub struct JmapSieveConfig {
    /// JMAP API endpoint URL (e.g. `https://api.fastmail.com/jmap/api/`).
    pub api_url: Url,
    /// Optional JMAP Blob upload URL template (e.g. `https://api.fastmail.com/jmap/upload/{accountId}/`).
    pub upload_url: Option<String>,
    /// Optional JMAP Blob download URL template (`{accountId}`, `{blobId}`, `{name}`, `{type}`).
    pub download_url: Option<String>,
    /// JMAP `accountId` string on the upstream server.
    pub jmap_account_id: String,
    pub auth: HttpAuth,
    pub managed_script_name: String,
    pub sieve_profile: SieveExtensionProfile,
    pub name_map: OffloadNameMap,
    pub transport: RulesHttpTransport,
}

impl JmapSieveConfig {
    #[must_use]
    pub fn new(api_url: Url, jmap_account_id: impl Into<String>, auth: HttpAuth) -> Self {
        Self {
            api_url,
            upload_url: None,
            download_url: None,
            jmap_account_id: jmap_account_id.into(),
            auth,
            managed_script_name: "corvus-managed".to_owned(),
            sieve_profile: SieveExtensionProfile::default(),
            name_map: OffloadNameMap::default(),
            transport: RulesHttpTransport::RuntimeSsrf,
        }
    }
}

/// Metadata for a JMAP `SieveScript` object (RFC 9661 §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapSieveScriptInfo {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub blob_id: String,
    #[serde(default)]
    pub is_active: bool,
}

/// Outcome of RFC 9661 `SieveScript/validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapSieveValidateResult {
    pub valid: bool,
    pub error_type: Option<String>,
    pub description: Option<String>,
}

/// RFC 9661 JMAP Sieve + RFC 8621 VacationResponse [`ServerRulesDriver`].
#[derive(Debug, Clone)]
pub struct JmapSieveDriver {
    config: JmapSieveConfig,
}

impl JmapSieveDriver {
    #[must_use]
    pub const fn new(config: JmapSieveConfig) -> Self {
        Self { config }
    }

    /// Uploads a Sieve script blob to `upload_url` (or returns a deterministic inline blob ID
    /// when `upload_url` is unset).
    pub async fn upload_script_blob(&self, ctx: &DriverCtx, script: &str) -> DriverResult<String> {
        check_cancelled(ctx)?;
        let Some(template) = &self.config.upload_url else {
            return Ok(format!("inline-{}", &sha256_hex(script.as_bytes())[..16]));
        };
        let expanded = template.replace(
            "{accountId}",
            &encode_path_segment(&self.config.jmap_account_id),
        );
        let url = Url::parse(&expanded).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid JMAP upload URL '{expanded}': {err}"),
        })?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::POST, &url)?;
        let resp = self
            .config
            .auth
            .apply(req)?
            .header(CONTENT_TYPE, "application/sieve")
            .body(script.as_bytes().to_vec())
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("JMAP Sieve blob upload failed: {err}"),
            })?;

        let status = resp.status();
        let body = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("JMAP Sieve upload response read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &body, "sieve_blob", "upload"));
        }
        let parsed: Value =
            serde_json::from_slice(&body).map_err(|err| DriverError::Transport {
                detail: format!("invalid JSON from JMAP blob upload: {err}"),
            })?;
        parsed
            .get("blobId")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| DriverError::Transport {
                detail: "JMAP blob upload response missing 'blobId'".to_owned(),
            })
    }

    /// Downloads a Sieve script blob if `download_url` is configured.
    pub async fn download_script_blob(
        &self,
        ctx: &DriverCtx,
        blob_id: &str,
    ) -> DriverResult<String> {
        check_cancelled(ctx)?;
        let Some(template) = &self.config.download_url else {
            return Err(DriverError::NotSupported {
                detail: "JMAP download_url is not configured".to_owned(),
            });
        };
        let expanded = template
            .replace(
                "{accountId}",
                &encode_path_segment(&self.config.jmap_account_id),
            )
            .replace("{blobId}", &encode_path_segment(blob_id))
            .replace("{name}", "script.sieve")
            .replace("{type}", "application%2Fsieve");
        let url = Url::parse(&expanded).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid JMAP download URL '{expanded}': {err}"),
        })?;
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
                    detail: format!("JMAP Sieve blob download failed: {err}"),
                })?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("JMAP Sieve blob read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &body, "sieve_blob", blob_id));
        }
        String::from_utf8(body.to_vec()).map_err(|err| DriverError::Transport {
            detail: format!("JMAP Sieve blob is not UTF-8: {err}"),
        })
    }

    /// Invokes RFC 9661 `SieveScript/get`.
    pub async fn get_scripts(
        &self,
        ctx: &DriverCtx,
        ids: Option<&[String]>,
    ) -> DriverResult<Vec<JmapSieveScriptInfo>> {
        let mut args = json!({ "accountId": self.config.jmap_account_id });
        if let Some(id_list) = ids {
            args["ids"] = json!(id_list);
        }
        let resp = self
            .call_jmap(
                ctx,
                &[JMAP_CORE_URN, JMAP_SIEVE_URN],
                vec![json!(["SieveScript/get", args, "c0"])],
            )
            .await?;
        let method_resp = find_method_response(&resp, "SieveScript/get", "c0")?;
        let list = method_resp
            .get("list")
            .cloned()
            .unwrap_or_else(|| json!([]));
        serde_json::from_value(list).map_err(|err| DriverError::Transport {
            detail: format!("invalid SieveScript/get response list: {err}"),
        })
    }

    /// Invokes RFC 9661 `SieveScript/validate` for an uploaded `blob_id`.
    pub async fn validate_script(
        &self,
        ctx: &DriverCtx,
        blob_id: &str,
    ) -> DriverResult<JmapSieveValidateResult> {
        let resp = self
            .call_jmap(
                ctx,
                &[JMAP_CORE_URN, JMAP_SIEVE_URN],
                vec![json!([
                    "SieveScript/validate",
                    {
                        "accountId": self.config.jmap_account_id,
                        "blobId": blob_id,
                    },
                    "v0"
                ])],
            )
            .await?;
        let method_resp = find_method_response(&resp, "SieveScript/validate", "v0")?;
        match method_resp.get("error") {
            None | Some(Value::Null) => Ok(JmapSieveValidateResult {
                valid: true,
                error_type: None,
                description: None,
            }),
            Some(err_obj) => Ok(JmapSieveValidateResult {
                valid: false,
                error_type: err_obj
                    .get("type")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                description: err_obj
                    .get("description")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            }),
        }
    }

    /// Creates or updates a Sieve script via RFC 9661 `SieveScript/set`, optionally activating
    /// it atomically using `onSuccessActivateScript`.
    pub async fn set_script(
        &self,
        ctx: &DriverCtx,
        existing_id: Option<&str>,
        name: &str,
        blob_id: &str,
        activate: bool,
    ) -> DriverResult<String> {
        let mut args = json!({ "accountId": self.config.jmap_account_id });
        if let Some(id) = existing_id {
            args["update"] = json!({
                id: {
                    "name": name,
                    "blobId": blob_id,
                }
            });
            if activate {
                args["onSuccessActivateScript"] = json!(id);
            }
        } else {
            args["create"] = json!({
                "corvus_new": {
                    "name": name,
                    "blobId": blob_id,
                }
            });
            if activate {
                args["onSuccessActivateScript"] = json!("#corvus_new");
            }
        }

        let resp = self
            .call_jmap(
                ctx,
                &[JMAP_CORE_URN, JMAP_SIEVE_URN],
                vec![json!(["SieveScript/set", args, "s0"])],
            )
            .await?;
        let method_resp = find_method_response(&resp, "SieveScript/set", "s0")?;

        if let Some(not_created) = method_resp.get("notCreated").and_then(Value::as_object)
            && !not_created.is_empty()
        {
            return Err(DriverError::InvalidInput {
                detail: format!("JMAP SieveScript/set create failed: {not_created:?}"),
            });
        }
        if let Some(not_updated) = method_resp.get("notUpdated").and_then(Value::as_object)
            && !not_updated.is_empty()
        {
            return Err(DriverError::InvalidInput {
                detail: format!("JMAP SieveScript/set update failed: {not_updated:?}"),
            });
        }

        if let Some(id) = existing_id {
            return Ok(id.to_owned());
        }
        method_resp
            .get("created")
            .and_then(|c| c.get("corvus_new"))
            .and_then(|obj| obj.get("id"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| DriverError::Transport {
                detail: "JMAP SieveScript/set response missing created script id".to_owned(),
            })
    }

    async fn call_jmap(
        &self,
        ctx: &DriverCtx,
        using: &[&str],
        method_calls: Vec<Value>,
    ) -> DriverResult<Value> {
        check_cancelled(ctx)?;
        let payload = json!({
            "using": using,
            "methodCalls": method_calls,
        });
        let body_bytes = serde_json::to_vec(&payload).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize JMAP request: {err}"),
        })?;
        let req = self
            .config
            .transport
            .prepare_request(ctx, Method::POST, &self.config.api_url)?;
        let resp = self
            .config
            .auth
            .apply(req)?
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("JMAP HTTP request failed: {err}"),
            })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| DriverError::Transport {
            detail: format!("JMAP HTTP response read error: {err}"),
        })?;
        if !status.is_success() {
            return Err(map_http_status(status, &bytes, "jmap_sieve", "api"));
        }
        serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
            detail: format!("invalid JMAP JSON response: {err}"),
        })
    }
}

#[async_trait]
impl ServerRulesDriver for JmapSieveDriver {
    fn capabilities(&self) -> ServerRulesCapabilities {
        ServerRulesCapabilities {
            supports_rule_offload: true,
            supports_raw_sieve: true,
            supports_auto_reply: true,
        }
    }

    async fn list_server_rules(&self, ctx: &DriverCtx) -> DriverResult<Vec<ServerRuleMirror>> {
        let scripts = self.get_scripts(ctx, None).await?;
        let Some(managed) = scripts
            .into_iter()
            .find(|s| s.name.as_deref() == Some(self.config.managed_script_name.as_str()))
        else {
            return Ok(Vec::new());
        };
        let Ok(body) = self.download_script_blob(ctx, &managed.blob_id).await else {
            return Ok(Vec::new());
        };
        let hash = sha256_hex(body.as_bytes());
        let now = Utc::now();
        let mut mirrors = Vec::new();
        for line in body.lines() {
            if let Some(rest) = line.strip_prefix("# corvus-rule-id: ")
                && let Some(id_token) = rest.split_whitespace().next()
                && let Ok(rule_id) = id_token.parse::<RuleId>()
            {
                mirrors.push(ServerRuleMirror {
                    account_id: ctx.account_id,
                    rule_id,
                    remote_rule_id: format!("{}:{rule_id}", managed.id),
                    synced_hash: hash.clone(),
                    synced_at: now,
                });
            }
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
            &OffloadTarget::Sieve(self.config.sieve_profile.clone()),
            &self.config.name_map,
        )
        .map_err(|err| DriverError::InvalidInput {
            detail: err.to_string(),
        })?;

        let CompiledServerRules::Sieve(compiled) = partition.compiled else {
            return Ok(Vec::new());
        };

        let blob_id = self.upload_script_blob(ctx, &compiled.script).await?;
        let validation = self.validate_script(ctx, &blob_id).await?;
        if !validation.valid {
            return Err(DriverError::InvalidInput {
                detail: format!(
                    "JMAP SieveScript/validate failed ({}): {}",
                    validation.error_type.unwrap_or_default(),
                    validation.description.unwrap_or_default()
                ),
            });
        }

        let existing = self.get_scripts(ctx, None).await?;
        let existing_id = existing
            .iter()
            .find(|s| s.name.as_deref() == Some(self.config.managed_script_name.as_str()))
            .map(|s| s.id.as_str());

        let script_id = self
            .set_script(
                ctx,
                existing_id,
                &self.config.managed_script_name,
                &blob_id,
                true,
            )
            .await?;

        let hash = sha256_hex(compiled.script.as_bytes());
        let now = Utc::now();
        Ok(compiled
            .rule_ids
            .into_iter()
            .map(|rule_id| ServerRuleMirror {
                account_id: ctx.account_id,
                rule_id,
                remote_rule_id: format!("{script_id}:{rule_id}"),
                synced_hash: hash.clone(),
                synced_at: now,
            })
            .collect())
    }

    async fn get_auto_reply(&self, ctx: &DriverCtx) -> DriverResult<Option<AutoReplyConfig>> {
        let resp = self
            .call_jmap(
                ctx,
                &[JMAP_CORE_URN, JMAP_MAIL_URN, JMAP_VACATION_URN],
                vec![json!([
                    "VacationResponse/get",
                    {
                        "accountId": self.config.jmap_account_id,
                        "ids": ["singleton"],
                    },
                    "v_get"
                ])],
            )
            .await?;
        let method_resp = find_method_response(&resp, "VacationResponse/get", "v_get")?;
        let Some(first) = method_resp
            .get("list")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        else {
            return Ok(None);
        };

        let enabled = first
            .get("isEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let starts_at = first
            .get("fromDate")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let ends_at = first
            .get("toDate")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));

        Ok(Some(AutoReplyConfig {
            account_id: ctx.account_id,
            enabled,
            subject: first
                .get("subject")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            body_text: first
                .get("textBody")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            body_html: first
                .get("htmlBody")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            starts_at,
            ends_at,
            contacts_only: false,
            internal_only: false,
            min_interval_days: 1,
            saved_at: Utc::now(),
        }))
    }

    async fn set_auto_reply(&self, ctx: &DriverCtx, config: &AutoReplyConfig) -> DriverResult<()> {
        let patch = json!({
            "isEnabled": config.enabled,
            "fromDate": config.starts_at.map(|d| d.to_rfc3339()),
            "toDate": config.ends_at.map(|d| d.to_rfc3339()),
            "subject": config.subject,
            "textBody": config.body_text,
            "htmlBody": config.body_html,
        });
        let resp = self
            .call_jmap(
                ctx,
                &[JMAP_CORE_URN, JMAP_MAIL_URN, JMAP_VACATION_URN],
                vec![json!([
                    "VacationResponse/set",
                    {
                        "accountId": self.config.jmap_account_id,
                        "update": {
                            "singleton": patch,
                        }
                    },
                    "v_set"
                ])],
            )
            .await?;
        let method_resp = find_method_response(&resp, "VacationResponse/set", "v_set")?;
        if let Some(not_updated) = method_resp.get("notUpdated").and_then(Value::as_object)
            && !not_updated.is_empty()
        {
            return Err(DriverError::InvalidInput {
                detail: format!("JMAP VacationResponse/set failed: {not_updated:?}"),
            });
        }
        Ok(())
    }
}

fn find_method_response<'a>(
    envelope: &'a Value,
    expected_name: &str,
    expected_call_id: &str,
) -> DriverResult<&'a Value> {
    let responses = envelope
        .get("methodResponses")
        .and_then(Value::as_array)
        .ok_or_else(|| DriverError::Transport {
            detail: "JMAP response missing 'methodResponses' array".to_owned(),
        })?;
    for entry in responses {
        let Some(tuple) = entry.as_array() else {
            continue;
        };
        if tuple.len() < 3 {
            continue;
        }
        let name = tuple[0].as_str().unwrap_or_default();
        let call_id = tuple[2].as_str().unwrap_or_default();
        if call_id == expected_call_id {
            if name == "error" {
                let err_type = tuple[1]
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                return Err(DriverError::InvalidInput {
                    detail: format!("JMAP method '{expected_name}' returned error '{err_type}'"),
                });
            }
            if name == expected_name {
                return Ok(&tuple[1]);
            }
        }
    }
    Err(DriverError::Transport {
        detail: format!(
            "JMAP response missing expected method '{expected_name}' (call_id '{expected_call_id}')"
        ),
    })
}
