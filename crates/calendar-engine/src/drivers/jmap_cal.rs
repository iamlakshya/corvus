//! JMAP Calendars (RFC 8984 JSCalendar + JMAP `urn:ietf:params:jmap:calendars`)
//! implementation of [`engine::CalendarDriver`].
//!
//! Supports:
//! - `Calendar/get` for calendar collection discovery
//! - `CalendarEvent/changes` + `CalendarEvent/get` incremental delta sync (with
//!   `cannotCalculateChanges` full-resync recovery via `CalendarEvent/query`)
//! - `CalendarEvent/set` create, surgical RFC 8984 `PatchObject` update, and destroy

use async_trait::async_trait;
use chrono::Utc;
use core_model::{Calendar, CalendarEvent, EditedFields};
use engine::{
    CalendarCapabilities, CalendarDriver, DriverCtx, DriverError, DriverResult, SchedulingPayload,
    SyncBatch, VerifiedOutbound,
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::Url;

use crate::drivers::{
    HttpTransport, MAX_RESPONSE_BYTES, body_snippet, check_cancelled, deterministic_calendar_id,
    deterministic_event_id, map_http_status, parse_base_url, read_bounded_bytes,
};
use crate::ical::parse_ics;
use crate::jscalendar::{
    JsCalendarEvent, build_jscalendar_patch, calendar_event_to_jscalendar,
    jscalendar_to_calendar_event,
};

/// JMAP Core capability URI.
pub const JMAP_CORE_CAP: &str = "urn:ietf:params:jmap:core";
/// JMAP Calendars capability URI.
pub const JMAP_CALENDARS_CAP: &str = "urn:ietf:params:jmap:calendars";

/// Configuration for [`JmapCalendarDriver`].
#[derive(Clone)]
pub struct JmapCalendarConfig {
    pub api_url: String,
    pub account_id: String,
    pub access_token: String,
    pub transport: HttpTransport,
}

impl std::fmt::Debug for JmapCalendarConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JmapCalendarConfig")
            .field("api_url", &self.api_url)
            .field("account_id", &self.account_id)
            .field("access_token", &"[REDACTED]")
            .field("transport", &self.transport)
            .finish()
    }
}

impl JmapCalendarConfig {
    #[must_use]
    pub fn new(
        api_url: impl Into<String>,
        account_id: impl Into<String>,
        access_token: impl Into<String>,
    ) -> Self {
        Self {
            api_url: api_url.into(),
            account_id: account_id.into(),
            access_token: access_token.into(),
            transport: HttpTransport::RuntimeSsrf,
        }
    }

    #[must_use]
    pub fn with_transport(mut self, transport: HttpTransport) -> Self {
        self.transport = transport;
        self
    }
}

/// Detailed result returned by [`JmapCalendarDriver::sync_events_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JmapCalendarSyncOutcome {
    pub next_state: Option<String>,
    pub has_more_changes: bool,
    pub upserted: Vec<CalendarEvent>,
    pub deleted_remote_ids: Vec<String>,
}

/// JMAP Calendars [`CalendarDriver`].
pub struct JmapCalendarDriver {
    api_url: Url,
    config: JmapCalendarConfig,
}

impl JmapCalendarDriver {
    pub fn new(config: JmapCalendarConfig) -> DriverResult<Self> {
        let api_url = parse_base_url("JMAP Calendar", &config.api_url)?;
        Ok(Self { api_url, config })
    }

    /// Synchronizes events via `CalendarEvent/changes` + `CalendarEvent/get` (or
    /// `CalendarEvent/query` + `CalendarEvent/get` on initial sync / `cannotCalculateChanges`).
    pub async fn sync_events_detailed(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        since_state: Option<&str>,
    ) -> DriverResult<JmapCalendarSyncOutcome> {
        check_cancelled(ctx)?;
        let cal_id = deterministic_calendar_id("jmap_cal", ctx.account_id, calendar_remote_id);

        if let Some(state) = since_state.filter(|s| !s.trim().is_empty()) {
            let req_body = json!({
                "using": [JMAP_CORE_CAP, JMAP_CALENDARS_CAP],
                "methodCalls": [
                    [
                        "CalendarEvent/changes",
                        {
                            "accountId": self.config.account_id,
                            "sinceState": state,
                            "maxChanges": 250
                        },
                        "c0"
                    ],
                    [
                        "CalendarEvent/get",
                        {
                            "accountId": self.config.account_id,
                            "#ids": {
                                "resultOf": "c0",
                                "name": "CalendarEvent/changes",
                                "path": "/created"
                            }
                        },
                        "c1"
                    ],
                    [
                        "CalendarEvent/get",
                        {
                            "accountId": self.config.account_id,
                            "#ids": {
                                "resultOf": "c0",
                                "name": "CalendarEvent/changes",
                                "path": "/updated"
                            }
                        },
                        "c2"
                    ]
                ]
            });

            let resp = self.invoke_jmap(ctx, &req_body).await?;
            if let Some((method_name, args)) = find_call(&resp, "c0") {
                if method_name == "error" {
                    if args.get("type").and_then(Value::as_str) == Some("cannotCalculateChanges") {
                        return self.full_sync_events(ctx, calendar_remote_id, cal_id).await;
                    }
                    return Err(DriverError::Transport {
                        detail: format!("JMAP CalendarEvent/changes error: {args}"),
                    });
                }
                let changes: JmapChangesResponse =
                    serde_json::from_value(args.clone()).map_err(|err| DriverError::Transport {
                        detail: format!("invalid CalendarEvent/changes response: {err}"),
                    })?;

                let mut upserted = Vec::new();
                for call_id in ["c1", "c2"] {
                    if let Some(("CalendarEvent/get", get_args)) = find_call(&resp, call_id) {
                        extract_events_from_get(get_args, cal_id, ctx.account_id, &mut upserted);
                    }
                }
                return Ok(JmapCalendarSyncOutcome {
                    next_state: Some(changes.new_state),
                    has_more_changes: changes.has_more_changes,
                    upserted,
                    deleted_remote_ids: changes.destroyed,
                });
            }
        }

        self.full_sync_events(ctx, calendar_remote_id, cal_id).await
    }

    /// Executes a surgical RFC 8984 `CalendarEvent/set` `update` containing ONLY
    /// fields flagged in `edited`.
    pub async fn patch_event_surgical(
        &self,
        ctx: &DriverCtx,
        event_remote_id: &str,
        event: &CalendarEvent,
        edited: EditedFields,
    ) -> DriverResult<String> {
        check_cancelled(ctx)?;
        let patch = build_jscalendar_patch(event, edited);
        let mut updates = Map::new();
        updates.insert(event_remote_id.to_owned(), Value::Object(patch));

        let req_body = json!({
            "using": [JMAP_CORE_CAP, JMAP_CALENDARS_CAP],
            "methodCalls": [[
                "CalendarEvent/set",
                {
                    "accountId": self.config.account_id,
                    "update": Value::Object(updates)
                },
                "u0"
            ]]
        });
        let resp = self.invoke_jmap(ctx, &req_body).await?;
        check_set_errors(&resp, "u0")?;
        Ok(event_remote_id.to_owned())
    }

    async fn full_sync_events(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        cal_id: core_model::CalendarId,
    ) -> DriverResult<JmapCalendarSyncOutcome> {
        let req_body = json!({
            "using": [JMAP_CORE_CAP, JMAP_CALENDARS_CAP],
            "methodCalls": [
                [
                    "CalendarEvent/query",
                    {
                        "accountId": self.config.account_id,
                        "filter": { "inCalendars": [calendar_remote_id] }
                    },
                    "q0"
                ],
                [
                    "CalendarEvent/get",
                    {
                        "accountId": self.config.account_id,
                        "#ids": {
                            "resultOf": "q0",
                            "name": "CalendarEvent/query",
                            "path": "/ids"
                        }
                    },
                    "g0"
                ]
            ]
        });
        let resp = self.invoke_jmap(ctx, &req_body).await?;
        if let Some(("error", err_args)) = find_call(&resp, "q0") {
            return Err(DriverError::Transport {
                detail: format!("JMAP CalendarEvent/query error: {err_args}"),
            });
        }
        let mut upserted = Vec::new();
        let mut next_state = None;
        if let Some((name, get_args)) = find_call(&resp, "g0") {
            if name == "error" {
                return Err(DriverError::Transport {
                    detail: format!("JMAP CalendarEvent/get error: {get_args}"),
                });
            }
            next_state = get_args
                .get("state")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            extract_events_from_get(get_args, cal_id, ctx.account_id, &mut upserted);
        }
        Ok(JmapCalendarSyncOutcome {
            next_state,
            has_more_changes: false,
            upserted,
            deleted_remote_ids: Vec::new(),
        })
    }

    async fn invoke_jmap(&self, ctx: &DriverCtx, payload: &Value) -> DriverResult<JmapResponse> {
        let encoded = serde_json::to_vec(payload).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed serializing JMAP request: {err}"),
        })?;
        let resp = self
            .config
            .transport
            .prepare_request(ctx, Method::POST, &self.api_url)?
            .bearer_auth(&self.config.access_token)
            .header("Content-Type", "application/json")
            .body(encoded)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("JMAP Calendar HTTP error: {err}"),
            })?;
        let status = resp.status();
        let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES, "JMAP Calendar").await?;
        if !status.is_success() {
            return Err(map_http_status(
                status,
                format!("JMAP Calendar HTTP {status}: {}", body_snippet(&bytes)),
                "jmap_calendar",
                &self.config.account_id,
            ));
        }
        serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
            detail: format!("invalid JMAP Calendar response JSON: {err}"),
        })
    }
}

#[async_trait]
impl CalendarDriver for JmapCalendarDriver {
    fn capabilities(&self) -> CalendarCapabilities {
        CalendarCapabilities {
            supports_sync_token: true,
            supports_native_rsvp: true,
            supports_online_meetings: true,
            supports_occurrence_overrides: true,
        }
    }

    async fn sync_calendars(&self, ctx: &DriverCtx) -> DriverResult<Vec<Calendar>> {
        check_cancelled(ctx)?;
        let req_body = json!({
            "using": [JMAP_CORE_CAP, JMAP_CALENDARS_CAP],
            "methodCalls": [[
                "Calendar/get",
                { "accountId": self.config.account_id },
                "cal0"
            ]]
        });
        let resp = self.invoke_jmap(ctx, &req_body).await?;
        let (method_name, args) =
            find_call(&resp, "cal0").ok_or_else(|| DriverError::Transport {
                detail: "missing Calendar/get response in JMAP reply".to_owned(),
            })?;
        if method_name == "error" {
            return Err(DriverError::Transport {
                detail: format!("JMAP Calendar/get error: {args}"),
            });
        }
        let parsed: JmapCalendarGetResponse =
            serde_json::from_value(args.clone()).map_err(|err| DriverError::Transport {
                detail: format!("invalid Calendar/get response: {err}"),
            })?;

        let now = Utc::now();
        Ok(parsed
            .list
            .into_iter()
            .map(|c| {
                let read_only = c
                    .my_rights
                    .as_ref()
                    .is_some_and(|r| !r.may_write_all.unwrap_or(true));
                Calendar {
                    id: deterministic_calendar_id("jmap_cal", ctx.account_id, &c.id),
                    account_id: ctx.account_id,
                    name: c.name,
                    description: c.description,
                    color: c.color,
                    timezone: c.time_zone,
                    read_only,
                    is_primary: c.role.as_deref() == Some("default")
                        || c.is_default.unwrap_or(false),
                    sync_enabled: c.is_subscribed.unwrap_or(true),
                    created_at: now,
                    updated_at: now,
                }
            })
            .collect())
    }

    async fn sync_events(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let outcome = self
            .sync_events_detailed(ctx, calendar_remote_id, checkpoint)
            .await?;
        Ok(SyncBatch {
            next_checkpoint: outcome.next_state,
            has_more: outcome.has_more_changes,
            upserted_count: outcome.upserted.len(),
            deleted_count: outcome.deleted_remote_ids.len(),
        })
    }

    async fn upsert_event(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        event: &CalendarEvent,
    ) -> DriverResult<String> {
        check_cancelled(ctx)?;
        if !event.edited_fields.is_empty() && !event.series_uid.is_empty() {
            return self
                .patch_event_surgical(ctx, &event.series_uid, event, event.edited_fields)
                .await;
        }

        let js = calendar_event_to_jscalendar(event);
        let mut obj = serde_json::to_value(js).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed encoding JSCalendar event: {err}"),
        })?;
        if let Some(map) = obj.as_object_mut() {
            let mut cal_ids = Map::new();
            cal_ids.insert(calendar_remote_id.to_owned(), Value::Bool(true));
            map.insert("calendarIds".to_owned(), Value::Object(cal_ids));
        }

        let req_body = json!({
            "using": [JMAP_CORE_CAP, JMAP_CALENDARS_CAP],
            "methodCalls": [[
                "CalendarEvent/set",
                {
                    "accountId": self.config.account_id,
                    "create": { "new-evt": obj }
                },
                "s0"
            ]]
        });
        let resp = self.invoke_jmap(ctx, &req_body).await?;
        check_set_errors(&resp, "s0")?;
        let created_id = find_call(&resp, "s0")
            .and_then(|(_, args)| {
                args.pointer("/created/new-evt/id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| event.series_uid.clone());
        Ok(created_id)
    }

    async fn delete_event(
        &self,
        ctx: &DriverCtx,
        _calendar_remote_id: &str,
        event_remote_id: &str,
    ) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let req_body = json!({
            "using": [JMAP_CORE_CAP, JMAP_CALENDARS_CAP],
            "methodCalls": [[
                "CalendarEvent/set",
                {
                    "accountId": self.config.account_id,
                    "destroy": [event_remote_id]
                },
                "d0"
            ]]
        });
        let resp = self.invoke_jmap(ctx, &req_body).await?;
        check_set_errors(&resp, "d0")?;
        Ok(())
    }

    async fn send_scheduling(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<SchedulingPayload>,
    ) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let payload = outbound.into_payload();
        let cal = parse_ics(&payload.ics_content)?;
        let ev = cal
            .events
            .first()
            .ok_or_else(|| DriverError::InvalidInput {
                detail: "scheduling ICS contains no VEVENT".to_owned(),
            })?;
        let part_stat = ev
            .attendees
            .first()
            .map_or("accepted", |a| match a.part_stat {
                core_model::PartStat::Accepted => "accepted",
                core_model::PartStat::Declined => "declined",
                core_model::PartStat::Tentative => "tentative",
                core_model::PartStat::Delegated => "delegated",
                core_model::PartStat::NeedsAction => "needs-action",
            });

        let mut updates = Map::new();
        updates.insert(
            ev.series_uid.clone(),
            json!({ "participants/p-1/participationStatus": part_stat }),
        );
        let req_body = json!({
            "using": [JMAP_CORE_CAP, JMAP_CALENDARS_CAP],
            "methodCalls": [[
                "CalendarEvent/set",
                {
                    "accountId": self.config.account_id,
                    "sendSchedulingMessages": true,
                    "update": Value::Object(updates)
                },
                "r0"
            ]]
        });
        let resp = self.invoke_jmap(ctx, &req_body).await?;
        check_set_errors(&resp, "r0")
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JmapResponse {
    method_responses: Vec<(String, Value, String)>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JmapCalendarGetResponse {
    #[serde(default)]
    list: Vec<JmapCalendarItem>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JmapCalendarItem {
    id: String,
    name: String,
    description: Option<String>,
    color: Option<String>,
    time_zone: Option<String>,
    role: Option<String>,
    is_default: Option<bool>,
    is_subscribed: Option<bool>,
    my_rights: Option<JmapCalendarRights>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JmapCalendarRights {
    may_write_all: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JmapChangesResponse {
    new_state: String,
    #[serde(default)]
    has_more_changes: bool,
    #[serde(default)]
    destroyed: Vec<String>,
}

fn find_call<'a>(resp: &'a JmapResponse, call_id: &str) -> Option<(&'a str, &'a Value)> {
    resp.method_responses
        .iter()
        .find(|(_, _, id)| id == call_id)
        .map(|(name, args, _)| (name.as_str(), args))
}

fn extract_events_from_get(
    args: &Value,
    cal_id: core_model::CalendarId,
    account_id: core_model::AccountId,
    out: &mut Vec<CalendarEvent>,
) {
    let Some(list) = args.get("list").and_then(Value::as_array) else {
        return;
    };
    for item in list {
        let remote_id = item
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| item.get("uid").and_then(Value::as_str))
            .unwrap_or("unknown");
        if let Ok(js) = serde_json::from_value::<JsCalendarEvent>(item.clone()) {
            let evt_id = deterministic_event_id("jmap_cal", account_id, remote_id);
            if let Ok(ev) = jscalendar_to_calendar_event(&js, evt_id, cal_id, account_id) {
                out.push(ev);
            }
        }
    }
}

fn check_set_errors(resp: &JmapResponse, call_id: &str) -> DriverResult<()> {
    let Some((name, args)) = find_call(resp, call_id) else {
        return Err(DriverError::Transport {
            detail: format!("missing JMAP response for call '{call_id}'"),
        });
    };
    if name == "error" {
        return Err(DriverError::InvalidInput {
            detail: format!("JMAP method error: {args}"),
        });
    }
    for key in ["notCreated", "notUpdated", "notDestroyed"] {
        if let Some(obj) = args.get(key).and_then(Value::as_object)
            && !obj.is_empty()
        {
            return Err(DriverError::Conflict {
                detail: format!("JMAP CalendarEvent/set {key}: {args}"),
            });
        }
    }
    Ok(())
}
