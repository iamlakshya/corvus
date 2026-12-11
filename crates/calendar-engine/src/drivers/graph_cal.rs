//! Microsoft Graph Calendar [`engine::CalendarDriver`] implementation.
//!
//! Features:
//! - `/me/calendars` (and delegated `/users/{mailbox}/calendars`) listing with `@odata.nextLink`
//! - `/me/calendars/{id}/calendarView/delta` incremental sync (`@odata.nextLink`,
//!   same-origin `@odata.deltaLink`, `@removed` tombstones, `410 Gone` full-resync recovery)
//! - Surgical 6-bit [`EditedFields`] `PATCH` (`build_graph_event_patch`) preserving
//!   untouched Teams/Zoom bodies and attendee statuses
//! - Native RSVP endpoints: `POST /me/events/{id}/{accept,tentativelyAccept,decline}`
//! - `onlineMeeting.joinUrl` / `onlineMeetingUrl` extraction & `iCalUId` -> canonical
//!   Exchange `GlobalObjectId` `series_uid` normalization

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use core_model::{Calendar, CalendarEvent, EditedFields, PartStat};
use engine::{
    CalendarCapabilities, CalendarDriver, DriverCtx, DriverError, DriverResult, SchedulingPayload,
    SyncBatch, VerifiedOutbound,
};
use reqwest::{Method, StatusCode};
use serde_json::{Map, Value};
use url::Url;

use crate::drivers::graph_models::{
    GraphCalendarsResponse, GraphDeltaResponse, graph_event_to_model,
};
use crate::drivers::{
    HttpTransport, MAX_RESPONSE_BYTES, body_snippet, build_api_url, check_cancelled,
    deterministic_calendar_id, encode_path_segment, map_http_status, parse_base_url,
    read_bounded_bytes, validate_path_segment, validate_same_origin,
};
use crate::edit_ics::build_graph_event_patch;
use crate::ical::parse_ics;

/// Default Microsoft Graph v1.0 base URL.
pub const GRAPH_CALENDAR_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Native Microsoft Graph RSVP action endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphRsvpAction {
    Accept,
    TentativelyAccept,
    Decline,
}

impl GraphRsvpAction {
    #[must_use]
    pub const fn endpoint_segment(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::TentativelyAccept => "tentativelyAccept",
            Self::Decline => "decline",
        }
    }

    /// Maps a [`PartStat`] to the matching Graph RSVP action, if applicable.
    #[must_use]
    pub const fn from_part_stat(stat: PartStat) -> Option<Self> {
        match stat {
            PartStat::Accepted => Some(Self::Accept),
            PartStat::Tentative => Some(Self::TentativelyAccept),
            PartStat::Declined => Some(Self::Decline),
            PartStat::NeedsAction | PartStat::Delegated => None,
        }
    }
}

/// Configuration for [`GraphCalendarDriver`].
#[derive(Clone)]
pub struct GraphCalendarConfig {
    pub base_url: String,
    pub access_token: String,
    /// Optional shared/delegated mailbox address (`None` uses `/me`).
    pub shared_mailbox: Option<String>,
    /// Default delta view lookback/lookahead window in days (`-30..+365`).
    pub delta_window_days_back: i64,
    pub delta_window_days_ahead: i64,
    pub transport: HttpTransport,
}

impl std::fmt::Debug for GraphCalendarConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphCalendarConfig")
            .field("base_url", &self.base_url)
            .field("access_token", &"[REDACTED]")
            .field("shared_mailbox", &self.shared_mailbox)
            .field("delta_window_days_back", &self.delta_window_days_back)
            .field("delta_window_days_ahead", &self.delta_window_days_ahead)
            .field("transport", &self.transport)
            .finish()
    }
}

impl GraphCalendarConfig {
    #[must_use]
    pub fn new(access_token: impl Into<String>) -> Self {
        Self {
            base_url: GRAPH_CALENDAR_BASE_URL.to_owned(),
            access_token: access_token.into(),
            shared_mailbox: None,
            delta_window_days_back: 30,
            delta_window_days_ahead: 365,
            transport: HttpTransport::RuntimeSsrf,
        }
    }

    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    #[must_use]
    pub fn with_transport(mut self, transport: HttpTransport) -> Self {
        self.transport = transport;
        self
    }

    #[must_use]
    pub fn with_shared_mailbox(mut self, mailbox: impl Into<String>) -> Self {
        self.shared_mailbox = Some(mailbox.into());
        self
    }
}

/// Detailed result of [`GraphCalendarDriver::sync_events_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphCalendarSyncOutcome {
    pub delta_link: Option<String>,
    pub upserted: Vec<CalendarEvent>,
    pub deleted_remote_ids: Vec<String>,
    pub recovered_from_410: bool,
}

/// Microsoft Graph Calendar [`CalendarDriver`].
pub struct GraphCalendarDriver {
    base_url: Url,
    config: GraphCalendarConfig,
}

impl GraphCalendarDriver {
    pub fn new(config: GraphCalendarConfig) -> DriverResult<Self> {
        let base_url = parse_base_url("Graph Calendar", &config.base_url)?;
        if let Some(mbx) = config.shared_mailbox.as_deref() {
            validate_path_segment("Graph shared mailbox", mbx)?;
        }
        Ok(Self { base_url, config })
    }

    /// Runs `/calendarView/delta` incremental synchronization following same-origin
    /// `@odata.nextLink` pages until `@odata.deltaLink`, with automatic `410 Gone`
    /// (`syncStateNotFound`) full-resync recovery.
    pub async fn sync_events_detailed(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        delta_link: Option<&str>,
    ) -> DriverResult<GraphCalendarSyncOutcome> {
        check_cancelled(ctx)?;
        match self
            .run_delta_loop(ctx, calendar_remote_id, delta_link)
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(DeltaError::Expired) => {
                let mut full = self
                    .run_delta_loop(ctx, calendar_remote_id, None)
                    .await
                    .map_err(DeltaError::into_driver_error)?;
                full.recovered_from_410 = true;
                Ok(full)
            }
            Err(err) => Err(err.into_driver_error()),
        }
    }

    /// Executes a surgical 6-bit [`EditedFields`] `PATCH` against `/me/events/{eventId}`.
    pub async fn patch_event_surgical(
        &self,
        ctx: &DriverCtx,
        event_remote_id: &str,
        event: &CalendarEvent,
        edited: EditedFields,
    ) -> DriverResult<String> {
        check_cancelled(ctx)?;
        validate_path_segment("Graph event ID", event_remote_id)?;
        let url = build_api_url(
            &self.base_url,
            &format!(
                "{}/events/{}",
                self.mailbox_prefix(),
                encode_path_segment(event_remote_id)
            ),
            &[],
        )?;
        let patch = build_graph_event_patch(event, edited);
        let bytes = self
            .send_json(
                ctx,
                Method::PATCH,
                &url,
                Some(&patch),
                "calendar_event",
                event_remote_id,
            )
            .await?;
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(parsed
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or(event_remote_id)
            .to_owned())
    }

    /// Dispatches a native Graph RSVP (`accept` / `tentativelyAccept` / `decline`).
    pub async fn respond_to_event(
        &self,
        ctx: &DriverCtx,
        event_remote_id: &str,
        action: GraphRsvpAction,
        comment: Option<&str>,
        send_response: bool,
    ) -> DriverResult<()> {
        check_cancelled(ctx)?;
        validate_path_segment("Graph event ID", event_remote_id)?;
        let url = build_api_url(
            &self.base_url,
            &format!(
                "{}/events/{}/{}",
                self.mailbox_prefix(),
                encode_path_segment(event_remote_id),
                action.endpoint_segment()
            ),
            &[],
        )?;
        let mut body = Map::new();
        body.insert("sendResponse".to_owned(), Value::Bool(send_response));
        if let Some(c) = comment {
            body.insert("comment".to_owned(), Value::String(c.to_owned()));
        }
        let body = Value::Object(body);
        let _ = self
            .send_json(
                ctx,
                Method::POST,
                &url,
                Some(&body),
                "calendar_event",
                event_remote_id,
            )
            .await?;
        Ok(())
    }

    async fn run_delta_loop(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        saved_delta_link: Option<&str>,
    ) -> Result<GraphCalendarSyncOutcome, DeltaError> {
        validate_path_segment("Graph calendar ID", calendar_remote_id)
            .map_err(DeltaError::Driver)?;
        let cal_id = deterministic_calendar_id("graph_cal", ctx.account_id, calendar_remote_id);
        let mut next_url = if let Some(link) = saved_delta_link.filter(|s| !s.trim().is_empty()) {
            let parsed = Url::parse(link).map_err(|err| {
                DeltaError::Driver(DriverError::InvalidInput {
                    detail: format!("invalid Graph deltaLink '{link}': {err}"),
                })
            })?;
            validate_same_origin(&self.base_url, &parsed).map_err(DeltaError::Driver)?;
            parsed
        } else {
            let now = Utc::now();
            let back = Duration::try_days(self.config.delta_window_days_back.clamp(0, 3_650))
                .unwrap_or_else(|| Duration::days(30));
            let ahead = Duration::try_days(self.config.delta_window_days_ahead.clamp(1, 3_650))
                .unwrap_or_else(|| Duration::days(365));
            let start = now.checked_sub_signed(back).unwrap_or(now).to_rfc3339();
            let end = now.checked_add_signed(ahead).unwrap_or(now).to_rfc3339();
            build_api_url(
                &self.base_url,
                &format!(
                    "{}/calendars/{}/calendarView/delta",
                    self.mailbox_prefix(),
                    encode_path_segment(calendar_remote_id)
                ),
                &[("startDateTime", &start), ("endDateTime", &end)],
            )
            .map_err(DeltaError::Driver)?
        };

        let mut upserted = Vec::new();
        let mut deleted_remote_ids = Vec::new();
        let mut final_delta_link = None;
        let mut seen_urls: HashSet<String> = HashSet::from([next_url.as_str().to_owned()]);
        let mut finished = false;

        for _ in 0..200 {
            check_cancelled(ctx).map_err(DeltaError::Driver)?;
            let resp = self
                .config
                .transport
                .prepare_request(ctx, Method::GET, &next_url)
                .map_err(DeltaError::Driver)?
                .bearer_auth(&self.config.access_token)
                .header("Prefer", "outlook.timezone=\"UTC\"")
                .send()
                .await
                .map_err(|err| {
                    DeltaError::Driver(DriverError::Transport {
                        detail: format!("Graph calendarView/delta failed: {}", err.without_url()),
                    })
                })?;

            let status = resp.status();
            let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES, "Graph calendarView/delta")
                .await
                .map_err(DeltaError::Driver)?;

            if status == StatusCode::GONE || is_sync_state_not_found(status, &bytes) {
                return Err(DeltaError::Expired);
            }
            if !status.is_success() {
                return Err(DeltaError::Driver(map_http_status(
                    status,
                    format!("Graph Calendar HTTP {status}: {}", body_snippet(&bytes)),
                    "calendar",
                    calendar_remote_id,
                )));
            }

            let page: GraphDeltaResponse = serde_json::from_slice(&bytes).map_err(|err| {
                DeltaError::Driver(DriverError::Transport {
                    detail: format!("invalid Graph delta JSON: {err}"),
                })
            })?;

            for item in page.value {
                if item.removed.is_some() {
                    deleted_remote_ids.push(item.id);
                } else if let Some(ev) = graph_event_to_model(item, cal_id, ctx.account_id) {
                    upserted.push(ev);
                }
            }

            if let Some(next_link) = page.next_link {
                let parsed = Url::parse(&next_link).map_err(|err| {
                    DeltaError::Driver(DriverError::InvalidInput {
                        detail: format!("invalid Graph @odata.nextLink: {err}"),
                    })
                })?;
                validate_same_origin(&self.base_url, &parsed).map_err(DeltaError::Driver)?;
                if !seen_urls.insert(parsed.as_str().to_owned()) {
                    return Err(DeltaError::Driver(DriverError::Transport {
                        detail: "Graph calendarView/delta pagination cycle detected".to_owned(),
                    }));
                }
                next_url = parsed;
            } else {
                if let Some(dl) = page.delta_link {
                    let parsed = Url::parse(&dl).map_err(|err| {
                        DeltaError::Driver(DriverError::InvalidInput {
                            detail: format!("invalid Graph @odata.deltaLink: {err}"),
                        })
                    })?;
                    validate_same_origin(&self.base_url, &parsed).map_err(DeltaError::Driver)?;
                    final_delta_link = Some(dl);
                }
                finished = true;
                break;
            }
        }
        if !finished {
            return Err(DeltaError::Driver(DriverError::Transport {
                detail: "Graph calendarView/delta exceeded 200-page safety limit".to_owned(),
            }));
        }

        Ok(GraphCalendarSyncOutcome {
            delta_link: final_delta_link,
            upserted,
            deleted_remote_ids,
            recovered_from_410: false,
        })
    }

    async fn send_json(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
        body: Option<&Value>,
        resource: &'static str,
        id: &str,
    ) -> DriverResult<Vec<u8>> {
        let mut req = self
            .config
            .transport
            .prepare_request(ctx, method, url)?
            .bearer_auth(&self.config.access_token)
            .header("Prefer", "outlook.timezone=\"UTC\"");
        if let Some(val) = body {
            let encoded = serde_json::to_vec(val).map_err(|err| DriverError::InvalidInput {
                detail: format!("failed serializing Graph Calendar JSON: {err}"),
            })?;
            req = req.header("Content-Type", "application/json").body(encoded);
        }
        let resp = req.send().await.map_err(|err| DriverError::Transport {
            detail: format!("Graph Calendar HTTP error: {}", err.without_url()),
        })?;
        let status = resp.status();
        let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES, "Graph Calendar").await?;
        if status.is_success() {
            return Ok(bytes);
        }
        Err(map_http_status(
            status,
            format!("Graph Calendar HTTP {status}: {}", body_snippet(&bytes)),
            resource,
            id,
        ))
    }

    fn mailbox_prefix(&self) -> String {
        match &self.config.shared_mailbox {
            Some(mbx) => format!("users/{}", encode_path_segment(mbx)),
            None => "me".to_owned(),
        }
    }
}

#[async_trait]
impl CalendarDriver for GraphCalendarDriver {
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
        let now = Utc::now();
        let mut calendars = Vec::new();
        let mut next_url = build_api_url(
            &self.base_url,
            &format!("{}/calendars", self.mailbox_prefix()),
            &[],
        )?;
        let mut seen_urls: HashSet<String> = HashSet::from([next_url.as_str().to_owned()]);
        let mut finished = false;

        for _ in 0..50 {
            check_cancelled(ctx)?;
            let bytes = self
                .send_json(ctx, Method::GET, &next_url, None, "calendar", "calendars")
                .await?;
            let page: GraphCalendarsResponse =
                serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                    detail: format!("invalid Graph calendars JSON: {err}"),
                })?;
            for item in page.value {
                calendars.push(Calendar {
                    id: deterministic_calendar_id("graph_cal", ctx.account_id, &item.id),
                    account_id: ctx.account_id,
                    name: item.name.unwrap_or_else(|| item.id.clone()),
                    description: None,
                    color: item.hex_color.or(item.color),
                    timezone: None,
                    read_only: !item.can_edit.unwrap_or(true),
                    is_primary: item.is_default_calendar.unwrap_or(false),
                    sync_enabled: true,
                    created_at: now,
                    updated_at: now,
                });
            }
            if let Some(link) = page.next_link {
                let parsed = Url::parse(&link).map_err(|err| DriverError::InvalidInput {
                    detail: format!("invalid Graph calendars @odata.nextLink: {err}"),
                })?;
                validate_same_origin(&self.base_url, &parsed)?;
                if !seen_urls.insert(parsed.as_str().to_owned()) {
                    return Err(DriverError::Transport {
                        detail: "Graph calendars pagination cycle detected".to_owned(),
                    });
                }
                next_url = parsed;
            } else {
                finished = true;
                break;
            }
        }
        if !finished {
            return Err(DriverError::Transport {
                detail: "Graph calendars exceeded 50-page safety limit".to_owned(),
            });
        }
        Ok(calendars)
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
            next_checkpoint: outcome.delta_link,
            has_more: false,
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
        validate_path_segment("Graph calendar ID", calendar_remote_id)?;
        let url = build_api_url(
            &self.base_url,
            &format!(
                "{}/calendars/{}/events",
                self.mailbox_prefix(),
                encode_path_segment(calendar_remote_id)
            ),
            &[],
        )?;
        let body = build_graph_event_patch(event, EditedFields::all());
        let bytes = self
            .send_json(
                ctx,
                Method::POST,
                &url,
                Some(&body),
                "calendar_event",
                &event.series_uid,
            )
            .await?;
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(parsed
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or(&event.series_uid)
            .to_owned())
    }

    async fn delete_event(
        &self,
        ctx: &DriverCtx,
        _calendar_remote_id: &str,
        event_remote_id: &str,
    ) -> DriverResult<()> {
        check_cancelled(ctx)?;
        validate_path_segment("Graph event ID", event_remote_id)?;
        let url = build_api_url(
            &self.base_url,
            &format!(
                "{}/events/{}",
                self.mailbox_prefix(),
                encode_path_segment(event_remote_id)
            ),
            &[],
        )?;
        let _ = self
            .send_json(
                ctx,
                Method::DELETE,
                &url,
                None,
                "calendar_event",
                event_remote_id,
            )
            .await?;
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
        let action = ev
            .attendees
            .first()
            .and_then(|a| GraphRsvpAction::from_part_stat(a.part_stat))
            .unwrap_or(GraphRsvpAction::Accept);
        self.respond_to_event(ctx, &ev.series_uid, action, None, true)
            .await
    }
}

enum DeltaError {
    Expired,
    Driver(DriverError),
}

impl DeltaError {
    fn into_driver_error(self) -> DriverError {
        match self {
            Self::Expired => DriverError::PreconditionFailed {
                detail: "Graph calendarView delta token expired (410 Gone)".to_owned(),
            },
            Self::Driver(err) => err,
        }
    }
}

fn is_sync_state_not_found(status: StatusCode, body: &[u8]) -> bool {
    if status != StatusCode::BAD_REQUEST && status != StatusCode::NOT_FOUND {
        return false;
    }
    let text = String::from_utf8_lossy(body);
    text.contains("syncStateNotFound") || text.contains("resyncRequired")
}
