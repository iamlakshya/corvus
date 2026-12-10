//! Google Calendar REST API v3 [`engine::CalendarDriver`] implementation.
//!
//! Features:
//! - `GET /users/me/calendarList` enumeration with `nextPageToken` pagination
//! - `GET /calendars/{id}/events` incremental sync with `syncToken` and automatic
//!   `410 Gone` full-resync recovery
//! - `POST` create and surgical `PATCH` (`EditedFields` minimal JSON body) with
//!   configurable `sendUpdates=all|externalOnly|none`
//! - `conferenceData.entryPoints` / `hangoutLink` join URL extraction

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use core_model::{
    AccountId, Attendee, Calendar, CalendarEvent, CalendarId, EditedFields, EmailAddress,
    EventStatus, EventTransparency, PartStat,
};
use engine::{
    CalendarCapabilities, CalendarDriver, DriverCtx, DriverError, DriverResult, SchedulingPayload,
    SyncBatch, VerifiedOutbound,
};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::drivers::{
    HttpTransport, MAX_RESPONSE_BYTES, body_snippet, build_api_url, check_cancelled,
    deterministic_calendar_id, deterministic_event_id, encode_path_segment, map_http_status,
    parse_base_url, read_bounded_bytes, validate_path_segment,
};
use crate::edit_ics::build_google_event_patch;
use crate::global_obj_id::normalize_series_uid;
use crate::ical::parse_ics;

/// Default Google Calendar REST API v3 base URL.
pub const GOOGLE_CALENDAR_BASE_URL: &str = "https://www.googleapis.com/calendar/v3";

/// Google Calendar `sendUpdates` query parameter controlling organizer/attendee emails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GoogleSendUpdates {
    #[default]
    All,
    ExternalOnly,
    None,
}

impl GoogleSendUpdates {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::ExternalOnly => "externalOnly",
            Self::None => "none",
        }
    }
}

/// Configuration for [`GoogleCalendarHybridDriver`].
#[derive(Clone)]
pub struct GoogleCalendarConfig {
    pub base_url: String,
    pub access_token: String,
    pub send_updates: GoogleSendUpdates,
    pub transport: HttpTransport,
}

impl std::fmt::Debug for GoogleCalendarConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleCalendarConfig")
            .field("base_url", &self.base_url)
            .field("access_token", &"[REDACTED]")
            .field("send_updates", &self.send_updates)
            .field("transport", &self.transport)
            .finish()
    }
}

impl GoogleCalendarConfig {
    #[must_use]
    pub fn new(access_token: impl Into<String>) -> Self {
        Self {
            base_url: GOOGLE_CALENDAR_BASE_URL.to_owned(),
            access_token: access_token.into(),
            send_updates: GoogleSendUpdates::All,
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
    pub const fn with_send_updates(mut self, send_updates: GoogleSendUpdates) -> Self {
        self.send_updates = send_updates;
        self
    }
}

/// Detailed incremental sync result returned by [`GoogleCalendarHybridDriver::sync_events_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleCalendarSyncOutcome {
    pub next_sync_token: Option<String>,
    pub upserted: Vec<CalendarEvent>,
    pub deleted_remote_ids: Vec<String>,
    /// True if Google returned `410 Gone` and the driver recovered via a clean full resync.
    pub recovered_from_410: bool,
}

/// Google Calendar REST API v3 [`CalendarDriver`].
pub struct GoogleCalendarHybridDriver {
    base_url: Url,
    config: GoogleCalendarConfig,
}

impl GoogleCalendarHybridDriver {
    pub fn new(config: GoogleCalendarConfig) -> DriverResult<Self> {
        let base_url = parse_base_url("Google Calendar", &config.base_url)?;
        Ok(Self { base_url, config })
    }

    /// Synchronizes events using `syncToken` when available, automatically recovering from
    /// HTTP `410 Gone` by clearing the stale token and executing a full paginated sync.
    pub async fn sync_events_detailed(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        sync_token: Option<&str>,
    ) -> DriverResult<GoogleCalendarSyncOutcome> {
        check_cancelled(ctx)?;
        match self
            .fetch_events_pages(ctx, calendar_remote_id, sync_token)
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(EventsSyncError::SyncTokenExpired) => {
                let mut full = self
                    .fetch_events_pages(ctx, calendar_remote_id, None)
                    .await
                    .map_err(EventsSyncError::into_driver_error)?;
                full.recovered_from_410 = true;
                Ok(full)
            }
            Err(err) => Err(err.into_driver_error()),
        }
    }

    /// Performs a surgical `PATCH /calendars/{calId}/events/{eventId}?sendUpdates=...`
    /// emitting ONLY fields flagged in `edited`.
    pub async fn patch_event_surgical(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        event_remote_id: &str,
        event: &CalendarEvent,
        edited: EditedFields,
    ) -> DriverResult<String> {
        check_cancelled(ctx)?;
        validate_path_segment("Google calendar ID", calendar_remote_id)?;
        validate_path_segment("Google event ID", event_remote_id)?;
        let url = build_api_url(
            &self.base_url,
            &format!(
                "calendars/{}/events/{}",
                encode_path_segment(calendar_remote_id),
                encode_path_segment(event_remote_id)
            ),
            &[("sendUpdates", self.config.send_updates.as_str())],
        )?;
        let patch_body = build_google_event_patch(event, edited);
        let bytes = self
            .send_json(
                ctx,
                Method::PATCH,
                &url,
                Some(&patch_body),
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

    async fn fetch_events_pages(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        sync_token: Option<&str>,
    ) -> Result<GoogleCalendarSyncOutcome, EventsSyncError> {
        validate_path_segment("Google calendar ID", calendar_remote_id)
            .map_err(EventsSyncError::Driver)?;
        let cal_id = deterministic_calendar_id("google_cal", ctx.account_id, calendar_remote_id);
        let mut page_token: Option<String> = None;
        let mut seen_tokens: HashSet<String> = HashSet::new();
        let mut next_sync_token: Option<String> = None;
        let mut upserted = Vec::new();
        let mut deleted_remote_ids = Vec::new();

        for _ in 0..200 {
            check_cancelled(ctx).map_err(EventsSyncError::Driver)?;
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(st) = sync_token.filter(|s| !s.trim().is_empty()) {
                query.push(("syncToken", st.to_owned()));
            } else {
                query.push(("showDeleted", "true".to_owned()));
            }
            if let Some(pt) = &page_token {
                query.push(("pageToken", pt.clone()));
            }
            let query_refs: Vec<(&str, &str)> =
                query.iter().map(|(k, v)| (*k, v.as_str())).collect();

            let url = build_api_url(
                &self.base_url,
                &format!(
                    "calendars/{}/events",
                    encode_path_segment(calendar_remote_id)
                ),
                &query_refs,
            )
            .map_err(EventsSyncError::Driver)?;

            let resp = self
                .config
                .transport
                .prepare_request(ctx, Method::GET, &url)
                .map_err(EventsSyncError::Driver)?
                .bearer_auth(&self.config.access_token)
                .send()
                .await
                .map_err(|err| {
                    EventsSyncError::Driver(DriverError::Transport {
                        detail: format!("Google Calendar events.list failed: {err}"),
                    })
                })?;

            let status = resp.status();
            let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES, "Google Calendar events.list")
                .await
                .map_err(EventsSyncError::Driver)?;

            if status == StatusCode::GONE {
                return Err(EventsSyncError::SyncTokenExpired);
            }
            if !status.is_success() {
                return Err(EventsSyncError::Driver(map_http_status(
                    status,
                    format!("Google Calendar HTTP {status}: {}", body_snippet(&bytes)),
                    "calendar",
                    calendar_remote_id,
                )));
            }

            let page: GoogleEventsListResponse = serde_json::from_slice(&bytes).map_err(|err| {
                EventsSyncError::Driver(DriverError::Transport {
                    detail: format!("invalid Google events.list JSON: {err}"),
                })
            })?;

            for item in page.items {
                if item
                    .status
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("cancelled"))
                {
                    deleted_remote_ids.push(item.id);
                } else if let Some(ev) = google_event_to_model(item, cal_id, ctx.account_id) {
                    upserted.push(ev);
                }
            }

            if let Some(tok) = page.next_sync_token {
                next_sync_token = Some(tok);
            }
            page_token = page.next_page_token;
            match page_token.as_deref() {
                None => break,
                Some(tok) if !seen_tokens.insert(tok.to_owned()) => {
                    return Err(EventsSyncError::Driver(DriverError::Transport {
                        detail: "Google Calendar events.list pagination cycle detected".to_owned(),
                    }));
                }
                Some(_) => {}
            }
        }
        if page_token.is_some() {
            return Err(EventsSyncError::Driver(DriverError::Transport {
                detail: "Google Calendar events.list exceeded 200-page safety limit".to_owned(),
            }));
        }

        Ok(GoogleCalendarSyncOutcome {
            next_sync_token,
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
            .bearer_auth(&self.config.access_token);
        if let Some(val) = body {
            let encoded = serde_json::to_vec(val).map_err(|err| DriverError::InvalidInput {
                detail: format!("failed serializing Google Calendar JSON: {err}"),
            })?;
            req = req.header("Content-Type", "application/json").body(encoded);
        }
        let resp = req.send().await.map_err(|err| DriverError::Transport {
            detail: format!("Google Calendar HTTP error: {err}"),
        })?;
        let status = resp.status();
        let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES, "Google Calendar").await?;
        if status.is_success() {
            return Ok(bytes);
        }
        Err(map_http_status(
            status,
            format!("Google Calendar HTTP {status}: {}", body_snippet(&bytes)),
            resource,
            id,
        ))
    }
}

#[async_trait]
impl CalendarDriver for GoogleCalendarHybridDriver {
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
        let mut page_token: Option<String> = None;
        let mut seen_tokens: HashSet<String> = HashSet::new();

        for _ in 0..50 {
            check_cancelled(ctx)?;
            let query: Vec<(&str, &str)> = page_token
                .as_deref()
                .map(|pt| vec![("pageToken", pt)])
                .unwrap_or_default();
            let url = build_api_url(&self.base_url, "users/me/calendarList", &query)?;
            let bytes = self
                .send_json(ctx, Method::GET, &url, None, "calendar", "calendarList")
                .await?;
            let list: GoogleCalendarListResponse =
                serde_json::from_slice(&bytes).map_err(|err| DriverError::Transport {
                    detail: format!("invalid Google calendarList JSON: {err}"),
                })?;
            for item in list.items {
                let read_only = !matches!(item.access_role.as_deref(), Some("owner" | "writer"));
                calendars.push(Calendar {
                    id: deterministic_calendar_id("google_cal", ctx.account_id, &item.id),
                    account_id: ctx.account_id,
                    name: item.summary.unwrap_or_else(|| item.id.clone()),
                    description: item.description,
                    color: item.background_color,
                    timezone: item.time_zone,
                    read_only,
                    is_primary: item.primary.unwrap_or(false),
                    sync_enabled: true,
                    created_at: now,
                    updated_at: now,
                });
            }
            page_token = list.next_page_token;
            match page_token.as_deref() {
                None => break,
                Some(tok) if !seen_tokens.insert(tok.to_owned()) => {
                    return Err(DriverError::Transport {
                        detail: "Google calendarList pagination cycle detected".to_owned(),
                    });
                }
                Some(_) => {}
            }
        }
        if page_token.is_some() {
            return Err(DriverError::Transport {
                detail: "Google calendarList exceeded 50-page safety limit".to_owned(),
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
            next_checkpoint: outcome.next_sync_token,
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
                .patch_event_surgical(
                    ctx,
                    calendar_remote_id,
                    &event.series_uid,
                    event,
                    event.edited_fields,
                )
                .await;
        }

        validate_path_segment("Google calendar ID", calendar_remote_id)?;
        let url = build_api_url(
            &self.base_url,
            &format!(
                "calendars/{}/events",
                encode_path_segment(calendar_remote_id)
            ),
            &[("sendUpdates", self.config.send_updates.as_str())],
        )?;
        let body = build_google_event_patch(event, EditedFields::all());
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
        calendar_remote_id: &str,
        event_remote_id: &str,
    ) -> DriverResult<()> {
        check_cancelled(ctx)?;
        validate_path_segment("Google calendar ID", calendar_remote_id)?;
        validate_path_segment("Google event ID", event_remote_id)?;
        let url = build_api_url(
            &self.base_url,
            &format!(
                "calendars/{}/events/{}",
                encode_path_segment(calendar_remote_id),
                encode_path_segment(event_remote_id)
            ),
            &[("sendUpdates", self.config.send_updates.as_str())],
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
        let attendees: Vec<Value> = ev
            .attendees
            .iter()
            .map(|a| {
                json!({
                    "email": a.email,
                    "responseStatus": match a.part_stat {
                        PartStat::Accepted => "accepted",
                        PartStat::Declined => "declined",
                        PartStat::Tentative => "tentative",
                        PartStat::NeedsAction | PartStat::Delegated => "needsAction",
                    }
                })
            })
            .collect();
        validate_path_segment("Google event UID", &ev.series_uid)?;
        let url = build_api_url(
            &self.base_url,
            &format!(
                "calendars/primary/events/{}",
                encode_path_segment(&ev.series_uid)
            ),
            &[("sendUpdates", self.config.send_updates.as_str())],
        )?;
        let _ = self
            .send_json(
                ctx,
                Method::PATCH,
                &url,
                Some(&json!({ "attendees": attendees })),
                "calendar_event",
                &ev.series_uid,
            )
            .await?;
        Ok(())
    }
}

enum EventsSyncError {
    SyncTokenExpired,
    Driver(DriverError),
}

impl EventsSyncError {
    fn into_driver_error(self) -> DriverError {
        match self {
            Self::SyncTokenExpired => DriverError::PreconditionFailed {
                detail: "Google Calendar syncToken expired (410 Gone)".to_owned(),
            },
            Self::Driver(err) => err,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoogleCalendarListResponse {
    #[serde(default)]
    items: Vec<GoogleCalendarItem>,
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoogleCalendarItem {
    id: String,
    summary: Option<String>,
    description: Option<String>,
    background_color: Option<String>,
    time_zone: Option<String>,
    access_role: Option<String>,
    primary: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoogleEventsListResponse {
    #[serde(default)]
    items: Vec<GoogleEventItem>,
    next_page_token: Option<String>,
    next_sync_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoogleEventItem {
    id: String,
    #[serde(rename = "iCalUID")]
    ical_uid: Option<String>,
    status: Option<String>,
    summary: Option<String>,
    description: Option<String>,
    location: Option<String>,
    start: Option<GoogleEventTime>,
    end: Option<GoogleEventTime>,
    transparency: Option<String>,
    organizer: Option<GooglePerson>,
    #[serde(default)]
    attendees: Vec<GoogleAttendee>,
    #[serde(default)]
    recurrence: Vec<String>,
    sequence: Option<u32>,
    hangout_link: Option<String>,
    conference_data: Option<GoogleConferenceData>,
    created: Option<DateTime<Utc>>,
    updated: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoogleEventTime {
    date_time: Option<String>,
    date: Option<String>,
    time_zone: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GooglePerson {
    email: Option<String>,
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoogleAttendee {
    email: String,
    display_name: Option<String>,
    response_status: Option<String>,
    organizer: Option<bool>,
    optional: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoogleConferenceData {
    #[serde(default)]
    entry_points: Vec<GoogleEntryPoint>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoogleEntryPoint {
    entry_point_type: Option<String>,
    uri: Option<String>,
}

fn google_event_to_model(
    item: GoogleEventItem,
    calendar_id: CalendarId,
    account_id: AccountId,
) -> Option<CalendarEvent> {
    let (starts_at, all_day, timezone) = parse_google_time(item.start.as_ref())?;
    let (ends_at, _, _) = parse_google_time(item.end.as_ref()).unwrap_or((
        starts_at + chrono::Duration::hours(1),
        all_day,
        timezone.clone(),
    ));

    let join_url = item
        .conference_data
        .as_ref()
        .and_then(|cd| {
            cd.entry_points
                .iter()
                .find(|ep| {
                    ep.entry_point_type
                        .as_deref()
                        .is_some_and(|t| t.eq_ignore_ascii_case("video"))
                })
                .and_then(|ep| ep.uri.clone())
        })
        .or(item.hangout_link);

    let rrule = item
        .recurrence
        .iter()
        .find_map(|r| r.strip_prefix("RRULE:").map(ToOwned::to_owned));

    let organizer = item.organizer.and_then(|o| {
        o.email.map(|address| EmailAddress {
            name: o.display_name,
            address,
        })
    });

    let attendees = item
        .attendees
        .into_iter()
        .map(|a| Attendee {
            email: a.email,
            name: a.display_name,
            part_stat: match a.response_status.as_deref().unwrap_or("needsAction") {
                "accepted" => PartStat::Accepted,
                "declined" => PartStat::Declined,
                "tentative" => PartStat::Tentative,
                _ => PartStat::NeedsAction,
            },
            is_organizer: a.organizer.unwrap_or(false),
            optional: a.optional.unwrap_or(false),
        })
        .collect();

    let status = match item.status.as_deref().unwrap_or("confirmed") {
        "tentative" => EventStatus::Tentative,
        "cancelled" => EventStatus::Cancelled,
        _ => EventStatus::Confirmed,
    };

    let transparency = if item
        .transparency
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("transparent"))
    {
        EventTransparency::Transparent
    } else {
        EventTransparency::Opaque
    };

    let series_uid = normalize_series_uid(item.ical_uid.as_deref().unwrap_or(&item.id));
    let now = Utc::now();

    Some(CalendarEvent {
        id: deterministic_event_id("google_cal", account_id, &item.id),
        calendar_id,
        account_id,
        series_uid,
        recurrence_id: None,
        rrule,
        summary: item.summary.unwrap_or_default(),
        description: item.description,
        location: item.location,
        join_url,
        starts_at,
        ends_at,
        all_day,
        timezone,
        status,
        transparency,
        organizer,
        attendees,
        edited_fields: EditedFields::empty(),
        sequence: item.sequence.unwrap_or(0),
        created_at: item.created.unwrap_or(now),
        updated_at: item.updated.unwrap_or(now),
    })
}

fn parse_google_time(t: Option<&GoogleEventTime>) -> Option<(DateTime<Utc>, bool, Option<String>)> {
    let t = t?;
    if let Some(dt_str) = &t.date_time
        && let Ok(parsed) = DateTime::parse_from_rfc3339(dt_str)
    {
        return Some((parsed.with_timezone(&Utc), false, t.time_zone.clone()));
    }
    if let Some(d_str) = &t.date
        && let Ok(date) = NaiveDate::parse_from_str(d_str, "%Y-%m-%d")
    {
        let dt = DateTime::<Utc>::from_naive_utc_and_offset(date.and_time(NaiveTime::MIN), Utc);
        return Some((dt, true, t.time_zone.clone()));
    }
    None
}
