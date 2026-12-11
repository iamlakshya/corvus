//! Deserialization models and mapping helpers for Google Calendar REST API v3.

use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use core_model::{
    AccountId, Attendee, CalendarEvent, CalendarId, EditedFields, EmailAddress, EventStatus,
    EventTransparency, PartStat,
};
use serde::Deserialize;

use crate::drivers::deterministic_event_id;
use crate::global_obj_id::normalize_series_uid;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleCalendarListResponse {
    #[serde(default)]
    pub items: Vec<GoogleCalendarItem>,
    pub next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleCalendarItem {
    pub id: String,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub background_color: Option<String>,
    pub time_zone: Option<String>,
    pub access_role: Option<String>,
    pub primary: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleEventsListResponse {
    #[serde(default)]
    pub items: Vec<GoogleEventItem>,
    pub next_page_token: Option<String>,
    pub next_sync_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleEventItem {
    pub id: String,
    #[serde(rename = "iCalUID")]
    pub ical_uid: Option<String>,
    pub status: Option<String>,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    pub start: Option<GoogleEventTime>,
    pub end: Option<GoogleEventTime>,
    pub transparency: Option<String>,
    pub organizer: Option<GooglePerson>,
    #[serde(default)]
    pub attendees: Vec<GoogleAttendee>,
    #[serde(default)]
    pub recurrence: Vec<String>,
    pub sequence: Option<u32>,
    pub hangout_link: Option<String>,
    pub conference_data: Option<GoogleConferenceData>,
    pub created: Option<DateTime<Utc>>,
    pub updated: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleEventTime {
    pub date_time: Option<String>,
    pub date: Option<String>,
    pub time_zone: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GooglePerson {
    pub email: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleAttendee {
    pub email: String,
    pub display_name: Option<String>,
    pub response_status: Option<String>,
    pub organizer: Option<bool>,
    pub optional: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleConferenceData {
    #[serde(default)]
    pub entry_points: Vec<GoogleEntryPoint>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GoogleEntryPoint {
    pub entry_point_type: Option<String>,
    pub uri: Option<String>,
}

pub(crate) fn google_event_to_model(
    item: GoogleEventItem,
    calendar_id: CalendarId,
    account_id: AccountId,
) -> Option<CalendarEvent> {
    let (starts_at, all_day, timezone) = parse_google_time(item.start.as_ref())?;
    let (ends_at, _, _) = parse_google_time(item.end.as_ref()).unwrap_or_else(|| {
        (
            starts_at
                .checked_add_signed(chrono::Duration::hours(1))
                .unwrap_or(starts_at),
            all_day,
            timezone.clone(),
        )
    });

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
