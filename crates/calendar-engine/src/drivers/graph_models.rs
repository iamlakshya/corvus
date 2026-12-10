//! Microsoft Graph Calendar JSON DTOs and canonical [`CalendarEvent`] mapping.

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use core_model::{
    AccountId, Attendee, CalendarEvent, CalendarId, EditedFields, EmailAddress, EventStatus,
    EventTransparency, PartStat,
};
use serde::Deserialize;
use serde_json::Value;

use crate::drivers::deterministic_event_id;
use crate::global_obj_id::normalize_series_uid;

#[derive(Debug, Deserialize)]
pub(crate) struct GraphCalendarsResponse {
    #[serde(default)]
    pub value: Vec<GraphCalendarItem>,
    #[serde(rename = "@odata.nextLink")]
    pub next_link: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphCalendarItem {
    pub id: String,
    pub name: Option<String>,
    pub color: Option<String>,
    pub hex_color: Option<String>,
    pub can_edit: Option<bool>,
    pub is_default_calendar: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GraphDeltaResponse {
    #[serde(default)]
    pub value: Vec<GraphEventItem>,
    #[serde(rename = "@odata.nextLink")]
    pub next_link: Option<String>,
    #[serde(rename = "@odata.deltaLink")]
    pub delta_link: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphEventItem {
    pub id: String,
    #[serde(rename = "@removed")]
    pub removed: Option<Value>,
    #[serde(rename = "iCalUId")]
    pub ical_uid: Option<String>,
    pub subject: Option<String>,
    pub body: Option<GraphItemBody>,
    pub location: Option<GraphLocation>,
    pub start: Option<GraphDateTimeZone>,
    pub end: Option<GraphDateTimeZone>,
    pub is_all_day: Option<bool>,
    pub is_cancelled: Option<bool>,
    pub show_as: Option<String>,
    pub organizer: Option<GraphRecipient>,
    #[serde(default)]
    pub attendees: Vec<GraphAttendee>,
    pub online_meeting: Option<GraphOnlineMeeting>,
    pub online_meeting_url: Option<String>,
    pub created_date_time: Option<DateTime<Utc>>,
    pub last_modified_date_time: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphItemBody {
    pub content: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphLocation {
    pub display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphDateTimeZone {
    pub date_time: String,
    pub time_zone: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphRecipient {
    pub email_address: GraphEmailAddress,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphEmailAddress {
    pub name: Option<String>,
    pub address: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphAttendee {
    #[serde(rename = "type")]
    pub attendee_type: Option<String>,
    pub email_address: GraphEmailAddress,
    pub status: Option<GraphResponseStatus>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphResponseStatus {
    pub response: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphOnlineMeeting {
    pub join_url: Option<String>,
}

pub(crate) fn graph_event_to_model(
    item: GraphEventItem,
    calendar_id: CalendarId,
    account_id: AccountId,
) -> Option<CalendarEvent> {
    let starts_at = parse_graph_dt(item.start.as_ref()?)?;
    let ends_at = item
        .end
        .as_ref()
        .and_then(parse_graph_dt)
        .unwrap_or_else(|| {
            starts_at
                .checked_add_signed(Duration::hours(1))
                .unwrap_or(starts_at)
        });

    let timezone = item.start.and_then(|s| s.time_zone);
    let join_url = item
        .online_meeting
        .and_then(|m| m.join_url)
        .or(item.online_meeting_url);

    let organizer = item.organizer.and_then(|o| {
        o.email_address.address.map(|address| EmailAddress {
            name: o.email_address.name,
            address,
        })
    });

    let attendees = item
        .attendees
        .into_iter()
        .filter_map(|a| {
            let email = a.email_address.address?;
            let part_stat = match a
                .status
                .and_then(|s| s.response)
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "accepted" | "organizer" => PartStat::Accepted,
                "declined" => PartStat::Declined,
                "tentativelyaccepted" => PartStat::Tentative,
                _ => PartStat::NeedsAction,
            };
            Some(Attendee {
                email,
                name: a.email_address.name,
                part_stat,
                is_organizer: false,
                optional: a
                    .attendee_type
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("optional")),
            })
        })
        .collect();

    let status = if item.is_cancelled.unwrap_or(false) {
        EventStatus::Cancelled
    } else if item
        .show_as
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("tentative"))
    {
        EventStatus::Tentative
    } else {
        EventStatus::Confirmed
    };

    let transparency = if item
        .show_as
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("free"))
    {
        EventTransparency::Transparent
    } else {
        EventTransparency::Opaque
    };

    let series_uid = normalize_series_uid(item.ical_uid.as_deref().unwrap_or(&item.id));
    let now = Utc::now();

    Some(CalendarEvent {
        id: deterministic_event_id("graph_cal", account_id, &item.id),
        calendar_id,
        account_id,
        series_uid,
        recurrence_id: None,
        rrule: None,
        summary: item.subject.unwrap_or_default(),
        description: item.body.and_then(|b| b.content),
        location: item
            .location
            .and_then(|l| l.display_name)
            .filter(|s| !s.is_empty()),
        join_url,
        starts_at,
        ends_at,
        all_day: item.is_all_day.unwrap_or(false),
        timezone,
        status,
        transparency,
        organizer,
        attendees,
        edited_fields: EditedFields::empty(),
        sequence: 0,
        created_at: item.created_date_time.unwrap_or(now),
        updated_at: item.last_modified_date_time.unwrap_or(now),
    })
}

fn parse_graph_dt(dtz: &GraphDateTimeZone) -> Option<DateTime<Utc>> {
    let raw = dtz.date_time.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f") {
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S") {
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    None
}
