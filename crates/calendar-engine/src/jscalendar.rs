//! RFC 8984 JSCalendar bidirectional mapping with [`core_model::CalendarEvent`]
//! and surgical JSON patch generation for JMAP Calendars (`CalendarEvent/set`).

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use core_model::{
    AccountId, Attendee, CalendarEvent, CalendarId, EditedFields, EmailAddress, EventId,
    EventStatus, EventTransparency, PartStat,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{CalendarError, CalendarResult};
use crate::global_obj_id::normalize_series_uid;
use crate::ical::{format_ical_duration, parse_ical_duration};

/// RFC 8984 `Location` object.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct JsLocation {
    #[serde(rename = "@type", default = "default_location_type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// RFC 8984 `VirtualLocation` object (Teams/Meet/Zoom conference link).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct JsVirtualLocation {
    #[serde(rename = "@type", default = "default_vloc_type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub uri: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub features: BTreeMap<String, bool>,
}

/// RFC 8984 `Participant` object.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct JsParticipant {
    #[serde(rename = "@type", default = "default_participant_type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(rename = "sendTo", default, skip_serializing_if = "BTreeMap::is_empty")]
    pub send_to: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<String, bool>,
    #[serde(
        rename = "participationStatus",
        skip_serializing_if = "Option::is_none"
    )]
    pub participation_status: Option<String>,
}

/// RFC 8984 `Event` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsCalendarEvent {
    #[serde(rename = "@type", default = "default_event_type")]
    pub kind: String,
    pub uid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// RFC 8984 `LocalDateTime` (`YYYY-MM-DDTHH:MM:SS`).
    pub start: String,
    /// RFC 8984 `Duration` (`PT1H`, `P1D`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<String>,
    #[serde(rename = "timeZone", skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    #[serde(rename = "showWithoutTime", default)]
    pub show_without_time: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(rename = "freeBusyStatus", skip_serializing_if = "Option::is_none")]
    pub free_busy_status: Option<String>,
    #[serde(default)]
    pub sequence: u32,
    #[serde(rename = "recurrenceId", skip_serializing_if = "Option::is_none")]
    pub recurrence_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub locations: BTreeMap<String, JsLocation>,
    #[serde(
        rename = "virtualLocations",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub virtual_locations: BTreeMap<String, JsVirtualLocation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub participants: BTreeMap<String, JsParticipant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<DateTime<Utc>>,
}

/// Converts a canonical [`CalendarEvent`] into an RFC 8984 [`JsCalendarEvent`].
#[must_use]
pub fn calendar_event_to_jscalendar(event: &CalendarEvent) -> JsCalendarEvent {
    let mut locations = BTreeMap::new();
    if let Some(loc) = &event.location {
        locations.insert(
            "loc-1".to_owned(),
            JsLocation {
                kind: default_location_type(),
                name: Some(loc.clone()),
                description: None,
            },
        );
    }

    let mut virtual_locations = BTreeMap::new();
    if let Some(url) = &event.join_url {
        let mut features = BTreeMap::new();
        features.insert("video".to_owned(), true);
        virtual_locations.insert(
            "vloc-1".to_owned(),
            JsVirtualLocation {
                kind: default_vloc_type(),
                name: Some("Online Meeting".to_owned()),
                uri: url.clone(),
                features,
            },
        );
    }

    let participants = build_js_participants(event);

    let dur = (event.ends_at - event.starts_at).max(Duration::zero());
    JsCalendarEvent {
        kind: default_event_type(),
        uid: event.series_uid.clone(),
        title: Some(event.summary.clone()),
        description: event.description.clone(),
        start: event.starts_at.format("%Y-%m-%dT%H:%M:%S").to_string(),
        duration: Some(format_ical_duration(dur)),
        time_zone: Some(
            event
                .timezone
                .clone()
                .unwrap_or_else(|| "Etc/UTC".to_owned()),
        ),
        show_without_time: event.all_day,
        status: Some(
            match event.status {
                EventStatus::Confirmed => "confirmed",
                EventStatus::Tentative => "tentative",
                EventStatus::Cancelled => "cancelled",
            }
            .to_owned(),
        ),
        free_busy_status: Some(
            match event.transparency {
                EventTransparency::Opaque => "busy",
                EventTransparency::Transparent => "free",
            }
            .to_owned(),
        ),
        sequence: event.sequence,
        recurrence_id: event.recurrence_id.clone(),
        locations,
        virtual_locations,
        participants,
        created: Some(event.created_at),
        updated: Some(event.updated_at),
    }
}

/// Converts an RFC 8984 [`JsCalendarEvent`] into a canonical [`CalendarEvent`].
pub fn jscalendar_to_calendar_event(
    js: &JsCalendarEvent,
    id: EventId,
    calendar_id: CalendarId,
    account_id: AccountId,
) -> CalendarResult<CalendarEvent> {
    let starts_at = parse_js_start(&js.start)?;
    let duration = match &js.duration {
        Some(raw) => parse_ical_duration(raw).map_err(|err| CalendarError::InvalidJsCalendar {
            detail: format!("invalid duration '{raw}': {err}"),
        })?,
        None if js.show_without_time => Duration::days(1),
        None => Duration::hours(1),
    };
    let ends_at = starts_at + duration;

    let location = js
        .locations
        .values()
        .find_map(|loc| loc.name.clone().or_else(|| loc.description.clone()));

    let join_url = js
        .virtual_locations
        .values()
        .find(|vl| !vl.uri.trim().is_empty())
        .map(|vl| vl.uri.trim().to_owned());

    let mut organizer = None;
    let mut attendees = Vec::new();
    for part in js.participants.values() {
        let email = part
            .email
            .clone()
            .or_else(|| part.send_to.get("imip").map(|v| strip_mailto_prefix(v)))
            .unwrap_or_default();
        if email.is_empty() {
            continue;
        }
        let is_owner = part.roles.get("owner").copied().unwrap_or(false);
        let is_optional = part.roles.get("optional").copied().unwrap_or(false);
        let part_stat = parse_js_part_stat(part.participation_status.as_deref());
        if is_owner && organizer.is_none() {
            organizer = Some(EmailAddress {
                name: part.name.clone(),
                address: email.clone(),
            });
        }
        attendees.push(Attendee {
            email,
            name: part.name.clone(),
            part_stat,
            is_organizer: is_owner,
            optional: is_optional,
        });
    }

    let status = match js
        .status
        .as_deref()
        .unwrap_or("confirmed")
        .to_ascii_lowercase()
        .as_str()
    {
        "tentative" => EventStatus::Tentative,
        "cancelled" => EventStatus::Cancelled,
        _ => EventStatus::Confirmed,
    };

    let transparency = match js
        .free_busy_status
        .as_deref()
        .unwrap_or("busy")
        .to_ascii_lowercase()
        .as_str()
    {
        "free" => EventTransparency::Transparent,
        _ => EventTransparency::Opaque,
    };

    let now = Utc::now();
    Ok(CalendarEvent {
        id,
        calendar_id,
        account_id,
        series_uid: normalize_series_uid(&js.uid),
        recurrence_id: js.recurrence_id.clone(),
        rrule: None,
        summary: js.title.clone().unwrap_or_default(),
        description: js.description.clone(),
        location,
        join_url,
        starts_at,
        ends_at,
        all_day: js.show_without_time,
        timezone: js.time_zone.clone(),
        status,
        transparency,
        organizer,
        attendees,
        edited_fields: EditedFields::empty(),
        sequence: js.sequence,
        created_at: js.created.unwrap_or(now),
        updated_at: js.updated.unwrap_or(now),
    })
}

/// Builds a surgical RFC 8984 `PatchObject` for JMAP `CalendarEvent/set` `update`,
/// emitting ONLY fields flagged in [`EditedFields`].
#[must_use]
pub fn build_jscalendar_patch(event: &CalendarEvent, edited: EditedFields) -> Map<String, Value> {
    let mut patch = Map::new();

    if edited.contains(EditedFields::SUMMARY) {
        patch.insert("title".to_owned(), Value::String(event.summary.clone()));
    }
    if edited.contains(EditedFields::DESCRIPTION) {
        patch.insert(
            "description".to_owned(),
            event.description.clone().map_or(Value::Null, Value::String),
        );
    }
    if edited.contains(EditedFields::LOCATION) {
        if let Some(loc) = &event.location {
            let mut locs = BTreeMap::new();
            locs.insert(
                "loc-1".to_owned(),
                JsLocation {
                    kind: default_location_type(),
                    name: Some(loc.clone()),
                    description: None,
                },
            );
            if let Ok(val) = serde_json::to_value(locs) {
                patch.insert("locations".to_owned(), val);
            }
        } else {
            patch.insert("locations".to_owned(), Value::Null);
        }
    }
    if edited.contains(EditedFields::TIMES) {
        patch.insert(
            "start".to_owned(),
            Value::String(event.starts_at.format("%Y-%m-%dT%H:%M:%S").to_string()),
        );
        let dur = (event.ends_at - event.starts_at).max(Duration::zero());
        patch.insert(
            "duration".to_owned(),
            Value::String(format_ical_duration(dur)),
        );
        patch.insert("showWithoutTime".to_owned(), Value::Bool(event.all_day));
    }
    if edited.contains(EditedFields::ATTENDEES)
        && let Ok(val) = serde_json::to_value(build_js_participants(event))
    {
        patch.insert("participants".to_owned(), val);
    }
    if edited.contains(EditedFields::JOIN_URL) {
        if let Some(url) = &event.join_url {
            let mut vlocs = BTreeMap::new();
            let mut features = BTreeMap::new();
            features.insert("video".to_owned(), true);
            vlocs.insert(
                "vloc-1".to_owned(),
                JsVirtualLocation {
                    kind: default_vloc_type(),
                    name: Some("Online Meeting".to_owned()),
                    uri: url.clone(),
                    features,
                },
            );
            if let Ok(val) = serde_json::to_value(vlocs) {
                patch.insert("virtualLocations".to_owned(), val);
            }
        } else {
            patch.insert("virtualLocations".to_owned(), Value::Null);
        }
    }

    patch
}

fn build_js_participants(event: &CalendarEvent) -> BTreeMap<String, JsParticipant> {
    let mut participants = BTreeMap::new();
    for (idx, att) in event.attendees.iter().enumerate() {
        let mut send_to = BTreeMap::new();
        send_to.insert("imip".to_owned(), format!("mailto:{}", att.email));
        let mut roles = BTreeMap::new();
        roles.insert("attendee".to_owned(), true);
        if att.is_organizer {
            roles.insert("owner".to_owned(), true);
        }
        if att.optional {
            roles.insert("optional".to_owned(), true);
        }
        participants.insert(
            format!("p-{}", idx + 1),
            JsParticipant {
                kind: default_participant_type(),
                name: att.name.clone(),
                email: Some(att.email.clone()),
                send_to,
                roles,
                participation_status: Some(format_js_part_stat(att.part_stat).to_owned()),
            },
        );
    }
    if let Some(org) = &event.organizer
        && !event
            .attendees
            .iter()
            .any(|a| a.email.eq_ignore_ascii_case(&org.address))
    {
        let mut send_to = BTreeMap::new();
        send_to.insert("imip".to_owned(), format!("mailto:{}", org.address));
        let mut roles = BTreeMap::new();
        roles.insert("owner".to_owned(), true);
        participants.insert(
            "owner".to_owned(),
            JsParticipant {
                kind: default_participant_type(),
                name: org.name.clone(),
                email: Some(org.address.clone()),
                send_to,
                roles,
                participation_status: Some("accepted".to_owned()),
            },
        );
    }
    participants
}

fn parse_js_start(raw: &str) -> CalendarResult<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S") {
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f") {
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    Err(CalendarError::InvalidJsCalendar {
        detail: format!("invalid JSCalendar start timestamp '{trimmed}'"),
    })
}

fn parse_js_part_stat(raw: Option<&str>) -> PartStat {
    match raw.unwrap_or("needs-action").to_ascii_lowercase().as_str() {
        "accepted" => PartStat::Accepted,
        "declined" => PartStat::Declined,
        "tentative" => PartStat::Tentative,
        "delegated" => PartStat::Delegated,
        _ => PartStat::NeedsAction,
    }
}

const fn format_js_part_stat(stat: PartStat) -> &'static str {
    match stat {
        PartStat::NeedsAction => "needs-action",
        PartStat::Accepted => "accepted",
        PartStat::Declined => "declined",
        PartStat::Tentative => "tentative",
        PartStat::Delegated => "delegated",
    }
}

fn strip_mailto_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("mailto:") {
        trimmed[7..].trim().to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn default_event_type() -> String {
    "Event".to_owned()
}

fn default_location_type() -> String {
    "Location".to_owned()
}

fn default_vloc_type() -> String {
    "VirtualLocation".to_owned()
}

fn default_participant_type() -> String {
    "Participant".to_owned()
}
