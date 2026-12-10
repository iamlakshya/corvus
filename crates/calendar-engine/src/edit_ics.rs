//! Surgical `.ics` in-place patcher, 6-bit Microsoft Graph `EditedFields` JSON `PATCH`
//! builder, Google Calendar surgical `PATCH` builder, and CalDAV guest `PARTSTAT`
//! ETag-conflict auto-rebaser.
//!
//! Invariant: Editing a calendar event NEVER destroys untouched vendor properties
//! (`X-MICROSOFT-SKYPETEAMSMEETINGURL`, `X-GOOGLE-CONFERENCE`, `X-APPLE-*`, `CATEGORIES`),
//! `VTIMEZONE` blocks, or nested `VALARM` components.

use std::collections::BTreeMap;

use chrono::Utc;
use core_model::{Attendee, CalendarEvent, EditedFields, PartStat};
use serde_json::{Map, Value, json};

use crate::error::{CalendarError, CalendarResult};
use crate::ical::{
    ContentLine, escape_ical_text, format_attendee_line, format_ical_date, format_ical_utc,
    parse_content_line, parse_ics, render_content_lines, sanitize_ical_inline, unfold_ical_lines,
};

/// Surgically patches `original_ics` in place, modifying **ONLY** the fields flagged in
/// `edited` while preserving all unknown `X-*` properties, vendor conference links,
/// custom `VALARM` blocks, and `VTIMEZONE` definitions byte-for-byte.
pub fn patch_ics_surgically(
    original_ics: &str,
    updated: &CalendarEvent,
    edited: EditedFields,
) -> CalendarResult<String> {
    let raw_lines = unfold_ical_lines(original_ics);
    if raw_lines.is_empty() {
        return Err(CalendarError::InvalidIcal {
            detail: "cannot patch empty iCalendar payload".to_owned(),
        });
    }

    let parsed: Vec<ContentLine> = raw_lines
        .iter()
        .map(|l| parse_content_line(l))
        .collect::<CalendarResult<Vec<_>>>()?;

    let (vevent_start, vevent_end) =
        find_target_vevent_span(&parsed, updated.recurrence_id.as_deref()).ok_or_else(|| {
            CalendarError::PatchTargetNotFound {
                detail: format!(
                    "no matching VEVENT found for uid '{}' recurrence_id {:?}",
                    updated.series_uid, updated.recurrence_id
                ),
            }
        })?;

    if edited.is_empty() {
        return Ok(render_content_lines(&parsed));
    }

    let mut out = Vec::with_capacity(parsed.len() + 8);
    out.extend_from_slice(&parsed[..=vevent_start]);

    // Split VEVENT body into direct properties vs nested sub-components (e.g. VALARM).
    let mut direct_props: Vec<ContentLine> = Vec::new();
    let mut nested_blocks: Vec<Vec<ContentLine>> = Vec::new();
    let mut current_nested: Option<(String, Vec<ContentLine>)> = None;

    for cl in &parsed[vevent_start + 1..vevent_end] {
        if let Some((ref comp, ref mut buf)) = current_nested {
            buf.push(cl.clone());
            if cl.name == "END"
                && cl.value.trim().eq_ignore_ascii_case(comp)
                && let Some((_, finished)) = current_nested.take()
            {
                nested_blocks.push(finished);
            }
            continue;
        }
        if cl.name == "BEGIN" {
            let comp = cl.value.trim().to_ascii_uppercase();
            current_nested = Some((comp, vec![cl.clone()]));
        } else {
            direct_props.push(cl.clone());
        }
    }

    if let Some((_, unclosed)) = current_nested.take() {
        nested_blocks.push(unclosed);
    }

    apply_surgical_property_edits(&mut direct_props, updated, edited);

    out.extend(direct_props);
    for block in nested_blocks {
        out.extend(block);
    }
    out.extend_from_slice(&parsed[vevent_end..]);

    Ok(render_content_lines(&out))
}

/// Builds a minimal 6-bit Microsoft Graph `PATCH /me/events/{id}` JSON payload
/// containing **ONLY** fields whose bit is set in `edited`, guaranteeing MS Graph
/// never wipes untouched Teams/Zoom HTML bodies, attendees, or recurrence metadata.
#[must_use]
pub fn build_graph_event_patch(event: &CalendarEvent, edited: EditedFields) -> Value {
    let mut map = Map::new();

    if edited.contains(EditedFields::SUMMARY) {
        map.insert("subject".to_owned(), Value::String(event.summary.clone()));
    }
    if edited.contains(EditedFields::DESCRIPTION) {
        map.insert(
            "body".to_owned(),
            json!({
                "contentType": "text",
                "content": event.description.as_deref().unwrap_or(""),
            }),
        );
    }
    if edited.contains(EditedFields::LOCATION) {
        map.insert(
            "location".to_owned(),
            json!({
                "displayName": event.location.as_deref().unwrap_or(""),
            }),
        );
    }
    if edited.contains(EditedFields::TIMES) {
        // `CalendarEvent::starts_at`/`ends_at` are normalized UTC instants, so emit `"UTC"`
        // to avoid shifting the wall-clock time on Microsoft Graph.
        map.insert(
            "start".to_owned(),
            json!({
                "dateTime": event.starts_at.format("%Y-%m-%dT%H:%M:%S").to_string(),
                "timeZone": "UTC",
            }),
        );
        map.insert(
            "end".to_owned(),
            json!({
                "dateTime": event.ends_at.format("%Y-%m-%dT%H:%M:%S").to_string(),
                "timeZone": "UTC",
            }),
        );
        map.insert("isAllDay".to_owned(), Value::Bool(event.all_day));
    }
    if edited.contains(EditedFields::ATTENDEES) {
        let attendees: Vec<Value> = event.attendees.iter().map(graph_attendee_json).collect();
        map.insert("attendees".to_owned(), Value::Array(attendees));
    }
    if edited.contains(EditedFields::JOIN_URL) {
        map.insert(
            "onlineMeetingUrl".to_owned(),
            event.join_url.clone().map_or(Value::Null, Value::String),
        );
    }

    Value::Object(map)
}

/// Builds a surgical Google Calendar API v3 `PATCH /calendars/{id}/events/{eventId}`
/// JSON payload containing ONLY fields flagged in `edited`.
#[must_use]
pub fn build_google_event_patch(event: &CalendarEvent, edited: EditedFields) -> Value {
    let mut map = Map::new();

    if edited.contains(EditedFields::SUMMARY) {
        map.insert("summary".to_owned(), Value::String(event.summary.clone()));
    }
    if edited.contains(EditedFields::DESCRIPTION) {
        map.insert(
            "description".to_owned(),
            event.description.clone().map_or(Value::Null, Value::String),
        );
    }
    if edited.contains(EditedFields::LOCATION) {
        map.insert(
            "location".to_owned(),
            event.location.clone().map_or(Value::Null, Value::String),
        );
    }
    if edited.contains(EditedFields::TIMES) {
        if event.all_day {
            map.insert(
                "start".to_owned(),
                json!({ "date": event.starts_at.format("%Y-%m-%d").to_string() }),
            );
            map.insert(
                "end".to_owned(),
                json!({ "date": event.ends_at.format("%Y-%m-%d").to_string() }),
            );
        } else {
            let mut start_obj = Map::new();
            start_obj.insert(
                "dateTime".to_owned(),
                Value::String(event.starts_at.to_rfc3339()),
            );
            let mut end_obj = Map::new();
            end_obj.insert(
                "dateTime".to_owned(),
                Value::String(event.ends_at.to_rfc3339()),
            );
            if let Some(tz) = &event.timezone {
                start_obj.insert("timeZone".to_owned(), Value::String(tz.clone()));
                end_obj.insert("timeZone".to_owned(), Value::String(tz.clone()));
            }
            map.insert("start".to_owned(), Value::Object(start_obj));
            map.insert("end".to_owned(), Value::Object(end_obj));
        }
    }
    if edited.contains(EditedFields::ATTENDEES) {
        let attendees: Vec<Value> = event
            .attendees
            .iter()
            .map(|a| {
                let mut obj = Map::new();
                obj.insert("email".to_owned(), Value::String(a.email.clone()));
                if let Some(name) = &a.name {
                    obj.insert("displayName".to_owned(), Value::String(name.clone()));
                }
                obj.insert("optional".to_owned(), Value::Bool(a.optional));
                obj.insert(
                    "responseStatus".to_owned(),
                    Value::String(google_response_status(a.part_stat).to_owned()),
                );
                Value::Object(obj)
            })
            .collect();
        map.insert("attendees".to_owned(), Value::Array(attendees));
    }
    if edited.contains(EditedFields::JOIN_URL)
        && let Some(url) = &event.join_url
    {
        map.insert(
            "conferenceData".to_owned(),
            json!({
                "entryPoints": [{
                    "entryPointType": "video",
                    "uri": url,
                }]
            }),
        );
    }

    Value::Object(map)
}

/// Attempts to auto-rebase a CalDAV `412 Precondition Failed` ETag conflict when the
/// ONLY remote changes between `base_ics` and `fresh_server_ics` are guest `ATTENDEE`
/// `PARTSTAT` updates and our local `edited` mask did NOT modify `ATTENDEES`.
///
/// Returns `Ok(Some(rebased_ics))` when safe to retry `PUT` with the new ETag, or
/// `Ok(None)` when a real field conflict requires caller resolution.
pub fn try_rebase_partstat_conflict(
    base_ics: &str,
    fresh_server_ics: &str,
    local_event: &CalendarEvent,
    local_edited: EditedFields,
) -> CalendarResult<Option<String>> {
    if local_edited.contains(EditedFields::ATTENDEES) {
        return Ok(None);
    }

    let base_cal = parse_ics(base_ics)?;
    let fresh_cal = parse_ics(fresh_server_ics)?;
    let (Some(base_ev), Some(fresh_ev)) = (
        find_matching_vevent(&base_cal, local_event.recurrence_id.as_deref()),
        find_matching_vevent(&fresh_cal, local_event.recurrence_id.as_deref()),
    ) else {
        return Ok(None);
    };

    // Ensure non-PARTSTAT core event fields did not diverge on the server.
    if base_ev.summary != fresh_ev.summary
        || base_ev.description != fresh_ev.description
        || base_ev.location != fresh_ev.location
        || base_ev.join_url != fresh_ev.join_url
        || base_ev.starts_at != fresh_ev.starts_at
        || base_ev.ends_at != fresh_ev.ends_at
        || base_ev.all_day != fresh_ev.all_day
        || base_ev.rrule != fresh_ev.rrule
        || base_ev.status != fresh_ev.status
        || base_ev.transparency != fresh_ev.transparency
        || base_ev.organizer != fresh_ev.organizer
    {
        return Ok(None);
    }

    // Ensure the set of attendee emails didn't change (only PARTSTAT changed).
    let base_emails: BTreeMap<String, bool> = base_ev
        .attendees
        .iter()
        .map(|a| (a.email.to_ascii_lowercase(), a.optional))
        .collect();
    let fresh_emails: BTreeMap<String, bool> = fresh_ev
        .attendees
        .iter()
        .map(|a| (a.email.to_ascii_lowercase(), a.optional))
        .collect();
    if base_emails != fresh_emails {
        return Ok(None);
    }

    let mut rebased_event = local_event.clone();
    rebased_event.sequence = fresh_ev
        .sequence
        .max(local_event.sequence)
        .saturating_add(1);
    let patched = patch_ics_surgically(fresh_server_ics, &rebased_event, local_edited)?;
    Ok(Some(patched))
}

fn find_matching_vevent<'a>(
    cal: &'a crate::ical::VCalendar,
    recurrence_id: Option<&str>,
) -> Option<&'a crate::ical::VEvent> {
    cal.events
        .iter()
        .find(|ev| match (ev.recurrence_id.as_deref(), recurrence_id) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            (None, None) => true,
            _ => false,
        })
}

fn find_target_vevent_span(
    lines: &[ContentLine],
    recurrence_id: Option<&str>,
) -> Option<(usize, usize)> {
    let mut idx = 0usize;
    let mut first_master: Option<(usize, usize)> = None;

    while idx < lines.len() {
        if lines[idx].name == "BEGIN" && lines[idx].value.trim().eq_ignore_ascii_case("VEVENT") {
            let start = idx;
            let mut depth = 1usize;
            let mut end = None;
            let mut event_rec_id: Option<&str> = None;

            idx += 1;
            while idx < lines.len() {
                if lines[idx].name == "BEGIN" {
                    depth += 1;
                } else if lines[idx].name == "END" {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = Some(idx);
                        break;
                    }
                } else if depth == 1 && lines[idx].name == "RECURRENCE-ID" {
                    event_rec_id = Some(lines[idx].value.trim());
                }
                idx += 1;
            }

            if let Some(end_idx) = end {
                match (recurrence_id, event_rec_id) {
                    (Some(want), Some(have)) if want.eq_ignore_ascii_case(have) => {
                        return Some((start, end_idx));
                    }
                    (None, None) => return Some((start, end_idx)),
                    (_, None) if first_master.is_none() => first_master = Some((start, end_idx)),
                    _ => {}
                }
            }
        }
        idx += 1;
    }

    if recurrence_id.is_none() {
        first_master
    } else {
        None
    }
}

fn apply_surgical_property_edits(
    props: &mut Vec<ContentLine>,
    updated: &CalendarEvent,
    edited: EditedFields,
) {
    if edited.contains(EditedFields::SUMMARY) {
        upsert_single_prop(
            props,
            ContentLine::new("SUMMARY", escape_ical_text(&updated.summary)),
        );
    }

    if edited.contains(EditedFields::DESCRIPTION) {
        if let Some(desc) = &updated.description {
            upsert_single_prop(
                props,
                ContentLine::new("DESCRIPTION", escape_ical_text(desc)),
            );
        } else {
            props.retain(|p| p.name != "DESCRIPTION");
        }
    }

    if edited.contains(EditedFields::LOCATION) {
        if let Some(loc) = &updated.location {
            upsert_single_prop(props, ContentLine::new("LOCATION", escape_ical_text(loc)));
        } else {
            props.retain(|p| p.name != "LOCATION");
        }
    }

    if edited.contains(EditedFields::TIMES) {
        props.retain(|p| p.name != "DURATION");
        let (dtstart, dtend) = if updated.all_day {
            (
                ContentLine::new("DTSTART", format_ical_date(updated.starts_at))
                    .with_param("VALUE", "DATE"),
                ContentLine::new("DTEND", format_ical_date(updated.ends_at))
                    .with_param("VALUE", "DATE"),
            )
        } else {
            (
                ContentLine::new("DTSTART", format_ical_utc(updated.starts_at)),
                ContentLine::new("DTEND", format_ical_utc(updated.ends_at)),
            )
        };
        upsert_single_prop(props, dtstart);
        upsert_single_prop(props, dtend);
    }

    if edited.contains(EditedFields::ATTENDEES) {
        let insert_pos = props
            .iter()
            .position(|p| p.name == "ATTENDEE")
            .unwrap_or(props.len());
        props.retain(|p| p.name != "ATTENDEE");
        let new_lines: Vec<ContentLine> =
            updated.attendees.iter().map(format_attendee_line).collect();
        let pos = insert_pos.min(props.len());
        props.splice(pos..pos, new_lines);
    }

    if edited.contains(EditedFields::JOIN_URL) {
        if let Some(url) = &updated.join_url {
            upsert_single_prop(props, ContentLine::new("URL", sanitize_ical_inline(url)));
        } else {
            props.retain(|p| p.name != "URL");
        }
    }

    // Update DTSTAMP & SEQUENCE on surgical mutation.
    upsert_single_prop(
        props,
        ContentLine::new("DTSTAMP", format_ical_utc(Utc::now())),
    );
    let existing_seq = props
        .iter()
        .find(|p| p.name == "SEQUENCE")
        .and_then(|p| p.value.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let next_seq = if updated.sequence > existing_seq {
        updated.sequence
    } else {
        existing_seq.saturating_add(1)
    };
    upsert_single_prop(props, ContentLine::new("SEQUENCE", next_seq.to_string()));
}

fn upsert_single_prop(props: &mut Vec<ContentLine>, replacement: ContentLine) {
    if let Some(existing) = props.iter_mut().find(|p| p.name == replacement.name) {
        *existing = replacement;
    } else {
        props.push(replacement);
    }
}

fn graph_attendee_json(att: &Attendee) -> Value {
    json!({
        "type": if att.optional { "optional" } else { "required" },
        "emailAddress": {
            "address": att.email,
            "name": att.name.as_deref().unwrap_or(&att.email),
        },
        "status": {
            "response": graph_response_status(att.part_stat),
        }
    })
}

const fn graph_response_status(stat: PartStat) -> &'static str {
    match stat {
        PartStat::NeedsAction => "notResponded",
        PartStat::Accepted => "accepted",
        PartStat::Declined => "declined",
        PartStat::Tentative => "tentativelyAccepted",
        PartStat::Delegated => "none",
    }
}

const fn google_response_status(stat: PartStat) -> &'static str {
    match stat {
        PartStat::NeedsAction => "needsAction",
        PartStat::Accepted => "accepted",
        PartStat::Declined => "declined",
        PartStat::Tentative => "tentative",
        PartStat::Delegated => "needsAction",
    }
}
