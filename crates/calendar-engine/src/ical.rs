//! Pure-Rust RFC 5545 iCalendar parser, UTF-8-safe 75-octet line folder,
//! parameter decoder, `VEVENT` / `VALARM` / `VTIMEZONE` model, and bidirectional
//! `core_model::CalendarEvent` codec.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, Attendee, CalendarEvent, CalendarId, EditedFields, EmailAddress, EventId,
    EventStatus, EventTransparency, PartStat,
};
use serde::{Deserialize, Serialize};

use crate::error::{CalendarError, CalendarResult};
use crate::global_obj_id::normalize_series_uid;
pub use crate::ical_format::{
    escape_ical_text, format_event_status, format_ical_date, format_ical_duration, format_ical_utc,
    format_part_stat, format_transparency, parse_ical_datetime, parse_ical_duration,
    parse_part_stat, sanitize_ical_inline, unescape_ical_text,
};
use crate::ical_format::{
    escape_param_value, param_needs_quoting, split_unquoted, strip_mailto, strip_outer_quotes,
    unescape_param_value,
};

/// RFC 5545 §3.1 maximum line length in octets before folding.
pub const ICAL_MAX_LINE_OCTETS: usize = 75;

/// Parsed RFC 5545 content line (`NAME *(;PARAM=VAL) : VALUE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentLine {
    /// Uppercase canonical property name (e.g. `"DTSTART"`, `"ATTENDEE"`, `"X-GOOGLE-CONFERENCE"`).
    pub name: String,
    /// Ordered parameter map keyed by uppercase parameter name (e.g. `"TZID"`, `"PARTSTAT"`).
    pub params: BTreeMap<String, Vec<String>>,
    /// Raw property value string (unfolded).
    pub value: String,
}

impl ContentLine {
    /// Creates a new content line with uppercase name and empty parameters.
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into().to_ascii_uppercase(),
            params: BTreeMap::new(),
            value: value.into(),
        }
    }

    /// Inserts a single-valued parameter (uppercase key) in builder style.
    #[must_use]
    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.params
            .insert(key.into().to_ascii_uppercase(), vec![value.into()]);
        self
    }

    /// Returns the first value for parameter `key` (case-insensitive).
    #[must_use]
    pub fn param(&self, key: &str) -> Option<&str> {
        self.params
            .get(&key.to_ascii_uppercase())
            .and_then(|vals| vals.first())
            .map(String::as_str)
    }

    /// Formats this content line as an unfolded RFC 5545 logical line (without trailing CRLF).
    ///
    /// Strips any raw CR, LF, or NUL octets from property names, parameter keys, and values
    /// as defense-in-depth against iCalendar line-smuggling injection.
    #[must_use]
    pub fn to_unfolded_line(&self) -> String {
        let mut out = String::with_capacity(self.name.len() + self.value.len() + 16);
        out.push_str(&sanitize_ical_inline(&self.name));
        for (k, vals) in &self.params {
            out.push(';');
            out.push_str(&sanitize_ical_inline(k));
            out.push('=');
            for (idx, val) in vals.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let escaped = escape_param_value(val);
                if param_needs_quoting(&escaped) {
                    out.push('"');
                    out.push_str(&escaped);
                    out.push('"');
                } else {
                    out.push_str(&escaped);
                }
            }
        }
        out.push(':');
        out.push_str(&sanitize_ical_inline(&self.value));
        out
    }

    /// Formats and folds this content line at 75 octets (UTF-8-safe) without trailing CRLF.
    #[must_use]
    pub fn to_folded_line(&self) -> String {
        fold_ical_line(&self.to_unfolded_line())
    }
}

/// Parsed `VALARM` component including RFC 9074 extensions (`UID`, `ACKNOWLEDGED`, `RELATED-TO`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VAlarm {
    pub action: String,
    pub trigger: String,
    pub trigger_is_absolute: bool,
    pub uid: Option<String>,
    pub description: Option<String>,
    pub summary: Option<String>,
    pub acknowledged: Option<DateTime<Utc>>,
    pub related_to_snooze: Option<String>,
    pub duration: Option<String>,
    pub repeat: Option<u32>,
    pub raw_lines: Vec<ContentLine>,
}

/// Parsed `VEVENT` component preserving unknown `X-*` properties and nested `VALARM` blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VEvent {
    pub uid: String,
    pub series_uid: String,
    pub recurrence_id: Option<String>,
    pub rrule: Option<String>,
    pub exdates: Vec<DateTime<Utc>>,
    pub rdates: Vec<DateTime<Utc>>,
    pub summary: String,
    pub description: Option<String>,
    pub location: Option<String>,
    pub join_url: Option<String>,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub all_day: bool,
    pub timezone: Option<String>,
    pub status: EventStatus,
    pub transparency: EventTransparency,
    pub organizer: Option<EmailAddress>,
    pub attendees: Vec<Attendee>,
    pub sequence: u32,
    pub dtstamp: Option<DateTime<Utc>>,
    pub created: Option<DateTime<Utc>>,
    pub last_modified: Option<DateTime<Utc>>,
    pub alarms: Vec<VAlarm>,
    pub raw_lines: Vec<ContentLine>,
}

/// Parsed `VCALENDAR` container preserving `VTIMEZONE` raw blocks and top-level metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VCalendar {
    pub prodid: Option<String>,
    pub version: Option<String>,
    pub method: Option<String>,
    pub calscale: Option<String>,
    pub calendar_name: Option<String>,
    pub timezones: Vec<Vec<ContentLine>>,
    pub events: Vec<VEvent>,
    pub extra_properties: Vec<ContentLine>,
}

/// Unfolds RFC 5545 §3.1 physical lines into logical content lines.
///
/// Supports both CRLF (`\r\n ` / `\r\n\t`) and LF (`\n ` / `\n\t`) line endings.
#[must_use]
pub fn unfold_ical_lines(raw: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for physical in raw.split('\n') {
        let stripped = physical.strip_suffix('\r').unwrap_or(physical);
        if stripped.is_empty() {
            continue;
        }
        if let Some(cont) = stripped
            .strip_prefix(' ')
            .or_else(|| stripped.strip_prefix('\t'))
        {
            if let Some(last) = lines.last_mut() {
                last.push_str(cont);
            } else {
                lines.push(cont.to_owned());
            }
        } else {
            lines.push(stripped.to_owned());
        }
    }
    lines
}

/// Folds a single logical RFC 5545 content line so no physical line exceeds 75 octets,
/// strictly preserving UTF-8 character boundaries (`\r\n ` continuation).
///
/// Any stray CR, LF, or NUL bytes inside the logical line are stripped so callers cannot
/// smuggle additional iCalendar properties.
#[must_use]
pub fn fold_ical_line(line: &str) -> String {
    let clean_owned;
    let clean = if line.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        clean_owned = sanitize_ical_inline(line);
        clean_owned.as_str()
    } else {
        line
    };
    if clean.len() <= ICAL_MAX_LINE_OCTETS {
        return clean.to_owned();
    }
    let mut out = String::with_capacity(clean.len() + (clean.len() / 70) * 3);
    let mut remaining = clean;
    let mut first = true;

    while !remaining.is_empty() {
        let budget = if first {
            ICAL_MAX_LINE_OCTETS
        } else {
            // Continuation lines carry a leading space (1 octet), leaving 74 octets.
            ICAL_MAX_LINE_OCTETS - 1
        };

        if remaining.len() <= budget {
            if !first {
                out.push_str("\r\n ");
            }
            out.push_str(remaining);
            break;
        }

        let mut split_at = budget;
        while split_at > 0 && !remaining.is_char_boundary(split_at) {
            split_at -= 1;
        }
        // Defensive fallback if a single char somehow exceeds budget (cannot happen for UTF-8 <= 4B).
        if split_at == 0 {
            split_at = remaining
                .chars()
                .next()
                .map_or(remaining.len(), char::len_utf8);
        }

        if !first {
            out.push_str("\r\n ");
        }
        out.push_str(&remaining[..split_at]);
        remaining = &remaining[split_at..];
        first = false;
    }

    out
}

/// Parses a single unfolded RFC 5545 content line into [`ContentLine`].
pub fn parse_content_line(line: &str) -> CalendarResult<ContentLine> {
    let mut in_quotes = false;
    let mut colon_idx = None;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let colon = colon_idx.ok_or_else(|| CalendarError::InvalidIcal {
        detail: format!("missing ':' delimiter in content line: '{line}'"),
    })?;

    let header = &line[..colon];
    let value = line[colon + 1..].to_owned();

    let mut segments = split_unquoted(header, ';');
    let raw_name = segments
        .first()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CalendarError::InvalidIcal {
            detail: format!("empty property name in content line: '{line}'"),
        })?;
    let name = raw_name.to_ascii_uppercase();

    let mut params = BTreeMap::new();
    for seg in segments.drain(1..) {
        let Some((pkey, pval_raw)) = seg.split_once('=') else {
            continue;
        };
        let key = pkey.trim().to_ascii_uppercase();
        if key.is_empty() {
            continue;
        }
        let values = split_unquoted(pval_raw, ',')
            .into_iter()
            .map(|raw_v| unescape_param_value(strip_outer_quotes(raw_v.trim())))
            .collect::<Vec<_>>();
        params.insert(key, values);
    }

    Ok(ContentLine {
        name,
        params,
        value,
    })
}

/// Parses an RFC 5545 `.ics` string into a structured [`VCalendar`].
pub fn parse_ics(raw: &str) -> CalendarResult<VCalendar> {
    let lines = unfold_ical_lines(raw);
    if lines.is_empty() {
        return Err(CalendarError::InvalidIcal {
            detail: "empty iCalendar payload".to_owned(),
        });
    }

    let mut cal = VCalendar::default();
    let mut stack: Vec<String> = Vec::new();
    let mut cur_tz: Option<Vec<ContentLine>> = None;
    let mut cur_event_lines: Option<Vec<ContentLine>> = None;
    let mut cur_event_alarms: Vec<VAlarm> = Vec::new();
    let mut cur_alarm_lines: Option<Vec<ContentLine>> = None;
    let mut saw_vcalendar = false;

    for raw_line in lines {
        let cl = parse_content_line(&raw_line)?;
        if cl.name == "BEGIN" {
            let comp = cl.value.trim().to_ascii_uppercase();
            match comp.as_str() {
                "VCALENDAR" => saw_vcalendar = true,
                "VTIMEZONE" => cur_tz = Some(vec![cl.clone()]),
                "VEVENT" => {
                    cur_event_lines = Some(Vec::new());
                    cur_event_alarms.clear();
                }
                "VALARM" if cur_event_lines.is_some() => {
                    cur_alarm_lines = Some(Vec::new());
                }
                _ => {
                    if let Some(tz) = cur_tz.as_mut() {
                        tz.push(cl.clone());
                    }
                }
            }
            stack.push(comp);
            continue;
        }

        if cl.name == "END" {
            let comp = cl.value.trim().to_ascii_uppercase();
            if stack.last().map(String::as_str) == Some(comp.as_str()) {
                let _ = stack.pop();
            }
            match comp.as_str() {
                "VTIMEZONE" => {
                    if let Some(mut tz) = cur_tz.take() {
                        tz.push(cl);
                        cal.timezones.push(tz);
                    }
                }
                "VALARM" => {
                    if let Some(alines) = cur_alarm_lines.take() {
                        cur_event_alarms.push(build_valarm(alines));
                    }
                }
                "VEVENT" => {
                    if let Some(elines) = cur_event_lines.take() {
                        let alarms = std::mem::take(&mut cur_event_alarms);
                        cal.events.push(build_vevent(elines, alarms)?);
                    }
                }
                _ => {
                    if let Some(tz) = cur_tz.as_mut() {
                        tz.push(cl);
                    }
                }
            }
            continue;
        }

        if let Some(alines) = cur_alarm_lines.as_mut() {
            alines.push(cl);
        } else if let Some(elines) = cur_event_lines.as_mut() {
            elines.push(cl);
        } else if let Some(tz) = cur_tz.as_mut() {
            tz.push(cl);
        } else if stack.last().map(String::as_str) == Some("VCALENDAR") {
            match cl.name.as_str() {
                "PRODID" => cal.prodid = Some(cl.value),
                "VERSION" => cal.version = Some(cl.value),
                "METHOD" => cal.method = Some(cl.value.trim().to_ascii_uppercase()),
                "CALSCALE" => cal.calscale = Some(cl.value),
                "X-WR-CALNAME" => cal.calendar_name = Some(unescape_ical_text(&cl.value)),
                _ => cal.extra_properties.push(cl),
            }
        }
    }

    if !saw_vcalendar {
        return Err(CalendarError::InvalidIcal {
            detail: "missing BEGIN:VCALENDAR component".to_owned(),
        });
    }
    Ok(cal)
}

/// Converts a parsed [`VEvent`] into a canonical [`core_model::CalendarEvent`].
#[must_use]
pub fn vevent_to_calendar_event(
    ve: &VEvent,
    id: EventId,
    calendar_id: CalendarId,
    account_id: AccountId,
) -> CalendarEvent {
    let now = Utc::now();
    CalendarEvent {
        id,
        calendar_id,
        account_id,
        series_uid: ve.series_uid.clone(),
        recurrence_id: ve.recurrence_id.clone(),
        rrule: ve.rrule.clone(),
        summary: ve.summary.clone(),
        description: ve.description.clone(),
        location: ve.location.clone(),
        join_url: ve.join_url.clone(),
        starts_at: ve.starts_at,
        ends_at: ve.ends_at,
        all_day: ve.all_day,
        timezone: ve.timezone.clone(),
        status: ve.status,
        transparency: ve.transparency,
        organizer: ve.organizer.clone(),
        attendees: ve.attendees.clone(),
        edited_fields: EditedFields::empty(),
        sequence: ve.sequence,
        created_at: ve.created.unwrap_or(now),
        updated_at: ve.last_modified.or(ve.dtstamp).unwrap_or(now),
    }
}

/// Emits a complete, 75-octet-folded RFC 5545 `.ics` document from a [`CalendarEvent`].
#[must_use]
pub fn emit_ics_from_event(event: &CalendarEvent, method: Option<&str>) -> String {
    let mut lines: Vec<ContentLine> = vec![
        ContentLine::new("BEGIN", "VCALENDAR"),
        ContentLine::new("VERSION", "2.0"),
        ContentLine::new("PRODID", "-//Corvus//Calendar Engine 1.0//EN"),
        ContentLine::new("CALSCALE", "GREGORIAN"),
    ];
    if let Some(m) = method {
        lines.push(ContentLine::new(
            "METHOD",
            sanitize_ical_inline(m).to_ascii_uppercase(),
        ));
    }

    lines.push(ContentLine::new("BEGIN", "VEVENT"));
    lines.push(ContentLine::new(
        "UID",
        sanitize_ical_inline(&event.series_uid),
    ));
    lines.push(ContentLine::new(
        "DTSTAMP",
        format_ical_utc(event.updated_at),
    ));
    if let Some(rec_id) = &event.recurrence_id {
        lines.push(ContentLine::new(
            "RECURRENCE-ID",
            sanitize_ical_inline(rec_id),
        ));
    }
    if event.all_day {
        lines.push(
            ContentLine::new("DTSTART", format_ical_date(event.starts_at))
                .with_param("VALUE", "DATE"),
        );
        lines.push(
            ContentLine::new("DTEND", format_ical_date(event.ends_at)).with_param("VALUE", "DATE"),
        );
    } else {
        lines.push(ContentLine::new(
            "DTSTART",
            format_ical_utc(event.starts_at),
        ));
        lines.push(ContentLine::new("DTEND", format_ical_utc(event.ends_at)));
    }
    if let Some(rrule) = &event.rrule {
        lines.push(ContentLine::new("RRULE", sanitize_ical_inline(rrule)));
    }
    lines.push(ContentLine::new(
        "SUMMARY",
        escape_ical_text(&event.summary),
    ));
    if let Some(desc) = &event.description {
        lines.push(ContentLine::new("DESCRIPTION", escape_ical_text(desc)));
    }
    if let Some(loc) = &event.location {
        lines.push(ContentLine::new("LOCATION", escape_ical_text(loc)));
    }
    if let Some(url) = &event.join_url {
        lines.push(ContentLine::new("URL", sanitize_ical_inline(url)));
    }
    lines.push(ContentLine::new(
        "STATUS",
        format_event_status(event.status),
    ));
    lines.push(ContentLine::new(
        "TRANSP",
        format_transparency(event.transparency),
    ));
    lines.push(ContentLine::new("SEQUENCE", event.sequence.to_string()));
    if let Some(org) = &event.organizer {
        let mut org_line = ContentLine::new(
            "ORGANIZER",
            format!("mailto:{}", sanitize_ical_inline(&org.address)),
        );
        if let Some(name) = &org.name {
            org_line = org_line.with_param("CN", name);
        }
        lines.push(org_line);
    }
    for att in &event.attendees {
        lines.push(format_attendee_line(att));
    }
    lines.push(ContentLine::new("END", "VEVENT"));
    lines.push(ContentLine::new("END", "VCALENDAR"));

    render_content_lines(&lines)
}

/// Renders a slice of [`ContentLine`]s into a CRLF-terminated, 75-octet UTF-8-safe `.ics` string.
#[must_use]
pub(crate) fn render_content_lines(lines: &[ContentLine]) -> String {
    let mut out = String::new();
    for line in lines {
        out.push_str(&line.to_folded_line());
        out.push_str("\r\n");
    }
    out
}

/// Formats an [`Attendee`] into an RFC 5545 `ATTENDEE` [`ContentLine`].
#[must_use]
pub fn format_attendee_line(att: &Attendee) -> ContentLine {
    let mut cl = ContentLine::new(
        "ATTENDEE",
        format!("mailto:{}", sanitize_ical_inline(&att.email)),
    )
    .with_param("CUTYPE", "INDIVIDUAL")
    .with_param(
        "ROLE",
        if att.optional {
            "OPT-PARTICIPANT"
        } else {
            "REQ-PARTICIPANT"
        },
    )
    .with_param("PARTSTAT", format_part_stat(att.part_stat))
    .with_param("RSVP", "TRUE");
    if let Some(name) = &att.name {
        cl = cl.with_param("CN", name);
    }
    cl
}

fn build_valarm(lines: Vec<ContentLine>) -> VAlarm {
    let mut action = "DISPLAY".to_owned();
    let mut trigger = "-PT15M".to_owned();
    let mut trigger_is_absolute = false;
    let mut uid = None;
    let mut description = None;
    let mut summary = None;
    let mut acknowledged = None;
    let mut related_to_snooze = None;
    let mut duration = None;
    let mut repeat = None;

    for cl in &lines {
        match cl.name.as_str() {
            "ACTION" => action = cl.value.trim().to_ascii_uppercase(),
            "TRIGGER" => {
                trigger = cl.value.trim().to_owned();
                trigger_is_absolute = cl
                    .param("VALUE")
                    .is_some_and(|v| v.eq_ignore_ascii_case("DATE-TIME"));
            }
            "UID" => uid = Some(cl.value.trim().to_owned()),
            "DESCRIPTION" => description = Some(unescape_ical_text(&cl.value)),
            "SUMMARY" => summary = Some(unescape_ical_text(&cl.value)),
            "ACKNOWLEDGED" => {
                acknowledged = parse_ical_datetime(&cl.value, None).ok().map(|(dt, _)| dt);
            }
            "RELATED-TO" => {
                if cl
                    .param("RELTYPE")
                    .is_some_and(|r| r.eq_ignore_ascii_case("SNOOZE"))
                {
                    related_to_snooze = Some(cl.value.trim().to_owned());
                }
            }
            "DURATION" => duration = Some(cl.value.trim().to_owned()),
            "REPEAT" => repeat = cl.value.trim().parse::<u32>().ok(),
            _ => {}
        }
    }

    VAlarm {
        action,
        trigger,
        trigger_is_absolute,
        uid,
        description,
        summary,
        acknowledged,
        related_to_snooze,
        duration,
        repeat,
        raw_lines: lines,
    }
}

fn build_vevent(lines: Vec<ContentLine>, alarms: Vec<VAlarm>) -> CalendarResult<VEvent> {
    let mut uid = String::new();
    let mut recurrence_id = None;
    let mut rrule = None;
    let mut exdates = Vec::new();
    let mut rdates = Vec::new();
    let mut summary = String::new();
    let mut description = None;
    let mut location = None;
    let mut join_url = None;
    let mut starts_at = None;
    let mut ends_at = None;
    let mut duration = None;
    let mut all_day = false;
    let mut timezone = None;
    let mut status = EventStatus::Confirmed;
    let mut transparency = EventTransparency::Opaque;
    let mut organizer = None;
    let mut attendees = Vec::new();
    let mut sequence = 0u32;
    let mut dtstamp = None;
    let mut created = None;
    let mut last_modified = None;

    for cl in &lines {
        match cl.name.as_str() {
            "UID" => uid = cl.value.trim().to_owned(),
            "RECURRENCE-ID" => recurrence_id = Some(cl.value.trim().to_owned()),
            "RRULE" => rrule = Some(cl.value.trim().to_owned()),
            "EXDATE" => {
                let vparam = cl.param("VALUE");
                for item in cl.value.split(',') {
                    if let Ok((dt, _)) = parse_ical_datetime(item, vparam) {
                        exdates.push(dt);
                    }
                }
            }
            "RDATE" => {
                let vparam = cl.param("VALUE");
                for item in cl.value.split(',') {
                    if let Ok((dt, _)) = parse_ical_datetime(item, vparam) {
                        rdates.push(dt);
                    }
                }
            }
            "SUMMARY" => summary = unescape_ical_text(&cl.value),
            "DESCRIPTION" => description = Some(unescape_ical_text(&cl.value)),
            "LOCATION" => location = Some(unescape_ical_text(&cl.value)),
            "URL" | "X-MICROSOFT-SKYPETEAMSMEETINGURL" | "X-GOOGLE-CONFERENCE" => {
                let candidate = cl.value.trim();
                if !candidate.is_empty() && (join_url.is_none() || cl.name != "URL") {
                    join_url = Some(candidate.to_owned());
                }
            }
            "DTSTART" => {
                let (dt, is_date) = parse_ical_datetime(&cl.value, cl.param("VALUE"))?;
                starts_at = Some(dt);
                all_day = is_date;
                if let Some(tz) = cl.param("TZID") {
                    timezone = Some(tz.to_owned());
                }
            }
            "DTEND" => {
                let (dt, _) = parse_ical_datetime(&cl.value, cl.param("VALUE"))?;
                ends_at = Some(dt);
            }
            "DURATION" => {
                duration = parse_ical_duration(&cl.value).ok();
            }
            "STATUS" => {
                status = match cl.value.trim().to_ascii_uppercase().as_str() {
                    "TENTATIVE" => EventStatus::Tentative,
                    "CANCELLED" => EventStatus::Cancelled,
                    _ => EventStatus::Confirmed,
                };
            }
            "TRANSP" => {
                transparency = if cl.value.trim().eq_ignore_ascii_case("TRANSPARENT") {
                    EventTransparency::Transparent
                } else {
                    EventTransparency::Opaque
                };
            }
            "ORGANIZER" => {
                let email = strip_mailto(&cl.value);
                if !email.is_empty() {
                    organizer = Some(EmailAddress {
                        name: cl.param("CN").map(ToOwned::to_owned),
                        address: email,
                    });
                }
            }
            "ATTENDEE" => {
                let email = strip_mailto(&cl.value);
                if !email.is_empty() {
                    let optional = cl
                        .param("ROLE")
                        .is_some_and(|r| r.eq_ignore_ascii_case("OPT-PARTICIPANT"));
                    let part_stat = cl
                        .param("PARTSTAT")
                        .map_or(PartStat::NeedsAction, parse_part_stat);
                    attendees.push(Attendee {
                        email,
                        name: cl.param("CN").map(ToOwned::to_owned),
                        part_stat,
                        is_organizer: false,
                        optional,
                    });
                }
            }
            "SEQUENCE" => sequence = cl.value.trim().parse::<u32>().unwrap_or(0),
            "DTSTAMP" => dtstamp = parse_ical_datetime(&cl.value, None).ok().map(|(dt, _)| dt),
            "CREATED" => created = parse_ical_datetime(&cl.value, None).ok().map(|(dt, _)| dt),
            "LAST-MODIFIED" => {
                last_modified = parse_ical_datetime(&cl.value, None).ok().map(|(dt, _)| dt);
            }
            _ => {}
        }
    }

    let start = starts_at.ok_or_else(|| CalendarError::InvalidIcal {
        detail: format!("VEVENT '{uid}' missing DTSTART"),
    })?;
    let end = match ends_at {
        Some(dt) => dt,
        None => {
            let delta = if let Some(d) = duration {
                d
            } else if all_day {
                Duration::days(1)
            } else {
                Duration::hours(1)
            };
            start
                .checked_add_signed(delta)
                .ok_or_else(|| CalendarError::InvalidIcal {
                    detail: format!("VEVENT '{uid}' DTSTART + DURATION overflows timestamp range"),
                })?
        }
    };

    if let Some(org) = &organizer {
        for att in &mut attendees {
            if att.email.eq_ignore_ascii_case(&org.address) {
                att.is_organizer = true;
            }
        }
    }

    let series_uid = normalize_series_uid(&uid);

    Ok(VEvent {
        uid,
        series_uid,
        recurrence_id,
        rrule,
        exdates,
        rdates,
        summary,
        description,
        location,
        join_url,
        starts_at: start,
        ends_at: end,
        all_day,
        timezone,
        status,
        transparency,
        organizer,
        attendees,
        sequence,
        dtstamp,
        created,
        last_modified,
        alarms,
        raw_lines: lines,
    })
}
