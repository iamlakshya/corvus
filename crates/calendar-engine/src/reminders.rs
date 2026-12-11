//! RFC 9074 (`VALARM` extensions: `UID`, `ACKNOWLEDGED`, `RELATED-TO;RELTYPE=SNOOZE`)
//! and MS-OXORMDR (`reminderMinutesBeforeStart`) cross-client reminder engine.
//!
//! Computes next due [`EventReminder`] wakeups across expanded recurring occurrences,
//! and applies snooze/acknowledge mutations both to canonical [`EventReminder`] records
//! and in-place to RFC 9074 `.ics` `VALARM` blocks without corrupting cross-client sync.

use chrono::{DateTime, Duration, Utc};
use core_model::{CalendarEvent, EventOccurrenceOverride, EventReminder, ReminderState};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CalendarError, CalendarResult};
use crate::ical::{
    ContentLine, VAlarm, format_ical_utc, parse_content_line, parse_ical_datetime,
    parse_ical_duration, parse_ics, render_content_lines, sanitize_ical_inline, unfold_ical_lines,
};
use crate::rrule::{ExpansionConfig, expand_event_in_window};

/// Normalized alarm definition extracted from RFC 9074 `VALARM` or MS-OXORMDR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedAlarm {
    pub uid: String,
    pub action: String,
    pub trigger: AlarmTrigger,
    pub acknowledged: Option<DateTime<Utc>>,
    pub snooze_parent_uid: Option<String>,
    pub description: Option<String>,
    pub summary: Option<String>,
}

/// Relative offset from `DTSTART` or absolute UTC alarm fire time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlarmTrigger {
    /// Offset relative to occurrence start (typically negative, e.g. `-15 min`).
    RelativeStart(Duration),
    /// Absolute UTC trigger timestamp (used by RFC 9074 `RELTYPE=SNOOZE` child alarms).
    Absolute(DateTime<Utc>),
}

/// MS-OXORMDR / Microsoft Graph reminder representation (`reminderMinutesBeforeStart`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsOxormdrReminder {
    pub is_reminder_on: bool,
    pub reminder_minutes_before_start: i64,
}

impl MsOxormdrReminder {
    /// Converts MS-OXORMDR reminder settings into a [`ParsedAlarm`] when enabled.
    #[must_use]
    pub fn to_parsed_alarm(self, alarm_uid: impl Into<String>) -> Option<ParsedAlarm> {
        if !self.is_reminder_on || self.reminder_minutes_before_start < 0 {
            return None;
        }
        let neg_mins = self.reminder_minutes_before_start.checked_neg()?;
        let offset = Duration::try_minutes(neg_mins)?;
        Some(ParsedAlarm {
            uid: alarm_uid.into(),
            action: "DISPLAY".to_owned(),
            trigger: AlarmTrigger::RelativeStart(offset),
            acknowledged: None,
            snooze_parent_uid: None,
            description: Some("Reminder".to_owned()),
            summary: None,
        })
    }
}

/// Converts a parsed RFC 5545/9074 [`VAlarm`] into a normalized [`ParsedAlarm`].
pub fn parse_rfc9074_valarm(alarm: &VAlarm, fallback_uid: &str) -> CalendarResult<ParsedAlarm> {
    let trigger = if alarm.trigger_is_absolute || alarm.trigger.ends_with('Z') {
        let (dt, _) = parse_ical_datetime(&alarm.trigger, None)?;
        AlarmTrigger::Absolute(dt)
    } else {
        let dur = parse_ical_duration(&alarm.trigger)?;
        AlarmTrigger::RelativeStart(dur)
    };

    let uid = alarm
        .uid
        .clone()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| fallback_uid.to_owned());

    Ok(ParsedAlarm {
        uid,
        action: alarm.action.clone(),
        trigger,
        acknowledged: alarm.acknowledged,
        snooze_parent_uid: alarm.related_to_snooze.clone(),
        description: alarm.description.clone(),
        summary: alarm.summary.clone(),
    })
}

/// Parses all RFC 9074 `VALARM` entries on the first `VEVENT` of `raw_ics`.
pub fn extract_alarms_from_ics(raw_ics: &str) -> CalendarResult<Vec<ParsedAlarm>> {
    let cal = parse_ics(raw_ics)?;
    let Some(ev) = cal.events.first() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(ev.alarms.len());
    for (idx, valarm) in ev.alarms.iter().enumerate() {
        let fallback = format!("{}-alarm-{}", ev.series_uid, idx + 1);
        out.push(parse_rfc9074_valarm(valarm, &fallback)?);
    }
    Ok(out)
}

/// Input parameters for [`compute_next_reminders`].
#[derive(Debug, Clone, Copy)]
pub struct ReminderComputeInput<'a> {
    pub event: &'a CalendarEvent,
    pub alarms: &'a [ParsedAlarm],
    pub exdates: &'a [DateTime<Utc>],
    pub rdates: &'a [DateTime<Utc>],
    pub overrides: &'a [EventOccurrenceOverride],
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub now: DateTime<Utc>,
}

/// Computes next due [`EventReminder`] triggers across expanded recurring occurrences
/// within `[window_start, window_end]`, respecting RFC 9074 `ACKNOWLEDGED` timestamps
/// and `RELATED-TO;RELTYPE=SNOOZE` child alarms.
pub fn compute_next_reminders(
    input: &ReminderComputeInput<'_>,
) -> CalendarResult<Vec<EventReminder>> {
    let ReminderComputeInput {
        event,
        alarms,
        exdates,
        rdates,
        overrides,
        window_start,
        window_end,
        now,
    } = *input;
    // Expand slightly past window_end to catch relative pre-start alarms whose
    // occurrence starts after window_end but whose trigger fires inside the window.
    let max_lead = alarms
        .iter()
        .filter_map(|a| match a.trigger {
            AlarmTrigger::RelativeStart(d) if d < Duration::zero() => d
                .num_seconds()
                .checked_neg()
                .and_then(Duration::try_seconds),
            _ => None,
        })
        .max()
        .unwrap_or(Duration::zero());

    let expanded_end = window_end
        .checked_add_signed(max_lead)
        .unwrap_or(window_end);
    let expanded = expand_event_in_window(
        event,
        exdates,
        rdates,
        overrides,
        window_start,
        expanded_end,
        ExpansionConfig::default(),
    )?;

    let mut reminders = Vec::new();
    for alarm in alarms {
        match alarm.trigger {
            AlarmTrigger::Absolute(fire_at) => {
                if alarm.acknowledged.is_some_and(|ack| ack >= fire_at) {
                    continue;
                }
                if fire_at >= window_start && fire_at <= window_end {
                    let is_snooze = alarm.snooze_parent_uid.is_some();
                    reminders.push(EventReminder {
                        id: format!("{}:{}", event.id, alarm.uid),
                        event_id: event.id,
                        account_id: event.account_id,
                        trigger_at: fire_at,
                        snoozed_until: is_snooze.then_some(fire_at),
                        state: if is_snooze {
                            ReminderState::Snoozed
                        } else {
                            ReminderState::Pending
                        },
                        updated_at: now,
                    });
                }
            }
            AlarmTrigger::RelativeStart(offset) => {
                for occ in &expanded.occurrences {
                    let Some(fire_at) = occ.starts_at.checked_add_signed(offset) else {
                        continue;
                    };
                    if alarm.acknowledged.is_some_and(|ack| ack >= fire_at) {
                        continue;
                    }
                    if fire_at >= window_start && fire_at <= window_end {
                        reminders.push(EventReminder {
                            id: format!("{}:{}:{}", event.id, alarm.uid, occ.recurrence_id),
                            event_id: event.id,
                            account_id: event.account_id,
                            trigger_at: fire_at,
                            snoozed_until: None,
                            state: ReminderState::Pending,
                            updated_at: now,
                        });
                    }
                }
            }
        }
    }

    reminders.sort_by_key(|r| r.trigger_at);
    Ok(reminders)
}

/// Applies an RFC 9074 `ACKNOWLEDGED` timestamp to the matching `VALARM` (by `UID`)
/// inside `raw_ics`, preserving the original alarm `UID`, `TRIGGER`, and all other
/// `VEVENT` / `VTIMEZONE` lines intact for cross-client sync.
pub fn acknowledge_alarm_in_ics(
    raw_ics: &str,
    alarm_uid: &str,
    acknowledged_at: DateTime<Utc>,
) -> CalendarResult<String> {
    let lines = unfold_ical_lines(raw_ics);
    let mut parsed: Vec<ContentLine> = lines
        .iter()
        .map(|l| parse_content_line(l))
        .collect::<CalendarResult<Vec<_>>>()?;

    let _ = acknowledge_alarm_in_lines(&mut parsed, alarm_uid, acknowledged_at)?;
    Ok(render_content_lines(&parsed))
}

/// Applies an RFC 9074 snooze to `original_alarm_uid`: stamps `ACKNOWLEDGED` on the
/// original `VALARM` and appends a child `VALARM` linked via `RELATED-TO;RELTYPE=SNOOZE`
/// firing at `snooze_until`, preserving full cross-client sync compatibility.
pub fn snooze_alarm_in_ics(
    raw_ics: &str,
    original_alarm_uid: &str,
    snooze_until: DateTime<Utc>,
    now: DateTime<Utc>,
) -> CalendarResult<(String, String)> {
    let lines = unfold_ical_lines(raw_ics);
    let mut parsed: Vec<ContentLine> = lines
        .iter()
        .map(|l| parse_content_line(l))
        .collect::<CalendarResult<Vec<_>>>()?;

    let matched_alarm_end = acknowledge_alarm_in_lines(&mut parsed, original_alarm_uid, now)?;

    // Insert the snooze child VALARM at the END:VEVENT enclosing the matched alarm.
    let vevent_end = parsed[matched_alarm_end..]
        .iter()
        .position(|cl| cl.name == "END" && cl.value.trim().eq_ignore_ascii_case("VEVENT"))
        .map(|rel| matched_alarm_end + rel)
        .ok_or_else(|| CalendarError::PatchTargetNotFound {
            detail: "END:VEVENT not found when appending RFC 9074 snooze VALARM".to_owned(),
        })?;

    let snooze_uid = format!("snooze-{}", Uuid::now_v7());
    let snooze_block = vec![
        ContentLine::new("BEGIN", "VALARM"),
        ContentLine::new("UID", &snooze_uid),
        ContentLine::new("ACTION", "DISPLAY"),
        ContentLine::new("DESCRIPTION", "Snoozed reminder"),
        ContentLine::new("TRIGGER", format_ical_utc(snooze_until)).with_param("VALUE", "DATE-TIME"),
        ContentLine::new("RELATED-TO", sanitize_ical_inline(original_alarm_uid))
            .with_param("RELTYPE", "SNOOZE"),
        ContentLine::new("END", "VALARM"),
    ];

    parsed.splice(vevent_end..vevent_end, snooze_block);
    Ok((render_content_lines(&parsed), snooze_uid))
}

fn acknowledge_alarm_in_lines(
    parsed: &mut Vec<ContentLine>,
    alarm_uid: &str,
    acknowledged_at: DateTime<Utc>,
) -> CalendarResult<usize> {
    let mut idx = 0usize;
    while idx < parsed.len() {
        if parsed[idx].name == "BEGIN" && parsed[idx].value.trim().eq_ignore_ascii_case("VALARM") {
            let mut end = None;
            let mut uid_matches = false;
            let mut ack_pos = None;
            idx += 1;
            while idx < parsed.len() {
                if parsed[idx].name == "END"
                    && parsed[idx].value.trim().eq_ignore_ascii_case("VALARM")
                {
                    end = Some(idx);
                    break;
                }
                if parsed[idx].name == "UID" && parsed[idx].value.trim() == alarm_uid {
                    uid_matches = true;
                }
                if parsed[idx].name == "ACKNOWLEDGED" {
                    ack_pos = Some(idx);
                }
                idx += 1;
            }

            if uid_matches && let Some(end_idx) = end {
                let ack_line = ContentLine::new("ACKNOWLEDGED", format_ical_utc(acknowledged_at));
                if let Some(pos) = ack_pos {
                    parsed[pos] = ack_line;
                    return Ok(end_idx);
                }
                parsed.insert(end_idx, ack_line);
                return Ok(end_idx + 1);
            }
        }
        idx += 1;
    }

    Err(CalendarError::PatchTargetNotFound {
        detail: format!("VALARM with UID '{alarm_uid}' not found"),
    })
}

/// Transitions an [`EventReminder`] into [`ReminderState::Snoozed`].
#[must_use]
pub fn apply_reminder_snooze(
    mut reminder: EventReminder,
    snooze_until: DateTime<Utc>,
    now: DateTime<Utc>,
) -> EventReminder {
    reminder.state = ReminderState::Snoozed;
    reminder.snoozed_until = Some(snooze_until);
    reminder.trigger_at = snooze_until;
    reminder.updated_at = now;
    reminder
}

/// Transitions an [`EventReminder`] into [`ReminderState::Dismissed`].
#[must_use]
pub fn apply_reminder_dismiss(mut reminder: EventReminder, now: DateTime<Utc>) -> EventReminder {
    reminder.state = ReminderState::Dismissed;
    reminder.snoozed_until = None;
    reminder.updated_at = now;
    reminder
}
