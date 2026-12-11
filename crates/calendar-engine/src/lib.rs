#![forbid(unsafe_code)]

//! `crates/calendar-engine` — Corvus provider-agnostic Calendar & iMIP/iTIP Engine.
//!
//! Provides:
//! - RFC 5545 iCalendar parsing, 75-octet UTF-8-safe folding, and `VEVENT`/`VALARM` emission (`ical`)
//! - RFC 8984 JSCalendar bidirectional mapping and surgical patch objects (`jscalendar`)
//! - Exchange `GlobalObjectId` / `iCalUId` -> canonical `series_uid` normalization (`global_obj_id`)
//! - Bounded RFC 5545 `RRULE` recurrence expansion with `EXDATE`/`RDATE`/`RECURRENCE-ID` (`rrule`)
//! - Surgical `.ics` in-place patching + 6-bit Microsoft Graph `EditedFields` `PATCH` (`edit_ics`)
//! - Four [`engine::CalendarDriver`] implementations: CalDAV, Google Calendar Hybrid,
//!   Microsoft Graph Calendar, and JMAP Calendars (`drivers`)
//! - RFC 9074 / MS-OXORMDR reminder triggers, snooze, and acknowledge (`reminders`)
//! - `AnswerRoute` iMIP/iTIP invitation extraction & `METHOD:REPLY` synthesis (`invitations`)
//! - Policy-enforcing [`ScopedCalendar`] orchestrator (`service`)
//!
//! Zero SQL or database-driver imports exist anywhere in this crate.

pub mod drivers;
pub mod edit_ics;
pub mod error;
pub mod global_obj_id;
pub mod ical;
pub mod ical_format;
pub mod invitations;
pub mod jscalendar;
pub mod reminders;
pub mod rrule;
mod rrule_parse;
pub mod service;
mod service_rsvp;

pub use drivers::{
    CalDavAuth, CalDavConfig, CalDavDiscovery, CalDavDriver, CalDavEventRecord, CalDavSyncOutcome,
    GOOGLE_CALENDAR_BASE_URL, GRAPH_CALENDAR_BASE_URL, GoogleCalendarConfig,
    GoogleCalendarHybridDriver, GoogleCalendarSyncOutcome, GoogleSendUpdates, GraphCalendarConfig,
    GraphCalendarDriver, GraphCalendarSyncOutcome, GraphRsvpAction, HttpTransport,
    JmapCalendarConfig, JmapCalendarDriver, JmapCalendarSyncOutcome,
};
pub use edit_ics::{
    build_google_event_patch, build_graph_event_patch, patch_ics_surgically,
    try_rebase_partstat_conflict,
};
pub use error::{CalendarError, CalendarResult};
pub use global_obj_id::{
    EXCHANGE_GOID_PREFIX, NormalizedSeriesUid, encode_exchange_goid_hex,
    extract_goid_exception_date, inspect_series_uid, normalize_series_uid,
};
pub use ical::{
    ContentLine, ICAL_MAX_LINE_OCTETS, VAlarm, VCalendar, VEvent, emit_ics_from_event,
    escape_ical_text, fold_ical_line, format_attendee_line, format_ical_date, format_ical_duration,
    format_ical_utc, parse_content_line, parse_ical_datetime, parse_ical_duration, parse_ics,
    unescape_ical_text, unfold_ical_lines, vevent_to_calendar_event,
};
pub use invitations::{
    ExtractedInvitation, ImipReplyPayload, RsvpAnswerRoute, build_imip_reply,
    extract_invitation_from_ics, extract_invitation_from_mime, parse_invitation_method,
    resolve_answer_route, strip_organizer_valarms,
};
pub use jscalendar::{
    JsCalendarEvent, JsLocation, JsParticipant, JsVirtualLocation, build_jscalendar_patch,
    calendar_event_to_jscalendar, jscalendar_to_calendar_event,
};
pub use reminders::{
    AlarmTrigger, MsOxormdrReminder, ParsedAlarm, ReminderComputeInput, acknowledge_alarm_in_ics,
    apply_reminder_dismiss, apply_reminder_snooze, compute_next_reminders, extract_alarms_from_ics,
    parse_rfc9074_valarm, snooze_alarm_in_ics,
};
pub use rrule::{
    ByDay, DEFAULT_MAX_ITERATIONS, DEFAULT_MAX_OCCURRENCES, ExpandedOccurrence, ExpansionConfig,
    ExpansionResult, Frequency, RRule, expand_event_in_window, parse_rrule,
};
pub use service::{
    EventPatchInput, InvitationResponseOutcome, PatchedEventOutcome, RespondInvitationRequest,
    ScopedCalendar,
};
