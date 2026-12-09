use bitflags::bitflags;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::{AccountId, CalendarId, EventId, InvitationId, MessageId};
use crate::mail::EmailAddress;

/// Calendar collection belonging to a [`crate::ConnectedAccount`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Calendar {
    pub id: CalendarId,
    pub account_id: AccountId,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    pub read_only: bool,
    pub is_primary: bool,
    pub sync_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

bitflags! {
    /// Bitmask tracking which mutable fields on a [`CalendarEvent`] or
    /// [`EventOccurrenceOverride`] were locally modified for surgical `.ics` / `PATCH` sync.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
    #[serde(transparent)]
    pub struct EditedFields: u8 {
        const SUMMARY     = 1 << 0;
        const DESCRIPTION = 1 << 1;
        const LOCATION    = 1 << 2;
        const TIMES       = 1 << 3;
        const ATTENDEES   = 1 << 4;
        const JOIN_URL    = 1 << 5;
    }
}

/// Scheduling status of a [`CalendarEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStatus {
    Confirmed,
    Tentative,
    Cancelled,
}

/// Free/busy transparency of a [`CalendarEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventTransparency {
    Opaque,
    Transparent,
}

/// Participation status (`PARTSTAT`) per RFC 5545.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartStat {
    NeedsAction,
    Accepted,
    Declined,
    Tentative,
    Delegated,
}

/// Attendee entry attached to a [`CalendarEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attendee {
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub part_stat: PartStat,
    pub is_organizer: bool,
    pub optional: bool,
}

/// Canonical calendar event (single or recurring master series).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEvent {
    pub id: EventId,
    pub calendar_id: CalendarId,
    pub account_id: AccountId,
    pub series_uid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recurrence_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rrule: Option<String>,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_url: Option<String>,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub all_day: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    pub status: EventStatus,
    pub transparency: EventTransparency,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organizer: Option<EmailAddress>,
    pub attendees: Vec<Attendee>,
    pub edited_fields: EditedFields,
    pub sequence: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Per-instance override applied to a recurring [`CalendarEvent`] series.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventOccurrenceOverride {
    pub series_event_id: EventId,
    pub recurrence_id: String,
    pub cancelled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_url: Option<String>,
    pub edited_fields: EditedFields,
}

/// RFC 5546 iTIP scheduling method carried inside an [`Invitation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationMethod {
    Request,
    Reply,
    Cancel,
    Counter,
    Refresh,
    Publish,
}

/// Transport route used when dispatching an RSVP for an [`Invitation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerRoute {
    Server,
    ServerAndMail,
    Mail,
}

/// iTIP/iMIP scheduling payload bridging a [`crate::Message`] to a [`CalendarEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invitation {
    pub id: InvitationId,
    pub account_id: AccountId,
    pub message_id: MessageId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calendar_event_id: Option<EventId>,
    pub series_uid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recurrence_id: Option<String>,
    pub method: InvitationMethod,
    pub organizer: EmailAddress,
    pub summary: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub part_stat: PartStat,
    pub answer_route: AnswerRoute,
    pub sequence: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub responded_at: Option<DateTime<Utc>>,
}

/// Lifecycle state of a cross-client [`EventReminder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReminderState {
    Pending,
    Snoozed,
    Dismissed,
    Fired,
}

/// Alarm/reminder instance associated with a [`CalendarEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventReminder {
    pub id: String,
    pub event_id: EventId,
    pub account_id: AccountId,
    pub trigger_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snoozed_until: Option<DateTime<Utc>>,
    pub state: ReminderState,
    pub updated_at: DateTime<Utc>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn edited_fields_bitflags_and_serde() {
        let mask = EditedFields::SUMMARY | EditedFields::TIMES | EditedFields::JOIN_URL;
        assert!(mask.contains(EditedFields::SUMMARY));
        assert!(mask.contains(EditedFields::TIMES));
        assert!(mask.contains(EditedFields::JOIN_URL));
        assert!(!mask.contains(EditedFields::LOCATION));
        assert!(!mask.contains(EditedFields::ATTENDEES));

        let json = serde_json::to_string(&mask).unwrap();
        let decoded: EditedFields = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, mask);
    }
}
