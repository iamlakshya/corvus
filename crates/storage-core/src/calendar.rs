use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, Calendar, CalendarEvent, CalendarId, EventId, EventOccurrenceOverride,
    EventReminder, Invitation, InvitationId, MessageId, ReminderState,
};

use crate::StorageResult;

/// Segregated persistence port for calendars, events, recurrence overrides,
/// iTIP/iMIP invitations, and cross-client event reminders.
#[async_trait]
pub trait CalendarStore: Send + Sync {
    async fn upsert_calendar(&self, calendar: &Calendar) -> StorageResult<()>;
    async fn get_calendar(&self, id: CalendarId) -> StorageResult<Option<Calendar>>;
    async fn list_calendars(&self, account_id: AccountId) -> StorageResult<Vec<Calendar>>;
    async fn delete_calendar(&self, id: CalendarId) -> StorageResult<bool>;

    async fn upsert_event(&self, event: &CalendarEvent) -> StorageResult<()>;
    async fn get_event(&self, id: EventId) -> StorageResult<Option<CalendarEvent>>;
    /// Returns all events overlapping `[window_start, window_end)`
    /// (`event.ends_at > window_start && event.starts_at < window_end`).
    async fn list_events_in_range(
        &self,
        calendar_id: CalendarId,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    ) -> StorageResult<Vec<CalendarEvent>>;
    async fn delete_event(&self, id: EventId) -> StorageResult<bool>;

    async fn upsert_occurrence_override(
        &self,
        override_entry: &EventOccurrenceOverride,
    ) -> StorageResult<()>;
    async fn list_occurrence_overrides(
        &self,
        series_event_id: EventId,
    ) -> StorageResult<Vec<EventOccurrenceOverride>>;

    async fn upsert_invitation(&self, invitation: &Invitation) -> StorageResult<()>;
    async fn get_invitation(&self, id: InvitationId) -> StorageResult<Option<Invitation>>;
    async fn get_invitation_by_message(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Option<Invitation>>;
    async fn list_invitations(&self, account_id: AccountId) -> StorageResult<Vec<Invitation>>;

    async fn upsert_reminder(&self, reminder: &EventReminder) -> StorageResult<()>;
    async fn list_due_reminders(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<Vec<EventReminder>>;
    async fn update_reminder_state(
        &self,
        reminder_id: &str,
        state: ReminderState,
        snoozed_until: Option<DateTime<Utc>>,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool>;
}
