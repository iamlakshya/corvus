use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, Calendar, CalendarEvent, CalendarId, EventId, EventOccurrenceOverride,
    EventReminder, Invitation, InvitationId, MessageId, ReminderState,
};
use storage_core::{CalendarStore, StorageResult};

use crate::SqliteStorage;
use crate::codec::{
    enum_tag, fmt_opt_ts, fmt_ts, from_json, map_sqlx, parse_enum_tag, parse_opt_ts, parse_ts,
    to_json,
};
use crate::db::{delete_by_key, fetch_json_by_key, fetch_json_opt, row_get};

#[async_trait]
impl CalendarStore for SqliteStorage {
    async fn upsert_calendar(&self, calendar: &Calendar) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO calendars (id, account_id, name, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                name = excluded.name,
                payload_json = excluded.payload_json",
        )
        .bind(calendar.id.to_string())
        .bind(calendar.account_id.to_string())
        .bind(&calendar.name)
        .bind(to_json(calendar)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_calendar(&self, id: CalendarId) -> StorageResult<Option<Calendar>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM calendars WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn list_calendars(&self, account_id: AccountId) -> StorageResult<Vec<Calendar>> {
        fetch_json_by_key(
            &self.pool,
            "SELECT payload_json FROM calendars WHERE account_id = ?1 ORDER BY name ASC, id ASC",
            &account_id.to_string(),
        )
        .await
    }

    async fn delete_calendar(&self, id: CalendarId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM calendars WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_event(&self, event: &CalendarEvent) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO calendar_events (id, calendar_id, account_id, starts_at, ends_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                calendar_id = excluded.calendar_id,
                account_id = excluded.account_id,
                starts_at = excluded.starts_at,
                ends_at = excluded.ends_at,
                payload_json = excluded.payload_json",
        )
        .bind(event.id.to_string())
        .bind(event.calendar_id.to_string())
        .bind(event.account_id.to_string())
        .bind(fmt_ts(event.starts_at))
        .bind(fmt_ts(event.ends_at))
        .bind(to_json(event)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_event(&self, id: EventId) -> StorageResult<Option<CalendarEvent>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM calendar_events WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn list_events_in_range(
        &self,
        calendar_id: CalendarId,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    ) -> StorageResult<Vec<CalendarEvent>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json FROM calendar_events
             WHERE calendar_id = ?1 AND ends_at > ?2 AND starts_at < ?3
             ORDER BY starts_at ASC, id ASC",
        )
        .bind(calendar_id.to_string())
        .bind(fmt_ts(window_start))
        .bind(fmt_ts(window_end))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn delete_event(&self, id: EventId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM calendar_events WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_occurrence_override(
        &self,
        override_entry: &EventOccurrenceOverride,
    ) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO event_occurrence_overrides (series_event_id, recurrence_id, payload_json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(series_event_id, recurrence_id) DO UPDATE SET
                payload_json = excluded.payload_json",
        )
        .bind(override_entry.series_event_id.to_string())
        .bind(&override_entry.recurrence_id)
        .bind(to_json(override_entry)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn list_occurrence_overrides(
        &self,
        series_event_id: EventId,
    ) -> StorageResult<Vec<EventOccurrenceOverride>> {
        fetch_json_by_key(
            &self.pool,
            "SELECT payload_json FROM event_occurrence_overrides
             WHERE series_event_id = ?1 ORDER BY recurrence_id ASC",
            &series_event_id.to_string(),
        )
        .await
    }

    async fn upsert_invitation(&self, invitation: &Invitation) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO invitations (id, account_id, message_id, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                message_id = excluded.message_id,
                payload_json = excluded.payload_json",
        )
        .bind(invitation.id.to_string())
        .bind(invitation.account_id.to_string())
        .bind(invitation.message_id.to_string())
        .bind(to_json(invitation)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_invitation(&self, id: InvitationId) -> StorageResult<Option<Invitation>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM invitations WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn get_invitation_by_message(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Option<Invitation>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM invitations WHERE message_id = ?1",
            &message_id.to_string(),
        )
        .await
    }

    async fn list_invitations(&self, account_id: AccountId) -> StorageResult<Vec<Invitation>> {
        fetch_json_by_key(
            &self.pool,
            "SELECT payload_json FROM invitations WHERE account_id = ?1 ORDER BY id ASC",
            &account_id.to_string(),
        )
        .await
    }

    async fn upsert_reminder(&self, reminder: &EventReminder) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO event_reminders (id, event_id, account_id, trigger_at, snoozed_until, state, updated_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                event_id = excluded.event_id,
                account_id = excluded.account_id,
                trigger_at = excluded.trigger_at,
                snoozed_until = excluded.snoozed_until,
                state = excluded.state,
                updated_at = excluded.updated_at,
                payload_json = excluded.payload_json",
        )
        .bind(&reminder.id)
        .bind(reminder.event_id.to_string())
        .bind(reminder.account_id.to_string())
        .bind(fmt_ts(reminder.trigger_at))
        .bind(fmt_opt_ts(reminder.snoozed_until))
        .bind(enum_tag(&reminder.state)?)
        .bind(fmt_ts(reminder.updated_at))
        .bind(to_json(reminder)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn list_due_reminders(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> StorageResult<Vec<EventReminder>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT payload_json, state, snoozed_until, updated_at
             FROM event_reminders
             WHERE (state = 'pending' AND trigger_at <= ?1)
                OR (state = 'snoozed' AND snoozed_until IS NOT NULL AND snoozed_until <= ?1)
             ORDER BY COALESCE(snoozed_until, trigger_at) ASC, id ASC
             LIMIT ?2",
        )
        .bind(fmt_ts(as_of))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;

        rows.iter()
            .map(|row| {
                let payload: String = row_get(row, "payload_json")?;
                let state_str: String = row_get(row, "state")?;
                let snoozed: Option<String> = row_get(row, "snoozed_until")?;
                let updated: String = row_get(row, "updated_at")?;
                let mut rem: EventReminder = from_json(&payload)?;
                rem.state = parse_enum_tag(&state_str)?;
                rem.snoozed_until = parse_opt_ts(snoozed)?;
                rem.updated_at = parse_ts(&updated)?;
                Ok(rem)
            })
            .collect()
    }

    async fn update_reminder_state(
        &self,
        reminder_id: &str,
        state: ReminderState,
        snoozed_until: Option<DateTime<Utc>>,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE event_reminders
             SET state = ?2, snoozed_until = ?3, updated_at = ?4
             WHERE id = ?1",
        )
        .bind(reminder_id)
        .bind(enum_tag(&state)?)
        .bind(fmt_opt_ts(snoozed_until))
        .bind(fmt_ts(updated_at))
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }
}
