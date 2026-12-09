#![forbid(unsafe_code)]

//! PostgreSQL implementation of [`storage_core::CalendarStore`].

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, Calendar, CalendarEvent, CalendarId, EditedFields, EventId, EventOccurrenceOverride,
    EventReminder, Invitation, InvitationId, MessageId, ReminderState,
};
use sqlx::postgres::PgRow;
use storage_core::{CalendarStore, StorageResult};

use crate::{PostgresStorage, RowReader, enum_to_str, map_sqlx_error, to_json_value, u32_to_i32};

fn row_to_calendar(row: &PgRow) -> StorageResult<Calendar> {
    let r = RowReader::new(row, "calendar");
    Ok(Calendar {
        id: r.id("id", CalendarId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        name: r.get("name")?,
        description: r.get("description")?,
        color: r.get("color")?,
        timezone: r.get("timezone")?,
        read_only: r.get("read_only")?,
        is_primary: r.get("is_primary")?,
        sync_enabled: r.get("sync_enabled")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_event(row: &PgRow) -> StorageResult<CalendarEvent> {
    let r = RowReader::new(row, "calendar_event");
    let edited_bits = r.u8_from_i16("edited_fields")?;
    Ok(CalendarEvent {
        id: r.id("id", EventId::from_uuid)?,
        calendar_id: r.id("calendar_id", CalendarId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        series_uid: r.get("series_uid")?,
        recurrence_id: r.get("recurrence_id")?,
        rrule: r.get("rrule")?,
        summary: r.get("summary")?,
        description: r.get("description")?,
        location: r.get("location")?,
        join_url: r.get("join_url")?,
        starts_at: r.get("starts_at")?,
        ends_at: r.get("ends_at")?,
        all_day: r.get("all_day")?,
        timezone: r.get("timezone")?,
        status: r.enum_val("status")?,
        transparency: r.enum_val("transparency")?,
        organizer: r.opt_json("organizer_json")?,
        attendees: r.json("attendees_json")?,
        edited_fields: EditedFields::from_bits_truncate(edited_bits),
        sequence: r.u32_col("sequence")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_override(row: &PgRow) -> StorageResult<EventOccurrenceOverride> {
    let r = RowReader::new(row, "event_override");
    let edited_bits = r.u8_from_i16("edited_fields")?;
    Ok(EventOccurrenceOverride {
        series_event_id: r.id("series_event_id", EventId::from_uuid)?,
        recurrence_id: r.get("recurrence_id")?,
        cancelled: r.get("cancelled")?,
        summary: r.get("summary")?,
        description: r.get("description")?,
        location: r.get("location")?,
        starts_at: r.get("starts_at")?,
        ends_at: r.get("ends_at")?,
        join_url: r.get("join_url")?,
        edited_fields: EditedFields::from_bits_truncate(edited_bits),
    })
}

fn row_to_invitation(row: &PgRow) -> StorageResult<Invitation> {
    let r = RowReader::new(row, "invitation");
    Ok(Invitation {
        id: r.id("id", InvitationId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        message_id: r.id("message_id", MessageId::from_uuid)?,
        calendar_event_id: r.opt_id("calendar_event_id", EventId::from_uuid)?,
        series_uid: r.get("series_uid")?,
        recurrence_id: r.get("recurrence_id")?,
        method: r.enum_val("method")?,
        organizer: r.json("organizer_json")?,
        summary: r.get("summary")?,
        starts_at: r.get("starts_at")?,
        ends_at: r.get("ends_at")?,
        part_stat: r.enum_val("part_stat")?,
        answer_route: r.enum_val("answer_route")?,
        sequence: r.u32_col("sequence")?,
        responded_at: r.get("responded_at")?,
    })
}

fn row_to_reminder(row: &PgRow) -> StorageResult<EventReminder> {
    let r = RowReader::new(row, "event_reminder");
    Ok(EventReminder {
        id: r.get("id")?,
        event_id: r.id("event_id", EventId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        trigger_at: r.get("trigger_at")?,
        snoozed_until: r.get("snoozed_until")?,
        state: r.enum_val("state")?,
        updated_at: r.get("updated_at")?,
    })
}

#[async_trait]
impl CalendarStore for PostgresStorage {
    async fn upsert_calendar(&self, calendar: &Calendar) -> StorageResult<()> {
        sqlx::query(
            r"
            INSERT INTO calendars (
                id, account_id, name, description, color, timezone,
                read_only, is_primary, sync_enabled, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                name = EXCLUDED.name,
                description = EXCLUDED.description,
                color = EXCLUDED.color,
                timezone = EXCLUDED.timezone,
                read_only = EXCLUDED.read_only,
                is_primary = EXCLUDED.is_primary,
                sync_enabled = EXCLUDED.sync_enabled,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(calendar.id.as_uuid())
        .bind(calendar.account_id.as_uuid())
        .bind(&calendar.name)
        .bind(&calendar.description)
        .bind(&calendar.color)
        .bind(&calendar.timezone)
        .bind(calendar.read_only)
        .bind(calendar.is_primary)
        .bind(calendar.sync_enabled)
        .bind(calendar.created_at)
        .bind(calendar.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "calendar", calendar.id.to_string()))?;
        Ok(())
    }

    async fn get_calendar(&self, id: CalendarId) -> StorageResult<Option<Calendar>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, name, description, color, timezone,
                   read_only, is_primary, sync_enabled, created_at, updated_at
            FROM calendars
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?;
        row.as_ref().map(row_to_calendar).transpose()
    }

    async fn list_calendars(&self, account_id: AccountId) -> StorageResult<Vec<Calendar>> {
        let rows = sqlx::query(
            r"
            SELECT id, account_id, name, description, color, timezone,
                   read_only, is_primary, sync_enabled, created_at, updated_at
            FROM calendars
            WHERE account_id = $1
            ORDER BY is_primary DESC, name ASC, id ASC
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "calendar", account_id.to_string()))?;
        rows.iter().map(row_to_calendar).collect()
    }

    async fn delete_calendar(&self, id: CalendarId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM calendars WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_event(&self, event: &CalendarEvent) -> StorageResult<()> {
        let status = enum_to_str(&event.status, "calendar_event.status")?;
        let transparency = enum_to_str(&event.transparency, "calendar_event.transparency")?;
        let organizer_json = event
            .organizer
            .as_ref()
            .map(|o| to_json_value(o, "calendar_event.organizer"))
            .transpose()?;
        let attendees_json = to_json_value(&event.attendees, "calendar_event.attendees")?;
        let seq = u32_to_i32(event.sequence, "calendar_event.sequence")?;

        sqlx::query(
            r"
            INSERT INTO calendar_events (
                id, calendar_id, account_id, series_uid, recurrence_id, rrule,
                summary, description, location, join_url, starts_at, ends_at,
                all_day, timezone, status, transparency, organizer_json,
                attendees_json, edited_fields, sequence, created_at, updated_at
            )
            VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                $13, $14, $15, $16, $17, $18, $19, $20, $21, $22
            )
            ON CONFLICT (id) DO UPDATE
            SET calendar_id = EXCLUDED.calendar_id,
                account_id = EXCLUDED.account_id,
                series_uid = EXCLUDED.series_uid,
                recurrence_id = EXCLUDED.recurrence_id,
                rrule = EXCLUDED.rrule,
                summary = EXCLUDED.summary,
                description = EXCLUDED.description,
                location = EXCLUDED.location,
                join_url = EXCLUDED.join_url,
                starts_at = EXCLUDED.starts_at,
                ends_at = EXCLUDED.ends_at,
                all_day = EXCLUDED.all_day,
                timezone = EXCLUDED.timezone,
                status = EXCLUDED.status,
                transparency = EXCLUDED.transparency,
                organizer_json = EXCLUDED.organizer_json,
                attendees_json = EXCLUDED.attendees_json,
                edited_fields = EXCLUDED.edited_fields,
                sequence = EXCLUDED.sequence,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(event.id.as_uuid())
        .bind(event.calendar_id.as_uuid())
        .bind(event.account_id.as_uuid())
        .bind(&event.series_uid)
        .bind(&event.recurrence_id)
        .bind(&event.rrule)
        .bind(&event.summary)
        .bind(&event.description)
        .bind(&event.location)
        .bind(&event.join_url)
        .bind(event.starts_at)
        .bind(event.ends_at)
        .bind(event.all_day)
        .bind(&event.timezone)
        .bind(&status)
        .bind(&transparency)
        .bind(&organizer_json)
        .bind(&attendees_json)
        .bind(i16::from(event.edited_fields.bits()))
        .bind(seq)
        .bind(event.created_at)
        .bind(event.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "calendar_event", event.id.to_string()))?;
        Ok(())
    }

    async fn get_event(&self, id: EventId) -> StorageResult<Option<CalendarEvent>> {
        let row = sqlx::query(
            r"
            SELECT id, calendar_id, account_id, series_uid, recurrence_id, rrule,
                   summary, description, location, join_url, starts_at, ends_at,
                   all_day, timezone, status, transparency, organizer_json,
                   attendees_json, edited_fields, sequence, created_at, updated_at
            FROM calendar_events
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;
        row.as_ref().map(row_to_event).transpose()
    }

    async fn list_events_in_range(
        &self,
        calendar_id: CalendarId,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    ) -> StorageResult<Vec<CalendarEvent>> {
        let rows = sqlx::query(
            r"
            SELECT id, calendar_id, account_id, series_uid, recurrence_id, rrule,
                   summary, description, location, join_url, starts_at, ends_at,
                   all_day, timezone, status, transparency, organizer_json,
                   attendees_json, edited_fields, sequence, created_at, updated_at
            FROM calendar_events
            WHERE calendar_id = $1
              AND ends_at > $2
              AND starts_at < $3
            ORDER BY starts_at ASC, id ASC
            ",
        )
        .bind(calendar_id.as_uuid())
        .bind(window_start)
        .bind(window_end)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "calendar_event", calendar_id.to_string()))?;
        rows.iter().map(row_to_event).collect()
    }

    async fn delete_event(&self, id: EventId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM calendar_events WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_occurrence_override(
        &self,
        override_entry: &EventOccurrenceOverride,
    ) -> StorageResult<()> {
        sqlx::query(
            r"
            INSERT INTO event_occurrence_overrides (
                series_event_id, recurrence_id, cancelled, summary, description,
                location, starts_at, ends_at, join_url, edited_fields
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT (series_event_id, recurrence_id) DO UPDATE
            SET cancelled = EXCLUDED.cancelled,
                summary = EXCLUDED.summary,
                description = EXCLUDED.description,
                location = EXCLUDED.location,
                starts_at = EXCLUDED.starts_at,
                ends_at = EXCLUDED.ends_at,
                join_url = EXCLUDED.join_url,
                edited_fields = EXCLUDED.edited_fields
            ",
        )
        .bind(override_entry.series_event_id.as_uuid())
        .bind(&override_entry.recurrence_id)
        .bind(override_entry.cancelled)
        .bind(&override_entry.summary)
        .bind(&override_entry.description)
        .bind(&override_entry.location)
        .bind(override_entry.starts_at)
        .bind(override_entry.ends_at)
        .bind(&override_entry.join_url)
        .bind(i16::from(override_entry.edited_fields.bits()))
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "event_override", &override_entry.recurrence_id))?;
        Ok(())
    }

    async fn list_occurrence_overrides(
        &self,
        series_event_id: EventId,
    ) -> StorageResult<Vec<EventOccurrenceOverride>> {
        let rows = sqlx::query(
            r"
            SELECT series_event_id, recurrence_id, cancelled, summary, description,
                   location, starts_at, ends_at, join_url, edited_fields
            FROM event_occurrence_overrides
            WHERE series_event_id = $1
            ORDER BY recurrence_id ASC
            ",
        )
        .bind(series_event_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?;
        rows.iter().map(row_to_override).collect()
    }

    async fn upsert_invitation(&self, invitation: &Invitation) -> StorageResult<()> {
        let method = enum_to_str(&invitation.method, "invitation.method")?;
        let organizer_json = to_json_value(&invitation.organizer, "invitation.organizer")?;
        let part_stat = enum_to_str(&invitation.part_stat, "invitation.part_stat")?;
        let answer_route = enum_to_str(&invitation.answer_route, "invitation.answer_route")?;
        let seq = u32_to_i32(invitation.sequence, "invitation.sequence")?;

        sqlx::query(
            r"
            INSERT INTO message_invitations (
                id, account_id, message_id, calendar_event_id, series_uid, recurrence_id,
                method, organizer_json, summary, starts_at, ends_at, part_stat,
                answer_route, sequence, responded_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                message_id = EXCLUDED.message_id,
                calendar_event_id = EXCLUDED.calendar_event_id,
                series_uid = EXCLUDED.series_uid,
                recurrence_id = EXCLUDED.recurrence_id,
                method = EXCLUDED.method,
                organizer_json = EXCLUDED.organizer_json,
                summary = EXCLUDED.summary,
                starts_at = EXCLUDED.starts_at,
                ends_at = EXCLUDED.ends_at,
                part_stat = EXCLUDED.part_stat,
                answer_route = EXCLUDED.answer_route,
                sequence = EXCLUDED.sequence,
                responded_at = EXCLUDED.responded_at
            ",
        )
        .bind(invitation.id.as_uuid())
        .bind(invitation.account_id.as_uuid())
        .bind(invitation.message_id.as_uuid())
        .bind(invitation.calendar_event_id.map(|e| e.as_uuid()))
        .bind(&invitation.series_uid)
        .bind(&invitation.recurrence_id)
        .bind(&method)
        .bind(&organizer_json)
        .bind(&invitation.summary)
        .bind(invitation.starts_at)
        .bind(invitation.ends_at)
        .bind(&part_stat)
        .bind(&answer_route)
        .bind(seq)
        .bind(invitation.responded_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "invitation", invitation.id.to_string()))?;
        Ok(())
    }

    async fn get_invitation(&self, id: InvitationId) -> StorageResult<Option<Invitation>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, message_id, calendar_event_id, series_uid, recurrence_id,
                   method, organizer_json, summary, starts_at, ends_at, part_stat,
                   answer_route, sequence, responded_at
            FROM message_invitations
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?;
        row.as_ref().map(row_to_invitation).transpose()
    }

    async fn get_invitation_by_message(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Option<Invitation>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, message_id, calendar_event_id, series_uid, recurrence_id,
                   method, organizer_json, summary, starts_at, ends_at, part_stat,
                   answer_route, sequence, responded_at
            FROM message_invitations
            WHERE message_id = $1
            LIMIT 1
            ",
        )
        .bind(message_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "invitation", message_id.to_string()))?;
        row.as_ref().map(row_to_invitation).transpose()
    }

    async fn list_invitations(&self, account_id: AccountId) -> StorageResult<Vec<Invitation>> {
        let rows = sqlx::query(
            r"
            SELECT id, account_id, message_id, calendar_event_id, series_uid, recurrence_id,
                   method, organizer_json, summary, starts_at, ends_at, part_stat,
                   answer_route, sequence, responded_at
            FROM message_invitations
            WHERE account_id = $1
            ORDER BY starts_at ASC, id ASC
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "invitation", account_id.to_string()))?;
        rows.iter().map(row_to_invitation).collect()
    }

    async fn upsert_reminder(&self, reminder: &EventReminder) -> StorageResult<()> {
        let state = enum_to_str(&reminder.state, "event_reminder.state")?;
        sqlx::query(
            r"
            INSERT INTO event_reminders (
                id, event_id, account_id, trigger_at, snoozed_until, state, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (id) DO UPDATE
            SET event_id = EXCLUDED.event_id,
                account_id = EXCLUDED.account_id,
                trigger_at = EXCLUDED.trigger_at,
                snoozed_until = EXCLUDED.snoozed_until,
                state = EXCLUDED.state,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(&reminder.id)
        .bind(reminder.event_id.as_uuid())
        .bind(reminder.account_id.as_uuid())
        .bind(reminder.trigger_at)
        .bind(reminder.snoozed_until)
        .bind(&state)
        .bind(reminder.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "event_reminder", &reminder.id))?;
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
            r"
            SELECT id, event_id, account_id, trigger_at, snoozed_until, state, updated_at
            FROM event_reminders
            WHERE (state = 'pending' AND trigger_at <= $1)
               OR (state = 'snoozed' AND COALESCE(snoozed_until, trigger_at) <= $1)
            ORDER BY COALESCE(snoozed_until, trigger_at) ASC, id ASC
            LIMIT $2
            ",
        )
        .bind(as_of)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "event_reminder", "list_due"))?;
        rows.iter().map(row_to_reminder).collect()
    }

    async fn update_reminder_state(
        &self,
        reminder_id: &str,
        state: ReminderState,
        snoozed_until: Option<DateTime<Utc>>,
        updated_at: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let state_str = enum_to_str(&state, "event_reminder.state")?;
        let res = sqlx::query(
            r"
            UPDATE event_reminders
            SET state = $2,
                snoozed_until = $3,
                updated_at = $4
            WHERE id = $1
            ",
        )
        .bind(reminder_id)
        .bind(&state_str)
        .bind(snoozed_until)
        .bind(updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "event_reminder", reminder_id))?;
        Ok(res.rows_affected() > 0)
    }
}
