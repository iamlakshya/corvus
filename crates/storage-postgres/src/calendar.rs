#![forbid(unsafe_code)]

//! PostgreSQL implementation of [`storage_core::CalendarStore`].

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, Calendar, CalendarEvent, CalendarId, EditedFields, EventId, EventOccurrenceOverride,
    EventReminder, Invitation, InvitationId, MessageId, ReminderState,
};
use sqlx::Row;
use sqlx::postgres::PgRow;
use storage_core::{CalendarStore, StorageResult};
use uuid::Uuid;

use crate::{
    PostgresStorage, enum_from_str, enum_to_str, from_json_value, i32_to_u32, map_sqlx_error,
    to_json_value, u32_to_i32,
};

fn row_to_calendar(row: &PgRow) -> StorageResult<Calendar> {
    let id: Uuid = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "calendar", "id"))?;
    let account_id: Uuid = row
        .try_get("account_id")
        .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?;

    Ok(Calendar {
        id: CalendarId::from_uuid(id),
        account_id: AccountId::from_uuid(account_id),
        name: row
            .try_get("name")
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?,
        description: row
            .try_get("description")
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?,
        color: row
            .try_get("color")
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?,
        timezone: row
            .try_get("timezone")
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?,
        read_only: row
            .try_get("read_only")
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?,
        is_primary: row
            .try_get("is_primary")
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?,
        sync_enabled: row
            .try_get("sync_enabled")
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error(e, "calendar", id.to_string()))?,
    })
}

fn row_to_event(row: &PgRow) -> StorageResult<CalendarEvent> {
    let id: Uuid = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "calendar_event", "id"))?;
    let calendar_id: Uuid = row
        .try_get("calendar_id")
        .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;
    let account_id: Uuid = row
        .try_get("account_id")
        .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;
    let status_raw: String = row
        .try_get("status")
        .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;
    let transp_raw: String = row
        .try_get("transparency")
        .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;
    let organizer_val: Option<serde_json::Value> = row
        .try_get("organizer_json")
        .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;
    let attendees_val: serde_json::Value = row
        .try_get("attendees_json")
        .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;
    let edited_i16: i16 = row
        .try_get("edited_fields")
        .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;
    let seq_i32: i32 = row
        .try_get("sequence")
        .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?;

    Ok(CalendarEvent {
        id: EventId::from_uuid(id),
        calendar_id: CalendarId::from_uuid(calendar_id),
        account_id: AccountId::from_uuid(account_id),
        series_uid: row
            .try_get("series_uid")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        recurrence_id: row
            .try_get("recurrence_id")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        rrule: row
            .try_get("rrule")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        summary: row
            .try_get("summary")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        description: row
            .try_get("description")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        location: row
            .try_get("location")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        join_url: row
            .try_get("join_url")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        starts_at: row
            .try_get("starts_at")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        ends_at: row
            .try_get("ends_at")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        all_day: row
            .try_get("all_day")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        timezone: row
            .try_get("timezone")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        status: enum_from_str(&status_raw, "calendar_event.status")?,
        transparency: enum_from_str(&transp_raw, "calendar_event.transparency")?,
        organizer: organizer_val
            .map(|v| from_json_value(v, "calendar_event.organizer"))
            .transpose()?,
        attendees: from_json_value(attendees_val, "calendar_event.attendees")?,
        edited_fields: EditedFields::from_bits_truncate(u8::try_from(edited_i16).unwrap_or(0)),
        sequence: i32_to_u32(seq_i32, "calendar_event.sequence")?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error(e, "calendar_event", id.to_string()))?,
    })
}

fn row_to_override(row: &PgRow) -> StorageResult<EventOccurrenceOverride> {
    let series_event_id: Uuid = row
        .try_get("series_event_id")
        .map_err(|e| map_sqlx_error(e, "event_override", "series_event_id"))?;
    let edited_i16: i16 = row
        .try_get("edited_fields")
        .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?;

    Ok(EventOccurrenceOverride {
        series_event_id: EventId::from_uuid(series_event_id),
        recurrence_id: row
            .try_get("recurrence_id")
            .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?,
        cancelled: row
            .try_get("cancelled")
            .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?,
        summary: row
            .try_get("summary")
            .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?,
        description: row
            .try_get("description")
            .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?,
        location: row
            .try_get("location")
            .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?,
        starts_at: row
            .try_get("starts_at")
            .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?,
        ends_at: row
            .try_get("ends_at")
            .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?,
        join_url: row
            .try_get("join_url")
            .map_err(|e| map_sqlx_error(e, "event_override", series_event_id.to_string()))?,
        edited_fields: EditedFields::from_bits_truncate(u8::try_from(edited_i16).unwrap_or(0)),
    })
}

fn row_to_invitation(row: &PgRow) -> StorageResult<Invitation> {
    let id: Uuid = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "invitation", "id"))?;
    let account_id: Uuid = row
        .try_get("account_id")
        .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?;
    let message_id: Uuid = row
        .try_get("message_id")
        .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?;
    let calendar_event_id: Option<Uuid> = row
        .try_get("calendar_event_id")
        .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?;
    let method_raw: String = row
        .try_get("method")
        .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?;
    let organizer_val: serde_json::Value = row
        .try_get("organizer_json")
        .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?;
    let part_stat_raw: String = row
        .try_get("part_stat")
        .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?;
    let route_raw: String = row
        .try_get("answer_route")
        .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?;
    let seq_i32: i32 = row
        .try_get("sequence")
        .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?;

    Ok(Invitation {
        id: InvitationId::from_uuid(id),
        account_id: AccountId::from_uuid(account_id),
        message_id: MessageId::from_uuid(message_id),
        calendar_event_id: calendar_event_id.map(EventId::from_uuid),
        series_uid: row
            .try_get("series_uid")
            .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?,
        recurrence_id: row
            .try_get("recurrence_id")
            .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?,
        method: enum_from_str(&method_raw, "invitation.method")?,
        organizer: from_json_value(organizer_val, "invitation.organizer")?,
        summary: row
            .try_get("summary")
            .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?,
        starts_at: row
            .try_get("starts_at")
            .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?,
        ends_at: row
            .try_get("ends_at")
            .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?,
        part_stat: enum_from_str(&part_stat_raw, "invitation.part_stat")?,
        answer_route: enum_from_str(&route_raw, "invitation.answer_route")?,
        sequence: i32_to_u32(seq_i32, "invitation.sequence")?,
        responded_at: row
            .try_get("responded_at")
            .map_err(|e| map_sqlx_error(e, "invitation", id.to_string()))?,
    })
}

fn row_to_reminder(row: &PgRow) -> StorageResult<EventReminder> {
    let id: String = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "event_reminder", "id"))?;
    let event_id: Uuid = row
        .try_get("event_id")
        .map_err(|e| map_sqlx_error(e, "event_reminder", &id))?;
    let account_id: Uuid = row
        .try_get("account_id")
        .map_err(|e| map_sqlx_error(e, "event_reminder", &id))?;
    let state_raw: String = row
        .try_get("state")
        .map_err(|e| map_sqlx_error(e, "event_reminder", &id))?;

    Ok(EventReminder {
        id: id.clone(),
        event_id: EventId::from_uuid(event_id),
        account_id: AccountId::from_uuid(account_id),
        trigger_at: row
            .try_get("trigger_at")
            .map_err(|e| map_sqlx_error(e, "event_reminder", &id))?,
        snoozed_until: row
            .try_get("snoozed_until")
            .map_err(|e| map_sqlx_error(e, "event_reminder", &id))?,
        state: enum_from_str(&state_raw, "event_reminder.state")?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error(e, "event_reminder", &id))?,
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
