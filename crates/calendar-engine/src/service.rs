//! [`ScopedCalendar`] — policy-enforcing calendar, recurrence, reminder, and
//! `AnswerRoute` iMIP/iTIP invitation orchestrator.
//!
//! Enforces:
//! - Four-layer permission intersection (`CALENDAR_READ`, `CALENDAR_WRITE`,
//!   and `MAIL_SEND` when dispatching iMIP email replies)
//! - Strict [`core_model::ResourceScope`] account isolation (`NotFound` on out-of-scope access)
//! - Bounded recurrence expansion with detached [`EventOccurrenceOverride`] application
//! - Surgical [`EditedFields`] patching + optional raw `.ics` preservation
//! - `AnswerRoute` RSVP dispatch strictly through [`engine::GuardrailGate`] -> [`engine::VerifiedOutbound`]
//! - Append-only audit logging and transactional outbox event emission

use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, Attendee, Calendar, CalendarEvent, CalendarId, ConnectedAccount, CorvusError,
    EditedFields, EffectivePermissions, EventId, EventOccurrenceOverride, EventReminder,
    Invitation, InvitationId, PartStat, PermissionSet, Principal, ReminderState,
};
use engine::{CalendarDriver, DriverCtx, ScopedWorkspace, SendMailOutcome, SyncBatch};
use serde::{Deserialize, Serialize};

use crate::edit_ics::patch_ics_surgically;
use crate::invitations::RsvpAnswerRoute;
use crate::reminders::{apply_reminder_dismiss, apply_reminder_snooze};
use crate::rrule::{ExpandedOccurrence, ExpansionConfig, expand_event_in_window};

/// Surgical mutation input applied to an existing [`CalendarEvent`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventPatchInput {
    pub summary: Option<String>,
    pub description: Option<Option<String>>,
    pub location: Option<Option<String>>,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub all_day: Option<bool>,
    pub attendees: Option<Vec<Attendee>>,
    pub join_url: Option<Option<String>>,
    /// Optional raw `.ics` to patch surgically in place (preserving `X-*`, `VTIMEZONE`, `VALARM`).
    pub base_raw_ics: Option<String>,
}

/// Output of [`ScopedCalendar::patch_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchedEventOutcome {
    pub event: CalendarEvent,
    pub edited_fields: EditedFields,
    pub patched_ics: Option<String>,
}

/// Result of answering an invitation via [`ScopedCalendar::respond_to_invitation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitationResponseOutcome {
    pub invitation: Invitation,
    pub route_used: RsvpAnswerRoute,
    pub imip_mail_outcome: Option<SendMailOutcome>,
    pub native_scheduling_sent: bool,
}

/// Request parameters for [`ScopedCalendar::respond_to_invitation`].
#[derive(Debug, Clone)]
pub struct RespondInvitationRequest {
    pub invitation_id: InvitationId,
    pub part_stat: PartStat,
    pub responder: Attendee,
    pub comment: Option<String>,
    /// Optional explicit route override; when `None`, resolved from `invitation.answer_route`,
    /// driver capabilities, and caller effective permissions.
    pub route_override: Option<RsvpAnswerRoute>,
    pub local_only: bool,
    pub calendar_id: Option<CalendarId>,
}

/// Account-scoped, policy-enforcing handle for calendar, reminder, and invitation operations.
#[derive(Clone)]
pub struct ScopedCalendar {
    pub(crate) workspace: ScopedWorkspace,
    pub(crate) account: ConnectedAccount,
    pub(crate) effective: EffectivePermissions,
}

impl ScopedCalendar {
    /// Opens a [`ScopedCalendar`] handle for `account_id`, verifying active principal,
    /// `ResourceScope` visibility (`NotFound` when out of scope), and 4-layer permissions.
    pub async fn open(
        workspace: &ScopedWorkspace,
        account_id: AccountId,
    ) -> Result<Self, CorvusError> {
        let (account, effective) = workspace.resolve_account_permissions(account_id).await?;
        Ok(Self {
            workspace: workspace.clone(),
            account,
            effective,
        })
    }

    #[must_use]
    pub const fn account(&self) -> &ConnectedAccount {
        &self.account
    }

    #[must_use]
    pub const fn effective_permissions(&self) -> EffectivePermissions {
        self.effective
    }

    #[must_use]
    pub fn principal(&self) -> &Principal {
        self.workspace.principal()
    }

    pub(crate) fn driver_ctx(&self) -> DriverCtx {
        DriverCtx::new(self.account.id, Arc::clone(self.workspace.runtime()))
    }

    pub(crate) fn calendar_driver(&self) -> Option<Arc<dyn CalendarDriver>> {
        self.workspace.drivers().calendar_driver(self.account.id)
    }

    /// Lists calendars belonging to this scoped account (`CALENDAR_READ`).
    pub async fn list_calendars(&self) -> Result<Vec<Calendar>, CorvusError> {
        self.require(
            PermissionSet::CALENDAR_READ,
            "calendar.list",
            "calendar",
            None,
        )
        .await?;
        Ok(self
            .workspace
            .storage()
            .calendar
            .list_calendars(self.account.id)
            .await?)
    }

    /// Fetches a single calendar owned by this scoped account (`CALENDAR_READ`).
    pub async fn get_calendar(&self, calendar_id: CalendarId) -> Result<Calendar, CorvusError> {
        let res_id = calendar_id.to_string();
        self.require(
            PermissionSet::CALENDAR_READ,
            "calendar.get",
            "calendar",
            Some(&res_id),
        )
        .await?;
        self.workspace
            .storage()
            .calendar
            .get_calendar(calendar_id)
            .await?
            .filter(|c| c.account_id == self.account.id)
            .ok_or(CorvusError::NotFound {
                resource: "calendar",
                id: res_id,
            })
    }

    /// Pulls calendars from the registered [`CalendarDriver`] and persists them (`CALENDAR_WRITE`).
    pub async fn sync_calendars(&self) -> Result<Vec<Calendar>, CorvusError> {
        self.require(
            PermissionSet::CALENDAR_WRITE,
            "calendar.sync_calendars",
            "calendar",
            None,
        )
        .await?;
        let driver = self
            .calendar_driver()
            .ok_or_else(|| CorvusError::Validation {
                code: "calendar.no_driver".to_owned(),
                detail: format!(
                    "no CalendarDriver registered for account '{}'",
                    self.account.id
                ),
            })?;
        let mut cals = driver.sync_calendars(&self.driver_ctx()).await?;
        for cal in &mut cals {
            cal.account_id = self.account.id;
            self.workspace
                .storage()
                .calendar
                .upsert_calendar(cal)
                .await?;
        }
        self.record_audit(
            "calendar.sync_calendars",
            "calendar",
            None,
            "calendar:write",
        )
        .await?;
        Ok(cals)
    }

    /// Triggers incremental event sync through the registered [`CalendarDriver`] (`CALENDAR_WRITE`).
    pub async fn sync_events(
        &self,
        calendar_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> Result<SyncBatch, CorvusError> {
        self.require(
            PermissionSet::CALENDAR_WRITE,
            "calendar.sync_events",
            "calendar",
            Some(calendar_remote_id),
        )
        .await?;
        let driver = self
            .calendar_driver()
            .ok_or_else(|| CorvusError::Validation {
                code: "calendar.no_driver".to_owned(),
                detail: format!(
                    "no CalendarDriver registered for account '{}'",
                    self.account.id
                ),
            })?;
        let batch = driver
            .sync_events(&self.driver_ctx(), calendar_remote_id, checkpoint)
            .await?;
        self.record_audit(
            "calendar.sync_events",
            "calendar",
            Some(calendar_remote_id),
            "calendar:write",
        )
        .await?;
        Ok(batch)
    }

    /// Lists materialized occurrences in `[window_start, window_end]` for `calendar_id`,
    /// expanding recurring `RRULE` masters and applying detached [`EventOccurrenceOverride`]s
    /// (`CALENDAR_READ`).
    pub async fn list_events_in_window(
        &self,
        calendar_id: CalendarId,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    ) -> Result<Vec<ExpandedOccurrence>, CorvusError> {
        let cal = self.get_calendar(calendar_id).await?;
        let events = self
            .workspace
            .storage()
            .calendar
            .list_events_in_range(cal.id, window_start, window_end)
            .await?;

        let mut all = Vec::new();
        for ev in &events {
            let overrides = self
                .workspace
                .storage()
                .calendar
                .list_occurrence_overrides(ev.id)
                .await?;
            let expanded = expand_event_in_window(
                ev,
                &[],
                &[],
                &overrides,
                window_start,
                window_end,
                ExpansionConfig::default(),
            )?;
            all.extend(expanded.occurrences);
        }
        all.sort_by_key(|o| o.starts_at);
        Ok(all)
    }

    /// Creates a new [`CalendarEvent`] locally (and upstream if a driver is registered) (`CALENDAR_WRITE`).
    pub async fn create_event(
        &self,
        mut event: CalendarEvent,
        calendar_remote_id: Option<&str>,
    ) -> Result<CalendarEvent, CorvusError> {
        let evt_id = event.id.to_string();
        self.require(
            PermissionSet::CALENDAR_WRITE,
            "calendar.event.create",
            "calendar_event",
            Some(&evt_id),
        )
        .await?;
        let _ = self.require_writable_calendar(event.calendar_id).await?;

        event.account_id = self.account.id;
        if let (Some(driver), Some(remote_cal)) = (self.calendar_driver(), calendar_remote_id) {
            let _ = driver
                .upsert_event(&self.driver_ctx(), remote_cal, &event)
                .await?;
        }
        self.workspace
            .storage()
            .calendar
            .upsert_event(&event)
            .await?;
        self.record_audit(
            "calendar.event.create",
            "calendar_event",
            Some(&evt_id),
            "calendar:write",
        )
        .await?;
        self.emit_event(
            "calendar.event.created",
            "calendar_event",
            &evt_id,
            serde_json::json!({ "event_id": event.id, "calendar_id": event.calendar_id }),
        )
        .await?;
        Ok(event)
    }

    /// Surgically patches an existing [`CalendarEvent`], tracking exact [`EditedFields`]
    /// bits, optionally patching raw `.ics` in place, and pushing minimal upstream edits
    /// (`CALENDAR_WRITE`).
    pub async fn patch_event(
        &self,
        event_id: EventId,
        patch: EventPatchInput,
        calendar_remote_id: Option<&str>,
    ) -> Result<PatchedEventOutcome, CorvusError> {
        let evt_id_str = event_id.to_string();
        self.require(
            PermissionSet::CALENDAR_WRITE,
            "calendar.event.patch",
            "calendar_event",
            Some(&evt_id_str),
        )
        .await?;

        let mut event = self
            .workspace
            .storage()
            .calendar
            .get_event(event_id)
            .await?
            .filter(|e| e.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "calendar_event",
                id: evt_id_str.clone(),
            })?;
        let _ = self.require_writable_calendar(event.calendar_id).await?;

        let mut edited = EditedFields::empty();
        if let Some(summary) = patch.summary {
            event.summary = summary;
            edited |= EditedFields::SUMMARY;
        }
        if let Some(desc) = patch.description {
            event.description = desc;
            edited |= EditedFields::DESCRIPTION;
        }
        if let Some(loc) = patch.location {
            event.location = loc;
            edited |= EditedFields::LOCATION;
        }
        if patch.starts_at.is_some() || patch.ends_at.is_some() || patch.all_day.is_some() {
            if let Some(s) = patch.starts_at {
                event.starts_at = s;
            }
            if let Some(e) = patch.ends_at {
                event.ends_at = e;
            }
            if let Some(ad) = patch.all_day {
                event.all_day = ad;
            }
            edited |= EditedFields::TIMES;
        }
        if let Some(attendees) = patch.attendees {
            event.attendees = attendees;
            edited |= EditedFields::ATTENDEES;
        }
        if let Some(join_url) = patch.join_url {
            event.join_url = join_url;
            edited |= EditedFields::JOIN_URL;
        }

        event.edited_fields = edited;
        if !edited.is_empty() {
            event.sequence = event.sequence.saturating_add(1);
            event.updated_at = Utc::now();
        }

        let patched_ics = match patch.base_raw_ics.as_deref() {
            Some(raw) => Some(patch_ics_surgically(raw, &event, edited)?),
            None => None,
        };

        if let (Some(driver), Some(remote_cal)) = (self.calendar_driver(), calendar_remote_id)
            && !edited.is_empty()
        {
            let _ = driver
                .upsert_event(&self.driver_ctx(), remote_cal, &event)
                .await?;
        }

        self.workspace
            .storage()
            .calendar
            .upsert_event(&event)
            .await?;
        self.record_audit(
            "calendar.event.patch",
            "calendar_event",
            Some(&evt_id_str),
            "calendar:write",
        )
        .await?;

        Ok(PatchedEventOutcome {
            event,
            edited_fields: edited,
            patched_ics,
        })
    }

    /// Deletes a [`CalendarEvent`] locally (and upstream if configured) (`CALENDAR_WRITE`).
    pub async fn delete_event(
        &self,
        event_id: EventId,
        calendar_remote_id: Option<&str>,
        event_remote_id: Option<&str>,
    ) -> Result<bool, CorvusError> {
        let evt_id_str = event_id.to_string();
        self.require(
            PermissionSet::CALENDAR_WRITE,
            "calendar.event.delete",
            "calendar_event",
            Some(&evt_id_str),
        )
        .await?;

        let existing = self
            .workspace
            .storage()
            .calendar
            .get_event(event_id)
            .await?
            .filter(|e| e.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "calendar_event",
                id: evt_id_str.clone(),
            })?;
        let _ = self.require_writable_calendar(existing.calendar_id).await?;

        if let (Some(driver), Some(cal_remote)) = (self.calendar_driver(), calendar_remote_id) {
            let remote_id = event_remote_id.unwrap_or(&existing.series_uid);
            driver
                .delete_event(&self.driver_ctx(), cal_remote, remote_id)
                .await?;
        }

        let deleted = self
            .workspace
            .storage()
            .calendar
            .delete_event(event_id)
            .await?;
        self.record_audit(
            "calendar.event.delete",
            "calendar_event",
            Some(&evt_id_str),
            "calendar:write",
        )
        .await?;
        Ok(deleted)
    }

    /// Persists a detached recurrence override (`RECURRENCE-ID`) (`CALENDAR_WRITE`).
    pub async fn upsert_occurrence_override(
        &self,
        override_entry: &EventOccurrenceOverride,
    ) -> Result<(), CorvusError> {
        let id_str = override_entry.series_event_id.to_string();
        self.require(
            PermissionSet::CALENDAR_WRITE,
            "calendar.override.upsert",
            "calendar_event",
            Some(&id_str),
        )
        .await?;
        let series = self
            .workspace
            .storage()
            .calendar
            .get_event(override_entry.series_event_id)
            .await?
            .filter(|e| e.account_id == self.account.id)
            .ok_or(CorvusError::NotFound {
                resource: "calendar_event",
                id: id_str,
            })?;
        let _ = self.require_writable_calendar(series.calendar_id).await?;
        self.workspace
            .storage()
            .calendar
            .upsert_occurrence_override(override_entry)
            .await?;
        Ok(())
    }

    /// Lists due reminders for this scoped account as of `as_of` (`CALENDAR_READ`).
    pub async fn list_due_reminders(
        &self,
        as_of: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<EventReminder>, CorvusError> {
        self.require(
            PermissionSet::CALENDAR_READ,
            "calendar.reminders.list",
            "reminder",
            None,
        )
        .await?;
        let due = self
            .workspace
            .storage()
            .calendar
            .list_due_reminders(as_of, limit)
            .await?;
        Ok(due
            .into_iter()
            .filter(|r| r.account_id == self.account.id)
            .collect())
    }

    /// Snoozes a reminder until `snooze_until` (`CALENDAR_WRITE`).
    pub async fn snooze_reminder(
        &self,
        reminder: EventReminder,
        snooze_until: DateTime<Utc>,
    ) -> Result<EventReminder, CorvusError> {
        self.mutate_reminder(
            reminder,
            "calendar.reminder.snooze",
            ReminderState::Snoozed,
            Some(snooze_until),
        )
        .await
    }

    /// Dismisses/acknowledges a reminder (`CALENDAR_WRITE`).
    pub async fn dismiss_reminder(
        &self,
        reminder: EventReminder,
    ) -> Result<EventReminder, CorvusError> {
        self.mutate_reminder(
            reminder,
            "calendar.reminder.dismiss",
            ReminderState::Dismissed,
            None,
        )
        .await
    }

    async fn mutate_reminder(
        &self,
        reminder: EventReminder,
        operation: &str,
        target_state: ReminderState,
        snooze_until: Option<DateTime<Utc>>,
    ) -> Result<EventReminder, CorvusError> {
        self.require(
            PermissionSet::CALENDAR_WRITE,
            operation,
            "reminder",
            Some(&reminder.id),
        )
        .await?;
        if reminder.account_id != self.account.id {
            return Err(CorvusError::NotFound {
                resource: "reminder",
                id: reminder.id,
            });
        }
        // Verify the referenced event is owned by this scoped account to prevent cross-account IDOR.
        let owns_event = self
            .workspace
            .storage()
            .calendar
            .get_event(reminder.event_id)
            .await?
            .is_some_and(|e| e.account_id == self.account.id);
        if !owns_event {
            return Err(CorvusError::NotFound {
                resource: "reminder",
                id: reminder.id,
            });
        }
        let now = Utc::now();
        let updated = match snooze_until {
            Some(until) => apply_reminder_snooze(reminder, until, now),
            None => apply_reminder_dismiss(reminder, now),
        };
        self.workspace
            .storage()
            .calendar
            .upsert_reminder(&updated)
            .await?;
        let _ = self
            .workspace
            .storage()
            .calendar
            .update_reminder_state(&updated.id, target_state, snooze_until, now)
            .await?;
        self.record_audit(operation, "reminder", Some(&updated.id), "calendar:write")
            .await?;
        Ok(updated)
    }

    pub(crate) async fn require_owned_calendar(
        &self,
        calendar_id: CalendarId,
    ) -> Result<Calendar, CorvusError> {
        self.workspace
            .storage()
            .calendar
            .get_calendar(calendar_id)
            .await?
            .filter(|c| c.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "calendar",
                id: calendar_id.to_string(),
            })
    }

    async fn require_writable_calendar(
        &self,
        calendar_id: CalendarId,
    ) -> Result<Calendar, CorvusError> {
        let cal = self.require_owned_calendar(calendar_id).await?;
        if cal.read_only {
            return Err(CorvusError::Validation {
                code: "calendar.read_only".to_owned(),
                detail: format!("calendar '{}' is read-only", cal.id),
            });
        }
        Ok(cal)
    }
}
