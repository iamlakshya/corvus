#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use calendar_engine::{
    EventPatchInput, MsOxormdrReminder, ReminderComputeInput, RespondInvitationRequest,
    RsvpAnswerRoute, ScopedCalendar, acknowledge_alarm_in_ics, compute_next_reminders,
    extract_alarms_from_ics, extract_invitation_from_mime, parse_ics, snooze_alarm_in_ics,
};
use chrono::{Duration, TimeZone, Utc};
use core_model::{
    AccountId, AnswerRoute as CoreAnswerRoute, Attendee, Calendar, CalendarEvent, CalendarId,
    CorvusError, EditedFields, EventId, EventStatus, EventTransparency, InvitationMethod,
    MessageId, PartStat, PermissionPreset, ReminderState, ResourceScope, SendMode,
};
use engine::{AccountDrivers, CorvusEngine, DriverRegistry};

use common::{
    InMemoryCalendarTestStorage, RecordingCalendarDriver, RecordingMailDriver, make_account,
    make_principal, make_runtime,
};

#[test]
fn rfc9074_valarm_and_ms_oxormdr_reminders_recurrence_snooze_and_ack() {
    let raw_ics = concat!(
        "BEGIN:VCALENDAR\r\n",
        "VERSION:2.0\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:standup-series-1\r\n",
        "DTSTART:20261001T090000Z\r\n",
        "DTEND:20261001T093000Z\r\n",
        "RRULE:FREQ=DAILY;COUNT=3\r\n",
        "SUMMARY:Daily Standup\r\n",
        "BEGIN:VALARM\r\n",
        "UID:alarm-daily-15m\r\n",
        "ACTION:DISPLAY\r\n",
        "TRIGGER:-PT15M\r\n",
        "DESCRIPTION:15 minutes before standup\r\n",
        "END:VALARM\r\n",
        "END:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );

    let alarms = extract_alarms_from_ics(raw_ics).unwrap();
    assert_eq!(alarms.len(), 1);
    assert_eq!(alarms[0].uid, "alarm-daily-15m");

    // Also combine with an MS-OXORMDR 5-minute reminder.
    let mut all_alarms = alarms;
    let oxo = MsOxormdrReminder {
        is_reminder_on: true,
        reminder_minutes_before_start: 5,
    }
    .to_parsed_alarm("oxormdr-5m")
    .unwrap();
    all_alarms.push(oxo);

    let parsed = parse_ics(raw_ics).unwrap();
    let ev = calendar_engine::vevent_to_calendar_event(
        &parsed.events[0],
        EventId::new_v7(),
        CalendarId::new_v7(),
        AccountId::new_v7(),
    );

    let w_start = Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0).unwrap();
    let w_end = Utc.with_ymd_and_hms(2026, 10, 3, 23, 59, 0).unwrap();
    let due = compute_next_reminders(&ReminderComputeInput {
        event: &ev,
        alarms: &all_alarms,
        exdates: &[],
        rdates: &[],
        overrides: &[],
        window_start: w_start,
        window_end: w_end,
        now: w_start,
    })
    .unwrap();
    // 3 daily occurrences * 2 alarms = 6 triggers!
    assert_eq!(due.len(), 6);
    assert_eq!(
        due[0].trigger_at,
        Utc.with_ymd_and_hms(2026, 10, 1, 8, 45, 0).unwrap()
    );
    assert_eq!(
        due[1].trigger_at,
        Utc.with_ymd_and_hms(2026, 10, 1, 8, 55, 0).unwrap()
    );

    // Snooze day-1 alarm at 08:46 until 08:55 -> stamps ACKNOWLEDGED on original & appends RELTYPE=SNOOZE child!
    let now = Utc.with_ymd_and_hms(2026, 10, 1, 8, 46, 0).unwrap();
    let snooze_until = Utc.with_ymd_and_hms(2026, 10, 1, 8, 55, 0).unwrap();
    let (snoozed_ics, snooze_uid) =
        snooze_alarm_in_ics(raw_ics, "alarm-daily-15m", snooze_until, now).unwrap();

    let snoozed_alarms = extract_alarms_from_ics(&snoozed_ics).unwrap();
    assert_eq!(snoozed_alarms.len(), 2);
    assert_eq!(snoozed_alarms[0].uid, "alarm-daily-15m");
    assert_eq!(snoozed_alarms[0].acknowledged, Some(now));
    assert_eq!(snoozed_alarms[1].uid, snooze_uid);
    assert_eq!(
        snoozed_alarms[1].snooze_parent_uid.as_deref(),
        Some("alarm-daily-15m")
    );

    // Day-1 original alarm is skipped (ACKNOWLEDGED >= 08:45), snooze alarm fires at 08:55,
    // and day-2/day-3 original alarms still fire!
    let after_snooze = compute_next_reminders(&ReminderComputeInput {
        event: &ev,
        alarms: &snoozed_alarms,
        exdates: &[],
        rdates: &[],
        overrides: &[],
        window_start: w_start,
        window_end: w_end,
        now,
    })
    .unwrap();
    assert_eq!(after_snooze.len(), 3);
    assert_eq!(after_snooze[0].state, ReminderState::Snoozed);
    assert_eq!(after_snooze[0].trigger_at, snooze_until);
    assert_eq!(
        after_snooze[1].trigger_at,
        Utc.with_ymd_and_hms(2026, 10, 2, 8, 45, 0).unwrap()
    );

    // Acknowledge the snooze child alarm too -> only day-2 & day-3 remain.
    let acked_ics = acknowledge_alarm_in_ics(&snoozed_ics, &snooze_uid, snooze_until).unwrap();
    let acked_alarms = extract_alarms_from_ics(&acked_ics).unwrap();
    let remaining = compute_next_reminders(&ReminderComputeInput {
        event: &ev,
        alarms: &acked_alarms,
        exdates: &[],
        rdates: &[],
        overrides: &[],
        window_start: w_start,
        window_end: w_end,
        now: snooze_until,
    })
    .unwrap();
    assert_eq!(remaining.len(), 2);
}

#[test]
fn imip_mime_extraction_strips_organizer_valarms_rfc9671() {
    let raw_mime = concat!(
        "From: organizer@example.com\r\n",
        "To: guest@example.com\r\n",
        "Subject: Invitation: Security Review\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/alternative; boundary=\"b1\"\r\n",
        "\r\n",
        "--b1\r\n",
        "Content-Type: text/plain; charset=UTF-8\r\n",
        "\r\n",
        "Please join the security review.\r\n",
        "--b1\r\n",
        "Content-Type: text/calendar; charset=UTF-8; method=REQUEST\r\n",
        "\r\n",
        "BEGIN:VCALENDAR\r\n",
        "VERSION:2.0\r\n",
        "METHOD:REQUEST\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:invite-sec-001@example.com\r\n",
        "DTSTART:20261105T160000Z\r\n",
        "DTEND:20261105T170000Z\r\n",
        "SUMMARY:Security Review\r\n",
        "ORGANIZER;CN=Sec Lead:mailto:organizer@example.com\r\n",
        "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:guest@example.com\r\n",
        "BEGIN:VALARM\r\n",
        "ACTION:DISPLAY\r\n",
        "TRIGGER:-PT5M\r\n",
        "DESCRIPTION:Untrusted organizer alarm!\r\n",
        "END:VALARM\r\n",
        "END:VEVENT\r\n",
        "END:VCALENDAR\r\n",
        "--b1--\r\n",
    );

    let extracted = extract_invitation_from_mime(
        raw_mime.as_bytes(),
        AccountId::new_v7(),
        MessageId::new_v7(),
        CalendarId::new_v7(),
        CoreAnswerRoute::Mail,
    )
    .unwrap()
    .expect("should extract text/calendar invite");

    assert_eq!(extracted.invitation.method, InvitationMethod::Request);
    assert_eq!(extracted.invitation.summary, "Security Review");
    assert_eq!(
        extracted.invitation.organizer.address,
        "organizer@example.com"
    );
    assert!(
        !extracted.sanitized_ics.contains("BEGIN:VALARM"),
        "RFC 9671: organizer VALARM must be stripped"
    );
}

#[tokio::test]
async fn scoped_calendar_answer_routes_imip_native_local_permissions_and_scope() {
    let storage = InMemoryCalendarTestStorage::new();
    let bundle = storage.into_bundle();
    let account_id = AccountId::new_v7();
    let other_account_id = AccountId::new_v7();
    bundle
        .accounts
        .upsert_account(&make_account(account_id, "guest@example.com"))
        .await
        .unwrap();
    bundle
        .accounts
        .upsert_account(&make_account(other_account_id, "other@example.com"))
        .await
        .unwrap();

    let mail_driver = Arc::new(RecordingMailDriver::default());
    let cal_driver = Arc::new(RecordingCalendarDriver {
        native_rsvp: true,
        ..RecordingCalendarDriver::default()
    });
    let drivers = Arc::new(DriverRegistry::new());
    drivers.register_account(
        account_id,
        AccountDrivers {
            mail: Some(Arc::clone(&mail_driver) as Arc<dyn engine::MailDriver>),
            calendar: Some(Arc::clone(&cal_driver) as Arc<dyn engine::CalendarDriver>),
            ..AccountDrivers::default()
        },
    );

    let engine = CorvusEngine::new(bundle.clone(), drivers, make_runtime());

    // 1. ResourceScope isolation: principal restricted to account_id gets NotFound on other_account_id.
    let scoped_principal = make_principal(
        PermissionPreset::Standard,
        ResourceScope {
            allowed_accounts: Some(BTreeSet::from([account_id])),
            ..ResourceScope::default()
        },
        SendMode::Autonomous,
    );
    let workspace = engine.scope(&scoped_principal);
    assert!(matches!(
        ScopedCalendar::open(&workspace, other_account_id).await,
        Err(CorvusError::NotFound {
            resource: "account",
            ..
        })
    ));

    let scoped_cal = ScopedCalendar::open(&workspace, account_id).await.unwrap();

    // Seed a calendar & linked event & invitation.
    let cal_id = CalendarId::new_v7();
    let now = Utc::now();
    bundle
        .calendar
        .upsert_calendar(&Calendar {
            id: cal_id,
            account_id,
            name: "Main".to_owned(),
            description: None,
            color: None,
            timezone: Some("UTC".to_owned()),
            read_only: false,
            is_primary: true,
            sync_enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let evt_id = EventId::new_v7();
    let start = Utc.with_ymd_and_hms(2026, 11, 10, 14, 0, 0).unwrap();
    let end = start + Duration::hours(1);
    let ev = CalendarEvent {
        id: evt_id,
        calendar_id: cal_id,
        account_id,
        series_uid: "imip-rsvp-uid-1".to_owned(),
        recurrence_id: None,
        rrule: None,
        summary: "Design Review".to_owned(),
        description: Some("Review RFC".to_owned()),
        location: None,
        join_url: None,
        starts_at: start,
        ends_at: end,
        all_day: false,
        timezone: Some("UTC".to_owned()),
        status: EventStatus::Confirmed,
        transparency: EventTransparency::Opaque,
        organizer: Some(core_model::EmailAddress {
            name: Some("Org".to_owned()),
            address: "org@example.com".to_owned(),
        }),
        attendees: vec![Attendee {
            email: "guest@example.com".to_owned(),
            name: Some("Guest".to_owned()),
            part_stat: PartStat::NeedsAction,
            is_organizer: false,
            optional: false,
        }],
        edited_fields: EditedFields::empty(),
        sequence: 0,
        created_at: now,
        updated_at: now,
    };
    let _ = scoped_cal.create_event(ev, Some("primary")).await.unwrap();

    // Surgical patch tracks exact EditedFields bitmask.
    let patched = scoped_cal
        .patch_event(
            evt_id,
            EventPatchInput {
                summary: Some("Design Review v2".to_owned()),
                ..EventPatchInput::default()
            },
            Some("primary"),
        )
        .await
        .unwrap();
    assert_eq!(patched.edited_fields, EditedFields::SUMMARY);
    assert_eq!(patched.event.summary, "Design Review v2");

    let responder = Attendee {
        email: "guest@example.com".to_owned(),
        name: Some("Guest".to_owned()),
        part_stat: PartStat::Accepted,
        is_organizer: false,
        optional: false,
    };

    // 2. AnswerRoute::ImipEmailReply -> synthesizes METHOD:REPLY and sends via GuardrailGate -> VerifiedOutbound!
    let inv_imip = core_model::Invitation {
        id: core_model::InvitationId::new_v7(),
        account_id,
        message_id: MessageId::new_v7(),
        calendar_event_id: Some(evt_id),
        series_uid: "imip-rsvp-uid-1".to_owned(),
        recurrence_id: None,
        method: InvitationMethod::Request,
        organizer: core_model::EmailAddress {
            name: Some("Org".to_owned()),
            address: "org@example.com".to_owned(),
        },
        summary: "Design Review v2".to_owned(),
        starts_at: start,
        ends_at: end,
        part_stat: PartStat::NeedsAction,
        answer_route: CoreAnswerRoute::Mail,
        sequence: 0,
        responded_at: None,
    };
    bundle.calendar.upsert_invitation(&inv_imip).await.unwrap();

    let out_imip = scoped_cal
        .respond_to_invitation(RespondInvitationRequest {
            invitation_id: inv_imip.id,
            part_stat: PartStat::Accepted,
            responder: responder.clone(),
            comment: Some("Count me in".to_owned()),
            route_override: None,
            local_only: false,
            calendar_id: Some(cal_id),
        })
        .await
        .unwrap();
    assert_eq!(out_imip.route_used, RsvpAnswerRoute::ImipEmailReply);
    assert!(!out_imip.native_scheduling_sent);
    assert!(out_imip.imip_mail_outcome.is_some());
    assert_eq!(out_imip.invitation.sequence, 1);
    assert_eq!(out_imip.invitation.part_stat, PartStat::Accepted);
    {
        let sent_mails = mail_driver.sent.lock().unwrap();
        assert_eq!(sent_mails.len(), 1);
        let parsed_reply = extract_invitation_from_mime(
            &sent_mails[0].raw_mime,
            account_id,
            MessageId::new_v7(),
            cal_id,
            CoreAnswerRoute::Mail,
        )
        .unwrap()
        .expect("outbound iMIP MIME must contain valid text/calendar part");
        assert_eq!(parsed_reply.invitation.method, InvitationMethod::Reply);
        assert_eq!(parsed_reply.invitation.sequence, 1);
        let reply_vcal = parse_ics(&parsed_reply.sanitized_ics).unwrap();
        assert_eq!(reply_vcal.method.as_deref(), Some("REPLY"));
        assert_eq!(
            reply_vcal.events[0].attendees[0].part_stat,
            PartStat::Accepted
        );
    }

    // 3. AnswerRoute::NativeCalendarApi -> GuardrailGate::verify_scheduling_outbound -> CalendarDriver::send_scheduling.
    let inv_native = core_model::Invitation {
        id: core_model::InvitationId::new_v7(),
        answer_route: CoreAnswerRoute::Server,
        ..inv_imip.clone()
    };
    bundle
        .calendar
        .upsert_invitation(&inv_native)
        .await
        .unwrap();
    let out_native = scoped_cal
        .respond_to_invitation(RespondInvitationRequest {
            invitation_id: inv_native.id,
            part_stat: PartStat::Tentative,
            responder: responder.clone(),
            comment: None,
            route_override: None,
            local_only: false,
            calendar_id: Some(cal_id),
        })
        .await
        .unwrap();
    assert_eq!(out_native.route_used, RsvpAnswerRoute::NativeCalendarApi);
    assert!(out_native.native_scheduling_sent);
    assert!(out_native.imip_mail_outcome.is_none());
    assert_eq!(cal_driver.sent_scheduling.lock().unwrap().len(), 1);

    // 4. AnswerRoute::LocalOnly -> updates local state with zero outbound calls.
    let inv_local = core_model::Invitation {
        id: core_model::InvitationId::new_v7(),
        answer_route: CoreAnswerRoute::Mail,
        ..inv_imip.clone()
    };
    bundle.calendar.upsert_invitation(&inv_local).await.unwrap();
    let out_local = scoped_cal
        .respond_to_invitation(RespondInvitationRequest {
            invitation_id: inv_local.id,
            part_stat: PartStat::Declined,
            responder,
            comment: None,
            route_override: None,
            local_only: true,
            calendar_id: Some(cal_id),
        })
        .await
        .unwrap();
    assert_eq!(out_local.route_used, RsvpAnswerRoute::LocalOnly);
    assert!(!out_local.native_scheduling_sent);
    assert!(out_local.imip_mail_outcome.is_none());
    assert_eq!(mail_driver.sent.lock().unwrap().len(), 1);
    assert_eq!(cal_driver.sent_scheduling.lock().unwrap().len(), 1);

    // 5. ReadOnly principal can read calendars, but CALENDAR_WRITE mutation is PolicyDenied + audited!
    let ro_principal = make_principal(
        PermissionPreset::ReadOnly,
        ResourceScope::default(),
        SendMode::Disabled,
    );
    let ro_cal = ScopedCalendar::open(&engine.scope(&ro_principal), account_id)
        .await
        .unwrap();
    assert_eq!(ro_cal.list_calendars().await.unwrap().len(), 1);
    let denied = ro_cal
        .patch_event(
            evt_id,
            EventPatchInput {
                summary: Some("Blocked".to_owned()),
                ..EventPatchInput::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(denied, CorvusError::PolicyDenied { .. }));
    assert!(
        storage
            .audit_entries()
            .iter()
            .any(|a| !a.allowed && a.operation == "calendar.event.patch")
    );
}

#[tokio::test]
async fn scoped_calendar_window_recurrence_overrides_and_reminder_lifecycle() {
    let storage = InMemoryCalendarTestStorage::new();
    let bundle = storage.into_bundle();
    let account_id = AccountId::new_v7();
    bundle
        .accounts
        .upsert_account(&make_account(account_id, "user@example.com"))
        .await
        .unwrap();

    let engine = CorvusEngine::new(
        bundle.clone(),
        Arc::new(DriverRegistry::new()),
        make_runtime(),
    );
    let principal = make_principal(
        PermissionPreset::Standard,
        ResourceScope::default(),
        SendMode::Disabled,
    );
    let scoped = ScopedCalendar::open(&engine.scope(&principal), account_id)
        .await
        .unwrap();

    let cal_id = CalendarId::new_v7();
    let now = Utc::now();
    bundle
        .calendar
        .upsert_calendar(&Calendar {
            id: cal_id,
            account_id,
            name: "Ops".to_owned(),
            description: None,
            color: None,
            timezone: Some("UTC".to_owned()),
            read_only: false,
            is_primary: true,
            sync_enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let series_id = EventId::new_v7();
    let base_start = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
    let series = CalendarEvent {
        id: series_id,
        calendar_id: cal_id,
        account_id,
        series_uid: "ops-weekly-1".to_owned(),
        recurrence_id: None,
        rrule: Some("FREQ=WEEKLY;COUNT=3".to_owned()),
        summary: "Ops Sync".to_owned(),
        description: None,
        location: None,
        join_url: None,
        starts_at: base_start,
        ends_at: base_start + Duration::minutes(30),
        all_day: false,
        timezone: Some("UTC".to_owned()),
        status: EventStatus::Confirmed,
        transparency: EventTransparency::Opaque,
        organizer: None,
        attendees: Vec::new(),
        edited_fields: EditedFields::empty(),
        sequence: 0,
        created_at: now,
        updated_at: now,
    };
    let _ = scoped.create_event(series, None).await.unwrap();

    scoped
        .upsert_occurrence_override(&core_model::EventOccurrenceOverride {
            series_event_id: series_id,
            recurrence_id: "20261208T100000Z".to_owned(),
            cancelled: false,
            summary: Some("Ops Sync (Holiday Shift)".to_owned()),
            description: None,
            location: None,
            starts_at: Some(Utc.with_ymd_and_hms(2026, 12, 9, 11, 0, 0).unwrap()),
            ends_at: Some(Utc.with_ymd_and_hms(2026, 12, 9, 11, 30, 0).unwrap()),
            join_url: None,
            edited_fields: EditedFields::SUMMARY | EditedFields::TIMES,
        })
        .await
        .unwrap();

    let occs = scoped
        .list_events_in_window(
            cal_id,
            Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            Utc.with_ymd_and_hms(2026, 12, 31, 23, 59, 0).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(occs.len(), 3);
    assert_eq!(occs[1].summary, "Ops Sync (Holiday Shift)");
    assert!(occs[1].is_override);

    // Reminder snooze & dismiss lifecycle through ScopedCalendar.
    let rem = core_model::EventReminder {
        id: "rem-ops-1".to_owned(),
        event_id: series_id,
        account_id,
        trigger_at: base_start - Duration::minutes(10),
        snoozed_until: None,
        state: ReminderState::Pending,
        updated_at: now,
    };
    bundle.calendar.upsert_reminder(&rem).await.unwrap();
    let due = scoped.list_due_reminders(base_start, 10).await.unwrap();
    assert_eq!(due.len(), 1);

    let snoozed = scoped
        .snooze_reminder(rem, base_start + Duration::minutes(5))
        .await
        .unwrap();
    assert_eq!(snoozed.state, ReminderState::Snoozed);
    assert!(
        scoped
            .list_due_reminders(base_start, 10)
            .await
            .unwrap()
            .is_empty()
    );

    let dismissed = scoped.dismiss_reminder(snoozed).await.unwrap();
    assert_eq!(dismissed.state, ReminderState::Dismissed);
    assert!(
        scoped
            .list_due_reminders(base_start + Duration::hours(1), 10)
            .await
            .unwrap()
            .is_empty()
    );

    // SendMode::Disabled automatically falls back to LocalOnly instead of sending mail!
    let inv = core_model::Invitation {
        id: core_model::InvitationId::new_v7(),
        account_id,
        message_id: MessageId::new_v7(),
        calendar_event_id: Some(series_id),
        series_uid: "ops-weekly-1".to_owned(),
        recurrence_id: None,
        method: InvitationMethod::Request,
        organizer: core_model::EmailAddress {
            name: None,
            address: "lead@example.com".to_owned(),
        },
        summary: "Ops Sync".to_owned(),
        starts_at: base_start,
        ends_at: base_start + Duration::minutes(30),
        part_stat: PartStat::NeedsAction,
        answer_route: CoreAnswerRoute::Mail,
        sequence: 0,
        responded_at: None,
    };
    bundle.calendar.upsert_invitation(&inv).await.unwrap();
    let resp = scoped
        .respond_to_invitation(RespondInvitationRequest {
            invitation_id: inv.id,
            part_stat: PartStat::Accepted,
            responder: Attendee {
                email: "user@example.com".to_owned(),
                name: None,
                part_stat: PartStat::Accepted,
                is_organizer: false,
                optional: false,
            },
            comment: None,
            route_override: None,
            local_only: false,
            calendar_id: Some(cal_id),
        })
        .await
        .unwrap();
    assert_eq!(resp.route_used, RsvpAnswerRoute::LocalOnly);
}
