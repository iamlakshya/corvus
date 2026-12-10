#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use calendar_engine::{
    EventPatchInput, MsOxormdrReminder, RespondInvitationRequest, RsvpAnswerRoute, ScopedCalendar,
    build_imip_reply, parse_ics, snooze_alarm_in_ics,
};
use chrono::{Duration, TimeZone, Utc};
use core_model::{
    AccountId, AnswerRoute as CoreAnswerRoute, Attendee, Calendar, CalendarEvent, CalendarId,
    CorvusError, EditedFields, EmailAddress, EventId, EventOccurrenceOverride, EventReminder,
    EventStatus, EventTransparency, Invitation, InvitationId, InvitationMethod, MessageId,
    PartStat, PermissionPreset, ReminderState, ResourceScope, SendMode,
};
use engine::{AccountDrivers, CorvusEngine, DriverRegistry, SendMailOutcome};

use common::{
    InMemoryCalendarTestStorage, RecordingCalendarDriver, RecordingMailDriver, make_account,
    make_principal, make_runtime,
};

#[test]
fn imip_reply_neutralizes_rfc5322_header_injection() {
    let now = Utc.with_ymd_and_hms(2026, 10, 5, 12, 0, 0).unwrap();
    let inv = Invitation {
        id: InvitationId::new_v7(),
        account_id: AccountId::new_v7(),
        message_id: MessageId::new_v7(),
        calendar_event_id: None,
        series_uid: "uid-1\r\nBEGIN:VALARM\r\nEND:VALARM".to_owned(),
        recurrence_id: None,
        method: InvitationMethod::Request,
        organizer: EmailAddress {
            name: Some("Org\r\nBcc: evil@attacker.test".to_owned()),
            address: "org@example.com\r\nBcc: evil2@attacker.test".to_owned(),
        },
        summary: "Lunch\r\nBcc: victim@attacker.test".to_owned(),
        starts_at: now,
        ends_at: now + Duration::hours(1),
        part_stat: PartStat::NeedsAction,
        answer_route: CoreAnswerRoute::Mail,
        sequence: 1,
        responded_at: None,
    };
    let responder = Attendee {
        email: "guest@example.com\r\nX-Injected: yes".to_owned(),
        name: Some("Guest".to_owned()),
        part_stat: PartStat::Accepted,
        is_organizer: false,
        optional: false,
    };

    let reply = build_imip_reply(&inv, &responder, PartStat::Accepted, None, now);
    assert!(!reply.subject.contains('\r') && !reply.subject.contains('\n'));
    let header_block = reply.raw_mime.split("\r\n\r\n").next().unwrap();
    for line in header_block.split("\r\n") {
        assert!(
            !line.to_ascii_lowercase().starts_with("bcc:")
                && !line.to_ascii_lowercase().starts_with("x-injected:"),
            "unexpected injected MIME header: {line}"
        );
    }
    let parsed = parse_ics(&reply.reply_ics).unwrap();
    assert!(parsed.events[0].alarms.is_empty());
}

#[test]
fn reminders_extreme_duration_no_panic_and_multi_vevent_snooze_targets_owning_event() {
    assert!(
        MsOxormdrReminder {
            is_reminder_on: true,
            reminder_minutes_before_start: i64::MAX,
        }
        .to_parsed_alarm("overflow")
        .is_none()
    );

    let multi_ics = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
        "BEGIN:VEVENT\r\nUID:series-1\r\nDTSTART:20261001T090000Z\r\nDTEND:20261001T100000Z\r\n",
        "SUMMARY:Master\r\n",
        "BEGIN:VALARM\r\nUID:alarm-master\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
        "END:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:series-1\r\nRECURRENCE-ID:20261008T090000Z\r\n",
        "DTSTART:20261008T110000Z\r\nDTEND:20261008T120000Z\r\nSUMMARY:Moved\r\n",
        "BEGIN:VALARM\r\nUID:alarm-child\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\n",
        "END:VEVENT\r\nEND:VCALENDAR\r\n",
    );
    let now = Utc.with_ymd_and_hms(2026, 10, 8, 10, 51, 0).unwrap();
    let until = Utc.with_ymd_and_hms(2026, 10, 8, 10, 56, 0).unwrap();
    let (snoozed, snooze_uid) = snooze_alarm_in_ics(multi_ics, "alarm-child", until, now).unwrap();
    let cal = parse_ics(&snoozed).unwrap();
    assert_eq!(cal.events.len(), 2);
    assert_eq!(
        cal.events[0].alarms.len(),
        1,
        "master VEVENT must remain untouched"
    );
    assert_eq!(
        cal.events[1].alarms.len(),
        2,
        "snooze child VALARM must attach to the second VEVENT owning alarm-child"
    );
    assert_eq!(
        cal.events[1].alarms[1].uid.as_deref(),
        Some(snooze_uid.as_str())
    );
}

#[tokio::test]
async fn scoped_calendar_enforces_read_only_calendar_and_cross_account_idor_guards() {
    let storage = InMemoryCalendarTestStorage::new();
    let bundle = storage.into_bundle();
    let acct_a = AccountId::new_v7();
    let acct_b = AccountId::new_v7();
    bundle
        .accounts
        .upsert_account(&make_account(acct_a, "alice@example.com"))
        .await
        .unwrap();
    bundle
        .accounts
        .upsert_account(&make_account(acct_b, "bob@example.com"))
        .await
        .unwrap();

    let now = Utc::now();
    let ro_cal_a = CalendarId::new_v7();
    let cal_b = CalendarId::new_v7();
    bundle
        .calendar
        .upsert_calendar(&Calendar {
            id: ro_cal_a,
            account_id: acct_a,
            name: "Holidays (RO)".to_owned(),
            description: None,
            color: None,
            timezone: Some("UTC".to_owned()),
            read_only: true,
            is_primary: false,
            sync_enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    bundle
        .calendar
        .upsert_calendar(&Calendar {
            id: cal_b,
            account_id: acct_b,
            name: "Bob Private".to_owned(),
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

    let ro_evt_a = EventId::new_v7();
    let evt_b = EventId::new_v7();
    let start = Utc.with_ymd_and_hms(2026, 11, 1, 10, 0, 0).unwrap();
    let mk_ev = |id, calendar_id, account_id, uid: &str| CalendarEvent {
        id,
        calendar_id,
        account_id,
        series_uid: uid.to_owned(),
        recurrence_id: None,
        rrule: None,
        summary: "Event".to_owned(),
        description: None,
        location: None,
        join_url: None,
        starts_at: start,
        ends_at: start + Duration::hours(1),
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
    bundle
        .calendar
        .upsert_event(&mk_ev(ro_evt_a, ro_cal_a, acct_a, "ro-uid"))
        .await
        .unwrap();
    bundle
        .calendar
        .upsert_event(&mk_ev(evt_b, cal_b, acct_b, "bob-uid"))
        .await
        .unwrap();

    let inv_a = Invitation {
        id: InvitationId::new_v7(),
        account_id: acct_a,
        message_id: MessageId::new_v7(),
        calendar_event_id: None,
        series_uid: "inv-a".to_owned(),
        recurrence_id: None,
        method: InvitationMethod::Request,
        organizer: EmailAddress {
            name: None,
            address: "org@example.com".to_owned(),
        },
        summary: "Invite".to_owned(),
        starts_at: start,
        ends_at: start + Duration::hours(1),
        part_stat: PartStat::NeedsAction,
        answer_route: CoreAnswerRoute::Mail,
        sequence: 0,
        responded_at: None,
    };
    bundle.calendar.upsert_invitation(&inv_a).await.unwrap();

    let engine = CorvusEngine::new(
        bundle.clone(),
        Arc::new(DriverRegistry::new()),
        make_runtime(),
    );
    let principal = make_principal(
        PermissionPreset::Standard,
        ResourceScope::default(),
        SendMode::Autonomous,
    );
    let scoped_a = ScopedCalendar::open(&engine.scope(&principal), acct_a)
        .await
        .unwrap();

    // 1. Read-only calendar rejects create, patch, delete, and override upsert.
    assert!(matches!(
        scoped_a
            .create_event(mk_ev(EventId::new_v7(), ro_cal_a, acct_a, "new"), None)
            .await,
        Err(CorvusError::Validation { ref code, .. }) if code == "calendar.read_only"
    ));
    assert!(matches!(
        scoped_a
            .patch_event(
                ro_evt_a,
                EventPatchInput {
                    summary: Some("Tamper".to_owned()),
                    ..EventPatchInput::default()
                },
                None
            )
            .await,
        Err(CorvusError::Validation { ref code, .. }) if code == "calendar.read_only"
    ));
    assert!(matches!(
        scoped_a.delete_event(ro_evt_a, None, None).await,
        Err(CorvusError::Validation { ref code, .. }) if code == "calendar.read_only"
    ));
    assert!(matches!(
        scoped_a
            .upsert_occurrence_override(&EventOccurrenceOverride {
                series_event_id: ro_evt_a,
                recurrence_id: "20261101T100000Z".to_owned(),
                cancelled: true,
                summary: None,
                description: None,
                location: None,
                starts_at: None,
                ends_at: None,
                join_url: None,
                edited_fields: EditedFields::empty(),
            })
            .await,
        Err(CorvusError::Validation { ref code, .. }) if code == "calendar.read_only"
    ));

    // 2. Cross-account IDOR checks return NotFound across calendars, events, reminders, invitations.
    assert!(matches!(
        scoped_a.get_calendar(cal_b).await,
        Err(CorvusError::NotFound {
            resource: "calendar",
            ..
        })
    ));
    assert!(matches!(
        scoped_a
            .patch_event(evt_b, EventPatchInput::default(), None)
            .await,
        Err(CorvusError::NotFound {
            resource: "calendar_event",
            ..
        })
    ));
    assert!(matches!(
        scoped_a.delete_event(evt_b, None, None).await,
        Err(CorvusError::NotFound {
            resource: "calendar_event",
            ..
        })
    ));

    // Spoofed reminder referencing victim's event_id with attacker's account_id -> blocked!
    let spoofed_rem = EventReminder {
        id: "rem-bob-1".to_owned(),
        event_id: evt_b,
        account_id: acct_a,
        trigger_at: start,
        snoozed_until: None,
        state: ReminderState::Pending,
        updated_at: now,
    };
    assert!(matches!(
        scoped_a
            .snooze_reminder(spoofed_rem.clone(), start + Duration::minutes(10))
            .await,
        Err(CorvusError::NotFound {
            resource: "reminder",
            ..
        })
    ));
    assert!(matches!(
        scoped_a.dismiss_reminder(spoofed_rem).await,
        Err(CorvusError::NotFound {
            resource: "reminder",
            ..
        })
    ));

    // Passing victim's calendar_id into respond_to_invitation -> blocked!
    assert!(matches!(
        scoped_a
            .respond_to_invitation(RespondInvitationRequest {
                invitation_id: inv_a.id,
                part_stat: PartStat::Accepted,
                responder: Attendee {
                    email: "alice@example.com".to_owned(),
                    name: None,
                    part_stat: PartStat::Accepted,
                    is_organizer: false,
                    optional: false,
                },
                comment: None,
                route_override: None,
                local_only: true,
                calendar_id: Some(cal_b),
            })
            .await,
        Err(CorvusError::NotFound {
            resource: "calendar",
            ..
        })
    ));
}

#[tokio::test]
async fn scoped_calendar_rsvp_enforces_approval_queue_disabled_and_local_only() {
    let storage = InMemoryCalendarTestStorage::new();
    let bundle = storage.into_bundle();
    let account_id = AccountId::new_v7();
    bundle
        .accounts
        .upsert_account(&make_account(account_id, "guest@example.com"))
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

    let start = Utc.with_ymd_and_hms(2026, 12, 1, 14, 0, 0).unwrap();
    let inv = Invitation {
        id: InvitationId::new_v7(),
        account_id,
        message_id: MessageId::new_v7(),
        calendar_event_id: None,
        series_uid: "guardrail-rsvp-1".to_owned(),
        recurrence_id: None,
        method: InvitationMethod::Request,
        organizer: EmailAddress {
            name: None,
            address: "org@example.com".to_owned(),
        },
        summary: "Guardrail Test".to_owned(),
        starts_at: start,
        ends_at: start + Duration::hours(1),
        part_stat: PartStat::NeedsAction,
        answer_route: CoreAnswerRoute::Mail,
        sequence: 0,
        responded_at: None,
    };
    bundle.calendar.upsert_invitation(&inv).await.unwrap();

    let responder = Attendee {
        email: "guest@example.com".to_owned(),
        name: None,
        part_stat: PartStat::Accepted,
        is_organizer: false,
        optional: false,
    };

    // 1. SendMode::ApprovalQueue intercepts iMIP email reply without sending raw MIME!
    let approval_principal = make_principal(
        PermissionPreset::Standard,
        ResourceScope::default(),
        SendMode::ApprovalQueue,
    );
    let approval_cal = ScopedCalendar::open(&engine.scope(&approval_principal), account_id)
        .await
        .unwrap();
    let queued = approval_cal
        .respond_to_invitation(RespondInvitationRequest {
            invitation_id: inv.id,
            part_stat: PartStat::Accepted,
            responder: responder.clone(),
            comment: None,
            route_override: None,
            local_only: false,
            calendar_id: None,
        })
        .await
        .unwrap();
    assert_eq!(queued.route_used, RsvpAnswerRoute::ImipEmailReply);
    assert!(matches!(
        queued.imip_mail_outcome,
        Some(SendMailOutcome::ApprovalRequired(_))
    ));
    assert!(mail_driver.sent.lock().unwrap().is_empty());

    // 2. SendMode::Disabled with forced NativeAndImip fails cleanly BEFORE dispatching native RSVP!
    let disabled_principal = make_principal(
        PermissionPreset::Standard,
        ResourceScope::default(),
        SendMode::Disabled,
    );
    let disabled_cal = ScopedCalendar::open(&engine.scope(&disabled_principal), account_id)
        .await
        .unwrap();
    let denied = disabled_cal
        .respond_to_invitation(RespondInvitationRequest {
            invitation_id: inv.id,
            part_stat: PartStat::Accepted,
            responder: responder.clone(),
            comment: None,
            route_override: Some(RsvpAnswerRoute::NativeAndImip),
            local_only: false,
            calendar_id: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(denied, CorvusError::PolicyDenied { .. }));
    assert!(cal_driver.sent_scheduling.lock().unwrap().is_empty());
    assert!(mail_driver.sent.lock().unwrap().is_empty());

    // 3. local_only: true overrides route_override and produces zero outbound traffic.
    let auto_principal = make_principal(
        PermissionPreset::Standard,
        ResourceScope::default(),
        SendMode::Autonomous,
    );
    let auto_cal = ScopedCalendar::open(&engine.scope(&auto_principal), account_id)
        .await
        .unwrap();
    let local = auto_cal
        .respond_to_invitation(RespondInvitationRequest {
            invitation_id: inv.id,
            part_stat: PartStat::Declined,
            responder,
            comment: None,
            route_override: Some(RsvpAnswerRoute::ImipEmailReply),
            local_only: true,
            calendar_id: None,
        })
        .await
        .unwrap();
    assert_eq!(local.route_used, RsvpAnswerRoute::LocalOnly);
    assert!(!local.native_scheduling_sent);
    assert!(local.imip_mail_outcome.is_none());
    assert!(mail_driver.sent.lock().unwrap().is_empty());
    assert!(cal_driver.sent_scheduling.lock().unwrap().is_empty());
}
