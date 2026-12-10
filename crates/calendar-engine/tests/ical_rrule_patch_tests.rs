#![allow(clippy::expect_used, clippy::unwrap_used)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use calendar_engine::{
    ExpansionConfig, build_google_event_patch, build_graph_event_patch, build_jscalendar_patch,
    calendar_event_to_jscalendar, emit_ics_from_event, encode_exchange_goid_hex,
    expand_event_in_window, extract_goid_exception_date, fold_ical_line, inspect_series_uid,
    jscalendar_to_calendar_event, normalize_series_uid, parse_ics, parse_rrule,
    patch_ics_surgically, try_rebase_partstat_conflict, unfold_ical_lines,
    vevent_to_calendar_event,
};
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use core_model::{
    AccountId, Attendee, CalendarEvent, CalendarId, EditedFields, EmailAddress, EventId,
    EventOccurrenceOverride, EventStatus, EventTransparency, PartStat,
};

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, 0).unwrap()
}

fn sample_event(
    starts_at: DateTime<Utc>,
    ends_at: DateTime<Utc>,
    rrule: Option<&str>,
) -> CalendarEvent {
    CalendarEvent {
        id: EventId::new_v7(),
        calendar_id: CalendarId::new_v7(),
        account_id: AccountId::new_v7(),
        series_uid: "evt-series-001@corvus.test".to_owned(),
        recurrence_id: None,
        rrule: rrule.map(ToOwned::to_owned),
        summary: "Architecture Sync".to_owned(),
        description: Some("Discuss calendar engine".to_owned()),
        location: Some("Room 42".to_owned()),
        join_url: Some("https://teams.microsoft.com/l/meetup-join/original".to_owned()),
        starts_at,
        ends_at,
        all_day: false,
        timezone: Some("UTC".to_owned()),
        status: EventStatus::Confirmed,
        transparency: EventTransparency::Opaque,
        organizer: Some(EmailAddress {
            name: Some("Alice Organizer".to_owned()),
            address: "alice@example.com".to_owned(),
        }),
        attendees: vec![Attendee {
            email: "bob@example.com".to_owned(),
            name: Some("Bob, Jr.".to_owned()),
            part_stat: PartStat::NeedsAction,
            is_organizer: false,
            optional: false,
        }],
        edited_fields: EditedFields::empty(),
        sequence: 1,
        created_at: starts_at,
        updated_at: starts_at,
    }
}

#[test]
fn ical_75_octet_utf8_safe_folding_and_unfolding_roundtrip() {
    // Include 3-byte CJK and 4-byte emoji right across the 75-octet boundary.
    let raw = format!(
        "SUMMARY:{}{}",
        "A".repeat(72),
        "🚀日本語カレンダー会議タイトルがとても長いテスト文字列🎉"
    );
    let folded = fold_ical_line(&raw);
    for physical_line in folded.split("\r\n") {
        assert!(
            physical_line.len() <= 75,
            "physical line exceeded 75 octets ({} bytes): {physical_line}",
            physical_line.len()
        );
    }
    let unfolded = unfold_ical_lines(&folded);
    assert_eq!(unfolded, vec![raw]);
}

#[test]
fn surgical_ics_patch_preserves_vendor_x_props_valarm_and_vtimezone() {
    let original_ics = concat!(
        "BEGIN:VCALENDAR\r\n",
        "VERSION:2.0\r\n",
        "PRODID:-//Microsoft Corporation//Outlook 16.0//EN\r\n",
        "BEGIN:VTIMEZONE\r\n",
        "TZID:America/New_York\r\n",
        "BEGIN:STANDARD\r\n",
        "DTSTART:16011104T020000\r\n",
        "TZOFFSETFROM:-0400\r\n",
        "TZOFFSETTO:-0500\r\n",
        "END:STANDARD\r\n",
        "END:VTIMEZONE\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:teams-meeting-99@contoso.com\r\n",
        "DTSTAMP:20260501T080000Z\r\n",
        "DTSTART:20260510T140000Z\r\n",
        "DTEND:20260510T150000Z\r\n",
        "SUMMARY:Old Quarterly Review\r\n",
        "DESCRIPTION:Agenda item 1\r\n",
        "LOCATION:Boardroom A\r\n",
        "X-MICROSOFT-SKYPETEAMSMEETINGURL:https://teams.microsoft.com/l/meetup-join/19%3ameeting_secret\r\n",
        "X-GOOGLE-CONFERENCE:https://meet.google.com/abc-defg-hij\r\n",
        "CATEGORIES:Executive,Q2\r\n",
        "SEQUENCE:2\r\n",
        "ORGANIZER;CN=\"Alice, Exec\":mailto:alice@contoso.com\r\n",
        "ATTENDEE;CN=\"Bob, Dev\";PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;CUTYPE=INDIVIDUAL;RSVP=TRUE:mailto:bob@contoso.com\r\n",
        "BEGIN:VALARM\r\n",
        "UID:alarm-preserve-1\r\n",
        "ACTION:DISPLAY\r\n",
        "TRIGGER:-PT15M\r\n",
        "DESCRIPTION:Custom Reminder\r\n",
        "END:VALARM\r\n",
        "END:VEVENT\r\n",
        "END:VCALENDAR\r\n",
    );

    let parsed = parse_ics(original_ics).unwrap();
    assert_eq!(parsed.timezones.len(), 1);
    assert_eq!(parsed.events.len(), 1);
    let ve = &parsed.events[0];
    assert_eq!(ve.attendees[0].name.as_deref(), Some("Bob, Dev"));
    assert_eq!(ve.attendees[0].part_stat, PartStat::Accepted);

    let mut updated = vevent_to_calendar_event(
        ve,
        EventId::new_v7(),
        CalendarId::new_v7(),
        AccountId::new_v7(),
    );
    updated.summary = "Updated Quarterly Review".to_owned();
    // Mutate other struct fields that are NOT flagged in EditedFields to prove they aren't written!
    updated.description = Some("SHOULD NOT OVERWRITE".to_owned());
    updated.location = Some("SHOULD NOT OVERWRITE".to_owned());

    let patched = patch_ics_surgically(original_ics, &updated, EditedFields::SUMMARY).unwrap();
    let reparsed = parse_ics(&patched).unwrap();
    assert_eq!(reparsed.timezones.len(), 1, "VTIMEZONE must survive");
    let ev2 = &reparsed.events[0];
    assert_eq!(ev2.summary, "Updated Quarterly Review");
    assert_eq!(ev2.description.as_deref(), Some("Agenda item 1"));
    assert_eq!(ev2.location.as_deref(), Some("Boardroom A"));
    assert_eq!(ev2.sequence, 3);
    assert_eq!(ev2.alarms.len(), 1, "VALARM must survive");
    assert_eq!(ev2.alarms[0].uid.as_deref(), Some("alarm-preserve-1"));

    let unfolded_patched = unfold_ical_lines(&patched).join("\n");
    assert!(
        unfolded_patched.contains("X-MICROSOFT-SKYPETEAMSMEETINGURL:https://teams.microsoft.com/l/meetup-join/19%3ameeting_secret"),
        "Teams vendor property must survive surgical edit"
    );
    assert!(
        unfolded_patched.contains("X-GOOGLE-CONFERENCE:https://meet.google.com/abc-defg-hij"),
        "Google conference property must survive surgical edit"
    );
    assert!(unfolded_patched.contains("CATEGORIES:Executive,Q2"));
}

#[test]
fn graph_6_bit_edited_fields_patch_is_strictly_minimal() {
    let ev = sample_event(utc(2026, 6, 1, 15, 0), utc(2026, 6, 1, 16, 0), None);

    // 1. Only SUMMARY edited -> ONLY `subject` emitted; untouched body/attendees/times/location/joinUrl absent!
    let p_summary = build_graph_event_patch(&ev, EditedFields::SUMMARY);
    let obj = p_summary.as_object().unwrap();
    assert_eq!(obj.len(), 1);
    assert_eq!(obj.get("subject").unwrap(), "Architecture Sync");
    assert!(!obj.contains_key("body"));
    assert!(!obj.contains_key("attendees"));
    assert!(!obj.contains_key("location"));
    assert!(!obj.contains_key("start"));
    assert!(!obj.contains_key("onlineMeetingUrl"));

    // 2. TIMES + LOCATION edited -> ONLY `start`, `end`, `isAllDay`, `location`.
    let p_tl = build_graph_event_patch(&ev, EditedFields::TIMES | EditedFields::LOCATION);
    let obj_tl = p_tl.as_object().unwrap();
    assert_eq!(obj_tl.len(), 4);
    assert!(obj_tl.contains_key("start"));
    assert!(obj_tl.contains_key("end"));
    assert!(obj_tl.contains_key("isAllDay"));
    assert!(obj_tl.contains_key("location"));
    assert!(!obj_tl.contains_key("subject"));
    assert!(!obj_tl.contains_key("body"));

    // 3. JOIN_URL + DESCRIPTION + ATTENDEES edited -> exact keys only.
    let p_rest = build_graph_event_patch(
        &ev,
        EditedFields::JOIN_URL | EditedFields::DESCRIPTION | EditedFields::ATTENDEES,
    );
    let obj_rest = p_rest.as_object().unwrap();
    assert_eq!(obj_rest.len(), 3);
    assert!(obj_rest.contains_key("onlineMeetingUrl"));
    assert!(obj_rest.contains_key("body"));
    assert!(obj_rest.contains_key("attendees"));

    // 4. Google surgical patch minimality check too.
    let g_patch = build_google_event_patch(&ev, EditedFields::LOCATION);
    let g_obj = g_patch.as_object().unwrap();
    assert_eq!(g_obj.len(), 1);
    assert_eq!(g_obj.get("location").unwrap(), "Room 42");
}

#[test]
fn caldav_partstat_only_conflict_auto_rebases_cleanly() {
    let base_ev = sample_event(utc(2026, 6, 10, 10, 0), utc(2026, 6, 10, 11, 0), None);
    let base_ics = emit_ics_from_event(&base_ev, None);

    // Server copy where ONLY Bob's PARTSTAT changed to ACCEPTED.
    let mut server_ev = base_ev.clone();
    server_ev.attendees[0].part_stat = PartStat::Accepted;
    let server_ics = emit_ics_from_event(&server_ev, None);

    // Local user edited SUMMARY only -> safe to auto-rebase onto server copy!
    let mut local_ev = base_ev.clone();
    local_ev.summary = "Renamed Architecture Sync".to_owned();
    let rebased =
        try_rebase_partstat_conflict(&base_ics, &server_ics, &local_ev, EditedFields::SUMMARY)
            .unwrap()
            .expect("PARTSTAT-only conflict must auto-rebase");
    let reparsed = parse_ics(&rebased).unwrap();
    assert_eq!(reparsed.events[0].summary, "Renamed Architecture Sync");
    assert_eq!(
        reparsed.events[0].attendees[0].part_stat,
        PartStat::Accepted
    );

    // If server also changed LOCATION -> real conflict, must NOT auto-rebase.
    let mut conflicting_server = server_ev;
    conflicting_server.location = Some("Room 99".to_owned());
    let conflicting_ics = emit_ics_from_event(&conflicting_server, None);
    let nope = try_rebase_partstat_conflict(
        &base_ics,
        &conflicting_ics,
        &local_ev,
        EditedFields::SUMMARY,
    )
    .unwrap();
    assert!(nope.is_none());
}

#[test]
fn exchange_global_object_id_normalization_hex_base64_and_vcal_uid() {
    let data = b"native-exchange-unique-series-payload";
    let master_hex = encode_exchange_goid_hex(data, None);
    let exc_date = NaiveDate::from_ymd_opt(2026, 7, 15).unwrap();
    let exception_hex = encode_exchange_goid_hex(data, Some(exc_date));

    assert_ne!(master_hex, exception_hex);
    assert_eq!(
        normalize_series_uid(&master_hex),
        normalize_series_uid(&exception_hex),
        "master and detached exception GlobalObjectId must normalize to identical series_uid"
    );
    assert_eq!(extract_goid_exception_date(&exception_hex), Some(exc_date));
    assert_eq!(extract_goid_exception_date(&master_hex), None);

    // Base64 MAPI PidLidGlobalObjectId representation produces identical canonical series_uid.
    let exc_bytes: Vec<u8> = (0..exception_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&exception_hex[i..i + 2], 16).unwrap())
        .collect();
    let exc_b64 = STANDARD.encode(&exc_bytes);
    assert_eq!(
        normalize_series_uid(&exc_b64),
        normalize_series_uid(&master_hex)
    );

    // Third-party UID wrapped inside vCal-Uid\x01\x00\x00\x00 gets cleanly unwrapped.
    let mut wrapped_data = b"vCal-Uid\x01\x00\x00\x00".to_vec();
    wrapped_data.extend_from_slice(b"google-uid-xyz@google.com\0");
    let wrapped_hex = encode_exchange_goid_hex(&wrapped_data, Some(exc_date));
    let info = inspect_series_uid(&wrapped_hex);
    assert!(info.was_exchange_goid);
    assert!(info.unwrapped_third_party_uid);
    assert_eq!(info.series_uid, "google-uid-xyz@google.com");
    assert_eq!(info.exception_date, Some(exc_date));
}

#[test]
fn jscalendar_rfc8984_roundtrip_and_surgical_patch() {
    let ev = sample_event(utc(2026, 8, 1, 9, 0), utc(2026, 8, 1, 10, 30), None);
    let js = calendar_event_to_jscalendar(&ev);
    assert_eq!(js.kind, "Event");
    assert_eq!(js.duration.as_deref(), Some("PT1H30M"));

    let back = jscalendar_to_calendar_event(&js, ev.id, ev.calendar_id, ev.account_id).unwrap();
    assert_eq!(back.summary, ev.summary);
    assert_eq!(back.description, ev.description);
    assert_eq!(back.location, ev.location);
    assert_eq!(back.join_url, ev.join_url);
    assert_eq!(back.starts_at, ev.starts_at);
    assert_eq!(back.ends_at, ev.ends_at);
    assert_eq!(
        back.organizer.as_ref().unwrap().address,
        "alice@example.com"
    );

    let patch = build_jscalendar_patch(&ev, EditedFields::SUMMARY | EditedFields::JOIN_URL);
    assert_eq!(patch.len(), 2);
    assert!(patch.contains_key("title"));
    assert!(patch.contains_key("virtualLocations"));
    assert!(!patch.contains_key("description"));
}

#[test]
fn rrule_expansion_ordinal_byday_exdate_rdate_overrides_and_dos_cap() {
    // 1. Monthly ordinal BYDAY: 2nd Monday and last Friday of every month (2MO,-1FR).
    let monthly = sample_event(
        utc(2026, 1, 1, 14, 0),
        utc(2026, 1, 1, 15, 0),
        Some("FREQ=MONTHLY;BYDAY=2MO,-1FR"),
    );
    let res = expand_event_in_window(
        &monthly,
        &[],
        &[],
        &[],
        utc(2026, 1, 1, 0, 0),
        utc(2026, 2, 28, 23, 59),
        ExpansionConfig::default(),
    )
    .unwrap();
    let dates: Vec<NaiveDate> = res
        .occurrences
        .iter()
        .map(|o| o.starts_at.date_naive())
        .collect();
    assert_eq!(
        dates,
        vec![
            NaiveDate::from_ymd_opt(2026, 1, 12).unwrap(), // 2nd Mon Jan 2026
            NaiveDate::from_ymd_opt(2026, 1, 30).unwrap(), // Last Fri Jan 2026
            NaiveDate::from_ymd_opt(2026, 2, 9).unwrap(),  // 2nd Mon Feb 2026
            NaiveDate::from_ymd_opt(2026, 2, 27).unwrap(), // Last Fri Feb 2026
        ]
    );

    // 2. Weekly with EXDATE, RDATE, and detached RECURRENCE-ID override (1 cancelled, 1 rescheduled).
    let weekly = sample_event(
        utc(2026, 3, 2, 10, 0), // Monday
        utc(2026, 3, 2, 11, 0),
        Some("FREQ=WEEKLY;INTERVAL=1;COUNT=4"),
    );
    let exdates = vec![utc(2026, 3, 9, 10, 0)];
    let rdates = vec![utc(2026, 3, 5, 16, 0)];
    let overrides = vec![
        EventOccurrenceOverride {
            series_event_id: weekly.id,
            recurrence_id: "20260316T100000Z".to_owned(),
            cancelled: false,
            summary: Some("Special Demo Day".to_owned()),
            description: None,
            location: Some("Main Auditorium".to_owned()),
            starts_at: Some(utc(2026, 3, 17, 13, 0)),
            ends_at: Some(utc(2026, 3, 17, 14, 30)),
            join_url: None,
            edited_fields: EditedFields::SUMMARY | EditedFields::TIMES | EditedFields::LOCATION,
        },
        EventOccurrenceOverride {
            series_event_id: weekly.id,
            recurrence_id: "20260323T100000Z".to_owned(),
            cancelled: true,
            summary: None,
            description: None,
            location: None,
            starts_at: None,
            ends_at: None,
            join_url: None,
            edited_fields: EditedFields::empty(),
        },
    ];

    let wres = expand_event_in_window(
        &weekly,
        &exdates,
        &rdates,
        &overrides,
        utc(2026, 3, 1, 0, 0),
        utc(2026, 3, 31, 23, 59),
        ExpansionConfig::default(),
    )
    .unwrap();
    // Expected: Mar 2 (master), Mar 5 (RDATE), Mar 17 (overridden Mar 16). Mar 9 EXDATE, Mar 23 cancelled.
    assert_eq!(wres.occurrences.len(), 3);
    assert_eq!(wres.occurrences[0].starts_at, utc(2026, 3, 2, 10, 0));
    assert_eq!(wres.occurrences[1].starts_at, utc(2026, 3, 5, 16, 0));
    assert_eq!(wres.occurrences[2].starts_at, utc(2026, 3, 17, 13, 0));
    assert_eq!(wres.occurrences[2].summary, "Special Demo Day");
    assert!(wres.occurrences[2].is_override);

    // 3. Infinite-expansion DoS cap: unbounded DAILY over 500 years capped cleanly at max_occurrences.
    let daily = sample_event(
        utc(2026, 1, 1, 9, 0),
        utc(2026, 1, 1, 9, 30),
        Some("FREQ=DAILY;INTERVAL=1"),
    );
    let capped = expand_event_in_window(
        &daily,
        &[],
        &[],
        &[],
        utc(2026, 1, 1, 0, 0),
        utc(2526, 1, 1, 0, 0),
        ExpansionConfig {
            max_occurrences: 50,
            max_iterations: 500,
        },
    )
    .unwrap();
    assert!(capped.truncated);
    assert_eq!(capped.occurrences.len(), 50);

    // 4. Reject invalid RRULE (INTERVAL=0).
    assert!(parse_rrule("FREQ=DAILY;INTERVAL=0").is_err());

    // 5. Yearly with BYMONTH and negative BYMONTHDAY=-1 (last day of Feb, incl. leap year 2028!).
    let yearly = sample_event(
        utc(2026, 2, 28, 12, 0),
        utc(2026, 2, 28, 13, 0),
        Some("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=-1"),
    );
    let yres = expand_event_in_window(
        &yearly,
        &[],
        &[],
        &[],
        utc(2026, 1, 1, 0, 0),
        utc(2028, 12, 31, 23, 59),
        ExpansionConfig::default(),
    )
    .unwrap();
    let ydates: Vec<NaiveDate> = yres
        .occurrences
        .iter()
        .map(|o| o.starts_at.date_naive())
        .collect();
    assert_eq!(
        ydates,
        vec![
            NaiveDate::from_ymd_opt(2026, 2, 28).unwrap(),
            NaiveDate::from_ymd_opt(2027, 2, 28).unwrap(),
            NaiveDate::from_ymd_opt(2028, 2, 29).unwrap(),
        ]
    );
}

#[test]
fn ical_crlf_line_smuggling_is_neutralized_across_all_fields() {
    let mut ev = sample_event(utc(2026, 6, 1, 10, 0), utc(2026, 6, 1, 11, 0), None);
    ev.series_uid =
        "uid-1\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT1M\r\nEND:VALARM".to_owned();
    ev.summary = "Standup\r\nATTENDEE:mailto:evil@attacker.test".to_owned();
    ev.location = Some("Room 1\r\nBEGIN:VEVENT\r\nUID:smuggled".to_owned());
    ev.description = Some("Notes\r\nBEGIN:VALARM\r\nTRIGGER:PT0S\r\nEND:VALARM".to_owned());
    ev.join_url =
        Some("https://meet.example.com/1\r\nATTENDEE:mailto:evil2@attacker.test".to_owned());
    ev.organizer = Some(EmailAddress {
        name: Some("Alice\r\nATTENDEE:mailto:evil3@attacker.test".to_owned()),
        address: "alice@example.com\r\nATTENDEE:mailto:evil4@attacker.test".to_owned(),
    });
    ev.attendees = vec![Attendee {
        email: "bob@example.com\r\nBEGIN:VALARM\r\nEND:VALARM".to_owned(),
        name: Some("Bob\r\nX-EVIL:1".to_owned()),
        part_stat: PartStat::NeedsAction,
        is_organizer: false,
        optional: false,
    }];

    let emitted = emit_ics_from_event(&ev, Some("REQUEST\r\nBEGIN:VEVENT"));
    let parsed = parse_ics(&emitted).unwrap();
    assert_eq!(parsed.events.len(), 1, "must not smuggle extra VEVENT");
    assert!(
        parsed.events[0].alarms.is_empty(),
        "must not smuggle VALARM"
    );
    assert_eq!(
        parsed.events[0].attendees.len(),
        1,
        "must not smuggle extra ATTENDEE"
    );

    // Direct fold_ical_line must also strip stray CR/LF bytes.
    let folded = fold_ical_line("SUMMARY:ok\r\nBEGIN:VALARM");
    assert!(!folded.contains("\r\nBEGIN:VALARM"));

    // Multi-byte UTF-8 input near byte 7 in ORGANIZER/ATTENDEE (strip_mailto) must never panic.
    let utf8_ics = concat!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n",
        "UID:utf8-mailto\r\nDTSTART:20260601T100000Z\r\nDTEND:20260601T110000Z\r\n",
        "ORGANIZER:éééé@example.com\r\nATTENDEE:日本語@example.com\r\n",
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    );
    let utf8_cal = parse_ics(utf8_ics).unwrap();
    assert_eq!(
        utf8_cal.events[0].organizer.as_ref().unwrap().address,
        "éééé@example.com"
    );
    assert_eq!(utf8_cal.events[0].attendees[0].email, "日本語@example.com");
}

#[test]
fn rrule_pathological_dos_overflow_and_ancient_dtstart_safety() {
    // 1. Invalid rules rejected without panicking (including non-ASCII BYDAY & COUNT=0).
    assert!(parse_rrule("FREQ=DAILY;INTERVAL=0").is_err());
    assert!(parse_rrule("FREQ=DAILY;COUNT=0").is_err());
    assert!(parse_rrule("FREQ=WEEKLY;BYDAY=€").is_err());
    assert!(parse_rrule("FREQ=WEEKLY;BYDAY=日本語").is_err());
    assert!(calendar_engine::parse_ical_duration("P999999999999999D").is_err());

    // 2. Impossible calendar date (Feb 31) terminates cleanly with 0 occurrences.
    let feb31 = sample_event(
        utc(2026, 1, 1, 9, 0),
        utc(2026, 1, 1, 10, 0),
        Some("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=31"),
    );
    let feb31_res = expand_event_in_window(
        &feb31,
        &[],
        &[],
        &[],
        utc(2026, 1, 1, 0, 0),
        utc(2035, 12, 31, 23, 59),
        ExpansionConfig::default(),
    )
    .unwrap();
    assert!(feb31_res.occurrences.is_empty());
    assert!(!feb31_res.truncated);

    // 3. COUNT=999999999 capped cleanly without excessive CPU.
    let huge_count = sample_event(
        utc(2026, 1, 1, 9, 0),
        utc(2026, 1, 1, 10, 0),
        Some("FREQ=DAILY;COUNT=999999999"),
    );
    let huge_res = expand_event_in_window(
        &huge_count,
        &[],
        &[],
        &[],
        utc(2026, 1, 1, 0, 0),
        utc(2100, 1, 1, 0, 0),
        ExpansionConfig {
            max_occurrences: 25,
            max_iterations: 200,
        },
    )
    .unwrap();
    assert!(huge_res.truncated);
    assert_eq!(huge_res.occurrences.len(), 25);

    // 4. Ancient DTSTART=1900-01-01 with unbounded FREQ=DAILY expands a 2026 window in O(1)!
    let ancient = sample_event(
        utc(1900, 1, 1, 8, 0),
        utc(1900, 1, 1, 8, 30),
        Some("FREQ=DAILY"),
    );
    let ancient_res = expand_event_in_window(
        &ancient,
        &[],
        &[],
        &[],
        utc(2026, 6, 1, 0, 0),
        utc(2026, 6, 5, 23, 59),
        ExpansionConfig {
            max_occurrences: 100,
            max_iterations: 50,
        },
    )
    .unwrap();
    assert!(!ancient_res.truncated);
    assert_eq!(ancient_res.occurrences.len(), 5);
    assert_eq!(ancient_res.occurrences[0].starts_at, utc(2026, 6, 1, 8, 0));
    assert_eq!(ancient_res.occurrences[4].starts_at, utc(2026, 6, 5, 8, 0));

    // 5. Extreme INTERVAL=u32::MAX never panics on Duration::days overflow.
    let extreme_interval = sample_event(
        utc(2026, 1, 1, 9, 0),
        utc(2026, 1, 1, 10, 0),
        Some("FREQ=DAILY;INTERVAL=4294967295"),
    );
    let ext_res = expand_event_in_window(
        &extreme_interval,
        &[],
        &[],
        &[],
        utc(2026, 1, 1, 0, 0),
        utc(2026, 12, 31, 23, 59),
        ExpansionConfig::default(),
    )
    .unwrap();
    assert_eq!(ext_res.occurrences.len(), 1);
}

#[test]
fn global_object_id_malformed_hex_base64_short_and_invalid_utf8_never_panic() {
    let inputs = [
        "",
        "0400",
        "040000008200E00074C5B7101A82E008", // only 16 bytes
        "040000008200E00074C5B7101A82E0080000000000000000000000000000000000000000000000", // 39 bytes
        "040000008200E00074C5B7101A82E008ZZZ", // invalid hex
        "!!!not-base64!!!",
        "éééééééééééééééééééééééééééééééééééééééééééééééééééééééé",
    ];
    for raw in inputs {
        let info = inspect_series_uid(raw);
        assert!(!info.was_exchange_goid);
        assert_eq!(extract_goid_exception_date(raw), None);
    }

    // Valid Exchange GOID with vCal-Uid wrapper containing invalid UTF-8 -> falls back safely to native GOID.
    let mut bad_utf8 = b"vCal-Uid\x01\x00\x00\x00".to_vec();
    bad_utf8.extend_from_slice(&[0xFF, 0xFE, 0xFD, 0x00]);
    let bad_utf8_hex = encode_exchange_goid_hex(&bad_utf8, None);
    let info = inspect_series_uid(&bad_utf8_hex);
    assert!(info.was_exchange_goid);
    assert!(!info.unwrapped_third_party_uid);

    // Crafted vCal-Uid with CRLF injection -> rejected from unwrapping.
    let mut crlf_uid = b"vCal-Uid\x01\x00\x00\x00".to_vec();
    crlf_uid.extend_from_slice(b"evil\r\nBEGIN:VALARM\0");
    let crlf_hex = encode_exchange_goid_hex(&crlf_uid, None);
    let crlf_info = inspect_series_uid(&crlf_hex);
    assert!(crlf_info.was_exchange_goid);
    assert!(!crlf_info.unwrapped_third_party_uid);

    // Declared u32::MAX length in bytes 36..40 with truncated buffer -> safely clamped, no panic.
    let mut truncated = calendar_engine::EXCHANGE_GOID_PREFIX.to_vec();
    truncated.extend_from_slice(&[0u8; 20]); // date + time + rsv
    truncated.extend_from_slice(&u32::MAX.to_le_bytes());
    truncated.extend_from_slice(b"vCal-Uid\x01\x00\x00\x00abc");
    let b64 = STANDARD.encode(&truncated);
    assert_eq!(normalize_series_uid(&b64), "abc");
}

#[test]
fn graph_6_bit_patch_empty_mask_and_utc_timezone_preservation() {
    let mut ev = sample_event(utc(2026, 6, 1, 15, 0), utc(2026, 6, 1, 16, 0), None);
    ev.timezone = Some("America/New_York".to_owned());

    // Empty mask -> strictly empty JSON object.
    let empty = build_graph_event_patch(&ev, EditedFields::empty());
    assert!(empty.as_object().unwrap().is_empty());

    // TIMES emits UTC timeZone so UTC instant is never shifted by a non-UTC display timezone.
    let times = build_graph_event_patch(&ev, EditedFields::TIMES);
    let obj = times.as_object().unwrap();
    assert_eq!(obj.len(), 3);
    assert_eq!(obj["start"]["timeZone"], "UTC");
    assert_eq!(obj["end"]["timeZone"], "UTC");
}
