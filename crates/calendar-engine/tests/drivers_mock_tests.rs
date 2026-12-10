#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use calendar_engine::{
    CalDavAuth, CalDavConfig, CalDavDriver, GoogleCalendarConfig, GoogleCalendarHybridDriver,
    GoogleSendUpdates, GraphCalendarConfig, GraphCalendarDriver, GraphRsvpAction, HttpTransport,
    JmapCalendarConfig, JmapCalendarDriver, encode_exchange_goid_hex, normalize_series_uid,
};
use chrono::{NaiveDate, TimeZone, Utc};
use core_model::{
    AccountId, CalendarEvent, CalendarId, EditedFields, EffectivePermissions, EventId, EventStatus,
    EventTransparency, PermissionPreset, PermissionSet, PolicyLayer, ResourceScope, SendMode,
};
use engine::{CalendarDriver, DriverError, GuardrailGate, SchedulingPayload};
use serde_json::json;

use common::{
    InMemoryCalendarTestStorage, MockHttpServer, MockResponse, make_driver_ctx, make_principal,
};

fn sample_event(account_id: AccountId, calendar_id: CalendarId) -> CalendarEvent {
    let start = Utc.with_ymd_and_hms(2026, 9, 10, 14, 0, 0).unwrap();
    let end = Utc.with_ymd_and_hms(2026, 9, 10, 15, 0, 0).unwrap();
    CalendarEvent {
        id: EventId::new_v7(),
        calendar_id,
        account_id,
        series_uid: "evt-driver-001".to_owned(),
        recurrence_id: None,
        rrule: None,
        summary: "Sprint Planning".to_owned(),
        description: Some("Review PR-14".to_owned()),
        location: Some("Conf Room B".to_owned()),
        join_url: Some("https://meet.example.com/sprint".to_owned()),
        starts_at: start,
        ends_at: end,
        all_day: false,
        timezone: Some("UTC".to_owned()),
        status: EventStatus::Confirmed,
        transparency: EventTransparency::Opaque,
        organizer: None,
        attendees: Vec::new(),
        edited_fields: EditedFields::SUMMARY,
        sequence: 1,
        created_at: start,
        updated_at: start,
    }
}

#[tokio::test]
async fn caldav_driver_propfind_report_put_if_match_412_and_outbox() {
    let server = MockHttpServer::start(|req, _idx| match (req.method.as_str(), req.path.as_str()) {
        ("PROPFIND", "/dav/") => MockResponse::xml(
            207,
            r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/dav/</D:href>
    <D:propstat>
      <D:prop>
        <D:current-user-principal><D:href>/dav/principals/alice/</D:href></D:current-user-principal>
        <C:calendar-home-set><D:href>/dav/calendars/alice/</D:href></C:calendar-home-set>
        <C:schedule-outbox-URL><D:href>/dav/outbox/alice/</D:href></C:schedule-outbox-URL>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#,
        ),
        ("PROPFIND", "/dav/calendars/alice/") => MockResponse::xml(
            207,
            r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:A="http://apple.com/ns/ical/">
  <D:response>
    <D:href>/dav/calendars/alice/work/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/><C:calendar/></D:resourcetype>
        <D:displayname>Work Calendar</D:displayname>
        <A:calendar-color>#0A84FF</A:calendar-color>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#,
        ),
        ("REPORT", "/dav/calendars/alice/work/") => {
            if req.body_text().contains("sync-collection") {
                MockResponse::xml(
                    207,
                    r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/dav/calendars/alice/work/deleted.ics</D:href>
    <D:status>HTTP/1.1 404 Not Found</D:status>
  </D:response>
  <D:sync-token>https://dav.example/sync/2</D:sync-token>
</D:multistatus>"#,
                )
            } else {
                MockResponse::xml(
                    207,
                    r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/dav/calendars/alice/work/evt1.ics</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"etag-v1"</D:getetag>
        <C:calendar-data>BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:caldav-evt-1
DTSTART:20260910T140000Z
DTEND:20260910T150000Z
SUMMARY:CalDAV Standup
END:VEVENT
END:VCALENDAR</C:calendar-data>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:sync-token>https://dav.example/sync/1</D:sync-token>
</D:multistatus>"#,
                )
            }
        }
        ("PUT", "/dav/calendars/alice/work/evt1.ics") => {
            if req.header("if-match") == Some("\"stale-etag\"") {
                MockResponse::empty(412)
            } else {
                MockResponse::empty(204).with_header("ETag", "\"etag-v2\"")
            }
        }
        ("POST", "/dav/outbox/alice/") => MockResponse::empty(200),
        _ => MockResponse::empty(404),
    })
    .await;

    let account_id = AccountId::new_v7();
    let ctx = make_driver_ctx(account_id);
    let driver = CalDavDriver::new(
        CalDavConfig::new(
            format!("{}/dav/", server.base_url()),
            CalDavAuth::Bearer("caldav-tok".to_owned()),
        )
        .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();

    // 1. Discovery + calendar listing.
    let cals = driver.sync_calendars(&ctx).await.unwrap();
    assert_eq!(cals.len(), 1);
    assert_eq!(cals[0].name, "Work Calendar");
    assert_eq!(cals[0].color.as_deref(), Some("#0A84FF"));

    // 2. Initial REPORT calendar-query -> returns event + sync-token.
    let initial = driver
        .sync_events_detailed(&ctx, "/dav/calendars/alice/work/", None)
        .await
        .unwrap();
    assert_eq!(initial.upserted.len(), 1);
    assert_eq!(
        initial.upserted[0].event.as_ref().unwrap().summary,
        "CalDAV Standup"
    );
    assert_eq!(
        initial.next_sync_token.as_deref(),
        Some("https://dav.example/sync/1")
    );

    // 3. Incremental REPORT sync-collection -> returns 404 tombstone + bumped sync-token.
    let delta = driver
        .sync_events_detailed(
            &ctx,
            "/dav/calendars/alice/work/",
            initial.next_sync_token.as_deref(),
        )
        .await
        .unwrap();
    assert_eq!(
        delta.deleted_hrefs,
        vec!["/dav/calendars/alice/work/deleted.ics"]
    );
    assert_eq!(
        delta.next_sync_token.as_deref(),
        Some("https://dav.example/sync/2")
    );

    // 4. PUT If-Match conflict detection (412 Precondition Failed) vs fresh ETag success.
    let err = driver
        .put_event_if_match(
            &ctx,
            "/dav/calendars/alice/work/evt1.ics",
            "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
            Some("\"stale-etag\""),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DriverError::PreconditionFailed { .. }));

    let new_etag = driver
        .put_event_if_match(
            &ctx,
            "/dav/calendars/alice/work/evt1.ics",
            "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
            Some("\"etag-v1\""),
        )
        .await
        .unwrap();
    assert_eq!(new_etag.as_deref(), Some("\"etag-v2\""));

    // 5. RFC 6638 schedule-outbox POST via VerifiedOutbound witness.
    let store = InMemoryCalendarTestStorage::new().into_bundle();
    let principal = make_principal(
        PermissionPreset::Standard,
        ResourceScope::default(),
        SendMode::Autonomous,
    );
    let eff = EffectivePermissions::intersect(
        &PolicyLayer::default(),
        &PolicyLayer::default(),
        PermissionSet::all(),
        &principal.policy,
    );
    let witness = GuardrailGate::verify_scheduling_outbound(
        &store,
        &principal,
        account_id,
        &eff,
        SchedulingPayload {
            calendar_id: cals[0].id,
            method: "REPLY".to_owned(),
            recipients: vec!["org@example.com".to_owned()],
            ics_content: "BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nEND:VCALENDAR\r\n".to_owned(),
        },
    )
    .await
    .unwrap();
    driver.send_scheduling(&ctx, witness).await.unwrap();
}

#[tokio::test]
async fn google_calendar_driver_sync_token_410_recovery_and_surgical_patch() {
    let server = MockHttpServer::start(|req, _idx| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/users/me/calendarList") => MockResponse::json(
            200,
            json!({
                "items": [{
                    "id": "primary",
                    "summary": "Personal",
                    "timeZone": "America/Los_Angeles",
                    "accessRole": "owner",
                    "primary": true
                }]
            }),
        ),
        ("GET", "/calendars/primary/events") => {
            if req.query.contains("syncToken=expired-tok") {
                MockResponse::json(410, json!({ "error": { "code": 410, "message": "Sync token is no longer valid" } }))
            } else {
                MockResponse::json(
                    200,
                    json!({
                        "items": [
                            {
                                "id": "g-evt-1",
                                "iCalUID": "g-uid-1@google.com",
                                "status": "confirmed",
                                "summary": "Google Meet Call",
                                "start": { "dateTime": "2026-09-10T14:00:00Z", "timeZone": "UTC" },
                                "end": { "dateTime": "2026-09-10T15:00:00Z", "timeZone": "UTC" },
                                "conferenceData": {
                                    "entryPoints": [
                                        { "entryPointType": "phone", "uri": "tel:+15551234" },
                                        { "entryPointType": "video", "uri": "https://meet.google.com/xyz-1234-abc" }
                                    ]
                                }
                            },
                            {
                                "id": "g-evt-deleted",
                                "status": "cancelled"
                            }
                        ],
                        "nextSyncToken": "fresh-sync-tok-99"
                    }),
                )
            }
        }
        ("PATCH", "/calendars/primary/events/evt-driver-001") => {
            MockResponse::json(200, json!({ "id": "evt-driver-001" }))
        }
        _ => MockResponse::empty(404),
    })
    .await;

    let account_id = AccountId::new_v7();
    let ctx = make_driver_ctx(account_id);
    let driver = GoogleCalendarHybridDriver::new(
        GoogleCalendarConfig::new("g-access-tok")
            .with_base_url(server.base_url())
            .with_send_updates(GoogleSendUpdates::ExternalOnly)
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();

    let cals = driver.sync_calendars(&ctx).await.unwrap();
    assert_eq!(cals.len(), 1);
    assert!(cals[0].is_primary);

    // Pass expired syncToken -> expects automatic 410 Gone recovery!
    let outcome = driver
        .sync_events_detailed(&ctx, "primary", Some("expired-tok"))
        .await
        .unwrap();
    assert!(outcome.recovered_from_410);
    assert_eq!(
        outcome.next_sync_token.as_deref(),
        Some("fresh-sync-tok-99")
    );
    assert_eq!(outcome.upserted.len(), 1);
    assert_eq!(
        outcome.upserted[0].join_url.as_deref(),
        Some("https://meet.google.com/xyz-1234-abc")
    );
    assert_eq!(outcome.deleted_remote_ids, vec!["g-evt-deleted"]);

    // Surgical PATCH only sends `summary` and respects `sendUpdates=externalOnly`.
    let ev = sample_event(account_id, cals[0].id);
    let patched_id = driver.upsert_event(&ctx, "primary", &ev).await.unwrap();
    assert_eq!(patched_id, "evt-driver-001");

    let reqs = server.recorded_requests();
    let patch_req = reqs.iter().find(|r| r.method == "PATCH").unwrap();
    assert!(patch_req.query.contains("sendUpdates=externalOnly"));
    let body = patch_req.body_json();
    assert_eq!(body.as_object().unwrap().len(), 1);
    assert_eq!(body["summary"], "Sprint Planning");
}

#[tokio::test]
async fn graph_calendar_driver_delta_410_goid_surgical_patch_and_rsvp() {
    let exc_date = NaiveDate::from_ymd_opt(2026, 9, 10).unwrap();
    let exc_goid = encode_exchange_goid_hex(b"teams-series-goid-body", Some(exc_date));
    let expected_series_uid = normalize_series_uid(&exc_goid);

    let base_holder = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = std::sync::Arc::clone(&base_holder);
    let exc_goid_clone = exc_goid.clone();

    let server = MockHttpServer::start(move |req, _idx| {
        let base = base_for_handler.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/me/calendars") => MockResponse::json(
                200,
                json!({
                    "value": [{
                        "id": "cal-default",
                        "name": "Calendar",
                        "canEdit": true,
                        "isDefaultCalendar": true
                    }]
                }),
            ),
            ("GET", "/me/calendars/cal-default/calendarView/delta") => {
                if req.query.contains("deltatoken=stale") {
                    MockResponse::json(410, json!({ "error": { "code": "syncStateNotFound" } }))
                } else if req.query.contains("skiptoken=page2") {
                    MockResponse::json(
                        200,
                        json!({
                            "value": [{
                                "id": "graph-evt-del",
                                "@removed": { "reason": "deleted" }
                            }],
                            "@odata.deltaLink": format!("{base}/me/calendars/cal-default/calendarView/delta?$deltatoken=fresh")
                        }),
                    )
                } else {
                    MockResponse::json(
                        200,
                        json!({
                            "value": [{
                                "id": "graph-evt-1",
                                "iCalUId": exc_goid_clone,
                                "subject": "Teams Architecture Review",
                                "start": { "dateTime": "2026-09-10T14:00:00", "timeZone": "UTC" },
                                "end": { "dateTime": "2026-09-10T15:00:00", "timeZone": "UTC" },
                                "onlineMeeting": { "joinUrl": "https://teams.microsoft.com/l/meetup-join/graph-1" }
                            }],
                            "@odata.nextLink": format!("{base}/me/calendars/cal-default/calendarView/delta?$skiptoken=page2")
                        }),
                    )
                }
            }
            ("PATCH", "/me/events/evt-driver-001") => {
                MockResponse::json(200, json!({ "id": "evt-driver-001" }))
            }
            ("POST", "/me/events/graph-evt-1/accept") => MockResponse::empty(202),
            _ => MockResponse::empty(404),
        }
    })
    .await;
    *base_holder.lock().unwrap() = server.base_url();

    let account_id = AccountId::new_v7();
    let ctx = make_driver_ctx(account_id);
    let driver = GraphCalendarDriver::new(
        GraphCalendarConfig::new("ms-graph-tok")
            .with_base_url(server.base_url())
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();

    let cals = driver.sync_calendars(&ctx).await.unwrap();
    assert_eq!(cals.len(), 1);

    let stale_link = format!(
        "{}/me/calendars/cal-default/calendarView/delta?$deltatoken=stale",
        server.base_url()
    );
    let outcome = driver
        .sync_events_detailed(&ctx, "cal-default", Some(&stale_link))
        .await
        .unwrap();
    assert!(outcome.recovered_from_410);
    assert_eq!(outcome.upserted.len(), 1);
    assert_eq!(outcome.upserted[0].series_uid, expected_series_uid);
    assert_eq!(
        outcome.upserted[0].join_url.as_deref(),
        Some("https://teams.microsoft.com/l/meetup-join/graph-1")
    );
    assert_eq!(outcome.deleted_remote_ids, vec!["graph-evt-del"]);
    assert!(
        outcome
            .delta_link
            .as_deref()
            .unwrap()
            .contains("deltatoken=fresh")
    );

    // Surgical 6-bit PATCH sends ONLY `subject`.
    let ev = sample_event(account_id, cals[0].id);
    let _ = driver.upsert_event(&ctx, "cal-default", &ev).await.unwrap();
    let reqs = server.recorded_requests();
    let patch_req = reqs.iter().find(|r| r.method == "PATCH").unwrap();
    let body = patch_req.body_json();
    assert_eq!(body.as_object().unwrap().len(), 1);
    assert_eq!(body["subject"], "Sprint Planning");

    // Native RSVP accept endpoint.
    driver
        .respond_to_event(
            &ctx,
            "graph-evt-1",
            GraphRsvpAction::Accept,
            Some("See you there!"),
            true,
        )
        .await
        .unwrap();
    let rsvp_reqs = server.recorded_requests();
    let accept_req = rsvp_reqs
        .iter()
        .find(|r| r.path == "/me/events/graph-evt-1/accept")
        .unwrap();
    assert_eq!(accept_req.body_json()["sendResponse"], true);
    assert_eq!(accept_req.body_json()["comment"], "See you there!");
}

#[tokio::test]
async fn jmap_calendar_driver_get_changes_and_surgical_patch() {
    let server = MockHttpServer::start(|req, _idx| {
        let body = req.body_json();
        let first_method = body["methodCalls"][0][0].as_str().unwrap_or("");
        match first_method {
            "Calendar/get" => MockResponse::json(
                200,
                json!({
                    "methodResponses": [[
                        "Calendar/get",
                        {
                            "accountId": "acc1",
                            "state": "c-state-1",
                            "list": [{
                                "id": "jcal-1",
                                "name": "Fastmail Work",
                                "color": "#34C759",
                                "role": "default"
                            }]
                        },
                        "cal0"
                    ]]
                }),
            ),
            "CalendarEvent/changes" => MockResponse::json(
                200,
                json!({
                    "methodResponses": [
                        [
                            "CalendarEvent/changes",
                            {
                                "accountId": "acc1",
                                "oldState": "s1",
                                "newState": "s2",
                                "hasMoreChanges": false,
                                "created": ["jevt-1"],
                                "updated": [],
                                "destroyed": ["jevt-old"]
                            },
                            "c0"
                        ],
                        [
                            "CalendarEvent/get",
                            {
                                "accountId": "acc1",
                                "state": "s2",
                                "list": [{
                                    "id": "jevt-1",
                                    "@type": "Event",
                                    "uid": "jmap-uid-1",
                                    "title": "JMAP Standup",
                                    "start": "2026-09-10T14:00:00",
                                    "duration": "PT30M",
                                    "timeZone": "Etc/UTC"
                                }]
                            },
                            "c1"
                        ],
                        [
                            "CalendarEvent/get",
                            { "accountId": "acc1", "state": "s2", "list": [] },
                            "c2"
                        ]
                    ]
                }),
            ),
            "CalendarEvent/set" => MockResponse::json(
                200,
                json!({
                    "methodResponses": [[
                        "CalendarEvent/set",
                        { "accountId": "acc1", "updated": { "evt-driver-001": null } },
                        "u0"
                    ]]
                }),
            ),
            _ => MockResponse::empty(400),
        }
    })
    .await;

    let account_id = AccountId::new_v7();
    let ctx = make_driver_ctx(account_id);
    let driver = JmapCalendarDriver::new(
        JmapCalendarConfig::new(
            format!("{}/jmap/api", server.base_url()),
            "acc1",
            "jmap-tok",
        )
        .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();

    let cals = driver.sync_calendars(&ctx).await.unwrap();
    assert_eq!(cals.len(), 1);
    assert_eq!(cals[0].name, "Fastmail Work");
    assert!(cals[0].is_primary);

    let delta = driver
        .sync_events_detailed(&ctx, "jcal-1", Some("s1"))
        .await
        .unwrap();
    assert_eq!(delta.next_state.as_deref(), Some("s2"));
    assert_eq!(delta.upserted.len(), 1);
    assert_eq!(delta.upserted[0].summary, "JMAP Standup");
    assert_eq!(delta.deleted_remote_ids, vec!["jevt-old"]);

    // Surgical JSCalendar PatchObject update via CalendarEvent/set.
    let ev = sample_event(account_id, cals[0].id);
    let _ = driver.upsert_event(&ctx, "jcal-1", &ev).await.unwrap();
    let reqs = server.recorded_requests();
    let set_req = reqs.last().unwrap().body_json();
    let patch_obj = &set_req["methodCalls"][0][1]["update"]["evt-driver-001"];
    assert_eq!(patch_obj.as_object().unwrap().len(), 1);
    assert_eq!(patch_obj["title"], "Sprint Planning");
}
