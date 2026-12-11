#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use calendar_engine::{
    CalDavAuth, CalDavConfig, CalDavDriver, GoogleCalendarConfig, GoogleCalendarHybridDriver,
    GraphCalendarConfig, GraphCalendarDriver, HttpTransport, JmapCalendarConfig,
    JmapCalendarDriver,
};
use core_model::AccountId;
use engine::{CalendarDriver, DriverError};
use serde_json::json;

use common::{MockHttpServer, MockResponse, make_driver_ctx};

#[tokio::test]
async fn caldav_rejects_traversal_cross_origin_discovery_and_decodes_xml_entities() {
    let server =
        MockHttpServer::start(|req, _idx| match (req.method.as_str(), req.path.as_str()) {
            ("PROPFIND", "/evil-discovery/") => MockResponse::xml(
                207,
                r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/evil-discovery/</D:href>
    <D:propstat>
      <D:prop>
        <C:calendar-home-set><D:href>https://evil.attacker.test/dav/</D:href></C:calendar-home-set>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#,
            ),
            ("REPORT", "/dav/calendars/alice/work/") => MockResponse::xml(
                207,
                r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/dav/calendars/alice/work/e1.ics</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>"v1"</D:getetag>
        <C:calendar-data>BEGIN:VCALENDAR&#13;
VERSION:2.0&#13;
BEGIN:VEVENT&#13;
UID:entity-evt-1&#13;
DTSTART:20260910T140000Z&#13;
DTEND:20260910T150000Z&#13;
SUMMARY:R&amp;D &lt;Core&gt; &quot;Sync&quot;&#13;
END:VEVENT&#13;
END:VCALENDAR</C:calendar-data>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#,
            ),
            _ => MockResponse::empty(404),
        })
        .await;

    let account_id = AccountId::new_v7();
    let ctx = make_driver_ctx(account_id);

    // 1. Cross-origin calendar-home-set discovered via PROPFIND must be rejected.
    let evil_driver = CalDavDriver::new(
        CalDavConfig::new(
            format!("{}/evil-discovery/", server.base_url()),
            CalDavAuth::Basic {
                username: "alice".to_owned(),
                password: "super-secret-password".to_owned(),
            },
        )
        .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    let err = evil_driver
        .discover_home_and_outbox(&ctx)
        .await
        .unwrap_err();
    assert!(matches!(err, DriverError::InvalidInput { .. }));

    // 2. Debug formatting must redact credentials.
    let auth_dbg = format!(
        "{:?} {:?}",
        CalDavAuth::Bearer("secret-bearer-token".to_owned()),
        CalDavAuth::Basic {
            username: "alice".to_owned(),
            password: "secret-basic-password".to_owned(),
        }
    );
    assert!(!auth_dbg.contains("secret-bearer-token"));
    assert!(!auth_dbg.contains("secret-basic-password"));

    // 3. Dot-segment & encoded path traversal rejected on sync, PUT, and DELETE.
    let driver = CalDavDriver::new(
        CalDavConfig::new(format!("{}/dav/", server.base_url()), CalDavAuth::None)
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    for bad_href in [
        "/dav/../other/cal/",
        "/dav/%2e%2e/other/cal/",
        "/dav/calendars/alice/../../secret.ics",
        "https://evil.test/dav/cal/",
    ] {
        assert!(matches!(
            driver.sync_events_detailed(&ctx, bad_href, None).await,
            Err(DriverError::InvalidInput { .. })
        ));
    }
    assert!(matches!(
        driver
            .delete_event(&ctx, "/dav/calendars/alice/work/", "../../other/evt.ics")
            .await,
        Err(DriverError::InvalidInput { .. })
    ));

    // 4. XML entities (&amp;, &lt;, &gt;, &quot;, &#13;) inside <C:calendar-data> decode cleanly.
    let synced = driver
        .sync_events_detailed(&ctx, "/dav/calendars/alice/work/", None)
        .await
        .unwrap();
    assert_eq!(synced.upserted.len(), 1);
    assert_eq!(
        synced.upserted[0].event.as_ref().unwrap().summary,
        "R&D <Core> \"Sync\""
    );
}

#[tokio::test]
async fn caldav_rejects_xxe_doctype_malformed_xml_and_excessive_nesting_depth() {
    let deep_xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">{}<leaf/>{}</D:multistatus>"#,
        "<a>".repeat(70),
        "</a>".repeat(70),
    );
    let server =
        MockHttpServer::start(
            move |req, _idx| match (req.method.as_str(), req.path.as_str()) {
                ("PROPFIND", "/xxe/") => MockResponse::xml(
                    207,
                    r#"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<D:multistatus xmlns:D="DAV:"><D:response><D:href>/xxe/</D:href></D:response></D:multistatus>"#,
                ),
                ("REPORT", "/dav/calendars/alice/xxe/") => MockResponse::xml(
                    207,
                    r#"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE multistatus [<!ENTITY boom "lol">]>
<D:multistatus xmlns:D="DAV:"/>"#,
                ),
                ("REPORT", "/dav/calendars/alice/malformed/") => MockResponse::xml(
                    207,
                    r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:"><D:response><D:href>/a.ics</D:mismatched></D:multistatus>"#,
                ),
                ("REPORT", "/dav/calendars/alice/deep/") => {
                    MockResponse::xml(207, deep_xml.clone())
                }
                _ => MockResponse::empty(404),
            },
        )
        .await;

    let ctx = make_driver_ctx(AccountId::new_v7());

    // 1. DOCTYPE in PROPFIND discovery must be rejected with InvalidInput.
    let xxe_discovery = CalDavDriver::new(
        CalDavConfig::new(format!("{}/xxe/", server.base_url()), CalDavAuth::None)
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    let err = xxe_discovery
        .discover_home_and_outbox(&ctx)
        .await
        .unwrap_err();
    assert!(
        matches!(err, DriverError::InvalidInput { ref detail } if detail.contains("DOCTYPE")),
        "expected DOCTYPE InvalidInput error, got: {err:?}"
    );

    let driver = CalDavDriver::new(
        CalDavConfig::new(format!("{}/dav/", server.base_url()), CalDavAuth::None)
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();

    // 2. DOCTYPE in REPORT sync must be rejected.
    let err = driver
        .sync_events_detailed(&ctx, "/dav/calendars/alice/xxe/", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, DriverError::InvalidInput { ref detail } if detail.contains("DOCTYPE")),
        "expected DOCTYPE InvalidInput error, got: {err:?}"
    );

    // 3. Malformed XML must return an error rather than silently returning an empty result.
    let err = driver
        .sync_events_detailed(&ctx, "/dav/calendars/alice/malformed/", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, DriverError::InvalidInput { .. }),
        "expected malformed XML InvalidInput error, got: {err:?}"
    );

    // 4. Excessive XML nesting depth (> 64) must be rejected.
    let err = driver
        .sync_events_detailed(&ctx, "/dav/calendars/alice/deep/", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, DriverError::InvalidInput { ref detail } if detail.contains("depth")),
        "expected nesting depth InvalidInput error, got: {err:?}"
    );
}

#[tokio::test]
async fn google_and_graph_reject_dot_segments_cross_origin_links_and_pagination_cycles() {
    let base_holder = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let base_for_handler = std::sync::Arc::clone(&base_holder);

    let server = MockHttpServer::start(move |req, _idx| {
        let base = base_for_handler.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str()) {
            // Google repeating nextPageToken cycle.
            ("GET", "/calendars/cycle-cal/events") => MockResponse::json(
                200,
                json!({
                    "items": [],
                    "nextPageToken": "loop-forever"
                }),
            ),
            // Graph cross-origin @odata.nextLink.
            ("GET", "/me/calendars/evil-next/calendarView/delta") => MockResponse::json(
                200,
                json!({
                    "value": [],
                    "@odata.nextLink": "https://evil.attacker.test/steal-bearer"
                }),
            ),
            // Graph userinfo-bearing @odata.deltaLink.
            ("GET", "/me/calendars/userinfo-delta/calendarView/delta") => {
                let host_port = base.strip_prefix("http://").unwrap_or("127.0.0.1:80");
                MockResponse::json(
                    200,
                    json!({
                        "value": [],
                        "@odata.deltaLink": format!("http://user:pass@{host_port}/me/calendars/x/calendarView/delta?$deltatoken=1")
                    }),
                )
            }
            // Graph repeating same-origin @odata.nextLink cycle.
            ("GET", "/me/calendars/cycle-graph/calendarView/delta") => MockResponse::json(
                200,
                json!({
                    "value": [],
                    "@odata.nextLink": format!("{base}/me/calendars/cycle-graph/calendarView/delta?$skiptoken=same")
                }),
            ),
            _ => MockResponse::empty(404),
        }
    })
    .await;
    *base_holder.lock().unwrap() = server.base_url();

    let ctx = make_driver_ctx(AccountId::new_v7());

    // Config Debug redacts secrets across Google, Graph, and JMAP.
    let g_cfg = GoogleCalendarConfig::new("secret-google-tok")
        .with_base_url(server.base_url())
        .with_transport(HttpTransport::Custom(reqwest::Client::new()));
    assert!(!format!("{g_cfg:?}").contains("secret-google-tok"));
    let g_driver = GoogleCalendarHybridDriver::new(g_cfg).unwrap();

    // Dot-segment rejection on Google calendar/event IDs.
    for bad in ["..", ".", "%2e%2e", "a/b", ""] {
        assert!(matches!(
            g_driver.sync_events_detailed(&ctx, bad, None).await,
            Err(DriverError::InvalidInput { .. })
        ));
        assert!(matches!(
            g_driver.delete_event(&ctx, "primary", bad).await,
            Err(DriverError::InvalidInput { .. })
        ));
    }

    // Google pagination cycle detected immediately (2 requests max, not 200).
    let cycle_err = g_driver
        .sync_events_detailed(&ctx, "cycle-cal", None)
        .await
        .unwrap_err();
    assert!(matches!(cycle_err, DriverError::Transport { .. }));

    // Graph config redacts secret and rejects dot-segment shared_mailbox.
    let m_cfg = GraphCalendarConfig::new("secret-graph-tok")
        .with_base_url(server.base_url())
        .with_transport(HttpTransport::Custom(reqwest::Client::new()));
    assert!(!format!("{m_cfg:?}").contains("secret-graph-tok"));
    assert!(matches!(
        GraphCalendarDriver::new(GraphCalendarConfig::new("tok").with_shared_mailbox("../admin")),
        Err(DriverError::InvalidInput { .. })
    ));

    let m_driver = GraphCalendarDriver::new(m_cfg).unwrap();
    assert!(matches!(
        m_driver.delete_event(&ctx, "cal", "..").await,
        Err(DriverError::InvalidInput { .. })
    ));
    assert!(matches!(
        m_driver.sync_events_detailed(&ctx, "evil-next", None).await,
        Err(DriverError::InvalidInput { .. })
    ));
    assert!(matches!(
        m_driver
            .sync_events_detailed(&ctx, "userinfo-delta", None)
            .await,
        Err(DriverError::InvalidInput { .. })
    ));
    assert!(matches!(
        m_driver
            .sync_events_detailed(&ctx, "cycle-graph", None)
            .await,
        Err(DriverError::Transport { .. })
    ));
}

#[tokio::test]
async fn jmap_cannot_calculate_changes_recovers_and_other_errors_propagate() {
    let server = MockHttpServer::start(|req, _idx| {
        let body = req.body_json();
        let first_method = body["methodCalls"][0][0].as_str().unwrap_or("");
        let since = body["methodCalls"][0][1]["sinceState"]
            .as_str()
            .unwrap_or("");
        match first_method {
            "CalendarEvent/changes" if since == "expired-state" => MockResponse::json(
                200,
                json!({
                    "methodResponses": [[
                        "error",
                        { "type": "cannotCalculateChanges" },
                        "c0"
                    ]]
                }),
            ),
            "CalendarEvent/changes" if since == "bad-account" => MockResponse::json(
                200,
                json!({
                    "methodResponses": [[
                        "error",
                        { "type": "accountNotFound" },
                        "c0"
                    ]]
                }),
            ),
            "CalendarEvent/query" => MockResponse::json(
                200,
                json!({
                    "methodResponses": [
                        ["CalendarEvent/query", { "accountId": "acc1", "ids": ["jevt-2"] }, "q0"],
                        [
                            "CalendarEvent/get",
                            {
                                "accountId": "acc1",
                                "state": "fresh-state-9",
                                "list": [{
                                    "id": "jevt-2",
                                    "@type": "Event",
                                    "uid": "jmap-uid-2",
                                    "title": "Recovered Event",
                                    "start": "2026-09-12T10:00:00",
                                    "duration": "PT45M"
                                }]
                            },
                            "g0"
                        ]
                    ]
                }),
            ),
            _ => MockResponse::empty(400),
        }
    })
    .await;

    let j_cfg = JmapCalendarConfig::new(
        format!("{}/jmap", server.base_url()),
        "acc1",
        "secret-jmap-tok",
    )
    .with_transport(HttpTransport::Custom(reqwest::Client::new()));
    assert!(!format!("{j_cfg:?}").contains("secret-jmap-tok"));

    let driver = JmapCalendarDriver::new(j_cfg).unwrap();
    let ctx = make_driver_ctx(AccountId::new_v7());

    // cannotCalculateChanges recovers via CalendarEvent/query + get.
    let recovered = driver
        .sync_events_detailed(&ctx, "jcal-1", Some("expired-state"))
        .await
        .unwrap();
    assert_eq!(recovered.next_state.as_deref(), Some("fresh-state-9"));
    assert_eq!(recovered.upserted.len(), 1);
    assert_eq!(recovered.upserted[0].summary, "Recovered Event");

    // Non-recoverable JMAP method errors propagate as Err rather than silent empty success.
    let err = driver
        .sync_events_detailed(&ctx, "jcal-1", Some("bad-account"))
        .await
        .unwrap_err();
    assert!(matches!(err, DriverError::Transport { .. }));
}

#[tokio::test]
async fn calendar_drivers_preserve_status_and_truncate_oversized_error_bodies() {
    let huge_err_prefix = "UPSTREAM_ERR_MARKER:";
    let huge_body = format!("{huge_err_prefix}{}", "E".repeat(128 * 1024));
    let huge_body_clone = huge_body.clone();

    let server = MockHttpServer::start(move |req, _idx| match req.path.as_str() {
        "/caldav/e1.ics" => MockResponse::xml(503, huge_body_clone.clone()),
        "/google/calendars/primary/events" => {
            if req.query.contains("syncToken=stale") {
                MockResponse::xml(410, huge_body_clone.clone())
            } else {
                MockResponse::json(200, json!({ "items": [], "nextSyncToken": "fresh" }))
            }
        }
        "/jmap" => MockResponse::xml(401, huge_body_clone.clone()),
        _ => MockResponse::empty(404),
    })
    .await;

    let ctx = make_driver_ctx(AccountId::new_v7());

    // 1. CalDAV PUT receiving >64 KiB 503 preserves Transient status and non-empty truncated snippet.
    let caldav = CalDavDriver::new(
        CalDavConfig::new(server.base_url(), CalDavAuth::Bearer("tok".into()))
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    let caldav_err = caldav
        .put_event_if_match(
            &ctx,
            "/caldav/e1.ics",
            "BEGIN:VCALENDAR\r\nEND:VCALENDAR",
            None,
        )
        .await
        .unwrap_err();
    match caldav_err {
        DriverError::Transient { detail } => {
            assert!(
                detail.contains(huge_err_prefix),
                "truncated error body must preserve diagnostic prefix, got: {detail}"
            );
        }
        other => panic!("expected DriverError::Transient, got {other:?}"),
    }

    // 2. Google Calendar 410 Gone with oversized error body still recovers transparently.
    let google = GoogleCalendarHybridDriver::new(
        GoogleCalendarConfig::new("tok")
            .with_base_url(format!("{}/google", server.base_url()))
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    let recovered = google
        .sync_events_detailed(&ctx, "primary", Some("stale"))
        .await
        .unwrap();
    assert!(recovered.recovered_from_410);
    assert_eq!(recovered.next_sync_token.as_deref(), Some("fresh"));

    // 3. JMAP Calendar 401 with oversized error body maps to AuthRequired with truncated snippet.
    let jmap = JmapCalendarDriver::new(
        JmapCalendarConfig::new(format!("{}/jmap", server.base_url()), "acc1", "tok")
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    let jmap_err = jmap.sync_calendars(&ctx).await.unwrap_err();
    assert!(matches!(jmap_err, DriverError::AuthRequired { .. }));
}

#[tokio::test]
async fn calendar_drivers_circuit_breaker_locks_out_401_and_trips_on_repeated_5xx() {
    let server = MockHttpServer::start(|req, _idx| match req.path.as_str() {
        "/caldav-401/" => MockResponse::empty(401),
        "/google-5xx/users/me/calendarList" => MockResponse::empty(503),
        "/graph-401/me/calendars" => MockResponse::empty(401),
        "/jmap-5xx" => MockResponse::empty(502),
        _ => MockResponse::empty(404),
    })
    .await;

    let account_id = AccountId::new_v7();
    let ctx = make_driver_ctx(account_id);

    // 1. CalDAV 401 triggers AuthLockedOut; second call fails fast without hitting server.
    let caldav = CalDavDriver::new(
        CalDavConfig::new(
            format!("{}/caldav-401/", server.base_url()),
            CalDavAuth::Basic {
                username: "alice".to_owned(),
                password: "wrong".to_owned(),
            },
        )
        .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    let first_401 = caldav.discover_home_and_outbox(&ctx).await.unwrap_err();
    assert!(matches!(first_401, DriverError::AuthRequired { .. }));
    let count_after_first = server.recorded_requests().len();
    assert_eq!(count_after_first, 1);

    let second_401 = caldav.discover_home_and_outbox(&ctx).await.unwrap_err();
    match second_401 {
        DriverError::AuthRequired { detail } => {
            assert!(
                detail.contains("locked out"),
                "expected AuthLockedOut detail, got: {detail}"
            );
        }
        other => panic!("expected DriverError::AuthRequired (AuthLockedOut), got: {other:?}"),
    }
    assert_eq!(
        server.recorded_requests().len(),
        count_after_first,
        "locked-out CalDAV endpoint must fail fast without sending a second HTTP request"
    );
    let caldav_breaker = ctx.runtime.circuit_breaker(&format!("caldav:{account_id}"));
    assert!(matches!(
        caldav_breaker.check_allowed(),
        Err(runtime_net::NetError::AuthLockedOut { .. })
    ));

    // 2. Graph 401 also triggers AuthLockedOut on its own endpoint key.
    let graph = GraphCalendarDriver::new(
        GraphCalendarConfig::new("bad-tok")
            .with_base_url(format!("{}/graph-401", server.base_url()))
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    assert!(matches!(
        graph.sync_calendars(&ctx).await,
        Err(DriverError::AuthRequired { .. })
    ));
    let before_graph_retry = server.recorded_requests().len();
    assert!(matches!(
        graph.sync_calendars(&ctx).await,
        Err(DriverError::AuthRequired { ref detail }) if detail.contains("locked out")
    ));
    assert_eq!(server.recorded_requests().len(), before_graph_retry);

    // 3. Google repeated 5xx (5 consecutive failures) trips circuit breaker -> RateLimited.
    let google = GoogleCalendarHybridDriver::new(
        GoogleCalendarConfig::new("tok")
            .with_base_url(format!("{}/google-5xx", server.base_url()))
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    for _ in 0..5 {
        let err = google.sync_calendars(&ctx).await.unwrap_err();
        assert!(
            matches!(err, DriverError::Transient { .. }),
            "expected Transient for 503 before trip, got: {err:?}"
        );
    }
    let count_at_trip = server.recorded_requests().len();
    let tripped = google.sync_calendars(&ctx).await.unwrap_err();
    match tripped {
        DriverError::RateLimited {
            detail,
            retry_after_secs,
        } => {
            assert!(
                detail.contains("circuit breaker open"),
                "expected CircuitOpen detail, got: {detail}"
            );
            assert!(retry_after_secs.is_some());
        }
        other => panic!("expected DriverError::RateLimited (CircuitOpen), got: {other:?}"),
    }
    assert_eq!(
        server.recorded_requests().len(),
        count_at_trip,
        "open Google Calendar circuit breaker must fail fast without hitting server"
    );
    let google_breaker = ctx
        .runtime
        .circuit_breaker(&format!("google-calendar:{account_id}"));
    assert!(matches!(
        google_breaker.check_allowed(),
        Err(runtime_net::NetError::CircuitOpen { .. })
    ));

    // 4. JMAP repeated 5xx (5 consecutive failures) also trips its circuit breaker -> RateLimited.
    let jmap = JmapCalendarDriver::new(
        JmapCalendarConfig::new(format!("{}/jmap-5xx", server.base_url()), "acc1", "tok")
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
    )
    .unwrap();
    for _ in 0..5 {
        assert!(matches!(
            jmap.sync_calendars(&ctx).await,
            Err(DriverError::Transient { .. })
        ));
    }
    let count_before_jmap_open = server.recorded_requests().len();
    assert!(matches!(
        jmap.sync_calendars(&ctx).await,
        Err(DriverError::RateLimited { .. })
    ));
    assert_eq!(server.recorded_requests().len(), count_before_jmap_open);
}

#[tokio::test]
async fn calendar_auth_headers_reject_rfc7617_and_control_char_injections() {
    let ctx = make_driver_ctx(AccountId::new_v7());

    for (user, pass) in [
        ("", "pass"),
        ("alice:bob", "pass"),
        ("alice\r\nX-Evil: 1", "pass"),
        ("alice\0", "pass"),
        ("alice", "pass\r\n"),
        ("alice", "pass\0"),
    ] {
        let driver = CalDavDriver::new(
            CalDavConfig::new(
                "https://cal.example.test/dav/",
                CalDavAuth::Basic {
                    username: user.to_owned(),
                    password: pass.to_owned(),
                },
            )
            .with_transport(HttpTransport::Custom(reqwest::Client::new())),
        )
        .unwrap();
        assert!(
            matches!(
                driver.discover_home_and_outbox(&ctx).await,
                Err(DriverError::InvalidInput { .. })
            ),
            "expected InvalidInput for CalDAV Basic user={user:?}, pass={pass:?}"
        );
    }

    for bad_tok in ["", "tok with space", "tok\r\nX: 1", "tok\0"] {
        let g = GoogleCalendarHybridDriver::new(
            GoogleCalendarConfig::new(bad_tok)
                .with_base_url("https://cal.example.test/google")
                .with_transport(HttpTransport::Custom(reqwest::Client::new())),
        )
        .unwrap();
        assert!(matches!(
            g.sync_calendars(&ctx).await,
            Err(DriverError::InvalidInput { .. })
        ));
    }
}
