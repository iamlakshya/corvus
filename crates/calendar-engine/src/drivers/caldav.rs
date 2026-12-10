//! CalDAV (RFC 4791) + WebDAV Sync (RFC 6578) + CalDAV Auto-Schedule (RFC 6638)
//! implementation of [`engine::CalendarDriver`].
//!
//! Features:
//! - `PROPFIND` principal -> `calendar-home-set` & `schedule-outbox-URL` discovery
//! - `PROPFIND Depth: 1` calendar collection enumeration (`displayname`, color, timezone, sync-token)
//! - `REPORT calendar-query` (full/time-range VEVENT pull) & `REPORT sync-collection` (`sync-token`)
//! - `PUT` with `If-Match: <etag>` conflict detection (`412 Precondition Failed`) & `If-None-Match: *`
//! - `DELETE` & RFC 6638 `schedule-outbox` `POST` guarded by `VerifiedOutbound<SchedulingPayload>`
//! - Namespace-agnostic `quick-xml` parser backed by `runtime-net` SSRF-safe HTTP client

use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{Calendar, CalendarEvent};
use engine::{
    CalendarCapabilities, CalendarDriver, DriverCtx, DriverError, DriverResult, SchedulingPayload,
    SyncBatch, VerifiedOutbound,
};
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::{Method, StatusCode};
use url::Url;

use crate::drivers::{
    HttpTransport, MAX_ERROR_BODY_BYTES, MAX_RESPONSE_BYTES, body_snippet, check_cancelled,
    deterministic_calendar_id, deterministic_event_id, encode_path_segment, map_http_status,
    parse_base_url, read_bounded_bytes, validate_caldav_href, validate_header_value,
    validate_path_segment,
};
use crate::ical::{emit_ics_from_event, parse_ics, vevent_to_calendar_event};

/// Authentication mode for [`CalDavDriver`].
#[derive(Clone)]
pub enum CalDavAuth {
    Bearer(String),
    Basic { username: String, password: String },
    None,
}

impl std::fmt::Debug for CalDavAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("CalDavAuth::Bearer([REDACTED])"),
            Self::Basic { username, .. } => f
                .debug_struct("CalDavAuth::Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::None => f.write_str("CalDavAuth::None"),
        }
    }
}

/// Configuration for [`CalDavDriver`].
#[derive(Debug, Clone)]
pub struct CalDavConfig {
    pub base_url: String,
    pub auth: CalDavAuth,
    pub transport: HttpTransport,
    pub supports_auto_schedule: bool,
}

impl CalDavConfig {
    #[must_use]
    pub fn new(base_url: impl Into<String>, auth: CalDavAuth) -> Self {
        Self {
            base_url: base_url.into(),
            auth,
            transport: HttpTransport::RuntimeSsrf,
            supports_auto_schedule: true,
        }
    }

    #[must_use]
    pub fn with_transport(mut self, transport: HttpTransport) -> Self {
        self.transport = transport;
        self
    }
}

/// Discovered CalDAV principal endpoints (`RFC 4791` + `RFC 6638`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalDavDiscovery {
    pub principal_href: Option<String>,
    pub calendar_home_set: Option<String>,
    pub schedule_outbox_url: Option<String>,
}

/// Single event resource returned by CalDAV `REPORT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalDavEventRecord {
    pub href: String,
    pub etag: Option<String>,
    pub raw_ics: String,
    pub event: Option<CalendarEvent>,
}

/// Detailed result of [`CalDavDriver::sync_events_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalDavSyncOutcome {
    pub next_sync_token: Option<String>,
    pub upserted: Vec<CalDavEventRecord>,
    pub deleted_hrefs: Vec<String>,
}

/// RFC 4791 / RFC 6578 / RFC 6638 CalDAV [`CalendarDriver`].
pub struct CalDavDriver {
    base_url: Url,
    config: CalDavConfig,
    cached_outbox: RwLock<Option<String>>,
}

impl CalDavDriver {
    /// Creates a new [`CalDavDriver`], validating `config.base_url`.
    pub fn new(config: CalDavConfig) -> DriverResult<Self> {
        let base_url = parse_base_url("CalDAV", &config.base_url)?;
        Ok(Self {
            base_url,
            config,
            cached_outbox: RwLock::new(None),
        })
    }

    /// Runs `PROPFIND Depth: 0` discovery for `current-user-principal`, `calendar-home-set`,
    /// and RFC 6638 `schedule-outbox-URL`.
    pub async fn discover_home_and_outbox(&self, ctx: &DriverCtx) -> DriverResult<CalDavDiscovery> {
        check_cancelled(ctx)?;
        let body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:current-user-principal/>
    <C:calendar-home-set/>
    <C:schedule-outbox-URL/>
  </D:prop>
</D:propfind>"#;

        let xml = self
            .send_dav_xml(ctx, "PROPFIND", &self.base_url, Some("0"), body)
            .await?;
        let responses = parse_multistatus(&xml);

        let mut discovery = CalDavDiscovery {
            principal_href: None,
            calendar_home_set: None,
            schedule_outbox_url: None,
        };
        for resp in &responses {
            if discovery.principal_href.is_none() {
                discovery.principal_href.clone_from(&resp.principal_href);
            }
            if discovery.calendar_home_set.is_none() {
                discovery
                    .calendar_home_set
                    .clone_from(&resp.calendar_home_set);
            }
            if discovery.schedule_outbox_url.is_none() {
                discovery
                    .schedule_outbox_url
                    .clone_from(&resp.schedule_outbox_url);
            }
        }

        // If home-set or outbox wasn't returned on the root URL, follow current-user-principal.
        if (discovery.calendar_home_set.is_none() || discovery.schedule_outbox_url.is_none())
            && let Some(principal_href) = discovery.principal_href.as_deref()
        {
            let principal_url = self.resolve_href(principal_href)?;
            let p_xml = self
                .send_dav_xml(ctx, "PROPFIND", &principal_url, Some("0"), body)
                .await?;
            for resp in &parse_multistatus(&p_xml) {
                if discovery.calendar_home_set.is_none() {
                    discovery
                        .calendar_home_set
                        .clone_from(&resp.calendar_home_set);
                }
                if discovery.schedule_outbox_url.is_none() {
                    discovery
                        .schedule_outbox_url
                        .clone_from(&resp.schedule_outbox_url);
                }
            }
        }

        // Validate every discovered href against same-origin + dot-segment + SSRF policy
        // before returning or caching it.
        if let Some(principal) = discovery.principal_href.as_deref() {
            let _ = self.resolve_href(principal)?;
        }
        if let Some(home) = discovery.calendar_home_set.as_deref() {
            let _ = self.resolve_href(home)?;
        }
        if let Some(outbox) = discovery.schedule_outbox_url.as_deref() {
            let _ = self.resolve_href(outbox)?;
            let mut guard = self
                .cached_outbox
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(outbox.to_owned());
        }

        Ok(discovery)
    }

    /// Runs `REPORT sync-collection` (when `sync_token` is `Some`) or `REPORT calendar-query`
    /// (initial full sync) and returns parsed events, ETags, tombstones, and next `sync-token`.
    pub async fn sync_events_detailed(
        &self,
        ctx: &DriverCtx,
        calendar_href: &str,
        sync_token: Option<&str>,
    ) -> DriverResult<CalDavSyncOutcome> {
        check_cancelled(ctx)?;
        let cal_url = self.resolve_href(calendar_href)?;
        let calendar_id = deterministic_calendar_id("caldav", ctx.account_id, calendar_href);

        let xml = if let Some(token) = sync_token.filter(|t| !t.trim().is_empty()) {
            let sync_body = format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<D:sync-collection xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:sync-token>{}</D:sync-token>
  <D:sync-level>1</D:sync-level>
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
</D:sync-collection>"#,
                escape_xml(token)
            );
            match self
                .send_dav_xml(ctx, "REPORT", &cal_url, Some("1"), &sync_body)
                .await
            {
                Ok(resp_xml) => resp_xml,
                Err(DriverError::PreconditionFailed { .. } | DriverError::AuthRequired { .. }) => {
                    // Invalid/expired sync-token -> fall back cleanly to calendar-query full sync.
                    self.calendar_query_xml(ctx, &cal_url).await?
                }
                Err(err) => return Err(err),
            }
        } else {
            self.calendar_query_xml(ctx, &cal_url).await?
        };

        let (responses, next_token) = parse_multistatus_with_token(&xml);
        let mut upserted = Vec::new();
        let mut deleted_hrefs = Vec::new();

        for resp in responses {
            if resp.is_deleted() {
                deleted_hrefs.push(resp.href);
                continue;
            }
            if let Some(ics) = resp.calendar_data {
                let parsed_event = parse_ics(&ics).ok().and_then(|cal| {
                    cal.events.first().map(|ve| {
                        let evt_id = deterministic_event_id("caldav", ctx.account_id, &resp.href);
                        vevent_to_calendar_event(ve, evt_id, calendar_id, ctx.account_id)
                    })
                });
                upserted.push(CalDavEventRecord {
                    href: resp.href,
                    etag: resp.etag,
                    raw_ics: ics,
                    event: parsed_event,
                });
            }
        }

        Ok(CalDavSyncOutcome {
            next_sync_token: next_token,
            upserted,
            deleted_hrefs,
        })
    }

    /// Uploads raw `.ics` via `PUT` with `If-Match: <etag>` (returning
    /// `DriverError::PreconditionFailed` on HTTP `412 Precondition Failed`) or
    /// `If-None-Match: *` when creating a new resource without an existing ETag.
    pub async fn put_event_if_match(
        &self,
        ctx: &DriverCtx,
        event_href: &str,
        raw_ics: &str,
        if_match_etag: Option<&str>,
    ) -> DriverResult<Option<String>> {
        check_cancelled(ctx)?;
        let url = self.resolve_href(event_href)?;
        let mut req = self
            .prepare_authenticated(ctx, Method::PUT, &url)?
            .header("Content-Type", "text/calendar; charset=utf-8")
            .body(raw_ics.to_owned());

        if let Some(etag) = if_match_etag {
            validate_header_value("If-Match", etag)?;
            req = req.header("If-Match", etag);
        } else {
            req = req.header("If-None-Match", "*");
        }

        let resp = req.send().await.map_err(|err| DriverError::Transport {
            detail: format!("CalDAV PUT failed: {err}"),
        })?;
        let status = resp.status();
        let new_etag = resp
            .headers()
            .get("ETag")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        if status.is_success() {
            return Ok(new_etag);
        }
        let bytes = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES, "CalDAV PUT")
            .await
            .unwrap_or_default();
        if status == StatusCode::PRECONDITION_FAILED {
            return Err(DriverError::PreconditionFailed {
                detail: format!(
                    "CalDAV ETag mismatch (412 Precondition Failed) for '{event_href}': {}",
                    body_snippet(&bytes)
                ),
            });
        }
        Err(map_http_status(
            status,
            format!("CalDAV PUT HTTP {status}: {}", body_snippet(&bytes)),
            "calendar_event",
            event_href,
        ))
    }

    async fn calendar_query_xml(&self, ctx: &DriverCtx, cal_url: &Url) -> DriverResult<String> {
        let query_body = r#"<?xml version="1.0" encoding="utf-8"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
  <C:filter>
    <C:comp-filter name="VCALENDAR">
      <C:comp-filter name="VEVENT"/>
    </C:comp-filter>
  </C:filter>
</C:calendar-query>"#;
        self.send_dav_xml(ctx, "REPORT", cal_url, Some("1"), query_body)
            .await
    }

    async fn send_dav_xml(
        &self,
        ctx: &DriverCtx,
        method_name: &str,
        url: &Url,
        depth: Option<&str>,
        xml_body: &str,
    ) -> DriverResult<String> {
        let method = Method::from_bytes(method_name.as_bytes()).map_err(|err| {
            DriverError::InvalidInput {
                detail: format!("invalid DAV HTTP method '{method_name}': {err}"),
            }
        })?;
        let mut req = self
            .prepare_authenticated(ctx, method, url)?
            .header("Content-Type", "application/xml; charset=utf-8")
            .body(xml_body.to_owned());
        if let Some(d) = depth {
            req = req.header("Depth", d);
        }
        let resp = req.send().await.map_err(|err| DriverError::Transport {
            detail: format!("CalDAV {method_name} transport error: {err}"),
        })?;
        let status = resp.status();
        let bytes =
            read_bounded_bytes(resp, MAX_RESPONSE_BYTES, &format!("CalDAV {method_name}")).await?;
        if status.is_success() || status == StatusCode::MULTI_STATUS {
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        Err(map_http_status(
            status,
            format!(
                "CalDAV {method_name} HTTP {status}: {}",
                body_snippet(&bytes)
            ),
            "caldav",
            url.path(),
        ))
    }

    fn prepare_authenticated(
        &self,
        ctx: &DriverCtx,
        method: Method,
        url: &Url,
    ) -> DriverResult<reqwest::RequestBuilder> {
        let req = self.config.transport.prepare_request(ctx, method, url)?;
        Ok(match &self.config.auth {
            CalDavAuth::Bearer(tok) => req.bearer_auth(tok),
            CalDavAuth::Basic { username, password } => req.basic_auth(username, Some(password)),
            CalDavAuth::None => req,
        })
    }

    fn resolve_href(&self, href: &str) -> DriverResult<Url> {
        validate_caldav_href(&self.base_url, href)
    }
}

#[async_trait]
impl CalendarDriver for CalDavDriver {
    fn capabilities(&self) -> CalendarCapabilities {
        CalendarCapabilities {
            supports_sync_token: true,
            supports_native_rsvp: self.config.supports_auto_schedule,
            supports_online_meetings: false,
            supports_occurrence_overrides: true,
        }
    }

    async fn sync_calendars(&self, ctx: &DriverCtx) -> DriverResult<Vec<Calendar>> {
        let discovery = self.discover_home_and_outbox(ctx).await?;
        let home_url = match discovery.calendar_home_set.as_deref() {
            Some(href) => self.resolve_href(href)?,
            None => self.base_url.clone(),
        };

        let propfind_body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:A="http://apple.com/ns/ical/">
  <D:prop>
    <D:resourcetype/>
    <D:displayname/>
    <C:calendar-description/>
    <A:calendar-color/>
    <C:calendar-timezone/>
  </D:prop>
</D:propfind>"#;

        let xml = self
            .send_dav_xml(ctx, "PROPFIND", &home_url, Some("1"), propfind_body)
            .await?;
        let now: DateTime<Utc> = Utc::now();
        let mut calendars = Vec::new();
        for resp in parse_multistatus(&xml) {
            if !resp.is_calendar {
                continue;
            }
            let name = resp
                .displayname
                .unwrap_or_else(|| resp.href.trim_matches('/').to_owned());
            let cal_id = deterministic_calendar_id("caldav", ctx.account_id, &resp.href);
            calendars.push(Calendar {
                id: cal_id,
                account_id: ctx.account_id,
                name,
                description: resp.description,
                color: resp.color,
                timezone: resp.timezone,
                read_only: false,
                is_primary: calendars.is_empty(),
                sync_enabled: true,
                created_at: now,
                updated_at: now,
            });
        }
        Ok(calendars)
    }

    async fn sync_events(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let outcome = self
            .sync_events_detailed(ctx, calendar_remote_id, checkpoint)
            .await?;
        Ok(SyncBatch {
            next_checkpoint: outcome.next_sync_token,
            has_more: false,
            upserted_count: outcome.upserted.len(),
            deleted_count: outcome.deleted_hrefs.len(),
        })
    }

    async fn upsert_event(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        event: &CalendarEvent,
    ) -> DriverResult<String> {
        check_cancelled(ctx)?;
        let _ = self.resolve_href(calendar_remote_id)?;
        validate_path_segment("event UID", &event.series_uid)?;
        let base = calendar_remote_id.trim_end_matches('/');
        let file = format!("{}.ics", encode_path_segment(&event.series_uid));
        let event_href = format!("{base}/{file}");
        let raw_ics = emit_ics_from_event(event, None);
        let url = self.resolve_href(&event_href)?;

        let resp = self
            .prepare_authenticated(ctx, Method::PUT, &url)?
            .header("Content-Type", "text/calendar; charset=utf-8")
            .body(raw_ics)
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("CalDAV upsert PUT failed: {err}"),
            })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(event_href);
        }
        let bytes = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES, "CalDAV PUT")
            .await
            .unwrap_or_default();
        Err(map_http_status(
            status,
            format!("CalDAV PUT HTTP {status}: {}", body_snippet(&bytes)),
            "calendar_event",
            &event_href,
        ))
    }

    async fn delete_event(
        &self,
        ctx: &DriverCtx,
        calendar_remote_id: &str,
        event_remote_id: &str,
    ) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let href = if event_remote_id.starts_with('/') || event_remote_id.starts_with("http") {
            event_remote_id.to_owned()
        } else {
            let _ = self.resolve_href(calendar_remote_id)?;
            validate_path_segment("event remote ID", event_remote_id)?;
            format!(
                "{}/{}",
                calendar_remote_id.trim_end_matches('/'),
                encode_path_segment(event_remote_id)
            )
        };
        let url = self.resolve_href(&href)?;
        let resp = self
            .prepare_authenticated(ctx, Method::DELETE, &url)?
            .send()
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("CalDAV DELETE failed: {err}"),
            })?;
        let status = resp.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        let bytes = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES, "CalDAV DELETE")
            .await
            .unwrap_or_default();
        Err(map_http_status(
            status,
            format!("CalDAV DELETE HTTP {status}: {}", body_snippet(&bytes)),
            "calendar_event",
            &href,
        ))
    }

    async fn send_scheduling(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<SchedulingPayload>,
    ) -> DriverResult<()> {
        check_cancelled(ctx)?;
        let outbox_href = {
            let guard = self
                .cached_outbox
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        let outbox_href = match outbox_href {
            Some(h) => h,
            None => self
                .discover_home_and_outbox(ctx)
                .await?
                .schedule_outbox_url
                .ok_or_else(|| DriverError::NotSupported {
                    detail: "CalDAV server does not advertise RFC 6638 schedule-outbox-URL"
                        .to_owned(),
                })?,
        };
        let outbox_url = self.resolve_href(&outbox_href)?;
        let payload = outbound.into_payload();
        validate_header_value("scheduling method", &payload.method)?;
        if !payload
            .method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(DriverError::InvalidInput {
                detail: "invalid iTIP scheduling method token".to_owned(),
            });
        }
        for recipient in &payload.recipients {
            validate_header_value("Recipient", recipient)?;
        }

        let mut req = self
            .prepare_authenticated(ctx, Method::POST, &outbox_url)?
            .header(
                "Content-Type",
                format!("text/calendar; charset=utf-8; method={}", payload.method),
            )
            .body(payload.ics_content);
        for recipient in &payload.recipients {
            req = req.header("Recipient", format!("mailto:{recipient}"));
        }

        let resp = req.send().await.map_err(|err| DriverError::Transport {
            detail: format!("CalDAV schedule-outbox POST failed: {err}"),
        })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let bytes = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES, "CalDAV schedule-outbox")
            .await
            .unwrap_or_default();
        Err(map_http_status(
            status,
            format!(
                "CalDAV schedule-outbox HTTP {status}: {}",
                body_snippet(&bytes)
            ),
            "schedule_outbox",
            &outbox_href,
        ))
    }
}

#[derive(Debug, Default)]
struct DavResponse {
    href: String,
    status: Option<String>,
    displayname: Option<String>,
    description: Option<String>,
    color: Option<String>,
    timezone: Option<String>,
    etag: Option<String>,
    calendar_data: Option<String>,
    is_calendar: bool,
    principal_href: Option<String>,
    calendar_home_set: Option<String>,
    schedule_outbox_url: Option<String>,
}

impl DavResponse {
    fn is_deleted(&self) -> bool {
        self.status
            .as_deref()
            .is_some_and(|s| s.contains(" 404 ") || s.contains("404 Not Found"))
    }
}

fn parse_multistatus(xml: &str) -> Vec<DavResponse> {
    parse_multistatus_with_token(xml).0
}

fn parse_multistatus_with_token(xml: &str) -> (Vec<DavResponse>, Option<String>) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut responses = Vec::new();
    let mut sync_token: Option<String> = None;
    let mut cur: Option<DavResponse> = None;
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = local_name(e.name().as_ref());
                if local == "response" {
                    cur = Some(DavResponse::default());
                } else if local == "calendar"
                    && stack.iter().any(|s| s == "resourcetype")
                    && let Some(r) = cur.as_mut()
                {
                    r.is_calendar = true;
                }
                stack.push(local);
                text_buf.clear();
            }
            Ok(Event::Empty(e)) => {
                let local = local_name(e.name().as_ref());
                if local == "calendar"
                    && stack.iter().any(|s| s == "resourcetype")
                    && let Some(r) = cur.as_mut()
                {
                    r.is_calendar = true;
                }
            }
            Ok(Event::Text(e)) => {
                if let Ok(decoded) = e.decode() {
                    text_buf.push_str(&decoded);
                }
            }
            Ok(Event::CData(e)) => {
                if let Ok(decoded) = e.decode() {
                    text_buf.push_str(&decoded);
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if let Ok(Some(ch)) = e.resolve_char_ref() {
                    text_buf.push(ch);
                } else if let Ok(name) = e.decode()
                    && let Some(resolved) = quick_xml::escape::resolve_xml_entity(&name)
                {
                    text_buf.push_str(resolved);
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name(e.name().as_ref());
                let val = text_buf.trim().to_owned();
                let parent = stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| stack.get(i))
                    .map(String::as_str);

                if local == "sync-token" && !val.is_empty() && cur.is_none() {
                    sync_token = Some(val);
                } else if let Some(r) = cur.as_mut() {
                    match (parent, local.as_str()) {
                        (Some("response"), "href") => r.href = val,
                        (Some("response"), "status") => r.status = Some(val),
                        (Some("current-user-principal"), "href") if !val.is_empty() => {
                            r.principal_href = Some(val);
                        }
                        (Some("calendar-home-set"), "href") if !val.is_empty() => {
                            r.calendar_home_set = Some(val);
                        }
                        (Some("schedule-outbox-url"), "href") if !val.is_empty() => {
                            r.schedule_outbox_url = Some(val);
                        }
                        (_, "displayname") if !val.is_empty() => r.displayname = Some(val),
                        (_, "calendar-description") if !val.is_empty() => {
                            r.description = Some(val);
                        }
                        (_, "calendar-color") if !val.is_empty() => r.color = Some(val),
                        (_, "calendar-timezone") if !val.is_empty() => r.timezone = Some(val),
                        (_, "getetag") if !val.is_empty() => r.etag = Some(val),
                        (_, "calendar-data") if !text_buf.trim().is_empty() => {
                            r.calendar_data = Some(text_buf.trim().to_owned());
                        }
                        _ => {}
                    }
                }

                if local == "response"
                    && let Some(finished) = cur.take()
                {
                    responses.push(finished);
                }
                let _ = stack.pop();
                text_buf.clear();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    (responses, sync_token)
}

fn local_name(raw: &[u8]) -> String {
    let slice = match raw.iter().rposition(|&b| b == b':') {
        Some(pos) => &raw[pos + 1..],
        None => raw,
    };
    String::from_utf8_lossy(slice).to_ascii_lowercase()
}

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
