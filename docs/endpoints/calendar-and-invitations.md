# Calendar, Invitations & Reminders Reference (`calendar-engine`)

This reference documents the domain operations, upstream protocol endpoints, surgical patching rules, recurrence bounds, reminder semantics, and `AnswerRoute` iMIP/iTIP scheduling contracts implemented in `crates/calendar-engine`.

---

## 1. Upstream Calendar Driver Endpoints

All four drivers implement [`engine::CalendarDriver`](../../crates/engine/src/drivers.rs) and route production traffic through `runtime-net`'s `SsrfSafeHttpClient` (`HttpTransport::RuntimeSsrf`) with strict same-origin validation on pagination, delta, and home-set URLs.

### 1.1 CalDAV (`CalDavDriver` — RFC 4791 / RFC 6578 / RFC 6638)

| Operation | HTTP Method & Target | Notes |
| --- | --- | --- |
| Discovery | `PROPFIND <base>` (`Depth: 0`) | Resolves `current-user-principal`, `calendar-home-set`, and RFC 6638 `schedule-outbox-URL`. |
| List calendars | `PROPFIND <calendar-home-set>` (`Depth: 1`) | Filters `resourcetype/calendar`, extracts `displayname`, `calendar-description`, `calendar-color`, `calendar-timezone`. |
| Initial event sync | `REPORT <calendar>` (`Depth: 1`, `calendar-query`) | Fetches `getetag`, `calendar-data`, and initial `sync-token`. |
| Incremental sync | `REPORT <calendar>` (`Depth: 1`, `sync-collection`) | Sends saved `sync-token`; detects `404` tombstones; falls back to `calendar-query` on `403`/`412` expired token. |
| Create / Update | `PUT <event-href>` (`text/calendar; charset=utf-8`) | Uses `If-None-Match: *` on create and `If-Match: <etag>` on update (`412 Precondition Failed` -> `DriverError::PreconditionFailed`). |
| Delete | `DELETE <event-href>` | Tolerates `404 Not Found` idempotently. |
| Auto-schedule RSVP | `POST <schedule-outbox-URL>` | Requires `VerifiedOutbound<SchedulingPayload>`; attaches `Recipient: mailto:...` headers. |

### 1.2 Google Calendar Hybrid (`GoogleCalendarHybridDriver` — REST API v3)

- **Default Base URL:** `https://www.googleapis.com/calendar/v3`

| Operation | HTTP Endpoint | Notes |
| --- | --- | --- |
| List calendars | `GET /users/me/calendarList` | Follows `nextPageToken`; maps `accessRole` (`owner`/`writer` writable) and `primary`. |
| Incremental sync | `GET /calendars/{id}/events?syncToken=...` | Tracks `nextSyncToken` & `status == "cancelled"` tombstones; automatically recovers from **`410 Gone`** via full resync. |
| Create / Surgical Patch | `POST` / `PATCH /calendars/{id}/events[/{eventId}]?sendUpdates=...` | Surgical `PATCH` emits ONLY `EditedFields` keys; honors `sendUpdates=all\|externalOnly\|none`; extracts `conferenceData.entryPoints` (`video`) and `hangoutLink`. |
| Delete | `DELETE /calendars/{id}/events/{eventId}?sendUpdates=...` | Removes event upstream with configured notification policy. |

### 1.3 Microsoft Graph Calendar (`GraphCalendarDriver`)

- **Default Base URL:** `https://graph.microsoft.com/v1.0` (supports `/me/...` and delegated `/users/{mailbox}/...`)
- **Timezone Header:** Sends `Prefer: outlook.timezone="UTC"` so timestamps normalize cleanly.

| Operation | HTTP Endpoint | Notes |
| --- | --- | --- |
| List calendars | `GET {prefix}/calendars` | Same-origin `@odata.nextLink` pagination; maps `canEdit`, `isDefaultCalendar`, `hexColor`. |
| Delta sync | `GET {prefix}/calendars/{id}/calendarView/delta` | Follows same-origin `@odata.nextLink` to `@odata.deltaLink`; processes `@removed` tombstones; recovers from **`410 Gone`** / `syncStateNotFound`; normalizes `iCalUId` via Exchange `GlobalObjectId` (`bytes[16..20] = 0`); extracts `onlineMeeting.joinUrl`. |
| Surgical 6-bit Patch | `PATCH {prefix}/events/{eventId}` | Uses `build_graph_event_patch` emitting ONLY flagged `EditedFields` (`subject`, `body`, `location`, `start`/`end`/`isAllDay`, `attendees`, `onlineMeetingUrl`). |
| Native RSVP | `POST {prefix}/events/{eventId}/{accept\|tentativelyAccept\|decline}` | Sends `{ "sendResponse": true, "comment": ... }` natively without sending duplicate iMIP mail. |

### 1.4 JMAP Calendars (`JmapCalendarDriver` — RFC 8984)

- **Capabilities:** `["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:calendars"]`
- **Methods:** `Calendar/get`, `CalendarEvent/changes` + pipelined `#ids` `CalendarEvent/get` (with `cannotCalculateChanges` recovery via `CalendarEvent/query`), and `CalendarEvent/set` with surgical RFC 8984 `PatchObject` updates.

---

## 2. Exchange `GlobalObjectId` & `series_uid` Normalization

`calendar_engine::normalize_series_uid` ensures recurring masters, detached Graph/Exchange exceptions, and emailed `.ics` invites share a single `series_uid`:

1. Accepts uppercase/lowercase hex (`iCalUId`) and base64 (`PidLidGlobalObjectId`).
2. Verifies the 16-byte `[MS-OXOCAL]` prefix `040000008200E00074C5B7101A82E008`.
3. If `Data` (at byte offset `40`) starts with `vCal-Uid\x01\x00\x00\x00`, unwraps and returns the embedded third-party RFC 5545 `UID`.
4. Otherwise zeroes exception date bytes `16..20` (`YH`, `YL`, `M`, `D`) and returns canonical uppercase hex.

---

## 3. Bounded `RRULE` Expansion & Surgical Patch Contract

- **Supported `RRULE` tokens:** `FREQ=DAILY|WEEKLY|MONTHLY|YEARLY`, `INTERVAL` (`>= 1`), `COUNT`, `UNTIL`, `BYDAY` (including ordinals `2MO`, `-1FR`), `BYMONTHDAY` (`1..31`, `-31..-1`), `BYMONTH` (`1..12`), `WKST`, plus `EXDATE`, `RDATE`, and detached `RECURRENCE-ID` (`EventOccurrenceOverride`).
- **DoS Protection (`ExpansionConfig`):** Defaults to `max_occurrences = 1_000` and `max_iterations = 50_000`, setting `ExpansionResult.truncated = true` instead of hanging on pathological rules.
- **Surgical `.ics` Patching (`patch_ics_surgically`):** Unfolds lines, mutates only properties covered by `EditedFields`, preserves nested `VALARM`, `VTIMEZONE`, and unknown `X-*` properties verbatim, bumps `SEQUENCE` / `DTSTAMP`, and re-folds every line to `<= 75` UTF-8 octets (`\r\n `).

---

## 4. Reminders & `AnswerRoute` iMIP/iTIP Semantics

- **RFC 9074 & MS-OXORMDR Reminders:**
  - `extract_alarms_from_ics` parses `VALARM` `UID`, `TRIGGER`, `ACKNOWLEDGED`, and `RELATED-TO;RELTYPE=SNOOZE`.
  - `MsOxormdrReminder::to_parsed_alarm` maps `reminderMinutesBeforeStart` into a relative alarm.
  - `snooze_alarm_in_ics` stamps `ACKNOWLEDGED` on the parent alarm and appends a `RELATED-TO;RELTYPE=SNOOZE` child `VALARM` so cross-client CalDAV/Apple/Thunderbird clients stay in sync.
- **Inbound iMIP Hygiene (RFC 9671):** `extract_invitation_from_mime` parses `text/calendar` parts via `mime-context` and calls `strip_organizer_valarms` before creating local previews.
- **`RsvpAnswerRoute` Dispatch (`ScopedCalendar::respond_to_invitation`):**
  - `NativeCalendarApi` — `GuardrailGate::verify_scheduling_outbound` → `CalendarDriver::send_scheduling`.
  - `ImipEmailReply` — `build_imip_reply` (`METHOD:REPLY`, bumped `SEQUENCE`, `DTSTAMP`, `PARTSTAT`) → `ScopedMail::send_message` → `GuardrailGate::verify_mail_outbound` → `MailDriver::send_raw`.
  - `NativeAndImip` — executes both native scheduling and guarded iMIP email reply.
  - `LocalOnly` — updates local `Invitation` and `CalendarEvent` state without external transmission (selected when requested or when `SendMode::Disabled` / missing `MAIL_SEND` forbids outbound scheduling).
- **Permissions & Audit:** `ScopedCalendar` enforces `CALENDAR_READ` on queries, `CALENDAR_WRITE` on mutations and native scheduling, `MAIL_SEND` (via `ScopedMail`) on iMIP email replies, strict `ResourceScope` isolation (`404 NotFound` on out-of-scope accounts), and appends audit + outbox records on every mutation and policy denial.
