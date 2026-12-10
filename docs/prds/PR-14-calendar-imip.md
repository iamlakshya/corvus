# PRD — PR-14: `calendar-engine` (iCalendar/JSCalendar, Surgical `.ics` & 6-Bit Graph Patching, 4 Calendar Drivers, RFC 9074 Reminders & `AnswerRoute` iMIP/iTIP)

**Status:** Implemented (`crates/calendar-engine`)  
**Crate License:** `MIT OR Apache-2.0` (strictly permissive dependency tree; zero SQL/DB imports)  
**Safety Invariants:** `#![forbid(unsafe_code)]`, `[lints] workspace = true` (zero `.unwrap()`/`.expect()` in `src/`), all `.rs` files `< 999` lines

---

## 1. Objective & Scope

`crates/calendar-engine` delivers Corvus's provider-agnostic, database-agnostic Calendar, Recurrence, Reminder, and iMIP/iTIP Invitation engine:

| Component | Module | Key Capabilities |
| --- | --- | --- |
| **RFC 5545 iCalendar & RFC 8984 JSCalendar Codecs** | `src/ical.rs`, `src/jscalendar.rs` | Line unfolding & UTF-8-safe 75-octet folding, RFC 6868 parameter decoding (`TZID`, `CN`, `PARTSTAT`, `ROLE`, `CUTYPE`, `RSVP`), `VEVENT`/`VALARM`/`VTIMEZONE` parsing & emission, and bidirectional JSCalendar ↔ `core_model::CalendarEvent` mapping + surgical `PatchObject` generation. |
| **Exchange `GlobalObjectId` Normalization** | `src/global_obj_id.rs` | Decodes hex (`iCalUId`) and base64 (`PidLidGlobalObjectId`) `[MS-OXOCAL]` headers, zeroes exception date bytes `16..20` (`YH/YL/M/D`) so recurring masters and detached exceptions share a single canonical `series_uid`, and unwraps `vCal-Uid\x01\x00\x00\x00` third-party UIDs. |
| **Bounded `RRULE` Expander** | `src/rrule.rs` | Expands `FREQ=DAILY\|WEEKLY\|MONTHLY\|YEARLY`, `INTERVAL`, `COUNT`, `UNTIL`, ordinal `BYDAY` (`2MO`, `-1FR`), `BYMONTHDAY` (positive & negative), `BYMONTH`, `EXDATE`, `RDATE`, and detached `RECURRENCE-ID` (`EventOccurrenceOverride`) within `[start, end]`, guarded by `max_occurrences` and `max_iterations` DoS caps. |
| **Surgical `.ics` & 6-Bit `EditedFields` Patcher** | `src/edit_ics.rs` | Mutates **only** properties flagged in `EditedFields` (`SUMMARY`, `DESCRIPTION`, `LOCATION`, `TIMES`, `ATTENDEES`, `JOIN_URL`), preserving untouched `X-MICROSOFT-SKYPETEAMSMEETINGURL`, `X-GOOGLE-CONFERENCE`, `CATEGORIES`, `VALARM`, and `VTIMEZONE` blocks; builds minimal 6-bit Microsoft Graph & Google `PATCH` JSON payloads; auto-rebases CalDAV `412` ETag conflicts caused solely by concurrent guest `PARTSTAT` changes. |
| **4 `CalendarDriver` Implementations** | `src/drivers/{caldav,google_hybrid,graph_cal,jmap_cal}.rs` | CalDAV RFC 4791/6578/6638 (`PROPFIND`, `REPORT calendar-query` & `sync-collection`, `PUT If-Match` / `412`, `schedule-outbox`), Google Calendar REST v3 (`calendarList`, `syncToken` + `410 Gone` recovery, `events.patch`, `sendUpdates`, `conferenceData`), MS Graph Calendar (`/me/calendars`, `calendarView/delta` + `410 Gone`, 6-bit `PATCH`, native RSVP, `onlineMeeting.joinUrl`), and JMAP Calendars (`Calendar/get`, `CalendarEvent/{changes,get,set}`). |
| **RFC 9074 & MS-OXORMDR Reminders** | `src/reminders.rs` | Parses RFC 9074 `VALARM` (`UID`, `ACKNOWLEDGED`, `RELATED-TO;RELTYPE=SNOOZE`) and MS-OXORMDR `reminderMinutesBeforeStart`, computes next due triggers across expanded recurrences, and applies cross-client-safe snooze & acknowledge mutations. |
| **`AnswerRoute` iMIP/iTIP Coordinator & `ScopedCalendar`** | `src/invitations.rs`, `src/service.rs` | Extracts `text/calendar` MIME parts (stripping untrusted organizer `VALARM`s per RFC 9671), routes RSVPs across `NativeCalendarApi`, `ImipEmailReply`, `NativeAndImip`, and `LocalOnly`, enforces `CALENDAR_READ`/`CALENDAR_WRITE`/`MAIL_SEND` & `ResourceScope`, and dispatches all outbound scheduling strictly through `GuardrailGate` → `VerifiedOutbound`. |

---

## 2. Surgical `.ics` & 6-Bit Microsoft Graph `EditedFields` Patch Flow

Naive calendar clients overwrite entire events on edit, wiping Teams/Zoom HTML bodies, custom vendor `X-*` properties, and attendee responses. `calendar-engine` tracks exact local mutations in the 6-bit [`core_model::EditedFields`] bitmask and emits strictly minimal upstream payloads:

```mermaid
flowchart TD
    Edit["Caller Mutation\n(EventPatchInput)"] --> Mask["Compute 6-Bit EditedFields\nSUMMARY | DESCRIPTION | LOCATION |\nTIMES | ATTENDEES | JOIN_URL"]

    Mask --> CalDAV{"Upstream Driver?"}

    CalDAV -- "CalDAV (.ics)" --> PatchICS["patch_ics_surgically()\nModify ONLY flagged properties\nPreserve X-*, VTIMEZONE, VALARM"]
    PatchICS --> PutETag["PUT /cal/evt.ics\nIf-Match: <etag>"]
    PutETag -- "412 Precondition Failed" --> Rebase["try_rebase_partstat_conflict()\nOnly guest PARTSTAT changed?"]
    Rebase -- "Yes" --> PutETag
    Rebase -- "No (real conflict)" --> ConflictErr["Return DriverError::PreconditionFailed"]

    CalDAV -- "Microsoft Graph" --> GraphPatch["build_graph_event_patch()\nEmit ONLY flagged JSON keys\ne.g. SUMMARY -> { 'subject': '...' }"]
    GraphPatch --> GraphReq["PATCH /me/events/{id}\nUntouched Teams body & attendees preserved"]

    CalDAV -- "Google Calendar v3" --> GooglePatch["build_google_event_patch()\nMinimal JSON + sendUpdates=..."]
    GooglePatch --> GoogleReq["PATCH /calendars/{id}/events/{evt}"]

    CalDAV -- "JMAP Calendars" --> JmapPatch["build_jscalendar_patch()\nRFC 8984 PatchObject"]
    JmapPatch --> JmapReq["CalendarEvent/set (update)"]
```

---

## 3. `AnswerRoute` iMIP / iTIP Invitation & Guardrail Flow

Incoming `text/calendar` invites are sanitized per RFC 9671 (stripping untrusted organizer `VALARM`s) and linked to recurring masters via Exchange `GlobalObjectId` normalization. Outbound RSVPs follow an explicit `RsvpAnswerRoute` so organizers never receive duplicate notifications and every external transmission requires a compile-time `VerifiedOutbound<T>` witness:

```mermaid
sequenceDiagram
    autonumber
    participant Mail as Inbound RFC 5322 Mail
    participant Inv as InvitationCoordinator
    participant SC as ScopedCalendar
    participant Gate as engine::GuardrailGate
    participant CalD as CalendarDriver
    participant MailD as MailDriver (ScopedMail)

    Mail->>Inv: extract_invitation_from_mime()
    Inv->>Inv: Strip organizer VALARMs (RFC 9671) & normalize GlobalObjectId -> series_uid
    Inv-->>SC: Persist Invitation (message_invitations)

    Note over SC: Caller invokes respond_to_invitation(part_stat)
    SC->>SC: Verify CALENDAR_WRITE + ResourceScope
    SC->>SC: resolve_answer_route(stored_route, driver_caps, effective_perms, send_mode, local_only)

    alt RsvpAnswerRoute::NativeCalendarApi
        SC->>Gate: verify_scheduling_outbound(SchedulingPayload)
        Gate-->>SC: VerifiedOutbound<SchedulingPayload>
        SC->>CalD: send_scheduling(witness)
    else RsvpAnswerRoute::ImipEmailReply
        SC->>Inv: build_imip_reply() -> RFC 6047 METHOD:REPLY (bumped SEQUENCE, DTSTAMP, PARTSTAT)
        SC->>Gate: ScopedMail::send_message() -> verify_mail_outbound()
        Gate-->>MailD: VerifiedOutbound<RawMimePayload>
        MailD-->>SC: SendResult
    else RsvpAnswerRoute::NativeAndImip
        SC->>Gate: verify_scheduling_outbound() -> CalendarDriver::send_scheduling()
        SC->>Gate: ScopedMail::send_message() -> MailDriver::send_raw()
    else RsvpAnswerRoute::LocalOnly
        SC->>SC: Update local Invitation + CalendarEvent only (zero network transmission)
    end

    SC->>SC: Append AuditEntry & emit calendar.invitation.responded outbox event
```

---

## 4. Verification Summary

- **Codec, `RRULE` & Surgical Patching (`tests/ical_rrule_patch_tests.rs`):** 75-octet UTF-8-safe folding across multi-byte CJK/emoji, surgical `.ics` roundtrip preserving `X-MICROSOFT-SKYPETEAMSMEETINGURL`/`X-GOOGLE-CONFERENCE`/`VALARM`/`VTIMEZONE`, 6-bit Graph `PATCH` payload minimality, CalDAV `PARTSTAT`-only conflict auto-rebase, hex/base64 Exchange `GlobalObjectId` + `vCal-Uid` unwrapping, RFC 8984 JSCalendar roundtrip, and bounded `RRULE` expansion (`2MO,-1FR`, `EXDATE`, `RDATE`, `RECURRENCE-ID`, DoS cap).
- **Mock-Server Driver Suite (`tests/drivers_mock_tests.rs`):** Full loopback HTTP/WebDAV mock tests for CalDAV (`PROPFIND`, `REPORT calendar-query` & `sync-collection`, `PUT If-Match` + `412`, `schedule-outbox`), Google Calendar (`calendarList`, `syncToken` + `410 Gone` recovery, `conferenceData`, surgical `PATCH`), Microsoft Graph (`/me/calendars`, `calendarView/delta` + `@odata.nextLink` + `410 Gone` recovery, `iCalUId` normalization, 6-bit `PATCH`, `accept` RSVP), and JMAP Calendars (`Calendar/get`, `CalendarEvent/changes` + `get`, `CalendarEvent/set` surgical patch).
- **Reminders, Invitations & `ScopedCalendar` (`tests/reminders_invitations_tests.rs`):** RFC 9074 `VALARM` snooze/ack + MS-OXORMDR recurrence reminders, RFC 9671 organizer `VALARM` stripping, all `RsvpAnswerRoute` paths through `GuardrailGate` → `VerifiedOutbound`, `CALENDAR_READ`/`CALENDAR_WRITE` enforcement with audit entries, and `ResourceScope` isolation.
