//! RFC 5546 (iTIP) / RFC 6047 (iMIP) / RFC 9671 Invitation Coordinator and
//! explicit [`RsvpAnswerRoute`] routing (`NativeCalendarApi` / `ImipEmailReply` /
//! `NativeAndImip` / `LocalOnly`).
//!
//! Security & interoperability invariants:
//! - Strips untrusted organizer `VALARM` blocks on inbound invite extraction (RFC 9671).
//! - Normalizes Exchange `GlobalObjectId` `UID`s so emailed `.ics` invites link directly
//!   to Microsoft Graph / CalDAV recurring masters.
//! - Synthesizes RFC 6047 `METHOD:REPLY` `.ics` + MIME payloads ready to flow strictly
//!   through `engine::GuardrailGate` -> `VerifiedOutbound`.

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AnswerRoute as CoreAnswerRoute, Attendee, CalendarEvent, CalendarId,
    EffectivePermissions, EmailAddress, EventId, Invitation, InvitationId, InvitationMethod,
    MessageId, PartStat, PermissionSet, SendMode,
};
use engine::CalendarCapabilities;
use mime_context::inbound::parse_raw_mime;
use serde::{Deserialize, Serialize};

use crate::error::{CalendarError, CalendarResult};
use crate::ical::{
    ContentLine, escape_ical_text, format_ical_utc, format_part_stat, parse_content_line,
    parse_ics, render_content_lines, sanitize_ical_inline, unfold_ical_lines,
    vevent_to_calendar_event,
};

/// Explicit RSVP transport route selected for answering an [`Invitation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RsvpAnswerRoute {
    /// Upstream calendar API (Google / Graph / JMAP / CalDAV RFC 6638 auto-schedule)
    /// handles attendee status update and organizer notification natively.
    NativeCalendarApi,
    /// Synthesizes an RFC 6047 `METHOD:REPLY` iMIP `.ics` email and dispatches strictly
    /// through `GuardrailGate` -> `VerifiedOutbound`.
    ImipEmailReply,
    /// Updates the upstream calendar resource AND sends an RFC 6047 iMIP email reply
    /// (for non-scheduling CalDAV servers).
    NativeAndImip,
    /// Updates local calendar state only without external transmission (when policy,
    /// permissions, or caller explicitly forbid outbound scheduling).
    LocalOnly,
}

impl From<CoreAnswerRoute> for RsvpAnswerRoute {
    fn from(route: CoreAnswerRoute) -> Self {
        match route {
            CoreAnswerRoute::Server => Self::NativeCalendarApi,
            CoreAnswerRoute::ServerAndMail => Self::NativeAndImip,
            CoreAnswerRoute::Mail => Self::ImipEmailReply,
        }
    }
}

/// Extracted invitation plus sanitized `.ics` (organizer `VALARM`s stripped per RFC 9671)
/// and canonical [`CalendarEvent`] preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedInvitation {
    pub invitation: Invitation,
    pub event_preview: CalendarEvent,
    pub sanitized_ics: String,
    pub raw_method: String,
}

/// Synthesized RFC 6047 `METHOD:REPLY` iMIP payload ready for `GuardrailGate` dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImipReplyPayload {
    pub to: EmailAddress,
    pub subject: String,
    pub body_text: String,
    pub reply_ics: String,
    pub raw_mime: String,
    pub sequence: u32,
}

/// Extracts a `text/calendar` iTIP/iMIP invitation part from a raw RFC 5322 email message.
pub fn extract_invitation_from_mime(
    raw_mime: &[u8],
    account_id: AccountId,
    message_id: MessageId,
    target_calendar_id: CalendarId,
    default_route: CoreAnswerRoute,
) -> CalendarResult<Option<ExtractedInvitation>> {
    let parsed = parse_raw_mime(raw_mime).map_err(|err| CalendarError::InvalidInvitation {
        detail: format!("failed to parse RFC 5322 MIME message: {err}"),
    })?;

    for part in &parsed.calendar_parts {
        if part.content.trim().is_empty() {
            continue;
        }
        let extracted = extract_invitation_from_ics(
            &part.content,
            part.method.as_deref(),
            account_id,
            message_id,
            target_calendar_id,
            default_route,
        )?;
        return Ok(Some(extracted));
    }

    Ok(None)
}

/// Parses an iTIP `.ics` string into an [`ExtractedInvitation`], stripping untrusted
/// organizer `VALARM` blocks per RFC 9671 and normalizing Exchange `GlobalObjectId` UIDs.
pub fn extract_invitation_from_ics(
    raw_ics: &str,
    mime_method: Option<&str>,
    account_id: AccountId,
    message_id: MessageId,
    target_calendar_id: CalendarId,
    default_route: CoreAnswerRoute,
) -> CalendarResult<ExtractedInvitation> {
    let sanitized_ics = strip_organizer_valarms(raw_ics)?;
    let vcal = parse_ics(&sanitized_ics)?;
    let ve = vcal
        .events
        .first()
        .ok_or_else(|| CalendarError::InvalidInvitation {
            detail: "iTIP calendar payload contains no VEVENT".to_owned(),
        })?;

    let raw_method = mime_method
        .or(vcal.method.as_deref())
        .unwrap_or("REQUEST")
        .trim()
        .to_ascii_uppercase();
    let method = parse_invitation_method(&raw_method)?;

    let organizer = ve
        .organizer
        .clone()
        .ok_or_else(|| CalendarError::InvalidInvitation {
            detail: format!("VEVENT '{}' missing ORGANIZER property", ve.uid),
        })?;

    let event_preview =
        vevent_to_calendar_event(ve, EventId::new_v7(), target_calendar_id, account_id);

    let invitation = Invitation {
        id: InvitationId::new_v7(),
        account_id,
        message_id,
        calendar_event_id: None,
        series_uid: ve.series_uid.clone(),
        recurrence_id: ve.recurrence_id.clone(),
        method,
        organizer,
        summary: ve.summary.clone(),
        starts_at: ve.starts_at,
        ends_at: ve.ends_at,
        part_stat: PartStat::NeedsAction,
        answer_route: default_route,
        sequence: ve.sequence,
        responded_at: None,
    };

    Ok(ExtractedInvitation {
        invitation,
        event_preview,
        sanitized_ics,
        raw_method,
    })
}

/// Strips all `BEGIN:VALARM` ... `END:VALARM` blocks from an incoming iTIP `.ics`
/// per RFC 9671 so untrusted organizers cannot inject unsolicited alarms.
pub fn strip_organizer_valarms(raw_ics: &str) -> CalendarResult<String> {
    let lines = unfold_ical_lines(raw_ics);
    let parsed: Vec<ContentLine> = lines
        .iter()
        .map(|l| parse_content_line(l))
        .collect::<CalendarResult<Vec<_>>>()?;

    let mut out = String::new();
    let mut alarm_depth = 0usize;
    for cl in &parsed {
        if cl.name == "BEGIN" && cl.value.trim().eq_ignore_ascii_case("VALARM") {
            alarm_depth += 1;
            continue;
        }
        if cl.name == "END" && cl.value.trim().eq_ignore_ascii_case("VALARM") {
            alarm_depth = alarm_depth.saturating_sub(1);
            continue;
        }
        if alarm_depth == 0 {
            out.push_str(&cl.to_folded_line());
            out.push_str("\r\n");
        }
    }
    Ok(out)
}

/// Determines the effective [`RsvpAnswerRoute`] given the invitation's stored route,
/// upstream driver capabilities, caller [`EffectivePermissions`], [`SendMode`], and
/// whether the caller explicitly requested local-only handling.
#[must_use]
pub fn resolve_answer_route(
    stored_route: CoreAnswerRoute,
    driver_caps: Option<CalendarCapabilities>,
    effective: &EffectivePermissions,
    send_mode: SendMode,
    local_only_requested: bool,
) -> RsvpAnswerRoute {
    if local_only_requested {
        return RsvpAnswerRoute::LocalOnly;
    }

    let can_native = driver_caps.is_some_and(|c| c.supports_native_rsvp)
        && effective.allows(PermissionSet::CALENDAR_WRITE);
    let can_mail = effective.allows(PermissionSet::MAIL_SEND) && send_mode != SendMode::Disabled;

    match stored_route {
        CoreAnswerRoute::Server => {
            if can_native {
                RsvpAnswerRoute::NativeCalendarApi
            } else if can_mail {
                RsvpAnswerRoute::ImipEmailReply
            } else {
                RsvpAnswerRoute::LocalOnly
            }
        }
        CoreAnswerRoute::ServerAndMail => match (can_native, can_mail) {
            (true, true) => RsvpAnswerRoute::NativeAndImip,
            (true, false) => RsvpAnswerRoute::NativeCalendarApi,
            (false, true) => RsvpAnswerRoute::ImipEmailReply,
            (false, false) => RsvpAnswerRoute::LocalOnly,
        },
        CoreAnswerRoute::Mail => {
            if can_mail {
                RsvpAnswerRoute::ImipEmailReply
            } else {
                RsvpAnswerRoute::LocalOnly
            }
        }
    }
}

/// Synthesizes an RFC 5546 / RFC 6047 `METHOD:REPLY` iMIP `.ics` and complete
/// `multipart/alternative` RFC 5322 MIME payload with bumped `SEQUENCE`, fresh `DTSTAMP`,
/// and updated attendee `PARTSTAT`.
#[must_use]
pub fn build_imip_reply(
    invitation: &Invitation,
    responder: &Attendee,
    part_stat: PartStat,
    comment: Option<&str>,
    now: DateTime<Utc>,
) -> ImipReplyPayload {
    let next_sequence = invitation.sequence.saturating_add(1);
    let stat_label = match part_stat {
        PartStat::Accepted => "Accepted",
        PartStat::Declined => "Declined",
        PartStat::Tentative => "Tentative",
        PartStat::Delegated => "Delegated",
        PartStat::NeedsAction => "Needs Action",
    };

    let mut lines = vec![
        ContentLine::new("BEGIN", "VCALENDAR"),
        ContentLine::new("VERSION", "2.0"),
        ContentLine::new("PRODID", "-//Corvus//Calendar Engine 1.0//EN"),
        ContentLine::new("CALSCALE", "GREGORIAN"),
        ContentLine::new("METHOD", "REPLY"),
        ContentLine::new("BEGIN", "VEVENT"),
        ContentLine::new("UID", sanitize_ical_inline(&invitation.series_uid)),
        ContentLine::new("DTSTAMP", format_ical_utc(now)),
        ContentLine::new("SEQUENCE", next_sequence.to_string()),
        ContentLine::new("DTSTART", format_ical_utc(invitation.starts_at)),
        ContentLine::new("DTEND", format_ical_utc(invitation.ends_at)),
        ContentLine::new("SUMMARY", escape_ical_text(&invitation.summary)),
    ];

    if let Some(rec_id) = &invitation.recurrence_id {
        lines.push(ContentLine::new(
            "RECURRENCE-ID",
            sanitize_ical_inline(rec_id),
        ));
    }

    let clean_organizer = sanitize_header_value(&invitation.organizer.address);
    let clean_responder = sanitize_header_value(&responder.email);

    let mut org_line = ContentLine::new("ORGANIZER", format!("mailto:{clean_organizer}"));
    if let Some(name) = &invitation.organizer.name {
        org_line = org_line.with_param("CN", name);
    }
    lines.push(org_line);

    let mut att_line = ContentLine::new("ATTENDEE", format!("mailto:{clean_responder}"))
        .with_param("CUTYPE", "INDIVIDUAL")
        .with_param("PARTSTAT", format_part_stat(part_stat));
    if let Some(name) = &responder.name {
        att_line = att_line.with_param("CN", name);
    }
    lines.push(att_line);

    if let Some(note) = comment.filter(|c| !c.trim().is_empty()) {
        lines.push(ContentLine::new("COMMENT", escape_ical_text(note)));
    }

    lines.push(ContentLine::new("END", "VEVENT"));
    lines.push(ContentLine::new("END", "VCALENDAR"));

    let reply_ics = render_content_lines(&lines);

    let clean_summary = sanitize_header_value(&invitation.summary);
    let subject = format!("{stat_label}: {clean_summary}");
    let body_text = match comment.filter(|c| !c.trim().is_empty()) {
        Some(note) => format!(
            "{clean_responder} has responded '{stat_label}' to '{clean_summary}'.\r\n\r\nComment: {note}\r\n",
        ),
        None => {
            format!("{clean_responder} has responded '{stat_label}' to '{clean_summary}'.\r\n",)
        }
    };

    let boundary = format!("corvus-imip-{}", uuid::Uuid::now_v7());
    let raw_mime = format!(
        "From: {clean_responder}\r\n\
         To: {clean_organizer}\r\n\
         Subject: {subject}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=UTF-8\r\n\
         \r\n\
         {body_text}\r\n\
         --{boundary}\r\n\
         Content-Type: text/calendar; charset=UTF-8; method=REPLY\r\n\
         Content-Transfer-Encoding: 8bit\r\n\
         \r\n\
         {reply_ics}\
         --{boundary}--\r\n",
    );

    ImipReplyPayload {
        to: invitation.organizer.clone(),
        subject,
        body_text,
        reply_ics,
        raw_mime,
        sequence: next_sequence,
    }
}

/// Strips CR, LF, and NUL characters from RFC 5322 header values (`From`, `To`, `Subject`)
/// to prevent MIME header injection from untrusted invitation summaries or addresses.
fn sanitize_header_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '\0' => {}
            other => out.push(other),
        }
    }
    out.trim().to_owned()
}

/// Parses an RFC 5546 iTIP `METHOD` token into [`InvitationMethod`].
pub fn parse_invitation_method(raw: &str) -> CalendarResult<InvitationMethod> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "REQUEST" => Ok(InvitationMethod::Request),
        "REPLY" => Ok(InvitationMethod::Reply),
        "CANCEL" => Ok(InvitationMethod::Cancel),
        "COUNTER" => Ok(InvitationMethod::Counter),
        "REFRESH" => Ok(InvitationMethod::Refresh),
        "PUBLISH" => Ok(InvitationMethod::Publish),
        other => Err(CalendarError::InvalidInvitation {
            detail: format!("unsupported iTIP METHOD '{other}'"),
        }),
    }
}
