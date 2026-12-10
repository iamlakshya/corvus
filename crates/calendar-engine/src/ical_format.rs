//! RFC 5545 date/time, duration, text/parameter escaping, and enum token helpers.

use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use core_model::{EventStatus, EventTransparency, PartStat};

use crate::error::{CalendarError, CalendarResult};

/// Formats a UTC `DateTime` as RFC 5545 `YYYYMMDDTHHMMSSZ`.
#[must_use]
pub fn format_ical_utc(dt: DateTime<Utc>) -> String {
    dt.format("%Y%m%dT%H%M%SZ").to_string()
}

/// Formats a UTC `DateTime` as RFC 5545 `YYYYMMDD` (`VALUE=DATE`).
#[must_use]
pub fn format_ical_date(dt: DateTime<Utc>) -> String {
    dt.format("%Y%m%d").to_string()
}

/// Parses an RFC 5545 DATE or DATE-TIME value into `(DateTime<Utc>, is_all_day)`.
pub fn parse_ical_datetime(
    value: &str,
    value_param: Option<&str>,
) -> CalendarResult<(DateTime<Utc>, bool)> {
    let trimmed = value.trim();
    if value_param.is_some_and(|v| v.eq_ignore_ascii_case("DATE")) || trimmed.len() == 8 {
        let date = NaiveDate::parse_from_str(trimmed, "%Y%m%d").map_err(|err| {
            CalendarError::InvalidIcal {
                detail: format!("invalid DATE value '{trimmed}': {err}"),
            }
        })?;
        let dt = DateTime::<Utc>::from_naive_utc_and_offset(date.and_time(NaiveTime::MIN), Utc);
        return Ok((dt, true));
    }

    if let Some(z_stripped) = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
    {
        let naive = NaiveDateTime::parse_from_str(z_stripped, "%Y%m%dT%H%M%S").map_err(|err| {
            CalendarError::InvalidIcal {
                detail: format!("invalid UTC DATE-TIME '{trimmed}': {err}"),
            }
        })?;
        return Ok((
            DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc),
            false,
        ));
    }

    if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, "%Y%m%dT%H%M%S") {
        return Ok((
            DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc),
            false,
        ));
    }

    if let Ok(rfc3339) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok((rfc3339.with_timezone(&Utc), false));
    }

    Err(CalendarError::InvalidIcal {
        detail: format!("unrecognized DATE-TIME value '{trimmed}'"),
    })
}

/// Parses an RFC 5545 DURATION value (e.g. `-PT15M`, `PT1H30M`, `-P1D`, `P1W`) into [`Duration`].
pub fn parse_ical_duration(raw: &str) -> CalendarResult<Duration> {
    let trimmed = raw.trim();
    let (sign, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (-1i64, r)
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (1i64, r)
    } else {
        (1i64, trimmed)
    };

    let Some(body) = rest.strip_prefix('P').or_else(|| rest.strip_prefix('p')) else {
        return Err(CalendarError::InvalidIcal {
            detail: format!("invalid DURATION '{raw}': missing 'P' prefix"),
        });
    };

    let mut total_secs: i64 = 0;
    let mut in_time = false;
    let mut num_buf = String::new();
    let mut saw_unit = false;

    for ch in body.chars() {
        if ch == 'T' || ch == 't' {
            in_time = true;
            continue;
        }
        if ch.is_ascii_digit() {
            num_buf.push(ch);
            continue;
        }
        let val: i64 = num_buf.parse().map_err(|_| CalendarError::InvalidIcal {
            detail: format!("invalid numeric component in DURATION '{raw}'"),
        })?;
        num_buf.clear();
        saw_unit = true;
        let mult = match (in_time, ch.to_ascii_uppercase()) {
            (false, 'W') => 7 * 86_400,
            (false, 'D') => 86_400,
            (true, 'H') => 3_600,
            (true, 'M') => 60,
            (true, 'S') => 1,
            _ => {
                return Err(CalendarError::InvalidIcal {
                    detail: format!("invalid unit '{ch}' in DURATION '{raw}'"),
                });
            }
        };
        total_secs = total_secs.saturating_add(val.saturating_mul(mult));
    }

    if !saw_unit || !num_buf.is_empty() {
        return Err(CalendarError::InvalidIcal {
            detail: format!("malformed DURATION '{raw}'"),
        });
    }

    let signed_secs = total_secs.saturating_mul(sign);
    Duration::try_seconds(signed_secs).ok_or_else(|| CalendarError::InvalidIcal {
        detail: format!("DURATION '{raw}' out of supported range"),
    })
}

/// Formats a [`Duration`] into an RFC 5545 DURATION string (e.g. `-PT15M`, `PT1H`).
#[must_use]
pub fn format_ical_duration(dur: Duration) -> String {
    let total = dur.num_seconds();
    let sign = if total < 0 { "-" } else { "" };
    let mut rem = total.unsigned_abs();
    let days = rem / 86_400;
    rem %= 86_400;
    let hours = rem / 3_600;
    rem %= 3_600;
    let mins = rem / 60;
    let secs = rem % 60;

    let mut out = format!("{sign}P");
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if hours > 0 || mins > 0 || secs > 0 || days == 0 {
        out.push('T');
        if hours > 0 {
            out.push_str(&format!("{hours}H"));
        }
        if mins > 0 {
            out.push_str(&format!("{mins}M"));
        }
        if secs > 0 || (days == 0 && hours == 0 && mins == 0) {
            out.push_str(&format!("{secs}S"));
        }
    }
    out
}

/// Escapes RFC 5545 TEXT values (`\`, `;`, `,`, newlines) and strips CR/NUL.
#[must_use]
pub fn escape_ical_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' | '\0' => {}
            other => out.push(other),
        }
    }
    out
}

/// Strips CR, LF, and NUL characters from non-TEXT RFC 5545 content-line fields
/// (`UID`, `URL`, `ORGANIZER`, `ATTENDEE`, `RECURRENCE-ID`, `RRULE`, `METHOD`, etc.)
/// so untrusted inputs can never smuggle raw iCalendar lines.
#[must_use]
pub fn sanitize_ical_inline(input: &str) -> String {
    input
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

/// Unescapes RFC 5545 TEXT values (`\\`, `\;`, `\,`, `\n`/`\N`).
#[must_use]
pub fn unescape_ical_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Maps RFC 5545 `PARTSTAT` token to [`PartStat`].
#[must_use]
pub fn parse_part_stat(raw: &str) -> PartStat {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ACCEPTED" => PartStat::Accepted,
        "DECLINED" => PartStat::Declined,
        "TENTATIVE" => PartStat::Tentative,
        "DELEGATED" => PartStat::Delegated,
        _ => PartStat::NeedsAction,
    }
}

/// Maps [`PartStat`] to RFC 5545 `PARTSTAT` token.
#[must_use]
pub const fn format_part_stat(stat: PartStat) -> &'static str {
    match stat {
        PartStat::NeedsAction => "NEEDS-ACTION",
        PartStat::Accepted => "ACCEPTED",
        PartStat::Declined => "DECLINED",
        PartStat::Tentative => "TENTATIVE",
        PartStat::Delegated => "DELEGATED",
    }
}

/// Maps [`EventStatus`] to RFC 5545 `STATUS` token.
#[must_use]
pub const fn format_event_status(status: EventStatus) -> &'static str {
    match status {
        EventStatus::Confirmed => "CONFIRMED",
        EventStatus::Tentative => "TENTATIVE",
        EventStatus::Cancelled => "CANCELLED",
    }
}

/// Maps [`EventTransparency`] to RFC 5545 `TRANSP` token.
#[must_use]
pub const fn format_transparency(transp: EventTransparency) -> &'static str {
    match transp {
        EventTransparency::Opaque => "OPAQUE",
        EventTransparency::Transparent => "TRANSPARENT",
    }
}

pub(crate) fn strip_mailto(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("mailto:"))
    {
        trimmed[7..].trim().to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub(crate) fn split_unquoted(input: &str, delim: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch == delim && !in_quotes {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    parts.push(cur);
    parts
}

pub(crate) fn strip_outer_quotes(s: &str) -> &str {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

pub(crate) fn escape_param_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '^' => out.push_str("^^"),
            '"' => out.push_str("^'"),
            '\n' => out.push_str("^n"),
            '\r' | '\0' => {}
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn unescape_param_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '^' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('\'') => out.push('"'),
                Some('^') => out.push('^'),
                Some(other) => {
                    out.push('^');
                    out.push(other);
                }
                None => out.push('^'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn param_needs_quoting(s: &str) -> bool {
    s.contains(':') || s.contains(';') || s.contains(',')
}
