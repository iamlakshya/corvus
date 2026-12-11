//! RFC 5545 `RRULE` syntax parser.

use chrono::{Duration, Weekday};

use crate::error::{CalendarError, CalendarResult};
use crate::ical::parse_ical_datetime;
use crate::rrule::{ByDay, Frequency, RRule};

/// Parses an RFC 5545 `RRULE` value string (with or without leading `RRULE:`).
pub fn parse_rrule(raw: &str) -> CalendarResult<RRule> {
    let trimmed = raw.trim();
    let rule_str = trimmed
        .strip_prefix("RRULE:")
        .or_else(|| trimmed.strip_prefix("rrule:"))
        .unwrap_or(trimmed);

    let mut freq = None;
    let mut interval = 1u32;
    let mut count = None;
    let mut until = None;
    let mut by_day = Vec::new();
    let mut by_month_day = Vec::new();
    let mut by_month = Vec::new();
    let mut wkst = Weekday::Mon;

    for part in rule_str.split(';').filter(|p| !p.trim().is_empty()) {
        let Some((k, v)) = part.split_once('=') else {
            return Err(CalendarError::InvalidRRule {
                rule: raw.to_owned(),
                detail: format!("malformed RRULE segment '{part}'"),
            });
        };
        let key = k.trim().to_ascii_uppercase();
        let val = v.trim();
        match key.as_str() {
            "FREQ" => {
                freq = Some(match val.to_ascii_uppercase().as_str() {
                    "DAILY" => Frequency::Daily,
                    "WEEKLY" => Frequency::Weekly,
                    "MONTHLY" => Frequency::Monthly,
                    "YEARLY" => Frequency::Yearly,
                    other => {
                        return Err(CalendarError::InvalidRRule {
                            rule: raw.to_owned(),
                            detail: format!("unsupported FREQ '{other}'"),
                        });
                    }
                });
            }
            "INTERVAL" => {
                interval = val
                    .parse::<u32>()
                    .map_err(|_| CalendarError::InvalidRRule {
                        rule: raw.to_owned(),
                        detail: format!("invalid INTERVAL '{val}'"),
                    })?;
                if interval == 0 {
                    return Err(CalendarError::InvalidRRule {
                        rule: raw.to_owned(),
                        detail: "INTERVAL must be >= 1".to_owned(),
                    });
                }
            }
            "COUNT" => {
                let parsed = val
                    .parse::<u32>()
                    .map_err(|_| CalendarError::InvalidRRule {
                        rule: raw.to_owned(),
                        detail: format!("invalid COUNT '{val}'"),
                    })?;
                if parsed == 0 {
                    return Err(CalendarError::InvalidRRule {
                        rule: raw.to_owned(),
                        detail: "COUNT must be >= 1".to_owned(),
                    });
                }
                count = Some(parsed);
            }
            "UNTIL" => {
                let (dt, is_date) =
                    parse_ical_datetime(val, None).map_err(|err| CalendarError::InvalidRRule {
                        rule: raw.to_owned(),
                        detail: format!("invalid UNTIL '{val}': {err}"),
                    })?;
                until = Some(if is_date {
                    dt.checked_add_signed(Duration::seconds(86_399))
                        .unwrap_or(dt)
                } else {
                    dt
                });
            }
            "BYDAY" => {
                for item in val.split(',') {
                    by_day.push(parse_by_day(item, raw)?);
                }
            }
            "BYMONTHDAY" => {
                for item in val.split(',') {
                    let day =
                        item.trim()
                            .parse::<i8>()
                            .map_err(|_| CalendarError::InvalidRRule {
                                rule: raw.to_owned(),
                                detail: format!("invalid BYMONTHDAY '{item}'"),
                            })?;
                    if day == 0 || !(-31..=31).contains(&day) {
                        return Err(CalendarError::InvalidRRule {
                            rule: raw.to_owned(),
                            detail: format!("out-of-range BYMONTHDAY '{item}'"),
                        });
                    }
                    by_month_day.push(day);
                }
            }
            "BYMONTH" => {
                for item in val.split(',') {
                    let month =
                        item.trim()
                            .parse::<u32>()
                            .map_err(|_| CalendarError::InvalidRRule {
                                rule: raw.to_owned(),
                                detail: format!("invalid BYMONTH '{item}'"),
                            })?;
                    if !(1..=12).contains(&month) {
                        return Err(CalendarError::InvalidRRule {
                            rule: raw.to_owned(),
                            detail: format!("out-of-range BYMONTH '{item}'"),
                        });
                    }
                    by_month.push(month);
                }
            }
            "WKST" => {
                wkst = parse_weekday(val, raw)?;
            }
            _ => {}
        }
    }

    let freq = freq.ok_or_else(|| CalendarError::InvalidRRule {
        rule: raw.to_owned(),
        detail: "missing mandatory FREQ parameter".to_owned(),
    })?;

    Ok(RRule {
        freq,
        interval,
        count,
        until,
        by_day,
        by_month_day,
        by_month,
        wkst,
    })
}

fn parse_by_day(token: &str, rule: &str) -> CalendarResult<ByDay> {
    let trimmed = token.trim().to_ascii_uppercase();
    if !trimmed.is_ascii() || trimmed.len() < 2 {
        return Err(CalendarError::InvalidRRule {
            rule: rule.to_owned(),
            detail: format!("invalid BYDAY token '{token}'"),
        });
    }
    let split = trimmed.len() - 2;
    let ord_str = &trimmed[..split];
    let wd_str = &trimmed[split..];
    let weekday = parse_weekday(wd_str, rule)?;
    let ordinal = if ord_str.is_empty() {
        None
    } else {
        let ord = ord_str
            .parse::<i8>()
            .map_err(|_| CalendarError::InvalidRRule {
                rule: rule.to_owned(),
                detail: format!("invalid BYDAY ordinal '{ord_str}'"),
            })?;
        if ord == 0 || !(-53..=53).contains(&ord) {
            return Err(CalendarError::InvalidRRule {
                rule: rule.to_owned(),
                detail: format!("out-of-range BYDAY ordinal '{ord}'"),
            });
        }
        Some(ord)
    };
    Ok(ByDay { ordinal, weekday })
}

fn parse_weekday(raw: &str, rule: &str) -> CalendarResult<Weekday> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "MO" => Ok(Weekday::Mon),
        "TU" => Ok(Weekday::Tue),
        "WE" => Ok(Weekday::Wed),
        "TH" => Ok(Weekday::Thu),
        "FR" => Ok(Weekday::Fri),
        "SA" => Ok(Weekday::Sat),
        "SU" => Ok(Weekday::Sun),
        other => Err(CalendarError::InvalidRRule {
            rule: rule.to_owned(),
            detail: format!("invalid weekday '{other}'"),
        }),
    }
}
