//! Bounded RFC 5545 `RRULE` recurrence expander with DoS protection,
//! `EXDATE`/`RDATE` handling, ordinal `BYDAY` (`2MO`, `-1FR`), `BYMONTHDAY`,
//! `BYMONTH`, and detached `RECURRENCE-ID` (`EventOccurrenceOverride`) application.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveTime, Utc, Weekday};
use core_model::{CalendarEvent, EventOccurrenceOverride};
use serde::{Deserialize, Serialize};

use crate::error::{CalendarError, CalendarResult};
use crate::ical::{format_ical_utc, parse_ical_datetime};

/// Default maximum expanded occurrences returned in a single window query.
pub const DEFAULT_MAX_OCCURRENCES: usize = 1_000;

/// Default maximum internal candidate steps evaluated before tripping the DoS cap.
pub const DEFAULT_MAX_ITERATIONS: usize = 50_000;

/// RFC 5545 recurrence frequency (`FREQ`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Frequency {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

/// Single `BYDAY` selector (e.g. `MO`, `2MO`, `-1FR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ByDay {
    /// Optional ordinal (`1..=53` or `-53..=-1`), e.g. `Some(2)` for `2MO`, `Some(-1)` for `-1FR`.
    pub ordinal: Option<i8>,
    pub weekday: Weekday,
}

/// Parsed RFC 5545 `RRULE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RRule {
    pub freq: Frequency,
    pub interval: u32,
    pub count: Option<u32>,
    pub until: Option<DateTime<Utc>>,
    pub by_day: Vec<ByDay>,
    pub by_month_day: Vec<i8>,
    pub by_month: Vec<u32>,
    pub wkst: Weekday,
}

/// Safety bounds controlling recurrence expansion against infinite-expansion DoS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpansionConfig {
    pub max_occurrences: usize,
    pub max_iterations: usize,
}

impl Default for ExpansionConfig {
    fn default() -> Self {
        Self {
            max_occurrences: DEFAULT_MAX_OCCURRENCES,
            max_iterations: DEFAULT_MAX_ITERATIONS,
        }
    }
}

/// Single materialized occurrence within a query window `[window_start, window_end]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandedOccurrence {
    pub series_uid: String,
    /// Original recurrence start timestamp formatted as RFC 5545 UTC (`YYYYMMDDTHHMMSSZ`).
    pub recurrence_id: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_url: Option<String>,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub is_override: bool,
}

/// Bounded output of [`expand_event_in_window`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpansionResult {
    pub occurrences: Vec<ExpandedOccurrence>,
    /// True if expansion hit `max_occurrences` or `max_iterations` safety cap.
    pub truncated: bool,
}

/// Parses an RFC 5545 `RRULE` value string (with or without leading `RRULE:`).
pub fn parse_rrule(raw: &str) -> CalendarResult<RRule> {
    let rule_str = raw
        .trim()
        .strip_prefix("RRULE:")
        .or_else(|| raw.trim().strip_prefix("rrule:"))
        .unwrap_or_else(|| raw.trim());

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

/// Expands a [`CalendarEvent`] (non-recurring or recurring with `RRULE`) inside
/// `[window_start, window_end]`, applying `EXDATE`, `RDATE`, and detached
/// [`EventOccurrenceOverride`] (`RECURRENCE-ID`) patches with strict DoS bounds.
pub fn expand_event_in_window(
    event: &CalendarEvent,
    exdates: &[DateTime<Utc>],
    rdates: &[DateTime<Utc>],
    overrides: &[EventOccurrenceOverride],
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    config: ExpansionConfig,
) -> CalendarResult<ExpansionResult> {
    if window_end < window_start {
        return Ok(ExpansionResult {
            occurrences: Vec::new(),
            truncated: false,
        });
    }

    let duration = (event.ends_at - event.starts_at).max(Duration::zero());
    let mut override_map: BTreeMap<String, &EventOccurrenceOverride> = BTreeMap::new();
    for ov in overrides {
        override_map.insert(canonical_recurrence_key(&ov.recurrence_id), ov);
    }

    let exdate_set: BTreeSet<DateTime<Utc>> = exdates.iter().copied().collect();
    let exdate_dates: BTreeSet<NaiveDate> = exdates.iter().map(DateTime::date_naive).collect();

    let (candidate_starts, truncated) = if let Some(rrule_str) = &event.rrule {
        let rrule = parse_rrule(rrule_str)?;
        generate_rrule_starts(
            event.starts_at,
            duration,
            &rrule,
            window_start,
            window_end,
            config,
        )
    } else {
        (vec![event.starts_at], false)
    };

    let mut all_starts: BTreeSet<DateTime<Utc>> = candidate_starts.into_iter().collect();
    for &rd in rdates {
        all_starts.insert(rd);
    }

    let mut occurrences = Vec::new();
    let mut consumed_overrides = BTreeSet::new();
    let mut truncated = truncated;

    for start in all_starts {
        if is_excluded(start, event.all_day, &exdate_set, &exdate_dates) {
            continue;
        }
        let rec_id = format_ical_utc(start);
        let key = canonical_recurrence_key(&rec_id);

        if let Some(ov) = override_map.get(&key) {
            consumed_overrides.insert(key);
            if ov.cancelled {
                continue;
            }
            let eff_start = ov.starts_at.unwrap_or(start);
            let eff_end = ov
                .ends_at
                .unwrap_or_else(|| eff_start.checked_add_signed(duration).unwrap_or(eff_start));
            if overlaps_window(eff_start, eff_end, window_start, window_end) {
                occurrences.push(materialize_override(event, ov, rec_id, eff_start, eff_end));
            }
        } else {
            let end = start.checked_add_signed(duration).unwrap_or(start);
            if overlaps_window(start, end, window_start, window_end) {
                occurrences.push(ExpandedOccurrence {
                    series_uid: event.series_uid.clone(),
                    recurrence_id: rec_id,
                    summary: event.summary.clone(),
                    description: event.description.clone(),
                    location: event.location.clone(),
                    join_url: event.join_url.clone(),
                    starts_at: start,
                    ends_at: end,
                    is_override: false,
                });
            }
        }
        if occurrences.len() >= config.max_occurrences {
            return Ok(ExpansionResult {
                occurrences,
                truncated: true,
            });
        }
    }

    // Include detached overrides whose original recurrence slot was outside the window
    // (or unexpanded) but whose rescheduled time lands inside `[window_start, window_end]`.
    for (key, ov) in &override_map {
        if consumed_overrides.contains(key) || ov.cancelled {
            continue;
        }
        if occurrences.len() >= config.max_occurrences {
            truncated = true;
            break;
        }
        let fallback_start = parse_ical_datetime(&ov.recurrence_id, None)
            .map(|(dt, _)| dt)
            .unwrap_or(event.starts_at);
        let eff_start = ov.starts_at.unwrap_or(fallback_start);
        let eff_end = ov
            .ends_at
            .unwrap_or_else(|| eff_start.checked_add_signed(duration).unwrap_or(eff_start));
        if overlaps_window(eff_start, eff_end, window_start, window_end) {
            occurrences.push(materialize_override(
                event,
                ov,
                ov.recurrence_id.clone(),
                eff_start,
                eff_end,
            ));
        }
    }

    occurrences.sort_by_key(|o| o.starts_at);
    Ok(ExpansionResult {
        occurrences,
        truncated,
    })
}

fn generate_rrule_starts(
    dtstart: DateTime<Utc>,
    duration: Duration,
    rule: &RRule,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    config: ExpansionConfig,
) -> (Vec<DateTime<Utc>>, bool) {
    let mut results = Vec::new();
    let mut total_emitted = 0u32;
    let mut iterations = 0usize;
    let mut truncated = false;

    let time_of_day = dtstart.time();
    let effective_end = rule.until.map_or(window_end, |u| u.min(window_end));
    let anchor_stop = effective_end
        .checked_add_signed(Duration::days(366))
        .unwrap_or(effective_end);
    let mut period_index = initial_period_index(dtstart, duration, rule, window_start);

    loop {
        if iterations >= config.max_iterations {
            truncated = true;
            break;
        }
        iterations += 1;

        let period_dates = match rule.freq {
            Frequency::Daily => daily_period(dtstart.date_naive(), period_index, rule),
            Frequency::Weekly => weekly_period(dtstart.date_naive(), period_index, rule),
            Frequency::Monthly => monthly_period(dtstart.date_naive(), period_index, rule),
            Frequency::Yearly => yearly_period(dtstart.date_naive(), period_index, rule),
        };

        let Some(period_anchor) = period_dates.anchor else {
            break;
        };
        if date_time_utc(period_anchor, NaiveTime::MIN) > anchor_stop {
            break;
        }

        let mut past_effective_end = false;
        for date in period_dates.dates {
            let candidate = date_time_utc(date, time_of_day);
            if candidate < dtstart {
                continue;
            }
            if let Some(until) = rule.until
                && candidate > until
            {
                past_effective_end = true;
                break;
            }
            if candidate > window_end {
                past_effective_end = true;
                break;
            }

            total_emitted = total_emitted.saturating_add(1);
            if let Some(limit) = rule.count
                && total_emitted > limit
            {
                past_effective_end = true;
                break;
            }

            let candidate_end = candidate.checked_add_signed(duration).unwrap_or(candidate);
            if overlaps_window(candidate, candidate_end, window_start, window_end) {
                results.push(candidate);
                if results.len() >= config.max_occurrences {
                    truncated = true;
                    past_effective_end = true;
                    break;
                }
            }
        }

        if past_effective_end {
            break;
        }
        period_index = period_index.saturating_add(1);
    }

    (results, truncated)
}

/// Fast-forwards `period_index` directly to just before `window_start - duration` when no
/// `COUNT` limit is present so ancient `DTSTART` values (e.g. `1900-01-01`) expand in O(1).
fn initial_period_index(
    dtstart: DateTime<Utc>,
    duration: Duration,
    rule: &RRule,
    window_start: DateTime<Utc>,
) -> i64 {
    if rule.count.is_some() {
        return 0;
    }
    let seek_target = window_start
        .checked_sub_signed(duration)
        .unwrap_or(window_start);
    if seek_target <= dtstart {
        return 0;
    }
    let interval = i64::from(rule.interval.max(1));
    let start_date = dtstart.date_naive();
    let target_date = seek_target.date_naive();
    match rule.freq {
        Frequency::Daily => {
            let days = (target_date - start_date).num_days().saturating_sub(1);
            (days / interval).max(0)
        }
        Frequency::Weekly => {
            let weeks = ((target_date - start_date).num_days() / 7).saturating_sub(1);
            (weeks / interval).max(0)
        }
        Frequency::Monthly => {
            let months = (i64::from(target_date.year()) - i64::from(start_date.year())) * 12
                + (i64::from(target_date.month()) - i64::from(start_date.month()))
                - 1;
            (months / interval).max(0)
        }
        Frequency::Yearly => {
            let years = (i64::from(target_date.year()) - i64::from(start_date.year())) - 1;
            (years / interval).max(0)
        }
    }
}

struct PeriodCandidates {
    anchor: Option<NaiveDate>,
    dates: Vec<NaiveDate>,
}

fn daily_period(start: NaiveDate, idx: i64, rule: &RRule) -> PeriodCandidates {
    let offset = idx.saturating_mul(i64::from(rule.interval));
    let Some(delta) = Duration::try_days(offset) else {
        return PeriodCandidates {
            anchor: None,
            dates: Vec::new(),
        };
    };
    let Some(date) = start.checked_add_signed(delta) else {
        return PeriodCandidates {
            anchor: None,
            dates: Vec::new(),
        };
    };
    let matches_month = rule.by_month.is_empty() || rule.by_month.contains(&date.month());
    let matches_mday = rule.by_month_day.is_empty()
        || rule
            .by_month_day
            .iter()
            .any(|&d| matches_month_day(date, d));
    let matches_wday =
        rule.by_day.is_empty() || rule.by_day.iter().any(|bd| bd.weekday == date.weekday());
    let dates = if matches_month && matches_mday && matches_wday {
        vec![date]
    } else {
        Vec::new()
    };
    PeriodCandidates {
        anchor: Some(date),
        dates,
    }
}

fn weekly_period(start: NaiveDate, idx: i64, rule: &RRule) -> PeriodCandidates {
    let week_start_offset = i64::from(weekday_distance(rule.wkst, start.weekday()));
    let Some(base_week_start) = start.checked_sub_signed(Duration::days(week_start_offset)) else {
        return PeriodCandidates {
            anchor: None,
            dates: Vec::new(),
        };
    };
    let offset_days = idx
        .saturating_mul(i64::from(rule.interval))
        .saturating_mul(7);
    let Some(delta) = Duration::try_days(offset_days) else {
        return PeriodCandidates {
            anchor: None,
            dates: Vec::new(),
        };
    };
    let Some(week_start) = base_week_start.checked_add_signed(delta) else {
        return PeriodCandidates {
            anchor: None,
            dates: Vec::new(),
        };
    };

    let target_weekdays: Vec<Weekday> = if rule.by_day.is_empty() {
        vec![start.weekday()]
    } else {
        rule.by_day.iter().map(|bd| bd.weekday).collect()
    };

    let mut dates = Vec::new();
    for d in 0..7i64 {
        if let Some(date) = week_start.checked_add_signed(Duration::days(d))
            && target_weekdays.contains(&date.weekday())
            && (rule.by_month.is_empty() || rule.by_month.contains(&date.month()))
            && (rule.by_month_day.is_empty()
                || rule
                    .by_month_day
                    .iter()
                    .any(|&md| matches_month_day(date, md)))
        {
            dates.push(date);
        }
    }
    PeriodCandidates {
        anchor: Some(week_start),
        dates,
    }
}

fn monthly_period(start: NaiveDate, idx: i64, rule: &RRule) -> PeriodCandidates {
    let base_months = i64::from(start.year())
        .saturating_mul(12)
        .saturating_add(i64::from(start.month() - 1));
    let total_months = base_months.saturating_add(idx.saturating_mul(i64::from(rule.interval)));
    let year_i64 = total_months.div_euclid(12);
    let month_u32 = (total_months.rem_euclid(12) as u32) + 1;
    let Ok(year) = i32::try_from(year_i64) else {
        return PeriodCandidates {
            anchor: None,
            dates: Vec::new(),
        };
    };
    let anchor = NaiveDate::from_ymd_opt(year, month_u32, 1);
    if !rule.by_month.is_empty() && !rule.by_month.contains(&month_u32) {
        return PeriodCandidates {
            anchor,
            dates: Vec::new(),
        };
    }

    let mut set = BTreeSet::new();
    if !rule.by_day.is_empty() {
        for bd in &rule.by_day {
            for date in matching_byday_in_month(year, month_u32, *bd) {
                if rule.by_month_day.is_empty()
                    || rule
                        .by_month_day
                        .iter()
                        .any(|&d| matches_month_day(date, d))
                {
                    set.insert(date);
                }
            }
        }
    } else if !rule.by_month_day.is_empty() {
        for &md in &rule.by_month_day {
            if let Some(date) = resolve_month_day(year, month_u32, md) {
                set.insert(date);
            }
        }
    } else if let Some(date) = NaiveDate::from_ymd_opt(year, month_u32, start.day()) {
        set.insert(date);
    }

    PeriodCandidates {
        anchor,
        dates: set.into_iter().collect(),
    }
}

fn yearly_period(start: NaiveDate, idx: i64, rule: &RRule) -> PeriodCandidates {
    let year_i64 =
        i64::from(start.year()).saturating_add(idx.saturating_mul(i64::from(rule.interval)));
    let Ok(year) = i32::try_from(year_i64) else {
        return PeriodCandidates {
            anchor: None,
            dates: Vec::new(),
        };
    };
    let anchor = NaiveDate::from_ymd_opt(year, 1, 1);
    let months: Vec<u32> = if rule.by_month.is_empty() {
        vec![start.month()]
    } else {
        rule.by_month.clone()
    };

    let mut set = BTreeSet::new();
    for month in months {
        if !rule.by_day.is_empty() {
            for bd in &rule.by_day {
                for date in matching_byday_in_month(year, month, *bd) {
                    if rule.by_month_day.is_empty()
                        || rule
                            .by_month_day
                            .iter()
                            .any(|&d| matches_month_day(date, d))
                    {
                        set.insert(date);
                    }
                }
            }
        } else if !rule.by_month_day.is_empty() {
            for &md in &rule.by_month_day {
                if let Some(date) = resolve_month_day(year, month, md) {
                    set.insert(date);
                }
            }
        } else if let Some(date) = NaiveDate::from_ymd_opt(year, month, start.day()) {
            set.insert(date);
        }
    }

    PeriodCandidates {
        anchor,
        dates: set.into_iter().collect(),
    }
}

fn matching_byday_in_month(year: i32, month: u32, bd: ByDay) -> Vec<NaiveDate> {
    let days = days_in_month(year, month);
    let all: Vec<NaiveDate> = (1..=days)
        .filter_map(|d| NaiveDate::from_ymd_opt(year, month, d))
        .filter(|date| date.weekday() == bd.weekday)
        .collect();

    match bd.ordinal {
        None => all,
        Some(ord) if ord > 0 => all
            .get((ord as usize).saturating_sub(1))
            .copied()
            .into_iter()
            .collect(),
        Some(ord) if ord < 0 => {
            let from_end = ord.unsigned_abs() as usize;
            if from_end <= all.len() {
                vec![all[all.len() - from_end]]
            } else {
                Vec::new()
            }
        }
        Some(_) => Vec::new(),
    }
}

fn resolve_month_day(year: i32, month: u32, md: i8) -> Option<NaiveDate> {
    let dim = days_in_month(year, month) as i32;
    let resolved = if md > 0 {
        i32::from(md)
    } else {
        dim + i32::from(md) + 1
    };
    if resolved >= 1 && resolved <= dim {
        NaiveDate::from_ymd_opt(year, month, resolved as u32)
    } else {
        None
    }
}

fn matches_month_day(date: NaiveDate, md: i8) -> bool {
    resolve_month_day(date.year(), date.month(), md) == Some(date)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let (next_year, next_month) = if month == 12 {
        let Some(ny) = year.checked_add(1) else {
            return 31;
        };
        (ny, 1)
    } else {
        (year, month + 1)
    };
    let Some(first_next) = NaiveDate::from_ymd_opt(next_year, next_month, 1) else {
        return 30;
    };
    first_next.pred_opt().map_or(30, |last_day| last_day.day())
}

const fn weekday_distance(from: Weekday, to: Weekday) -> u32 {
    let a = from.num_days_from_monday();
    let b = to.num_days_from_monday();
    (b + 7 - a) % 7
}

fn date_time_utc(date: NaiveDate, time: NaiveTime) -> DateTime<Utc> {
    DateTime::<Utc>::from_naive_utc_and_offset(date.and_time(time), Utc)
}

fn overlaps_window(
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    win_start: DateTime<Utc>,
    win_end: DateTime<Utc>,
) -> bool {
    let effective_end = if end <= start {
        start
            .checked_add_signed(Duration::seconds(1))
            .unwrap_or(start)
    } else {
        end
    };
    effective_end > win_start && start <= win_end
}

fn is_excluded(
    start: DateTime<Utc>,
    all_day: bool,
    exdates: &BTreeSet<DateTime<Utc>>,
    exdate_dates: &BTreeSet<NaiveDate>,
) -> bool {
    exdates.contains(&start) || (all_day && exdate_dates.contains(&start.date_naive()))
}

fn canonical_recurrence_key(raw: &str) -> String {
    if let Ok((dt, _)) = parse_ical_datetime(raw, None) {
        return format_ical_utc(dt);
    }
    raw.trim().to_ascii_uppercase()
}

fn materialize_override(
    event: &CalendarEvent,
    ov: &EventOccurrenceOverride,
    recurrence_id: String,
    starts_at: DateTime<Utc>,
    ends_at: DateTime<Utc>,
) -> ExpandedOccurrence {
    ExpandedOccurrence {
        series_uid: event.series_uid.clone(),
        recurrence_id,
        summary: ov.summary.clone().unwrap_or_else(|| event.summary.clone()),
        description: ov.description.clone().or_else(|| event.description.clone()),
        location: ov.location.clone().or_else(|| event.location.clone()),
        join_url: ov.join_url.clone().or_else(|| event.join_url.clone()),
        starts_at,
        ends_at,
        is_override: true,
    }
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
