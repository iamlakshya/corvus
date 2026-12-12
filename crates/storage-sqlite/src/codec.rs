use std::str::FromStr;

use chrono::{DateTime, SecondsFormat, Utc};
use core_model::PageCursor;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use storage_core::{StorageError, StorageResult};

/// Fixed Unix epoch string used to mark released leases without deleting wakeup counters.
pub(crate) const EPOCH_ZERO_TS: &str = "1970-01-01T00:00:00.000000000Z";

/// Formats a UTC timestamp with fixed nanosecond width so lexicographical order == chronological order.
pub(crate) fn fmt_ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn fmt_opt_ts(dt: Option<DateTime<Utc>>) -> Option<String> {
    dt.map(fmt_ts)
}

pub(crate) fn parse_ts(raw: &str) -> StorageResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| StorageError::Serialization {
            detail: format!("invalid RFC3339 timestamp '{raw}': {err}"),
        })
}

pub(crate) fn parse_opt_ts(raw: Option<String>) -> StorageResult<Option<DateTime<Utc>>> {
    raw.as_deref().map(parse_ts).transpose()
}

pub(crate) fn to_json<T: Serialize>(value: &T) -> StorageResult<String> {
    serde_json::to_string(value).map_err(|err| StorageError::Serialization {
        detail: err.to_string(),
    })
}

pub(crate) fn from_json<T: DeserializeOwned>(raw: &str) -> StorageResult<T> {
    serde_json::from_str(raw).map_err(|err| StorageError::Serialization {
        detail: err.to_string(),
    })
}

pub(crate) fn parse_id<T>(raw: &str) -> StorageResult<T>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    raw.parse::<T>().map_err(|err| StorageError::Serialization {
        detail: format!("failed to parse identifier '{raw}': {err}"),
    })
}

pub(crate) fn enum_tag<T: Serialize>(value: &T) -> StorageResult<String> {
    let val = serde_json::to_value(value).map_err(|err| StorageError::Serialization {
        detail: err.to_string(),
    })?;
    val.as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| StorageError::Serialization {
            detail: format!("expected string enum tag, got {val}"),
        })
}

pub(crate) fn parse_enum_tag<T: DeserializeOwned>(tag: &str) -> StorageResult<T> {
    serde_json::from_value(serde_json::Value::String(tag.to_owned())).map_err(|err| {
        StorageError::Serialization {
            detail: format!("invalid enum tag '{tag}': {err}"),
        }
    })
}

pub(crate) fn map_sqlx(err: sqlx::Error) -> StorageError {
    match err {
        sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed => StorageError::Unavailable {
            detail: err.to_string(),
        },
        sqlx::Error::Database(db_err) => {
            if db_err.is_unique_violation() {
                StorageError::Conflict {
                    detail: db_err.to_string(),
                }
            } else if db_err.is_foreign_key_violation() {
                StorageError::InvalidInput {
                    detail: db_err.to_string(),
                }
            } else {
                StorageError::Internal {
                    detail: db_err.to_string(),
                }
            }
        }
        other => StorageError::Internal {
            detail: other.to_string(),
        },
    }
}

/// Composite keyset pagination cursor `(sort_key, id)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KeysetCursor {
    pub(crate) k: String,
    pub(crate) id: String,
}

impl KeysetCursor {
    pub(crate) fn encode(
        sort_key: impl Into<String>,
        id: impl Into<String>,
    ) -> StorageResult<PageCursor> {
        let payload = Self {
            k: sort_key.into(),
            id: id.into(),
        };
        Ok(PageCursor::new(to_json(&payload)?))
    }

    pub(crate) fn decode(cursor: &PageCursor) -> StorageResult<Self> {
        serde_json::from_str(cursor.as_str()).map_err(|err| StorageError::InvalidInput {
            detail: format!("malformed pagination cursor: {err}"),
        })
    }
}

pub(crate) fn i64_to_u64(val: i64) -> u64 {
    u64::try_from(val).unwrap_or(0)
}

pub(crate) fn u64_to_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}

pub(crate) fn i64_to_u32(val: i64) -> u32 {
    u32::try_from(val).unwrap_or(0)
}

/// Builds a case-insensitive substring `LIKE` pattern with `\`, `%`, and `_` escaped
/// for use with `LIKE ? ESCAPE '\'`.
pub(crate) fn like_contains_pattern(query: &str) -> String {
    let lower = query.trim().to_ascii_lowercase();
    let mut escaped = String::with_capacity(lower.len() + 2);
    escaped.push('%');
    for ch in lower.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped.push('%');
    escaped
}
