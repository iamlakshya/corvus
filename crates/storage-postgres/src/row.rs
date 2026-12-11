//! Shared PostgreSQL row decoding, checked numeric/enum/JSON conversions,
//! keyset pagination, TTL calculation, and LIKE pattern escaping helpers.

use chrono::{DateTime, Duration, Utc};
use core_model::{Page, PageCursor};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use storage_core::{StorageError, StorageResult};
use uuid::Uuid;

use crate::map_sqlx_error;

/// Strongly-typed helper wrapping a [`PgRow`] and its canonical entity label to
/// eliminate per-column decode/enum/JSON/UUID boilerplate across repository modules.
pub(crate) struct RowReader<'r> {
    row: &'r PgRow,
    entity: &'static str,
}

impl<'r> RowReader<'r> {
    #[must_use]
    pub(crate) const fn new(row: &'r PgRow, entity: &'static str) -> Self {
        Self { row, entity }
    }

    pub(crate) fn get<T>(&self, col: &str) -> StorageResult<T>
    where
        T: sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
    {
        self.row
            .try_get(col)
            .map_err(|e| map_sqlx_error(e, self.entity, col))
    }

    pub(crate) fn enum_val<T: DeserializeOwned>(&self, col: &str) -> StorageResult<T> {
        let raw: String = self.get(col)?;
        enum_from_str(&raw, self.entity, col)
    }

    pub(crate) fn opt_enum<T: DeserializeOwned>(&self, col: &str) -> StorageResult<Option<T>> {
        let raw: Option<String> = self.get(col)?;
        raw.as_deref()
            .map(|v| enum_from_str(v, self.entity, col))
            .transpose()
    }

    pub(crate) fn json<T: DeserializeOwned>(&self, col: &str) -> StorageResult<T> {
        let val: serde_json::Value = self.get(col)?;
        from_json_value(val, self.entity, col)
    }

    pub(crate) fn opt_json<T: DeserializeOwned>(&self, col: &str) -> StorageResult<Option<T>> {
        let val: Option<serde_json::Value> = self.get(col)?;
        val.map(|v| from_json_value(v, self.entity, col))
            .transpose()
    }

    pub(crate) fn u64_col(&self, col: &str) -> StorageResult<u64> {
        let raw: i64 = self.get(col)?;
        i64_to_u64_col(raw, self.entity, col)
    }

    pub(crate) fn opt_u64(&self, col: &str) -> StorageResult<Option<u64>> {
        let raw: Option<i64> = self.get(col)?;
        raw.map(|v| i64_to_u64_col(v, self.entity, col)).transpose()
    }

    pub(crate) fn u32_col(&self, col: &str) -> StorageResult<u32> {
        let raw: i32 = self.get(col)?;
        i32_to_u32(raw, self.entity, col)
    }

    pub(crate) fn u16_col(&self, col: &str) -> StorageResult<u16> {
        let raw: i32 = self.get(col)?;
        i32_to_u16(raw, self.entity, col)
    }

    pub(crate) fn opt_u16(&self, col: &str) -> StorageResult<Option<u16>> {
        let raw: Option<i32> = self.get(col)?;
        raw.map(|v| i32_to_u16(v, self.entity, col)).transpose()
    }

    pub(crate) fn u8_from_i16(&self, col: &str) -> StorageResult<u8> {
        let raw: i16 = self.get(col)?;
        i16_to_u8(raw, self.entity, col)
    }

    pub(crate) fn id<T>(&self, col: &str, wrap: fn(Uuid) -> T) -> StorageResult<T> {
        self.get::<Uuid>(col).map(wrap)
    }

    pub(crate) fn opt_id<T>(&self, col: &str, wrap: fn(Uuid) -> T) -> StorageResult<Option<T>> {
        self.get::<Option<Uuid>>(col).map(|opt| opt.map(wrap))
    }

    pub(crate) fn id_vec<T>(&self, col: &str, wrap: fn(Uuid) -> T) -> StorageResult<Vec<T>> {
        let raw: Vec<Uuid> = self.get(col)?;
        Ok(raw.into_iter().map(wrap).collect())
    }
}

pub(crate) fn u64_to_i64(value: u64, field: &str) -> StorageResult<i64> {
    i64::try_from(value).map_err(|_| StorageError::InvalidInput {
        detail: format!("{field} exceeds PostgreSQL BIGINT range: {value}"),
    })
}

pub(crate) fn i64_to_u64(value: i64, field: &str) -> StorageResult<u64> {
    u64::try_from(value).map_err(|_| StorageError::Serialization {
        detail: format!("negative value {value} read for unsigned field {field}"),
    })
}

fn i64_to_u64_col(value: i64, entity: &str, col: &str) -> StorageResult<u64> {
    u64::try_from(value).map_err(|_| StorageError::Serialization {
        detail: format!("negative value {value} read for unsigned field {entity}.{col}"),
    })
}

pub(crate) fn u32_to_i32(value: u32, field: &str) -> StorageResult<i32> {
    i32::try_from(value).map_err(|_| StorageError::InvalidInput {
        detail: format!("{field} exceeds PostgreSQL INTEGER range: {value}"),
    })
}

fn i32_to_u32(value: i32, entity: &str, col: &str) -> StorageResult<u32> {
    u32::try_from(value).map_err(|_| StorageError::Serialization {
        detail: format!("negative value {value} read for unsigned field {entity}.{col}"),
    })
}

fn i32_to_u16(value: i32, entity: &str, col: &str) -> StorageResult<u16> {
    u16::try_from(value).map_err(|_| StorageError::Serialization {
        detail: format!("out-of-range value {value} read for u16 field {entity}.{col}"),
    })
}

fn i16_to_u8(value: i16, entity: &str, col: &str) -> StorageResult<u8> {
    u8::try_from(value).map_err(|_| StorageError::Serialization {
        detail: format!("out-of-range value {value} read for u8 field {entity}.{col}"),
    })
}

pub(crate) fn ttl_expiry(now: DateTime<Utc>, ttl_secs: u64) -> StorageResult<DateTime<Utc>> {
    let secs = u64_to_i64(ttl_secs, "lease_ttl_secs")?;
    now.checked_add_signed(Duration::seconds(secs))
        .ok_or_else(|| StorageError::InvalidInput {
            detail: format!("lease ttl_secs overflows timestamp: {ttl_secs}"),
        })
}

pub(crate) fn enum_to_str<T: Serialize>(value: &T, field: &str) -> StorageResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => Ok(s),
        Ok(other) => Err(StorageError::Serialization {
            detail: format!("expected string enum serialization for {field}, got {other}"),
        }),
        Err(err) => Err(StorageError::Serialization {
            detail: format!("failed to serialize {field}: {err}"),
        }),
    }
}

fn enum_from_str<T: DeserializeOwned>(raw: &str, entity: &str, col: &str) -> StorageResult<T> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).map_err(|err| {
        StorageError::Serialization {
            detail: format!("invalid enum value '{raw}' for {entity}.{col}: {err}"),
        }
    })
}

pub(crate) fn to_json_value<T: Serialize>(
    value: &T,
    field: &str,
) -> StorageResult<serde_json::Value> {
    serde_json::to_value(value).map_err(|err| StorageError::Serialization {
        detail: format!("failed to serialize {field} to JSONB: {err}"),
    })
}

fn from_json_value<T: DeserializeOwned>(
    value: serde_json::Value,
    entity: &str,
    col: &str,
) -> StorageResult<T> {
    serde_json::from_value(value).map_err(|err| StorageError::Serialization {
        detail: format!("failed to deserialize {entity}.{col} from JSONB: {err}"),
    })
}

#[derive(Serialize, Deserialize)]
struct TimeKeysetCursor {
    ts: DateTime<Utc>,
    id: Uuid,
}

#[derive(Serialize, Deserialize)]
struct NameKeysetCursor {
    name: String,
    id: Uuid,
}

pub(crate) fn encode_time_cursor(ts: DateTime<Utc>, id: Uuid) -> StorageResult<PageCursor> {
    let raw = serde_json::to_string(&TimeKeysetCursor { ts, id }).map_err(|err| {
        StorageError::Serialization {
            detail: format!("failed to encode time cursor: {err}"),
        }
    })?;
    Ok(PageCursor::new(raw))
}

pub(crate) fn decode_time_cursor(cursor: &PageCursor) -> StorageResult<(DateTime<Utc>, Uuid)> {
    let parsed: TimeKeysetCursor =
        serde_json::from_str(cursor.as_str()).map_err(|err| StorageError::InvalidInput {
            detail: format!("invalid time pagination cursor: {err}"),
        })?;
    Ok((parsed.ts, parsed.id))
}

pub(crate) fn encode_name_cursor(name: &str, id: Uuid) -> StorageResult<PageCursor> {
    let raw = serde_json::to_string(&NameKeysetCursor {
        name: name.to_owned(),
        id,
    })
    .map_err(|err| StorageError::Serialization {
        detail: format!("failed to encode name cursor: {err}"),
    })?;
    Ok(PageCursor::new(raw))
}

pub(crate) fn decode_name_cursor(cursor: &PageCursor) -> StorageResult<(String, Uuid)> {
    let parsed: NameKeysetCursor =
        serde_json::from_str(cursor.as_str()).map_err(|err| StorageError::InvalidInput {
            detail: format!("invalid name pagination cursor: {err}"),
        })?;
    Ok((parsed.name, parsed.id))
}

/// Decodes up to `limit` rows from a `LIMIT (limit + 1)` keyset query and emits a
/// `next_cursor` iff an extra lookahead row was returned.
pub(crate) fn paginate_rows<T>(
    rows: &[PgRow],
    limit: u32,
    decode: impl Fn(&PgRow) -> StorageResult<T>,
    make_cursor: impl Fn(&T) -> StorageResult<PageCursor>,
) -> StorageResult<Page<T>> {
    let page_len = limit as usize;
    let has_more = rows.len() > page_len;
    let items: Vec<T> = rows
        .iter()
        .take(page_len)
        .map(decode)
        .collect::<StorageResult<_>>()?;
    let next_cursor = if has_more {
        items.last().map(make_cursor).transpose()?
    } else {
        None
    };
    Ok(Page::new(items, next_cursor, None))
}

/// Executes a single-UUID `DELETE` statement and returns whether a row was removed.
pub(crate) async fn delete_by_uuid(
    pool: &PgPool,
    sql: &'static str,
    id: Uuid,
    entity: &'static str,
    label: impl std::fmt::Display,
) -> StorageResult<bool> {
    let res = sqlx::query(sql)
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| map_sqlx_error(e, entity, label.to_string()))?;
    Ok(res.rows_affected() > 0)
}

/// Executes a single-string-key `DELETE` statement and returns whether a row was removed.
pub(crate) async fn delete_by_str(
    pool: &PgPool,
    sql: &'static str,
    key: &str,
    entity: &'static str,
) -> StorageResult<bool> {
    let res = sqlx::query(sql)
        .bind(key)
        .execute(pool)
        .await
        .map_err(|e| map_sqlx_error(e, entity, key))?;
    Ok(res.rows_affected() > 0)
}

/// Escapes `%`, `_`, and `\` for PostgreSQL `ILIKE ... ESCAPE '\'` patterns.
#[must_use]
pub(crate) fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('%');
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out.push('%');
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn keyset_cursors_roundtrip_and_reject_malformed_tokens() {
        let now = Utc::now();
        let id = Uuid::now_v7();

        let tc = encode_time_cursor(now, id).unwrap();
        let (ts_out, id_out) = decode_time_cursor(&tc).unwrap();
        assert_eq!(ts_out, now);
        assert_eq!(id_out, id);

        let nc = encode_name_cursor("Alice Smith", id).unwrap();
        let (name_out, nid_out) = decode_name_cursor(&nc).unwrap();
        assert_eq!(name_out, "Alice Smith");
        assert_eq!(nid_out, id);

        assert!(matches!(
            decode_time_cursor(&PageCursor::new("not-json")),
            Err(StorageError::InvalidInput { .. })
        ));
        assert!(matches!(
            decode_name_cursor(&PageCursor::new("{}")),
            Err(StorageError::InvalidInput { .. })
        ));
    }

    #[test]
    fn escape_like_pattern_neutralizes_wildcards() {
        assert_eq!(
            escape_like_pattern("100%_done\\ok"),
            "%100\\%\\_done\\\\ok%"
        );
    }

    #[test]
    fn numeric_range_and_ttl_helpers_reject_overflows() {
        assert_eq!(i16_to_u8(255, "event", "edited").unwrap(), 255);
        assert!(matches!(
            i16_to_u8(-1, "event", "edited"),
            Err(StorageError::Serialization { .. })
        ));
        assert!(matches!(
            i16_to_u8(256, "event", "edited"),
            Err(StorageError::Serialization { .. })
        ));
        assert!(matches!(
            ttl_expiry(Utc::now(), u64::MAX),
            Err(StorageError::InvalidInput { .. })
        ));
    }
}
