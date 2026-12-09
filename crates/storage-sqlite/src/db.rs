use core_model::Page;
use serde::de::DeserializeOwned;
use sqlx::sqlite::SqliteRow;
use sqlx::{Decode, QueryBuilder, Row, Sqlite, SqlitePool, Transaction, Type};
use storage_core::StorageResult;

use crate::codec::{KeysetCursor, from_json, map_sqlx};

/// Starts a SQLite `BEGIN IMMEDIATE` write transaction so the RESERVED lock is acquired
/// up-front (honoring `busy_timeout` and preventing WAL read-to-write `SQLITE_BUSY` deadlocks).
pub(crate) async fn begin_immediate(pool: &SqlitePool) -> StorageResult<Transaction<'_, Sqlite>> {
    pool.begin_with("BEGIN IMMEDIATE").await.map_err(map_sqlx)
}

/// Extracts a typed column from a `SqliteRow`, mapping `sqlx::Error` into `StorageError`.
pub(crate) fn row_get<'r, T>(row: &'r SqliteRow, col: &str) -> StorageResult<T>
where
    T: Decode<'r, Sqlite> + Type<Sqlite>,
{
    row.try_get(col).map_err(map_sqlx)
}

/// Executes a `SELECT payload_json ... WHERE <col> = ?1` query and deserializes an optional record.
pub(crate) async fn fetch_json_opt<T: DeserializeOwned>(
    pool: &SqlitePool,
    sql: &'static str,
    key: &str,
) -> StorageResult<Option<T>> {
    let row: Option<String> = sqlx::query_scalar(sql)
        .bind(key)
        .fetch_optional(pool)
        .await
        .map_err(map_sqlx)?;
    row.as_deref().map(from_json).transpose()
}

/// Executes a parameterless `SELECT payload_json ...` query and deserializes all rows.
pub(crate) async fn fetch_json_all<T: DeserializeOwned>(
    pool: &SqlitePool,
    sql: &'static str,
) -> StorageResult<Vec<T>> {
    let rows: Vec<String> = sqlx::query_scalar(sql)
        .fetch_all(pool)
        .await
        .map_err(map_sqlx)?;
    rows.iter().map(|r| from_json(r)).collect()
}

/// Executes a single-key `SELECT payload_json ... WHERE <col> = ?1 ...` query and deserializes all rows.
pub(crate) async fn fetch_json_by_key<T: DeserializeOwned>(
    pool: &SqlitePool,
    sql: &'static str,
    key: &str,
) -> StorageResult<Vec<T>> {
    let rows: Vec<String> = sqlx::query_scalar(sql)
        .bind(key)
        .fetch_all(pool)
        .await
        .map_err(map_sqlx)?;
    rows.iter().map(|r| from_json(r)).collect()
}

/// Executes a `DELETE FROM <table> WHERE <col> = ?1` statement and returns whether a row was removed.
pub(crate) async fn delete_by_key(
    pool: &SqlitePool,
    sql: &'static str,
    key: &str,
) -> StorageResult<bool> {
    let res = sqlx::query(sql)
        .bind(key)
        .execute(pool)
        .await
        .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

/// Appends ` AND <col> IN (?, ?, ...)` when `values` is non-empty.
pub(crate) fn push_in_clause<T: ToString>(qb: &mut QueryBuilder<Sqlite>, col: &str, values: &[T]) {
    if values.is_empty() {
        return;
    }
    qb.push(" AND ").push(col).push(" IN (");
    let mut sep = qb.separated(", ");
    for val in values {
        sep.push_bind(val.to_string());
    }
    qb.push(")");
}

/// Sort direction for composite `(sort_col, id_col)` keyset pagination.
#[derive(Debug, Clone, Copy)]
pub(crate) enum KeysetOrder {
    Asc,
    Desc,
}

/// Appends the keyset seek predicate, `ORDER BY`, and `LIMIT (limit + 1)` to `qb`.
pub(crate) fn push_keyset_pagination(
    qb: &mut QueryBuilder<Sqlite>,
    sort_col: &str,
    id_col: &str,
    order: KeysetOrder,
    cursor: Option<KeysetCursor>,
    limit: u32,
) {
    let (cmp, dir) = match order {
        KeysetOrder::Asc => (">", "ASC"),
        KeysetOrder::Desc => ("<", "DESC"),
    };
    if let Some(cur) = cursor {
        qb.push(" AND (")
            .push(sort_col)
            .push(" ")
            .push(cmp)
            .push(" ")
            .push_bind(cur.k.clone())
            .push(" OR (")
            .push(sort_col)
            .push(" = ")
            .push_bind(cur.k)
            .push(" AND ")
            .push(id_col)
            .push(" ")
            .push(cmp)
            .push(" ")
            .push_bind(cur.id)
            .push("))");
    }
    qb.push(" ORDER BY ")
        .push(sort_col)
        .push(" ")
        .push(dir)
        .push(", ")
        .push(id_col)
        .push(" ")
        .push(dir)
        .push(" LIMIT ")
        .push_bind(i64::from(limit) + 1);
}

/// Materializes a [`Page`] from a `limit + 1` keyset query result set.
pub(crate) fn finish_keyset_page<T, F>(
    rows: Vec<SqliteRow>,
    limit: u32,
    sort_col: &str,
    id_col: &str,
    mut decode: F,
) -> StorageResult<Page<T>>
where
    F: FnMut(&SqliteRow) -> StorageResult<T>,
{
    let take = limit as usize;
    let has_more = rows.len() > take;
    let mut items = Vec::with_capacity(rows.len().min(take));
    let mut last_key = None;
    for row in rows.into_iter().take(take) {
        let sort_k: String = row_get(&row, sort_col)?;
        let id_str: String = row_get(&row, id_col)?;
        items.push(decode(&row)?);
        last_key = Some((sort_k, id_str));
    }
    let next_cursor = if has_more {
        last_key
            .map(|(k, id)| KeysetCursor::encode(k, id))
            .transpose()?
    } else {
        None
    };
    Ok(Page::new(items, next_cursor, None))
}

/// Decodes a `payload_json` column directly into `T`.
pub(crate) fn decode_payload_json<T: DeserializeOwned>(row: &SqliteRow) -> StorageResult<T> {
    let payload: String = row_get(row, "payload_json")?;
    from_json(&payload)
}
