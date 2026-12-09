use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId, Page, PageCursor,
    PrincipalId,
};
use sqlx::sqlite::SqliteRow;
use sqlx::{QueryBuilder, Sqlite, SqlitePool};
use storage_core::{
    AuditUndoOp, IdempotencyRecord, IdempotencyReservation, IdempotencyState, StorageError,
    StorageResult,
};

use crate::codec::{
    KeysetCursor, enum_tag, fmt_opt_ts, fmt_ts, from_json, i64_to_u32, map_sqlx, parse_enum_tag,
    parse_id, parse_opt_ts, parse_ts, to_json,
};
use crate::db::{
    KeysetOrder, begin_immediate, finish_keyset_page, push_keyset_pagination, row_get,
};

pub(crate) async fn reserve_idempotency(
    pool: &SqlitePool,
    record: &IdempotencyRecord,
    now: DateTime<Utc>,
) -> StorageResult<IdempotencyReservation> {
    let mut tx = begin_immediate(pool).await?;
    let pid = record.principal_id.to_string();
    let now_s = fmt_ts(now);

    sqlx::query(
        "DELETE FROM idempotency_records
         WHERE principal_id = ?1 AND operation = ?2 AND idempotency_key = ?3 AND expires_at <= ?4",
    )
    .bind(&pid)
    .bind(&record.operation)
    .bind(&record.idempotency_key)
    .bind(&now_s)
    .execute(&mut *tx)
    .await
    .map_err(map_sqlx)?;

    let state_tag = enum_tag(&record.state)?;
    let resp_json = record.response_json.as_ref().map(to_json).transpose()?;
    let inserted = sqlx::query(
        "INSERT OR IGNORE INTO idempotency_records
         (principal_id, operation, idempotency_key, request_payload_sha256, state, response_json, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(&pid)
    .bind(&record.operation)
    .bind(&record.idempotency_key)
    .bind(&record.request_payload_sha256)
    .bind(state_tag)
    .bind(resp_json)
    .bind(fmt_ts(record.created_at))
    .bind(fmt_ts(record.expires_at))
    .execute(&mut *tx)
    .await
    .map_err(map_sqlx)?;

    if inserted.rows_affected() == 1 {
        tx.commit().await.map_err(map_sqlx)?;
        return Ok(IdempotencyReservation::Acquired);
    }

    let row = sqlx::query(
        "SELECT principal_id, operation, idempotency_key, request_payload_sha256, state, response_json, created_at, expires_at
         FROM idempotency_records
         WHERE principal_id = ?1 AND operation = ?2 AND idempotency_key = ?3",
    )
    .bind(&pid)
    .bind(&record.operation)
    .bind(&record.idempotency_key)
    .fetch_one(&mut *tx)
    .await
    .map_err(map_sqlx)?;
    tx.commit().await.map_err(map_sqlx)?;

    Ok(IdempotencyReservation::Existing(decode_idempotency_row(
        &row,
    )?))
}

pub(crate) async fn complete_idempotency(
    pool: &SqlitePool,
    principal_id: PrincipalId,
    operation: &str,
    idempotency_key: &str,
    response_json: &serde_json::Value,
) -> StorageResult<()> {
    let encoded = to_json(response_json)?;
    let res = sqlx::query(
        "UPDATE idempotency_records
         SET state = 'completed', response_json = ?4
         WHERE principal_id = ?1 AND operation = ?2 AND idempotency_key = ?3",
    )
    .bind(principal_id.to_string())
    .bind(operation)
    .bind(idempotency_key)
    .bind(encoded)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    if res.rows_affected() == 0 {
        return Err(StorageError::NotFound {
            entity: "idempotency_record",
            id: format!("{principal_id}:{operation}:{idempotency_key}"),
        });
    }
    Ok(())
}

pub(crate) async fn fail_idempotency(
    pool: &SqlitePool,
    principal_id: PrincipalId,
    operation: &str,
    idempotency_key: &str,
) -> StorageResult<bool> {
    let res = sqlx::query(
        "UPDATE idempotency_records
         SET state = 'failed'
         WHERE principal_id = ?1 AND operation = ?2 AND idempotency_key = ?3 AND state = 'in_progress'",
    )
    .bind(principal_id.to_string())
    .bind(operation)
    .bind(idempotency_key)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn append_audit(
    pool: &SqlitePool,
    entry: &AuditEntry,
    undo_op: Option<&AuditUndoOp>,
) -> StorageResult<()> {
    let mut tx = begin_immediate(pool).await?;
    let payload_json = to_json(entry)?;
    sqlx::query(
        "INSERT INTO audit_log
         (id, principal_id, account_id, operation, required_capability, allowed, undoable, undone_at, occurred_at, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(entry.id.to_string())
    .bind(entry.principal_id.to_string())
    .bind(entry.account_id.map(|a| a.to_string()))
    .bind(&entry.operation)
    .bind(&entry.required_capability)
    .bind(i32::from(entry.allowed))
    .bind(i32::from(entry.undoable))
    .bind(fmt_opt_ts(entry.undone_at))
    .bind(fmt_ts(entry.occurred_at))
    .bind(payload_json)
    .execute(&mut *tx)
    .await
    .map_err(map_sqlx)?;

    if let Some(undo) = undo_op {
        let inv_json = to_json(&undo.inverse_payload_json)?;
        sqlx::query(
            "INSERT INTO audit_undo_ops (audit_id, op_kind, inverse_payload_json, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(undo.audit_id.to_string())
        .bind(&undo.op_kind)
        .bind(inv_json)
        .bind(fmt_ts(undo.expires_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
    }

    tx.commit().await.map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_audit_with_undo(
    pool: &SqlitePool,
    id: AuditId,
) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>> {
    let row = sqlx::query(
        "SELECT a.payload_json, a.undone_at, u.op_kind, u.inverse_payload_json, u.expires_at
         FROM audit_log a
         LEFT JOIN audit_undo_ops u ON u.audit_id = a.id
         WHERE a.id = ?1",
    )
    .bind(id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;

    let Some(row) = row else {
        return Ok(None);
    };
    let entry = decode_audit_row(&row)?;
    let op_kind: Option<String> = row_get(&row, "op_kind")?;
    let undo = if let Some(kind) = op_kind {
        let inv_raw: String = row_get(&row, "inverse_payload_json")?;
        let exp_raw: String = row_get(&row, "expires_at")?;
        Some(AuditUndoOp {
            audit_id: entry.id,
            op_kind: kind,
            inverse_payload_json: from_json(&inv_raw)?,
            expires_at: parse_ts(&exp_raw)?,
        })
    } else {
        None
    };
    Ok(Some((entry, undo)))
}

pub(crate) async fn list_audit(
    pool: &SqlitePool,
    principal_id: Option<PrincipalId>,
    account_id: Option<AccountId>,
    limit: u32,
    cursor: Option<&PageCursor>,
) -> StorageResult<Page<AuditEntry>> {
    if limit == 0 {
        return Ok(Page::empty());
    }
    let decoded_cursor = cursor.map(KeysetCursor::decode).transpose()?;
    let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
        "SELECT payload_json, undone_at, occurred_at, id FROM audit_log WHERE 1=1",
    );
    if let Some(pid) = principal_id {
        qb.push(" AND principal_id = ").push_bind(pid.to_string());
    }
    if let Some(aid) = account_id {
        qb.push(" AND account_id = ").push_bind(aid.to_string());
    }
    push_keyset_pagination(
        &mut qb,
        "occurred_at",
        "id",
        KeysetOrder::Desc,
        decoded_cursor,
        limit,
    );

    let rows = qb.build().fetch_all(pool).await.map_err(map_sqlx)?;
    finish_keyset_page(rows, limit, "occurred_at", "id", decode_audit_row)
}

pub(crate) async fn mark_audit_undone(
    pool: &SqlitePool,
    id: AuditId,
    undone_at: DateTime<Utc>,
) -> StorageResult<bool> {
    let res = sqlx::query(
        "UPDATE audit_log SET undone_at = ?2 WHERE id = ?1 AND undoable = 1 AND undone_at IS NULL",
    )
    .bind(id.to_string())
    .bind(fmt_ts(undone_at))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn create_approval(
    pool: &SqlitePool,
    request: &ApprovalRequest,
) -> StorageResult<()> {
    let status = enum_tag(&request.status)?;
    let payload_json = to_json(request)?;
    sqlx::query(
        "INSERT INTO send_approvals
         (id, account_id, requested_by, status, reviewed_by, review_note, created_at, reviewed_at, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(request.id.to_string())
    .bind(request.account_id.to_string())
    .bind(request.requested_by.to_string())
    .bind(status)
    .bind(request.reviewed_by.map(|p| p.to_string()))
    .bind(&request.review_note)
    .bind(fmt_ts(request.created_at))
    .bind(fmt_opt_ts(request.reviewed_at))
    .bind(payload_json)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_approval(
    pool: &SqlitePool,
    id: ApprovalId,
) -> StorageResult<Option<ApprovalRequest>> {
    let row = sqlx::query(
        "SELECT payload_json, status, reviewed_by, review_note, reviewed_at
         FROM send_approvals WHERE id = ?1",
    )
    .bind(id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;
    row.as_ref().map(decode_approval_row).transpose()
}

pub(crate) async fn list_approvals(
    pool: &SqlitePool,
    status: Option<ApprovalStatus>,
    account_id: Option<AccountId>,
    limit: u32,
    cursor: Option<&PageCursor>,
) -> StorageResult<Page<ApprovalRequest>> {
    if limit == 0 {
        return Ok(Page::empty());
    }
    let decoded_cursor = cursor.map(KeysetCursor::decode).transpose()?;
    let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
        "SELECT payload_json, status, reviewed_by, review_note, reviewed_at, created_at, id
         FROM send_approvals WHERE 1=1",
    );
    if let Some(st) = status {
        qb.push(" AND status = ").push_bind(enum_tag(&st)?);
    }
    if let Some(aid) = account_id {
        qb.push(" AND account_id = ").push_bind(aid.to_string());
    }
    push_keyset_pagination(
        &mut qb,
        "created_at",
        "id",
        KeysetOrder::Desc,
        decoded_cursor,
        limit,
    );

    let rows = qb.build().fetch_all(pool).await.map_err(map_sqlx)?;
    finish_keyset_page(rows, limit, "created_at", "id", decode_approval_row)
}

pub(crate) async fn update_approval_status(
    pool: &SqlitePool,
    id: ApprovalId,
    expected_status: ApprovalStatus,
    new_status: ApprovalStatus,
    reviewed_by: Option<PrincipalId>,
    review_note: Option<&str>,
    reviewed_at: DateTime<Utc>,
) -> StorageResult<bool> {
    let res = sqlx::query(
        "UPDATE send_approvals
         SET status = ?3, reviewed_by = ?4, review_note = ?5, reviewed_at = ?6
         WHERE id = ?1 AND status = ?2",
    )
    .bind(id.to_string())
    .bind(enum_tag(&expected_status)?)
    .bind(enum_tag(&new_status)?)
    .bind(reviewed_by.map(|p| p.to_string()))
    .bind(review_note)
    .bind(fmt_ts(reviewed_at))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn count_recent_sends(
    pool: &SqlitePool,
    principal_id: PrincipalId,
    since: DateTime<Utc>,
) -> StorageResult<u32> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log
         WHERE principal_id = ?1
           AND allowed = 1
           AND occurred_at >= ?2
           AND (
               required_capability = 'mail:send'
               OR operation IN ('mail.send', 'mail.send_message', 'mail.send_draft', 'send', 'send_message', 'send_draft')
           )",
    )
    .bind(principal_id.to_string())
    .bind(fmt_ts(since))
    .fetch_one(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(i64_to_u32(count))
}

fn decode_audit_row(row: &SqliteRow) -> StorageResult<AuditEntry> {
    let payload: String = row_get(row, "payload_json")?;
    let undone_at: Option<String> = row_get(row, "undone_at")?;
    let mut entry: AuditEntry = from_json(&payload)?;
    entry.undone_at = parse_opt_ts(undone_at)?;
    Ok(entry)
}

fn decode_idempotency_row(row: &SqliteRow) -> StorageResult<IdempotencyRecord> {
    let pid_str: String = row_get(row, "principal_id")?;
    let state_str: String = row_get(row, "state")?;
    let resp_raw: Option<String> = row_get(row, "response_json")?;
    let created_raw: String = row_get(row, "created_at")?;
    let expires_raw: String = row_get(row, "expires_at")?;
    Ok(IdempotencyRecord {
        principal_id: parse_id(&pid_str)?,
        operation: row_get(row, "operation")?,
        idempotency_key: row_get(row, "idempotency_key")?,
        request_payload_sha256: row_get(row, "request_payload_sha256")?,
        state: parse_enum_tag::<IdempotencyState>(&state_str)?,
        response_json: resp_raw.as_deref().map(from_json).transpose()?,
        created_at: parse_ts(&created_raw)?,
        expires_at: parse_ts(&expires_raw)?,
    })
}

fn decode_approval_row(row: &SqliteRow) -> StorageResult<ApprovalRequest> {
    let payload: String = row_get(row, "payload_json")?;
    let status_str: String = row_get(row, "status")?;
    let reviewed_by: Option<String> = row_get(row, "reviewed_by")?;
    let review_note: Option<String> = row_get(row, "review_note")?;
    let reviewed_at: Option<String> = row_get(row, "reviewed_at")?;
    let mut req: ApprovalRequest = from_json(&payload)?;
    req.status = parse_enum_tag(&status_str)?;
    req.reviewed_by = reviewed_by.as_deref().map(parse_id).transpose()?;
    req.review_note = review_note;
    req.reviewed_at = parse_opt_ts(reviewed_at)?;
    Ok(req)
}
