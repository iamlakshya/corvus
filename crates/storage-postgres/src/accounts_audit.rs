#![forbid(unsafe_code)]

//! PostgreSQL persistence helpers for idempotency reservations, append-only audit logs,
//! 7-day reversible undo operations, send approvals, and outbound send rate accounting.

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId, DraftId, Page,
    PageCursor, PrincipalId,
};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder};
use storage_core::{
    AuditUndoOp, IdempotencyRecord, IdempotencyReservation, StorageError, StorageResult,
};

use crate::{
    RowReader, decode_time_cursor, encode_time_cursor, enum_to_str, map_sqlx_error, paginate_rows,
};

fn row_to_idempotency(row: &PgRow) -> StorageResult<IdempotencyRecord> {
    let r = RowReader::new(row, "idempotency_record");
    Ok(IdempotencyRecord {
        principal_id: r.id("principal_id", PrincipalId::from_uuid)?,
        operation: r.get("operation")?,
        idempotency_key: r.get("idempotency_key")?,
        request_payload_sha256: r.get("request_payload_sha256")?,
        state: r.enum_val("state")?,
        response_json: r.get("response_json")?,
        created_at: r.get("created_at")?,
        expires_at: r.get("expires_at")?,
    })
}

fn row_to_audit(row: &PgRow) -> StorageResult<AuditEntry> {
    let r = RowReader::new(row, "audit_entry");
    Ok(AuditEntry {
        id: r.id("id", AuditId::from_uuid)?,
        principal_id: r.id("principal_id", PrincipalId::from_uuid)?,
        actor_kind: r.enum_val("actor_kind")?,
        account_id: r.opt_id("account_id", AccountId::from_uuid)?,
        operation: r.get("operation")?,
        resource_kind: r.get("resource_kind")?,
        resource_id: r.get("resource_id")?,
        allowed: r.get("allowed")?,
        violated_layer: r.opt_enum("violated_layer")?,
        required_capability: r.get("required_capability")?,
        undoable: r.get("undoable")?,
        undone_at: r.get("undone_at")?,
        occurred_at: r.get("occurred_at")?,
    })
}

fn row_to_approval(row: &PgRow) -> StorageResult<ApprovalRequest> {
    let r = RowReader::new(row, "approval_request");
    Ok(ApprovalRequest {
        id: r.id("id", ApprovalId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        requested_by: r.id("requested_by", PrincipalId::from_uuid)?,
        draft_id: r.opt_id("draft_id", DraftId::from_uuid)?,
        recipients: r.get("recipients")?,
        subject: r.get("subject")?,
        payload_sha256: r.get("payload_sha256")?,
        status: r.enum_val("status")?,
        reviewed_by: r.opt_id("reviewed_by", PrincipalId::from_uuid)?,
        review_note: r.get("review_note")?,
        created_at: r.get("created_at")?,
        expires_at: r.get("expires_at")?,
        reviewed_at: r.get("reviewed_at")?,
    })
}

pub(crate) async fn reserve_idempotency(
    pool: &PgPool,
    record: &IdempotencyRecord,
    now: DateTime<Utc>,
) -> StorageResult<IdempotencyReservation> {
    let state = enum_to_str(&record.state, "idempotency_record.state")?;

    // Single-roundtrip atomic upsert on the hot path; only queries the existing row on
    // conflict with a live entry, retrying once if a concurrent sweep deleted it in between.
    for _ in 0..2 {
        let inserted = sqlx::query(
            r"
            INSERT INTO idempotency_records (
                principal_id, operation, idempotency_key, request_payload_sha256,
                state, response_json, created_at, expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (principal_id, operation, idempotency_key) DO UPDATE
            SET request_payload_sha256 = EXCLUDED.request_payload_sha256,
                state = EXCLUDED.state,
                response_json = EXCLUDED.response_json,
                created_at = EXCLUDED.created_at,
                expires_at = EXCLUDED.expires_at
            WHERE idempotency_records.expires_at <= $9
            RETURNING idempotency_key
            ",
        )
        .bind(record.principal_id.as_uuid())
        .bind(&record.operation)
        .bind(&record.idempotency_key)
        .bind(&record.request_payload_sha256)
        .bind(&state)
        .bind(&record.response_json)
        .bind(record.created_at)
        .bind(record.expires_at)
        .bind(now)
        .fetch_optional(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "idempotency_record", &record.idempotency_key))?;

        if inserted.is_some() {
            return Ok(IdempotencyReservation::Acquired);
        }

        let existing_row = sqlx::query(
            r"
            SELECT principal_id, operation, idempotency_key, request_payload_sha256,
                   state, response_json, created_at, expires_at
            FROM idempotency_records
            WHERE principal_id = $1 AND operation = $2 AND idempotency_key = $3
            ",
        )
        .bind(record.principal_id.as_uuid())
        .bind(&record.operation)
        .bind(&record.idempotency_key)
        .fetch_optional(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "idempotency_record", &record.idempotency_key))?;

        if let Some(row) = existing_row {
            return Ok(IdempotencyReservation::Existing(row_to_idempotency(&row)?));
        }
    }

    Err(StorageError::Conflict {
        detail: format!(
            "concurrent contention reserving idempotency key '{}'",
            record.idempotency_key
        ),
    })
}

pub(crate) async fn complete_idempotency(
    pool: &PgPool,
    principal_id: PrincipalId,
    operation: &str,
    idempotency_key: &str,
    response_json: &serde_json::Value,
) -> StorageResult<()> {
    let res = sqlx::query(
        r"
        UPDATE idempotency_records
        SET state = 'completed', response_json = $4
        WHERE principal_id = $1 AND operation = $2 AND idempotency_key = $3
        ",
    )
    .bind(principal_id.as_uuid())
    .bind(operation)
    .bind(idempotency_key)
    .bind(response_json)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "idempotency_record", idempotency_key))?;

    if res.rows_affected() == 0 {
        return Err(StorageError::NotFound {
            entity: "idempotency_record",
            id: format!("{principal_id}:{operation}:{idempotency_key}"),
        });
    }
    Ok(())
}

pub(crate) async fn fail_idempotency(
    pool: &PgPool,
    principal_id: PrincipalId,
    operation: &str,
    idempotency_key: &str,
) -> StorageResult<bool> {
    let res = sqlx::query(
        r"
        UPDATE idempotency_records
        SET state = 'failed'
        WHERE principal_id = $1
          AND operation = $2
          AND idempotency_key = $3
          AND state = 'in_progress'
        ",
    )
    .bind(principal_id.as_uuid())
    .bind(operation)
    .bind(idempotency_key)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "idempotency_record", idempotency_key))?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn append_audit(
    pool: &PgPool,
    entry: &AuditEntry,
    undo_op: Option<&AuditUndoOp>,
) -> StorageResult<()> {
    let actor_kind = enum_to_str(&entry.actor_kind, "audit_entry.actor_kind")?;
    let violated_layer = entry
        .violated_layer
        .as_ref()
        .map(|v| enum_to_str(v, "audit_entry.violated_layer"))
        .transpose()?;

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_sqlx_error(e, "audit_entry", entry.id.to_string()))?;

    sqlx::query(
        r"
        INSERT INTO principal_audit_log (
            id, principal_id, actor_kind, account_id, operation, resource_kind,
            resource_id, allowed, violated_layer, required_capability,
            undoable, undone_at, occurred_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ",
    )
    .bind(entry.id.as_uuid())
    .bind(entry.principal_id.as_uuid())
    .bind(&actor_kind)
    .bind(entry.account_id.map(|a| a.as_uuid()))
    .bind(&entry.operation)
    .bind(&entry.resource_kind)
    .bind(&entry.resource_id)
    .bind(entry.allowed)
    .bind(&violated_layer)
    .bind(&entry.required_capability)
    .bind(entry.undoable)
    .bind(entry.undone_at)
    .bind(entry.occurred_at)
    .execute(&mut *tx)
    .await
    .map_err(|e| map_sqlx_error(e, "audit_entry", entry.id.to_string()))?;

    if let Some(undo) = undo_op {
        sqlx::query(
            r"
            INSERT INTO audit_undo_ops (audit_id, op_kind, inverse_payload_json, expires_at)
            VALUES ($1, $2, $3, $4)
            ",
        )
        .bind(undo.audit_id.as_uuid())
        .bind(&undo.op_kind)
        .bind(&undo.inverse_payload_json)
        .bind(undo.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "audit_undo_op", undo.audit_id.to_string()))?;
    }

    tx.commit()
        .await
        .map_err(|e| map_sqlx_error(e, "audit_entry", entry.id.to_string()))?;
    Ok(())
}

pub(crate) async fn get_audit_with_undo(
    pool: &PgPool,
    id: AuditId,
) -> StorageResult<Option<(AuditEntry, Option<AuditUndoOp>)>> {
    let row = sqlx::query(
        r"
        SELECT a.id, a.principal_id, a.actor_kind, a.account_id, a.operation,
               a.resource_kind, a.resource_id, a.allowed, a.violated_layer,
               a.required_capability, a.undoable, a.undone_at, a.occurred_at,
               u.audit_id AS undo_audit_id, u.op_kind AS undo_op_kind,
               u.inverse_payload_json AS undo_payload, u.expires_at AS undo_expires_at
        FROM principal_audit_log a
        LEFT JOIN audit_undo_ops u ON u.audit_id = a.id
        WHERE a.id = $1
        ",
    )
    .bind(id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "audit_entry", id.to_string()))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let entry = row_to_audit(&row)?;
    let ur = RowReader::new(&row, "audit_undo_op");
    let undo = if let Some(audit_id) = ur.opt_id("undo_audit_id", AuditId::from_uuid)? {
        Some(AuditUndoOp {
            audit_id,
            op_kind: ur.get("undo_op_kind")?,
            inverse_payload_json: ur.get("undo_payload")?,
            expires_at: ur.get("undo_expires_at")?,
        })
    } else {
        None
    };

    Ok(Some((entry, undo)))
}

pub(crate) async fn list_audit(
    pool: &PgPool,
    principal_id: Option<PrincipalId>,
    account_id: Option<AccountId>,
    limit: u32,
    cursor: Option<&PageCursor>,
) -> StorageResult<Page<AuditEntry>> {
    if limit == 0 {
        return Ok(Page::empty());
    }
    let decoded_cursor = cursor.map(decode_time_cursor).transpose()?;
    let fetch_limit = i64::from(limit) + 1;

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT id, principal_id, actor_kind, account_id, operation, resource_kind, \
         resource_id, allowed, violated_layer, required_capability, undoable, undone_at, \
         occurred_at FROM principal_audit_log WHERE TRUE",
    );

    if let Some(pid) = principal_id {
        qb.push(" AND principal_id = ").push_bind(pid.as_uuid());
    }
    if let Some(aid) = account_id {
        qb.push(" AND account_id = ").push_bind(aid.as_uuid());
    }
    if let Some((cts, cid)) = decoded_cursor {
        qb.push(" AND (occurred_at, id) < (")
            .push_bind(cts)
            .push(", ")
            .push_bind(cid)
            .push(")");
    }
    qb.push(" ORDER BY occurred_at DESC, id DESC LIMIT ")
        .push_bind(fetch_limit);

    let rows = qb
        .build()
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "audit_entry", "list"))?;

    paginate_rows(&rows, limit, row_to_audit, |last| {
        encode_time_cursor(last.occurred_at, last.id.as_uuid())
    })
}

pub(crate) async fn mark_audit_undone(
    pool: &PgPool,
    id: AuditId,
    undone_at: DateTime<Utc>,
) -> StorageResult<bool> {
    let res = sqlx::query(
        "UPDATE principal_audit_log SET undone_at = $2 WHERE id = $1 AND undone_at IS NULL",
    )
    .bind(id.as_uuid())
    .bind(undone_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "audit_entry", id.to_string()))?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn create_approval(pool: &PgPool, request: &ApprovalRequest) -> StorageResult<()> {
    let status = enum_to_str(&request.status, "approval_request.status")?;
    sqlx::query(
        r"
        INSERT INTO send_approvals (
            id, account_id, requested_by, draft_id, recipients, subject,
            payload_sha256, status, reviewed_by, review_note,
            created_at, expires_at, reviewed_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ",
    )
    .bind(request.id.as_uuid())
    .bind(request.account_id.as_uuid())
    .bind(request.requested_by.as_uuid())
    .bind(request.draft_id.map(|d| d.as_uuid()))
    .bind(&request.recipients)
    .bind(&request.subject)
    .bind(&request.payload_sha256)
    .bind(&status)
    .bind(request.reviewed_by.map(|r| r.as_uuid()))
    .bind(&request.review_note)
    .bind(request.created_at)
    .bind(request.expires_at)
    .bind(request.reviewed_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "approval_request", request.id.to_string()))?;
    Ok(())
}

pub(crate) async fn get_approval(
    pool: &PgPool,
    id: ApprovalId,
) -> StorageResult<Option<ApprovalRequest>> {
    let row = sqlx::query(
        r"
        SELECT id, account_id, requested_by, draft_id, recipients, subject,
               payload_sha256, status, reviewed_by, review_note,
               created_at, expires_at, reviewed_at
        FROM send_approvals
        WHERE id = $1
        ",
    )
    .bind(id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "approval_request", id.to_string()))?;
    row.as_ref().map(row_to_approval).transpose()
}

pub(crate) async fn list_approvals(
    pool: &PgPool,
    status: Option<ApprovalStatus>,
    account_id: Option<AccountId>,
    limit: u32,
    cursor: Option<&PageCursor>,
) -> StorageResult<Page<ApprovalRequest>> {
    if limit == 0 {
        return Ok(Page::empty());
    }
    let decoded_cursor = cursor.map(decode_time_cursor).transpose()?;
    let fetch_limit = i64::from(limit) + 1;

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT id, account_id, requested_by, draft_id, recipients, subject, payload_sha256, \
         status, reviewed_by, review_note, created_at, expires_at, reviewed_at \
         FROM send_approvals WHERE TRUE",
    );

    if let Some(st) = status {
        let st_str = enum_to_str(&st, "approval_request.status")?;
        qb.push(" AND status = ").push_bind(st_str);
    }
    if let Some(aid) = account_id {
        qb.push(" AND account_id = ").push_bind(aid.as_uuid());
    }
    if let Some((cts, cid)) = decoded_cursor {
        qb.push(" AND (created_at, id) < (")
            .push_bind(cts)
            .push(", ")
            .push_bind(cid)
            .push(")");
    }
    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ")
        .push_bind(fetch_limit);

    let rows = qb
        .build()
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "approval_request", "list"))?;

    paginate_rows(&rows, limit, row_to_approval, |last| {
        encode_time_cursor(last.created_at, last.id.as_uuid())
    })
}

pub(crate) async fn update_approval_status(
    pool: &PgPool,
    id: ApprovalId,
    expected_status: ApprovalStatus,
    new_status: ApprovalStatus,
    reviewed_by: Option<PrincipalId>,
    review_note: Option<&str>,
    reviewed_at: DateTime<Utc>,
) -> StorageResult<bool> {
    let expected_str = enum_to_str(&expected_status, "approval_request.expected_status")?;
    let new_str = enum_to_str(&new_status, "approval_request.new_status")?;

    let res = sqlx::query(
        r"
        UPDATE send_approvals
        SET status = $3,
            reviewed_by = $4,
            review_note = $5,
            reviewed_at = $6
        WHERE id = $1 AND status = $2
        ",
    )
    .bind(id.as_uuid())
    .bind(&expected_str)
    .bind(&new_str)
    .bind(reviewed_by.map(|p| p.as_uuid()))
    .bind(review_note)
    .bind(reviewed_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "approval_request", id.to_string()))?;

    Ok(res.rows_affected() > 0)
}

pub(crate) async fn count_recent_sends(
    pool: &PgPool,
    principal_id: PrincipalId,
    since: DateTime<Utc>,
) -> StorageResult<u32> {
    let count: i64 = sqlx::query_scalar(
        r"
        SELECT COUNT(*)
        FROM principal_audit_log
        WHERE principal_id = $1
          AND allowed = TRUE
          AND occurred_at >= $2
          AND (
              required_capability = 'mail:send'
              OR operation IN (
                  'mail:send', 'mail.send', 'mail.send_message', 'mail.send_draft',
                  'messages.send', 'drafts.send', 'send_message', 'send_draft', 'send'
              )
          )
        ",
    )
    .bind(principal_id.as_uuid())
    .bind(since)
    .fetch_one(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "audit_entry", principal_id.to_string()))?;

    u32::try_from(count).map_err(|_| StorageError::Serialization {
        detail: format!("send count {count} exceeds u32 range"),
    })
}
