//! PostgreSQL persistence helpers for sync checkpoints, fenced [`SyncLease`] coordination
//! preserving wakeup sequences across release, and `FOR UPDATE SKIP LOCKED` multi-worker
//! [`ScheduledAutomation`] claiming.

use chrono::{DateTime, Utc};
use core_model::{AccountId, ResourceDomain};
use sqlx::PgPool;
use sqlx::postgres::PgRow;
use storage_core::{
    AutomationState, ScheduledAutomation, StorageResult, SyncCheckpoint, SyncLease,
};
use uuid::Uuid;

use crate::{
    RowReader, enum_to_str, i64_to_u64, map_sqlx_error, ttl_expiry, u32_to_i32, u64_to_i64,
};

/// SQL CTE used by [`storage_core::WorkflowAndLeaseStore::claim_due_automations`] for lock-free multi-worker claiming.
pub const CLAIM_DUE_AUTOMATIONS_SQL: &str = r"
WITH due AS (
    SELECT id
    FROM scheduled_automations
    WHERE (
        (state = 'pending' AND run_at <= $1)
        OR (state = 'claimed' AND claim_expires_at IS NOT NULL AND claim_expires_at <= $1)
    )
      AND (max_attempts = 0 OR attempt < max_attempts)
    ORDER BY run_at ASC, id ASC
    FOR UPDATE SKIP LOCKED
    LIMIT $2
)
UPDATE scheduled_automations sa
SET state = 'claimed',
    attempt = sa.attempt + 1,
    claim_token = $3 || ':' || sa.id,
    claim_expires_at = $4,
    updated_at = $1
FROM due
WHERE sa.id = due.id
RETURNING sa.id, sa.account_id, sa.kind, sa.state, sa.run_at, sa.payload_json,
          sa.attempt, sa.max_attempts, sa.claim_token, sa.claim_expires_at,
          sa.last_error, sa.created_at, sa.updated_at
";

fn row_to_sync_lease(row: &PgRow) -> StorageResult<SyncLease> {
    let r = RowReader::new(row, "sync_lease");
    Ok(SyncLease {
        account_id: r.id("account_id", AccountId::from_uuid)?,
        domain: r.enum_val("domain")?,
        holder_id: r.get("holder_id")?,
        lease_epoch: r.u64_col("lease_epoch")?,
        expires_at: r.get("expires_at")?,
        pending_wakeup_seq: r.u64_col("pending_wakeup_seq")?,
        processed_wakeup_seq: r.u64_col("processed_wakeup_seq")?,
    })
}

fn row_to_automation(row: &PgRow) -> StorageResult<ScheduledAutomation> {
    let r = RowReader::new(row, "scheduled_automation");
    Ok(ScheduledAutomation {
        id: r.get("id")?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        kind: r.enum_val("kind")?,
        state: r.enum_val("state")?,
        run_at: r.get("run_at")?,
        payload_json: r.get("payload_json")?,
        attempt: r.u32_col("attempt")?,
        max_attempts: r.u32_col("max_attempts")?,
        claim_token: r.get("claim_token")?,
        claim_expires_at: r.get("claim_expires_at")?,
        last_error: r.get("last_error")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

pub(crate) async fn get_sync_checkpoint(
    pool: &PgPool,
    account_id: AccountId,
    domain: ResourceDomain,
    scope_key: &str,
) -> StorageResult<Option<SyncCheckpoint>> {
    let domain_str = enum_to_str(&domain, "sync_checkpoint.domain")?;
    let row = sqlx::query(
        r"
        SELECT account_id, domain, scope_key, cursor, updated_at
        FROM sync_checkpoints
        WHERE account_id = $1 AND domain = $2 AND scope_key = $3
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&domain_str)
    .bind(scope_key)
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sync_checkpoint", scope_key))?;

    let Some(row) = row else {
        return Ok(None);
    };
    let r = RowReader::new(&row, "sync_checkpoint");
    Ok(Some(SyncCheckpoint {
        account_id: r.id("account_id", AccountId::from_uuid)?,
        domain: r.enum_val("domain")?,
        scope_key: r.get("scope_key")?,
        cursor: r.get("cursor")?,
        updated_at: r.get("updated_at")?,
    }))
}

pub(crate) async fn upsert_sync_checkpoint(
    pool: &PgPool,
    checkpoint: &SyncCheckpoint,
) -> StorageResult<()> {
    let domain_str = enum_to_str(&checkpoint.domain, "sync_checkpoint.domain")?;
    sqlx::query(
        r"
        INSERT INTO sync_checkpoints (account_id, domain, scope_key, cursor, updated_at)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (account_id, domain, scope_key) DO UPDATE
        SET cursor = EXCLUDED.cursor,
            updated_at = EXCLUDED.updated_at
        ",
    )
    .bind(checkpoint.account_id.as_uuid())
    .bind(&domain_str)
    .bind(&checkpoint.scope_key)
    .bind(&checkpoint.cursor)
    .bind(checkpoint.updated_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sync_checkpoint", &checkpoint.scope_key))?;
    Ok(())
}

pub(crate) async fn delete_sync_checkpoint(
    pool: &PgPool,
    account_id: AccountId,
    domain: ResourceDomain,
    scope_key: &str,
) -> StorageResult<bool> {
    let domain_str = enum_to_str(&domain, "sync_checkpoint.domain")?;
    let res = sqlx::query(
        "DELETE FROM sync_checkpoints WHERE account_id = $1 AND domain = $2 AND scope_key = $3",
    )
    .bind(account_id.as_uuid())
    .bind(&domain_str)
    .bind(scope_key)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sync_checkpoint", scope_key))?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn acquire_sync_lease(
    pool: &PgPool,
    account_id: AccountId,
    domain: ResourceDomain,
    holder_id: &str,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> StorageResult<Option<SyncLease>> {
    let domain_str = enum_to_str(&domain, "sync_lease.domain")?;
    let expires_at = ttl_expiry(now, ttl_secs)?;

    let row = sqlx::query(
        r"
        INSERT INTO sync_leases (
            account_id, domain, holder_id, lease_epoch, expires_at,
            pending_wakeup_seq, processed_wakeup_seq
        )
        VALUES ($1, $2, $3, 1, $4, 0, 0)
        ON CONFLICT (account_id, domain) DO UPDATE
        SET holder_id = EXCLUDED.holder_id,
            lease_epoch = sync_leases.lease_epoch + 1,
            expires_at = EXCLUDED.expires_at
        WHERE sync_leases.expires_at <= $5
        RETURNING account_id, domain, holder_id, lease_epoch, expires_at,
                  pending_wakeup_seq, processed_wakeup_seq
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&domain_str)
    .bind(holder_id)
    .bind(expires_at)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sync_lease", account_id.to_string()))?;

    row.as_ref().map(row_to_sync_lease).transpose()
}

pub(crate) async fn renew_sync_lease(
    pool: &PgPool,
    account_id: AccountId,
    domain: ResourceDomain,
    holder_id: &str,
    lease_epoch: u64,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> StorageResult<Option<SyncLease>> {
    let domain_str = enum_to_str(&domain, "sync_lease.domain")?;
    let epoch_i64 = u64_to_i64(lease_epoch, "sync_lease.lease_epoch")?;
    let expires_at = ttl_expiry(now, ttl_secs)?;

    let row = sqlx::query(
        r"
        UPDATE sync_leases
        SET expires_at = $5
        WHERE account_id = $1
          AND domain = $2
          AND holder_id = $3
          AND lease_epoch = $4
          AND expires_at > $6
        RETURNING account_id, domain, holder_id, lease_epoch, expires_at,
                  pending_wakeup_seq, processed_wakeup_seq
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&domain_str)
    .bind(holder_id)
    .bind(epoch_i64)
    .bind(expires_at)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sync_lease", account_id.to_string()))?;

    row.as_ref().map(row_to_sync_lease).transpose()
}

pub(crate) async fn release_sync_lease(
    pool: &PgPool,
    account_id: AccountId,
    domain: ResourceDomain,
    holder_id: &str,
    lease_epoch: u64,
) -> StorageResult<bool> {
    let domain_str = enum_to_str(&domain, "sync_lease.domain")?;
    let epoch_i64 = u64_to_i64(lease_epoch, "sync_lease.lease_epoch")?;

    // Expire in-place rather than deleting the row so pending_wakeup_seq and
    // processed_wakeup_seq are strictly preserved across lease handoffs.
    let res = sqlx::query(
        r"
        UPDATE sync_leases
        SET expires_at = TO_TIMESTAMP(0),
            holder_id = ''
        WHERE account_id = $1
          AND domain = $2
          AND holder_id = $3
          AND lease_epoch = $4
          AND lease_epoch > 0
          AND expires_at > TO_TIMESTAMP(0)
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&domain_str)
    .bind(holder_id)
    .bind(epoch_i64)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sync_lease", account_id.to_string()))?;

    Ok(res.rows_affected() > 0)
}

pub(crate) async fn bump_wakeup_seq(
    pool: &PgPool,
    account_id: AccountId,
    domain: ResourceDomain,
) -> StorageResult<u64> {
    let domain_str = enum_to_str(&domain, "sync_lease.domain")?;
    let seq: i64 = sqlx::query_scalar(
        r"
        INSERT INTO sync_leases (
            account_id, domain, holder_id, lease_epoch, expires_at,
            pending_wakeup_seq, processed_wakeup_seq
        )
        VALUES ($1, $2, '', 0, TO_TIMESTAMP(0), 1, 0)
        ON CONFLICT (account_id, domain) DO UPDATE
        SET pending_wakeup_seq = sync_leases.pending_wakeup_seq + 1
        RETURNING pending_wakeup_seq
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&domain_str)
    .fetch_one(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sync_lease", account_id.to_string()))?;

    i64_to_u64(seq, "sync_lease.pending_wakeup_seq")
}

pub(crate) async fn list_pending_wakeups(
    pool: &PgPool,
    domain: ResourceDomain,
) -> StorageResult<Vec<AccountId>> {
    let domain_str = enum_to_str(&domain, "sync_lease.domain")?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        r"
        SELECT account_id FROM sync_leases
        WHERE domain = $1 AND pending_wakeup_seq > processed_wakeup_seq
        ",
    )
    .bind(&domain_str)
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sync_lease", domain_str))?;
    Ok(ids.into_iter().map(AccountId::from_uuid).collect())
}

pub(crate) async fn ack_wakeup_seq(
    pool: &PgPool,
    account_id: AccountId,
    domain: ResourceDomain,
    lease_epoch: u64,
    processed_seq: u64,
) -> StorageResult<bool> {
    let domain_str = enum_to_str(&domain, "sync_lease.domain")?;
    let epoch_i64 = u64_to_i64(lease_epoch, "sync_lease.lease_epoch")?;
    let seq_i64 = u64_to_i64(processed_seq, "sync_lease.processed_wakeup_seq")?;

    let res = sqlx::query(
        r"
        UPDATE sync_leases
        SET processed_wakeup_seq = GREATEST(processed_wakeup_seq, $4)
        WHERE account_id = $1
          AND domain = $2
          AND lease_epoch = $3
          AND lease_epoch > 0
          AND expires_at > TO_TIMESTAMP(0)
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&domain_str)
    .bind(epoch_i64)
    .bind(seq_i64)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sync_lease", account_id.to_string()))?;

    Ok(res.rows_affected() > 0)
}

pub(crate) async fn enqueue_automation(
    pool: &PgPool,
    job: &ScheduledAutomation,
) -> StorageResult<()> {
    let kind = enum_to_str(&job.kind, "scheduled_automation.kind")?;
    let state = enum_to_str(&job.state, "scheduled_automation.state")?;
    let attempt = u32_to_i32(job.attempt, "scheduled_automation.attempt")?;
    let max_attempts = u32_to_i32(job.max_attempts, "scheduled_automation.max_attempts")?;

    sqlx::query(
        r"
        INSERT INTO scheduled_automations (
            id, account_id, kind, state, run_at, payload_json, attempt,
            max_attempts, claim_token, claim_expires_at, last_error,
            created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (id) DO UPDATE
        SET account_id = EXCLUDED.account_id,
            kind = EXCLUDED.kind,
            state = EXCLUDED.state,
            run_at = EXCLUDED.run_at,
            payload_json = EXCLUDED.payload_json,
            attempt = EXCLUDED.attempt,
            max_attempts = EXCLUDED.max_attempts,
            claim_token = EXCLUDED.claim_token,
            claim_expires_at = EXCLUDED.claim_expires_at,
            last_error = EXCLUDED.last_error,
            updated_at = EXCLUDED.updated_at
        ",
    )
    .bind(&job.id)
    .bind(job.account_id.as_uuid())
    .bind(&kind)
    .bind(&state)
    .bind(job.run_at)
    .bind(&job.payload_json)
    .bind(attempt)
    .bind(max_attempts)
    .bind(&job.claim_token)
    .bind(job.claim_expires_at)
    .bind(&job.last_error)
    .bind(job.created_at)
    .bind(job.updated_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "scheduled_automation", &job.id))?;
    Ok(())
}

pub(crate) async fn get_automation(
    pool: &PgPool,
    id: &str,
) -> StorageResult<Option<ScheduledAutomation>> {
    let row = sqlx::query(
        r"
        SELECT id, account_id, kind, state, run_at, payload_json, attempt,
               max_attempts, claim_token, claim_expires_at, last_error,
               created_at, updated_at
        FROM scheduled_automations
        WHERE id = $1
        ",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "scheduled_automation", id))?;
    row.as_ref().map(row_to_automation).transpose()
}

pub(crate) async fn list_automations(
    pool: &PgPool,
    account_id: AccountId,
    states: &[AutomationState],
) -> StorageResult<Vec<ScheduledAutomation>> {
    let states = states
        .iter()
        .map(|state| enum_to_str(state, "automation.state"))
        .collect::<Result<Vec<_>, _>>()?;
    let rows = sqlx::query(
        r"
        SELECT id, account_id, kind, state, run_at, payload_json, attempt,
               max_attempts, claim_token, claim_expires_at, last_error,
               created_at, updated_at
        FROM scheduled_automations
        WHERE account_id = $1 AND state = ANY($2)
        ORDER BY run_at ASC, id ASC
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&states)
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "scheduled_automation", "list"))?;
    rows.iter().map(row_to_automation).collect()
}

pub(crate) async fn claim_due_automations(
    pool: &PgPool,
    worker_id: &str,
    now: DateTime<Utc>,
    lease_ttl_secs: u64,
    limit: u32,
) -> StorageResult<Vec<ScheduledAutomation>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let claim_prefix = format!("{worker_id}:{}", Uuid::now_v7());
    let claim_expires_at = ttl_expiry(now, lease_ttl_secs)?;

    let rows = sqlx::query(CLAIM_DUE_AUTOMATIONS_SQL)
        .bind(now)
        .bind(i64::from(limit))
        .bind(&claim_prefix)
        .bind(claim_expires_at)
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "scheduled_automation", "claim_due"))?;

    rows.iter().map(row_to_automation).collect()
}

pub(crate) async fn complete_automation(
    pool: &PgPool,
    id: &str,
    claim_token: &str,
) -> StorageResult<bool> {
    let res = sqlx::query(
        r"
        UPDATE scheduled_automations
        SET state = 'completed',
            claim_token = NULL,
            claim_expires_at = NULL,
            updated_at = NOW()
        WHERE id = $1
          AND state = 'claimed'
          AND claim_token = $2
        ",
    )
    .bind(id)
    .bind(claim_token)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "scheduled_automation", id))?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn fail_automation(
    pool: &PgPool,
    id: &str,
    claim_token: &str,
    error: &str,
    retry_at: Option<DateTime<Utc>>,
) -> StorageResult<bool> {
    let res = sqlx::query(
        r"
        UPDATE scheduled_automations
        SET state = CASE WHEN $4::timestamptz IS NOT NULL THEN 'pending' ELSE 'failed' END,
            run_at = COALESCE($4, run_at),
            last_error = $3,
            claim_token = NULL,
            claim_expires_at = NULL,
            updated_at = NOW()
        WHERE id = $1
          AND state = 'claimed'
          AND claim_token = $2
        ",
    )
    .bind(id)
    .bind(claim_token)
    .bind(error)
    .bind(retry_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "scheduled_automation", id))?;

    Ok(res.rows_affected() > 0)
}

pub(crate) async fn mark_automation_maybe_sent(
    pool: &PgPool,
    id: &str,
    claim_token: &str,
    reason: &str,
) -> StorageResult<bool> {
    let res = sqlx::query(
        r"
        UPDATE scheduled_automations
        SET state = 'maybe_sent',
            last_error = $3,
            claim_token = NULL,
            claim_expires_at = NULL,
            updated_at = NOW()
        WHERE id = $1
          AND state = 'claimed'
          AND claim_token = $2
        ",
    )
    .bind(id)
    .bind(claim_token)
    .bind(reason)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "scheduled_automation", id))?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn cancel_automation(pool: &PgPool, id: &str) -> StorageResult<bool> {
    let res = sqlx::query(
        r"
        UPDATE scheduled_automations
        SET state = 'cancelled',
            claim_token = NULL,
            claim_expires_at = NULL,
            updated_at = NOW()
        WHERE id = $1
          AND state NOT IN ('completed', 'cancelled')
        ",
    )
    .bind(id)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "scheduled_automation", id))?;
    Ok(res.rows_affected() > 0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn automation_claim_query_uses_skip_locked_and_fencing() {
        assert!(CLAIM_DUE_AUTOMATIONS_SQL.contains("FOR UPDATE SKIP LOCKED"));
        assert!(CLAIM_DUE_AUTOMATIONS_SQL.contains("claim_expires_at <= $1"));
        assert!(CLAIM_DUE_AUTOMATIONS_SQL.contains("claim_token = $3 || ':' || sa.id"));
    }
}
