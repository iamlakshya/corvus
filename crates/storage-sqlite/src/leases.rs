use chrono::{DateTime, Duration, Utc};
use core_model::{AccountId, ResourceDomain};
use sqlx::sqlite::SqliteRow;
use sqlx::{QueryBuilder, Sqlite, SqlitePool};
use storage_core::{
    AutomationState, ScheduledAutomation, StorageResult, SyncCheckpoint, SyncLease,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::codec::{
    EPOCH_ZERO_TS, enum_tag, fmt_opt_ts, fmt_ts, from_json, i64_to_u32, i64_to_u64, map_sqlx,
    parse_enum_tag, parse_id, parse_opt_ts, parse_ts, to_json, u64_to_i64,
};
use crate::db::{begin_immediate, push_in_clause, row_get};

pub(crate) async fn get_sync_checkpoint(
    pool: &SqlitePool,
    account_id: AccountId,
    domain: ResourceDomain,
    scope_key: &str,
) -> StorageResult<Option<SyncCheckpoint>> {
    let row = sqlx::query(
        "SELECT account_id, domain, scope_key, cursor, updated_at
         FROM sync_checkpoints
         WHERE account_id = ?1 AND domain = ?2 AND scope_key = ?3",
    )
    .bind(account_id.to_string())
    .bind(enum_tag(&domain)?)
    .bind(scope_key)
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let aid: String = row_get(&row, "account_id")?;
    let dom: String = row_get(&row, "domain")?;
    let upd: String = row_get(&row, "updated_at")?;
    Ok(Some(SyncCheckpoint {
        account_id: parse_id(&aid)?,
        domain: parse_enum_tag(&dom)?,
        scope_key: row_get(&row, "scope_key")?,
        cursor: row_get(&row, "cursor")?,
        updated_at: parse_ts(&upd)?,
    }))
}

pub(crate) async fn upsert_sync_checkpoint(
    pool: &SqlitePool,
    checkpoint: &SyncCheckpoint,
) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO sync_checkpoints (account_id, domain, scope_key, cursor, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(account_id, domain, scope_key) DO UPDATE SET
            cursor = excluded.cursor,
            updated_at = excluded.updated_at",
    )
    .bind(checkpoint.account_id.to_string())
    .bind(enum_tag(&checkpoint.domain)?)
    .bind(&checkpoint.scope_key)
    .bind(&checkpoint.cursor)
    .bind(fmt_ts(checkpoint.updated_at))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn delete_sync_checkpoint(
    pool: &SqlitePool,
    account_id: AccountId,
    domain: ResourceDomain,
    scope_key: &str,
) -> StorageResult<bool> {
    let res = sqlx::query(
        "DELETE FROM sync_checkpoints WHERE account_id = ?1 AND domain = ?2 AND scope_key = ?3",
    )
    .bind(account_id.to_string())
    .bind(enum_tag(&domain)?)
    .bind(scope_key)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

/// Atomically acquires or takes over an expired sync lease in a single SQLite UPSERT statement,
/// preserving `pending_wakeup_seq` and `processed_wakeup_seq` across lease handoffs.
pub(crate) async fn acquire_sync_lease(
    pool: &SqlitePool,
    account_id: AccountId,
    domain: ResourceDomain,
    holder_id: &str,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> StorageResult<Option<SyncLease>> {
    let expires_at = now + Duration::seconds(u64_to_i64(ttl_secs));
    let row = sqlx::query(
        "INSERT INTO sync_leases
         (account_id, domain, holder_id, lease_epoch, expires_at, pending_wakeup_seq, processed_wakeup_seq)
         VALUES (?1, ?2, ?3, 1, ?4, 0, 0)
         ON CONFLICT(account_id, domain) DO UPDATE SET
            holder_id = excluded.holder_id,
            lease_epoch = sync_leases.lease_epoch + 1,
            expires_at = excluded.expires_at
         WHERE sync_leases.expires_at <= ?5
         RETURNING account_id, domain, holder_id, lease_epoch, expires_at, pending_wakeup_seq, processed_wakeup_seq",
    )
    .bind(account_id.to_string())
    .bind(enum_tag(&domain)?)
    .bind(holder_id)
    .bind(fmt_ts(expires_at))
    .bind(fmt_ts(now))
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;
    row.as_ref().map(decode_lease_row).transpose()
}

pub(crate) async fn renew_sync_lease(
    pool: &SqlitePool,
    account_id: AccountId,
    domain: ResourceDomain,
    holder_id: &str,
    lease_epoch: u64,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> StorageResult<Option<SyncLease>> {
    let expires_at = now + Duration::seconds(u64_to_i64(ttl_secs));
    let row = sqlx::query(
        "UPDATE sync_leases
         SET expires_at = ?6
         WHERE account_id = ?1 AND domain = ?2 AND holder_id = ?3
           AND lease_epoch = ?4 AND expires_at > ?5
         RETURNING account_id, domain, holder_id, lease_epoch, expires_at, pending_wakeup_seq, processed_wakeup_seq",
    )
    .bind(account_id.to_string())
    .bind(enum_tag(&domain)?)
    .bind(holder_id)
    .bind(u64_to_i64(lease_epoch))
    .bind(fmt_ts(now))
    .bind(fmt_ts(expires_at))
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;
    row.as_ref().map(decode_lease_row).transpose()
}

pub(crate) async fn release_sync_lease(
    pool: &SqlitePool,
    account_id: AccountId,
    domain: ResourceDomain,
    holder_id: &str,
    lease_epoch: u64,
) -> StorageResult<bool> {
    let res = sqlx::query(
        "UPDATE sync_leases
         SET holder_id = '', expires_at = ?5
         WHERE account_id = ?1 AND domain = ?2 AND holder_id = ?3 AND lease_epoch = ?4",
    )
    .bind(account_id.to_string())
    .bind(enum_tag(&domain)?)
    .bind(holder_id)
    .bind(u64_to_i64(lease_epoch))
    .bind(EPOCH_ZERO_TS)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn bump_wakeup_seq(
    pool: &SqlitePool,
    wakeup_tx: &broadcast::Sender<(AccountId, ResourceDomain)>,
    account_id: AccountId,
    domain: ResourceDomain,
) -> StorageResult<u64> {
    let seq: i64 = sqlx::query_scalar(
        "INSERT INTO sync_leases
         (account_id, domain, holder_id, lease_epoch, expires_at, pending_wakeup_seq, processed_wakeup_seq)
         VALUES (?1, ?2, '', 0, ?3, 1, 0)
         ON CONFLICT(account_id, domain) DO UPDATE SET
            pending_wakeup_seq = sync_leases.pending_wakeup_seq + 1
         RETURNING pending_wakeup_seq",
    )
    .bind(account_id.to_string())
    .bind(enum_tag(&domain)?)
    .bind(EPOCH_ZERO_TS)
    .fetch_one(pool)
    .await
    .map_err(map_sqlx)?;
    let _ = wakeup_tx.send((account_id, domain));
    Ok(i64_to_u64(seq))
}

pub(crate) async fn ack_wakeup_seq(
    pool: &SqlitePool,
    account_id: AccountId,
    domain: ResourceDomain,
    lease_epoch: u64,
    processed_seq: u64,
) -> StorageResult<bool> {
    let res = sqlx::query(
        "UPDATE sync_leases
         SET processed_wakeup_seq = MAX(processed_wakeup_seq, ?4)
         WHERE account_id = ?1 AND domain = ?2 AND lease_epoch = ?3 AND holder_id != ''",
    )
    .bind(account_id.to_string())
    .bind(enum_tag(&domain)?)
    .bind(u64_to_i64(lease_epoch))
    .bind(u64_to_i64(processed_seq))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn list_pending_wakeups(
    pool: &SqlitePool,
    domain: ResourceDomain,
) -> StorageResult<Vec<AccountId>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT account_id FROM sync_leases
         WHERE domain = ?1 AND pending_wakeup_seq > processed_wakeup_seq",
    )
    .bind(enum_tag(&domain)?)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    ids.iter().map(|id| parse_id(id)).collect()
}

pub(crate) async fn enqueue_automation(
    pool: &SqlitePool,
    job: &ScheduledAutomation,
) -> StorageResult<()> {
    let payload_json = to_json(&job.payload_json)?;
    sqlx::query(
        "INSERT INTO scheduled_automations
         (id, account_id, kind, state, run_at, payload_json, attempt, max_attempts, claim_token, claim_expires_at, last_error, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(id) DO UPDATE SET
            state = excluded.state,
            run_at = excluded.run_at,
            payload_json = excluded.payload_json,
            attempt = excluded.attempt,
            max_attempts = excluded.max_attempts,
            claim_token = excluded.claim_token,
            claim_expires_at = excluded.claim_expires_at,
            last_error = excluded.last_error,
            updated_at = excluded.updated_at",
    )
    .bind(&job.id)
    .bind(job.account_id.to_string())
    .bind(enum_tag(&job.kind)?)
    .bind(enum_tag(&job.state)?)
    .bind(fmt_ts(job.run_at))
    .bind(payload_json)
    .bind(i64::from(job.attempt))
    .bind(i64::from(job.max_attempts))
    .bind(&job.claim_token)
    .bind(fmt_opt_ts(job.claim_expires_at))
    .bind(&job.last_error)
    .bind(fmt_ts(job.created_at))
    .bind(fmt_ts(job.updated_at))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_automation(
    pool: &SqlitePool,
    id: &str,
) -> StorageResult<Option<ScheduledAutomation>> {
    let row = sqlx::query(
        "SELECT id, account_id, kind, state, run_at, payload_json, attempt, max_attempts,
                claim_token, claim_expires_at, last_error, created_at, updated_at
         FROM scheduled_automations WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;
    row.as_ref().map(decode_automation_row).transpose()
}

pub(crate) async fn list_automations(
    pool: &SqlitePool,
    account_id: AccountId,
    states: &[AutomationState],
) -> StorageResult<Vec<ScheduledAutomation>> {
    if states.is_empty() {
        return Ok(Vec::new());
    }
    let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
        "SELECT id, account_id, kind, state, run_at, payload_json, attempt, max_attempts,
                claim_token, claim_expires_at, last_error, created_at, updated_at
         FROM scheduled_automations WHERE account_id = ",
    );
    qb.push_bind(account_id.to_string());
    let states = states.iter().map(enum_tag).collect::<Result<Vec<_>, _>>()?;
    push_in_clause(&mut qb, "state", &states);
    qb.push(" ORDER BY run_at ASC, id ASC");
    let rows = qb.build().fetch_all(pool).await.map_err(map_sqlx)?;
    rows.iter().map(decode_automation_row).collect()
}

pub(crate) async fn claim_due_automations(
    pool: &SqlitePool,
    worker_id: &str,
    now: DateTime<Utc>,
    lease_ttl_secs: u64,
    limit: u32,
) -> StorageResult<Vec<ScheduledAutomation>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut tx = begin_immediate(pool).await?;
    let now_s = fmt_ts(now);
    let claim_exp_s = fmt_ts(now + Duration::seconds(u64_to_i64(lease_ttl_secs)));

    let due_ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM scheduled_automations
         WHERE (state = 'pending' AND run_at <= ?1)
            OR (state = 'claimed' AND claim_expires_at IS NOT NULL AND claim_expires_at <= ?1)
         ORDER BY run_at ASC, id ASC
         LIMIT ?2",
    )
    .bind(&now_s)
    .bind(i64::from(limit))
    .fetch_all(&mut *tx)
    .await
    .map_err(map_sqlx)?;

    let mut claimed = Vec::with_capacity(due_ids.len());
    for job_id in due_ids {
        let token = format!("{worker_id}:{}", Uuid::now_v7());
        let row = sqlx::query(
            "UPDATE scheduled_automations
             SET state = 'claimed',
                 attempt = attempt + 1,
                 claim_token = ?2,
                 claim_expires_at = ?3,
                 updated_at = ?4
             WHERE id = ?1
               AND ((state = 'pending' AND run_at <= ?4)
                    OR (state = 'claimed' AND claim_expires_at IS NOT NULL AND claim_expires_at <= ?4))
             RETURNING id, account_id, kind, state, run_at, payload_json, attempt, max_attempts,
                       claim_token, claim_expires_at, last_error, created_at, updated_at",
        )
        .bind(&job_id)
        .bind(&token)
        .bind(&claim_exp_s)
        .bind(&now_s)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if let Some(r) = row {
            claimed.push(decode_automation_row(&r)?);
        }
    }
    tx.commit().await.map_err(map_sqlx)?;
    Ok(claimed)
}

pub(crate) async fn complete_automation(
    pool: &SqlitePool,
    id: &str,
    claim_token: &str,
) -> StorageResult<bool> {
    let res = sqlx::query(
        "UPDATE scheduled_automations
         SET state = 'completed', claim_token = NULL, claim_expires_at = NULL, updated_at = ?3
         WHERE id = ?1 AND state = 'claimed' AND claim_token = ?2",
    )
    .bind(id)
    .bind(claim_token)
    .bind(fmt_ts(Utc::now()))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn fail_automation(
    pool: &SqlitePool,
    id: &str,
    claim_token: &str,
    error: &str,
    retry_at: Option<DateTime<Utc>>,
) -> StorageResult<bool> {
    let now_s = fmt_ts(Utc::now());
    let res = if let Some(next_run) = retry_at {
        sqlx::query(
            "UPDATE scheduled_automations
             SET state = 'pending', run_at = ?4, last_error = ?3,
                 claim_token = NULL, claim_expires_at = NULL, updated_at = ?5
             WHERE id = ?1 AND state = 'claimed' AND claim_token = ?2",
        )
        .bind(id)
        .bind(claim_token)
        .bind(error)
        .bind(fmt_ts(next_run))
        .bind(&now_s)
        .execute(pool)
        .await
        .map_err(map_sqlx)?
    } else {
        sqlx::query(
            "UPDATE scheduled_automations
             SET state = 'failed', last_error = ?3,
                 claim_token = NULL, claim_expires_at = NULL, updated_at = ?4
             WHERE id = ?1 AND state = 'claimed' AND claim_token = ?2",
        )
        .bind(id)
        .bind(claim_token)
        .bind(error)
        .bind(&now_s)
        .execute(pool)
        .await
        .map_err(map_sqlx)?
    };
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn mark_automation_maybe_sent(
    pool: &SqlitePool,
    id: &str,
    claim_token: &str,
    reason: &str,
) -> StorageResult<bool> {
    let res = sqlx::query(
        "UPDATE scheduled_automations
         SET state = 'maybe_sent', last_error = ?3,
             claim_token = NULL, claim_expires_at = NULL, updated_at = ?4
         WHERE id = ?1 AND state = 'claimed' AND claim_token = ?2",
    )
    .bind(id)
    .bind(claim_token)
    .bind(reason)
    .bind(fmt_ts(Utc::now()))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn cancel_automation(pool: &SqlitePool, id: &str) -> StorageResult<bool> {
    let res = sqlx::query(
        "UPDATE scheduled_automations
         SET state = 'cancelled', claim_token = NULL, claim_expires_at = NULL, updated_at = ?2
         WHERE id = ?1 AND state NOT IN ('completed', 'cancelled')",
    )
    .bind(id)
    .bind(fmt_ts(Utc::now()))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

fn decode_lease_row(row: &SqliteRow) -> StorageResult<SyncLease> {
    let aid: String = row_get(row, "account_id")?;
    let dom: String = row_get(row, "domain")?;
    let exp: String = row_get(row, "expires_at")?;
    Ok(SyncLease {
        account_id: parse_id(&aid)?,
        domain: parse_enum_tag(&dom)?,
        holder_id: row_get(row, "holder_id")?,
        lease_epoch: i64_to_u64(row_get(row, "lease_epoch")?),
        expires_at: parse_ts(&exp)?,
        pending_wakeup_seq: i64_to_u64(row_get(row, "pending_wakeup_seq")?),
        processed_wakeup_seq: i64_to_u64(row_get(row, "processed_wakeup_seq")?),
    })
}

fn decode_automation_row(row: &SqliteRow) -> StorageResult<ScheduledAutomation> {
    let aid: String = row_get(row, "account_id")?;
    let kind_s: String = row_get(row, "kind")?;
    let state_s: String = row_get(row, "state")?;
    let run_at_s: String = row_get(row, "run_at")?;
    let payload_s: String = row_get(row, "payload_json")?;
    let claim_exp: Option<String> = row_get(row, "claim_expires_at")?;
    let created: String = row_get(row, "created_at")?;
    let updated: String = row_get(row, "updated_at")?;
    Ok(ScheduledAutomation {
        id: row_get(row, "id")?,
        account_id: parse_id(&aid)?,
        kind: parse_enum_tag(&kind_s)?,
        state: parse_enum_tag(&state_s)?,
        run_at: parse_ts(&run_at_s)?,
        payload_json: from_json(&payload_s)?,
        attempt: i64_to_u32(row_get(row, "attempt")?),
        max_attempts: i64_to_u32(row_get(row, "max_attempts")?),
        claim_token: row_get(row, "claim_token")?,
        claim_expires_at: parse_opt_ts(claim_exp)?,
        last_error: row_get(row, "last_error")?,
        created_at: parse_ts(&created)?,
        updated_at: parse_ts(&updated)?,
    })
}
