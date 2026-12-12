//! PostgreSQL Agent Mail mailbox lifecycle and channel persistence helpers.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentLivenessState, AgentMailbox, AgentMailboxId,
    AgentMailboxStatus, AgentRuntimeKind,
};
use serde_json::Value;
use sqlx::{Executor, PgPool, Postgres, QueryBuilder, Transaction};
use storage_core::{AgentMailboxFilter, StorageError, StorageResult};
use uuid::Uuid;

use crate::{RowReader, map_sqlx_error, to_json_value, u64_to_i64};

use super::{fetch_payload_by_str, fetch_payload_by_uuid, row_to_payload};

pub(super) async fn upsert_mailbox(pool: &PgPool, mailbox: &AgentMailbox) -> StorageResult<()> {
    let payload_json = to_json_value(mailbox, "agent_mailbox.payload")?;
    let heartbeat_ttl_secs = u64_to_i64(
        mailbox.heartbeat_ttl_secs,
        "agent_mailbox.heartbeat_ttl_secs",
    )?;

    let res = sqlx::query(
        "INSERT INTO agent_mailboxes ( \
            id, handle, runtime, session_id, owner_principal_id, swarm_id, role, \
            status, last_heartbeat_at, heartbeat_ttl_secs, payload_json, \
            created_at, updated_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
         ON CONFLICT (id) DO UPDATE SET \
            handle = EXCLUDED.handle, runtime = EXCLUDED.runtime, \
            session_id = EXCLUDED.session_id, owner_principal_id = EXCLUDED.owner_principal_id, \
            swarm_id = EXCLUDED.swarm_id, role = EXCLUDED.role, status = EXCLUDED.status, \
            last_heartbeat_at = EXCLUDED.last_heartbeat_at, \
            heartbeat_ttl_secs = EXCLUDED.heartbeat_ttl_secs, \
            payload_json = EXCLUDED.payload_json, updated_at = EXCLUDED.updated_at \
         WHERE agent_mailboxes.status != 'archived'",
    )
    .bind(mailbox.id.as_uuid())
    .bind(&mailbox.handle)
    .bind(mailbox.runtime.as_str())
    .bind(&mailbox.session_id)
    .bind(mailbox.owner_principal_id.as_uuid())
    .bind(&mailbox.swarm_id)
    .bind(&mailbox.role)
    .bind(mailbox.status.as_str())
    .bind(mailbox.last_heartbeat_at)
    .bind(heartbeat_ttl_secs)
    .bind(&payload_json)
    .bind(mailbox.created_at)
    .bind(mailbox.updated_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_mailbox", mailbox.id.to_string()))?;

    if res.rows_affected() == 0 {
        return Err(StorageError::PreconditionFailed {
            detail: format!("cannot modify archived agent mailbox '{}'", mailbox.id),
        });
    }
    Ok(())
}

pub(super) async fn get_mailbox(
    pool: &PgPool,
    id: AgentMailboxId,
) -> StorageResult<Option<AgentMailbox>> {
    let sql = "SELECT payload_json FROM agent_mailboxes WHERE id = $1";
    fetch_payload_by_uuid(pool, sql, id.as_uuid(), "agent_mailbox").await
}

pub(super) async fn get_mailbox_by_handle(
    pool: &PgPool,
    handle: &str,
) -> StorageResult<Option<AgentMailbox>> {
    let sql = "SELECT payload_json FROM agent_mailboxes WHERE handle = $1";
    fetch_payload_by_str(pool, sql, handle, "agent_mailbox").await
}

pub(super) async fn get_mailbox_by_session(
    pool: &PgPool,
    runtime: AgentRuntimeKind,
    session_id: &str,
) -> StorageResult<Option<AgentMailbox>> {
    let row = sqlx::query(
        "SELECT payload_json FROM agent_mailboxes WHERE runtime = $1 AND session_id = $2",
    )
    .bind(runtime.as_str())
    .bind(session_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_mailbox", session_id))?;
    row.as_ref()
        .map(|r| row_to_payload(r, "agent_mailbox"))
        .transpose()
}

pub(super) async fn list_mailboxes(
    pool: &PgPool,
    filter: &AgentMailboxFilter,
) -> StorageResult<Vec<AgentMailbox>> {
    if filter.limit == 0 {
        return Ok(Vec::new());
    }

    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new("SELECT payload_json FROM agent_mailboxes WHERE TRUE");

    if let Some(ref swarm_id) = filter.swarm_id {
        qb.push(" AND swarm_id = ").push_bind(swarm_id);
    }
    if let Some(runtime) = filter.runtime {
        qb.push(" AND runtime = ").push_bind(runtime.as_str());
    }
    if let Some(status) = filter.status {
        qb.push(" AND status = ").push_bind(status.as_str());
    } else if !filter.include_archived {
        qb.push(" AND status != ")
            .push_bind(AgentMailboxStatus::Archived.as_str());
    }
    if let Some(owner_principal_id) = filter.owner_principal_id {
        qb.push(" AND owner_principal_id = ")
            .push_bind(owner_principal_id.as_uuid());
    }
    if let Some(parent_mailbox_id) = filter.parent_mailbox_id {
        qb.push(" AND payload_json->>'parent_mailbox_id' = ")
            .push_bind(parent_mailbox_id.to_string());
    }
    if let Some(ref role) = filter.role {
        qb.push(" AND role = ").push_bind(role);
    }
    if let Some(ref capability) = filter.capability {
        qb.push(" AND COALESCE(payload_json->'capabilities', '[]'::jsonb) @> ")
            .push_bind(single_string_json_array(capability));
    }
    if let Some(ref tag) = filter.tag {
        qb.push(" AND COALESCE(payload_json->'tags', '[]'::jsonb) @> ")
            .push_bind(single_string_json_array(tag));
    }
    if let Some(ref git_repo) = filter.git_repo {
        qb.push(" AND payload_json->>'git_repo' = ")
            .push_bind(git_repo);
    }
    if let Some(ref git_branch) = filter.git_branch {
        qb.push(" AND payload_json->>'git_branch' = ")
            .push_bind(git_branch);
    }

    qb.push(" ORDER BY updated_at DESC, id ASC LIMIT ")
        .push_bind(i64::from(filter.limit));

    let rows = qb
        .build()
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", "list"))?;
    rows.iter()
        .map(|r| row_to_payload(r, "agent_mailbox"))
        .collect()
}

pub(super) async fn transition_mailbox_status(
    pool: &PgPool,
    id: AgentMailboxId,
    status: AgentMailboxStatus,
    now: DateTime<Utc>,
) -> StorageResult<bool> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", id.to_string()))?;

    let row = sqlx::query(
        "SELECT payload_json FROM agent_mailboxes WHERE id = $1 AND status != 'archived' FOR UPDATE",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_mailbox", id.to_string()))?;

    let Some(row) = row else {
        return Ok(false);
    };

    let mut mailbox: AgentMailbox = row_to_payload(&row, "agent_mailbox")?;
    if mailbox.status == AgentMailboxStatus::Archived {
        return Ok(false);
    }
    mailbox.status = status;
    mailbox.updated_at = now;
    if status == AgentMailboxStatus::Archived {
        mailbox.archived_at = Some(mailbox.archived_at.unwrap_or(now));
    }

    let payload_json = to_json_value(&mailbox, "agent_mailbox.payload")?;
    let res = sqlx::query(
        "UPDATE agent_mailboxes \
         SET status = $2, payload_json = $3, updated_at = $4 \
         WHERE id = $1 AND status != 'archived'",
    )
    .bind(id.as_uuid())
    .bind(status.as_str())
    .bind(&payload_json)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_mailbox", id.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", id.to_string()))?;
    Ok(res.rows_affected() > 0)
}

pub(super) async fn expire_stale_heartbeats(
    pool: &PgPool,
    now: DateTime<Utc>,
) -> StorageResult<u64> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", "expire_stale_heartbeats"))?;

    let rows = sqlx::query(
        "SELECT id, payload_json FROM agent_mailboxes \
         WHERE status = 'active' \
           AND last_heartbeat_at < $1 - make_interval(secs => heartbeat_ttl_secs::double precision * 2.0) \
         FOR UPDATE SKIP LOCKED",
    )
    .bind(now)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_mailbox", "expire_stale_heartbeats"))?;

    let mut expired_count = 0u64;
    for row in &rows {
        let mut mailbox: AgentMailbox = row_to_payload(row, "agent_mailbox")?;
        if mailbox.liveness_at(now) != AgentLivenessState::Offline {
            continue;
        }
        mailbox.status = AgentMailboxStatus::Dormant;
        mailbox.updated_at = now;
        let payload_json = to_json_value(&mailbox, "agent_mailbox.payload")?;

        let res = sqlx::query(
            "UPDATE agent_mailboxes \
             SET status = $2, payload_json = $3, updated_at = $4 \
             WHERE id = $1 AND status = 'active'",
        )
        .bind(mailbox.id.as_uuid())
        .bind(AgentMailboxStatus::Dormant.as_str())
        .bind(&payload_json)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", mailbox.id.to_string()))?;

        if res.rows_affected() > 0 {
            expired_count = expired_count.saturating_add(1);
        }
    }

    tx.commit()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_mailbox", "expire_stale_heartbeats"))?;
    Ok(expired_count)
}

pub(super) async fn upsert_channel(pool: &PgPool, channel: &AgentChannel) -> StorageResult<()> {
    let member_ids = dedup_mailbox_ids(&channel.member_mailbox_ids);
    let mut normalized = channel.clone();
    normalized.member_mailbox_ids.clone_from(&member_ids);
    let payload_json = to_json_value(&normalized, "agent_channel.payload")?;
    let member_uuids: Vec<Uuid> = member_ids.iter().map(AgentMailboxId::as_uuid).collect();

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel.id.to_string()))?;

    sqlx::query(
        "INSERT INTO agent_channels ( \
            id, slug, swarm_id, archived, payload_json, created_at, updated_at \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (id) DO UPDATE SET \
            slug = EXCLUDED.slug, swarm_id = EXCLUDED.swarm_id, \
            archived = EXCLUDED.archived, payload_json = EXCLUDED.payload_json, \
            updated_at = EXCLUDED.updated_at",
    )
    .bind(channel.id.as_uuid())
    .bind(&channel.slug)
    .bind(&channel.swarm_id)
    .bind(channel.archived)
    .bind(&payload_json)
    .bind(channel.created_at)
    .bind(channel.updated_at)
    .execute(&mut *tx)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_channel", channel.id.to_string()))?;

    if member_uuids.is_empty() {
        sqlx::query("DELETE FROM agent_channel_members WHERE channel_id = $1")
            .bind(channel.id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel_member", channel.id.to_string()))?;
    } else {
        sqlx::query(
            "DELETE FROM agent_channel_members WHERE channel_id = $1 AND NOT (mailbox_id = ANY($2))",
        )
        .bind(channel.id.as_uuid())
        .bind(&member_uuids)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel_member", channel.id.to_string()))?;

        for member_uuid in &member_uuids {
            sqlx::query(
                "INSERT INTO agent_channel_members (channel_id, mailbox_id, joined_at) \
                 VALUES ($1, $2, $3) ON CONFLICT (channel_id, mailbox_id) DO NOTHING",
            )
            .bind(channel.id.as_uuid())
            .bind(*member_uuid)
            .bind(channel.updated_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel_member", channel.id.to_string()))?;
        }
    }

    let synced_members = fetch_channel_members(&mut *tx, channel.id).await?;
    if synced_members != normalized.member_mailbox_ids {
        normalized.member_mailbox_ids = synced_members;
        let synced_json = to_json_value(&normalized, "agent_channel.payload")?;
        sqlx::query("UPDATE agent_channels SET payload_json = $2 WHERE id = $1")
            .bind(channel.id.as_uuid())
            .bind(&synced_json)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel", channel.id.to_string()))?;
    }

    tx.commit()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel.id.to_string()))?;
    Ok(())
}

pub(super) async fn get_channel(
    pool: &PgPool,
    id: AgentChannelId,
) -> StorageResult<Option<AgentChannel>> {
    let sql = "SELECT payload_json FROM agent_channels WHERE id = $1";
    let ch = fetch_payload_by_uuid(pool, sql, id.as_uuid(), "agent_channel").await?;
    hydrate_channel(pool, ch).await
}

pub(super) async fn get_channel_by_slug(
    pool: &PgPool,
    slug: &str,
) -> StorageResult<Option<AgentChannel>> {
    let sql = "SELECT payload_json FROM agent_channels WHERE slug = $1";
    let ch = fetch_payload_by_str(pool, sql, slug, "agent_channel").await?;
    hydrate_channel(pool, ch).await
}

pub(super) async fn list_channels(
    pool: &PgPool,
    swarm_id: Option<&str>,
) -> StorageResult<Vec<AgentChannel>> {
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new("SELECT payload_json FROM agent_channels");
    if let Some(swarm_id) = swarm_id {
        qb.push(" WHERE swarm_id = ").push_bind(swarm_id);
    }
    qb.push(" ORDER BY created_at ASC, id ASC");

    let rows = qb
        .build()
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", "list"))?;

    let mut channels: Vec<AgentChannel> = rows
        .iter()
        .map(|r| row_to_payload(r, "agent_channel"))
        .collect::<StorageResult<_>>()?;
    if channels.is_empty() {
        return Ok(channels);
    }

    let channel_uuids: Vec<Uuid> = channels.iter().map(|c| c.id.as_uuid()).collect();
    let member_rows = sqlx::query(
        "SELECT channel_id, mailbox_id FROM agent_channel_members \
         WHERE channel_id = ANY($1) ORDER BY joined_at ASC, mailbox_id ASC",
    )
    .bind(&channel_uuids)
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_channel_member", "list"))?;

    let mut by_channel: HashMap<Uuid, Vec<AgentMailboxId>> = HashMap::new();
    for row in &member_rows {
        let r = RowReader::new(row, "agent_channel_member");
        let cid: Uuid = r.get("channel_id")?;
        let mid = r.id("mailbox_id", AgentMailboxId::from_uuid)?;
        by_channel.entry(cid).or_default().push(mid);
    }
    for ch in &mut channels {
        ch.member_mailbox_ids = by_channel.remove(&ch.id.as_uuid()).unwrap_or_default();
    }
    Ok(channels)
}

pub(super) async fn add_channel_member(
    pool: &PgPool,
    channel_id: AgentChannelId,
    mailbox_id: AgentMailboxId,
    now: DateTime<Utc>,
) -> StorageResult<bool> {
    mutate_channel_member(pool, channel_id, mailbox_id, now, true).await
}

pub(super) async fn remove_channel_member(
    pool: &PgPool,
    channel_id: AgentChannelId,
    mailbox_id: AgentMailboxId,
    now: DateTime<Utc>,
) -> StorageResult<bool> {
    mutate_channel_member(pool, channel_id, mailbox_id, now, false).await
}

async fn hydrate_channel(
    pool: &PgPool,
    channel: Option<AgentChannel>,
) -> StorageResult<Option<AgentChannel>> {
    let Some(mut ch) = channel else {
        return Ok(None);
    };
    ch.member_mailbox_ids = fetch_channel_members(pool, ch.id).await?;
    Ok(Some(ch))
}

async fn fetch_channel_members<'e, E>(
    exec: E,
    channel_id: AgentChannelId,
) -> StorageResult<Vec<AgentMailboxId>>
where
    E: Executor<'e, Database = Postgres>,
{
    let rows: Vec<Uuid> = sqlx::query_scalar(
        "SELECT mailbox_id FROM agent_channel_members \
         WHERE channel_id = $1 ORDER BY joined_at ASC, mailbox_id ASC",
    )
    .bind(channel_id.as_uuid())
    .fetch_all(exec)
    .await
    .map_err(|e| map_sqlx_error(e, "agent_channel_member", channel_id.to_string()))?;
    Ok(rows.into_iter().map(AgentMailboxId::from_uuid).collect())
}

async fn sync_channel_payload(
    tx: &mut Transaction<'_, Postgres>,
    channel_id: AgentChannelId,
    channel: &mut AgentChannel,
    now: DateTime<Utc>,
) -> StorageResult<()> {
    channel.member_mailbox_ids = fetch_channel_members(&mut **tx, channel_id).await?;
    channel.updated_at = now;
    let payload_json = to_json_value(channel, "agent_channel.payload")?;
    sqlx::query("UPDATE agent_channels SET payload_json = $2, updated_at = $3 WHERE id = $1")
        .bind(channel_id.as_uuid())
        .bind(&payload_json)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;
    Ok(())
}

async fn mutate_channel_member(
    pool: &PgPool,
    channel_id: AgentChannelId,
    mailbox_id: AgentMailboxId,
    now: DateTime<Utc>,
    add: bool,
) -> StorageResult<bool> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;

    let row = sqlx::query("SELECT payload_json FROM agent_channels WHERE id = $1 FOR UPDATE")
        .bind(channel_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;

    let Some(row) = row else {
        return Ok(false);
    };

    let rows_affected = if add {
        sqlx::query(
            "INSERT INTO agent_channel_members (channel_id, mailbox_id, joined_at) \
             VALUES ($1, $2, $3) ON CONFLICT (channel_id, mailbox_id) DO NOTHING",
        )
        .bind(channel_id.as_uuid())
        .bind(mailbox_id.as_uuid())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel_member", mailbox_id.to_string()))?
        .rows_affected()
    } else {
        sqlx::query("DELETE FROM agent_channel_members WHERE channel_id = $1 AND mailbox_id = $2")
            .bind(channel_id.as_uuid())
            .bind(mailbox_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel_member", mailbox_id.to_string()))?
            .rows_affected()
    };

    if rows_affected == 0 {
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;
        return Ok(false);
    }

    let mut channel: AgentChannel = row_to_payload(&row, "agent_channel")?;
    sync_channel_payload(&mut tx, channel_id, &mut channel, now).await?;
    tx.commit()
        .await
        .map_err(|e| map_sqlx_error(e, "agent_channel", channel_id.to_string()))?;
    Ok(true)
}

fn dedup_mailbox_ids(ids: &[AgentMailboxId]) -> Vec<AgentMailboxId> {
    let mut seen = HashSet::with_capacity(ids.len());
    ids.iter().copied().filter(|id| seen.insert(*id)).collect()
}

fn single_string_json_array(value: &str) -> Value {
    Value::Array(vec![Value::String(value.to_owned())])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn dedup_mailbox_ids_preserves_first_seen_order() {
        let a = AgentMailboxId::new_v7();
        let b = AgentMailboxId::new_v7();
        let c = AgentMailboxId::new_v7();
        assert_eq!(dedup_mailbox_ids(&[a, b, a, c, b]), vec![a, b, c]);
    }
}
