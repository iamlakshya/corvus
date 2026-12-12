//! SQLite Agent Mail mailbox lifecycle and channel persistence helpers.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentLivenessState, AgentMailbox, AgentMailboxId,
    AgentMailboxStatus, AgentRuntimeKind,
};
use sqlx::{QueryBuilder, Sqlite, SqlitePool, Transaction};
use storage_core::{AgentMailboxFilter, StorageError, StorageResult};

use crate::codec::{fmt_ts, from_json, map_sqlx, parse_id, to_json, u64_to_i64};
use crate::db::{begin_immediate, fetch_json_opt, row_get};

pub(super) async fn upsert_mailbox(pool: &SqlitePool, mailbox: &AgentMailbox) -> StorageResult<()> {
    let res = sqlx::query(
        "INSERT INTO agent_mailboxes (
            id, handle, runtime, session_id, owner_principal_id,
            swarm_id, role, status, last_heartbeat_at, heartbeat_ttl_secs,
            payload_json, created_at, updated_at
         )
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
         ON CONFLICT(id) DO UPDATE SET
            handle = excluded.handle,
            runtime = excluded.runtime,
            session_id = excluded.session_id,
            owner_principal_id = excluded.owner_principal_id,
            swarm_id = excluded.swarm_id,
            role = excluded.role,
            status = excluded.status,
            last_heartbeat_at = excluded.last_heartbeat_at,
            heartbeat_ttl_secs = excluded.heartbeat_ttl_secs,
            payload_json = excluded.payload_json,
            updated_at = excluded.updated_at
         WHERE agent_mailboxes.status != 'archived'",
    )
    .bind(mailbox.id.to_string())
    .bind(&mailbox.handle)
    .bind(mailbox.runtime.as_str())
    .bind(&mailbox.session_id)
    .bind(mailbox.owner_principal_id.to_string())
    .bind(mailbox.swarm_id.as_deref())
    .bind(mailbox.role.as_deref())
    .bind(mailbox.status.as_str())
    .bind(fmt_ts(mailbox.last_heartbeat_at))
    .bind(u64_to_i64(mailbox.heartbeat_ttl_secs))
    .bind(to_json(mailbox)?)
    .bind(fmt_ts(mailbox.created_at))
    .bind(fmt_ts(mailbox.updated_at))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;

    if res.rows_affected() == 0 {
        return Err(StorageError::PreconditionFailed {
            detail: format!("cannot modify archived agent mailbox '{}'", mailbox.id),
        });
    }
    Ok(())
}

pub(super) async fn get_mailbox(
    pool: &SqlitePool,
    id: AgentMailboxId,
) -> StorageResult<Option<AgentMailbox>> {
    fetch_json_opt(
        pool,
        "SELECT payload_json FROM agent_mailboxes WHERE id = ?1",
        &id.to_string(),
    )
    .await
}

pub(super) async fn get_mailbox_by_handle(
    pool: &SqlitePool,
    handle: &str,
) -> StorageResult<Option<AgentMailbox>> {
    fetch_json_opt(
        pool,
        "SELECT payload_json FROM agent_mailboxes WHERE handle = ?1",
        handle,
    )
    .await
}

pub(super) async fn get_mailbox_by_session(
    pool: &SqlitePool,
    runtime: AgentRuntimeKind,
    session_id: &str,
) -> StorageResult<Option<AgentMailbox>> {
    let row: Option<String> = sqlx::query_scalar(
        "SELECT payload_json FROM agent_mailboxes WHERE runtime = ?1 AND session_id = ?2",
    )
    .bind(runtime.as_str())
    .bind(session_id)
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;
    row.as_deref().map(from_json).transpose()
}

pub(super) async fn list_mailboxes(
    pool: &SqlitePool,
    filter: &AgentMailboxFilter,
) -> StorageResult<Vec<AgentMailbox>> {
    if filter.limit == 0 {
        return Ok(Vec::new());
    }

    let mut qb: QueryBuilder<Sqlite> =
        QueryBuilder::new("SELECT payload_json FROM agent_mailboxes WHERE 1 = 1");

    if let Some(swarm_id) = &filter.swarm_id {
        qb.push(" AND swarm_id = ").push_bind(swarm_id.as_str());
    }
    if let Some(runtime) = filter.runtime {
        qb.push(" AND runtime = ").push_bind(runtime.as_str());
    }
    if let Some(status) = filter.status {
        qb.push(" AND status = ").push_bind(status.as_str());
    } else if !filter.include_archived {
        qb.push(" AND status != 'archived'");
    }
    if let Some(owner_id) = filter.owner_principal_id {
        qb.push(" AND owner_principal_id = ")
            .push_bind(owner_id.to_string());
    }
    if let Some(parent_id) = filter.parent_mailbox_id {
        qb.push(" AND json_extract(payload_json, '$.parent_mailbox_id') = ")
            .push_bind(parent_id.to_string());
    }
    if let Some(role) = &filter.role {
        qb.push(" AND role = ").push_bind(role.as_str());
    }
    if let Some(capability) = &filter.capability {
        qb.push(
            " AND EXISTS (SELECT 1 FROM json_each(payload_json, '$.capabilities') WHERE value = ",
        )
        .push_bind(capability.as_str())
        .push(")");
    }
    if let Some(tag) = &filter.tag {
        qb.push(" AND EXISTS (SELECT 1 FROM json_each(payload_json, '$.tags') WHERE value = ")
            .push_bind(tag.as_str())
            .push(")");
    }
    if let Some(git_repo) = &filter.git_repo {
        qb.push(" AND json_extract(payload_json, '$.git_repo') = ")
            .push_bind(git_repo.as_str());
    }
    if let Some(git_branch) = &filter.git_branch {
        qb.push(" AND json_extract(payload_json, '$.git_branch') = ")
            .push_bind(git_branch.as_str());
    }

    qb.push(" ORDER BY updated_at DESC, id ASC LIMIT ")
        .push_bind(i64::from(filter.limit));

    let rows: Vec<String> = qb
        .build_query_scalar()
        .fetch_all(pool)
        .await
        .map_err(map_sqlx)?;
    rows.iter().map(|raw| from_json(raw)).collect()
}

pub(super) async fn transition_mailbox_status(
    pool: &SqlitePool,
    id: AgentMailboxId,
    status: AgentMailboxStatus,
    now: DateTime<Utc>,
) -> StorageResult<bool> {
    let mut tx = begin_immediate(pool).await?;
    let id_str = id.to_string();
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT payload_json FROM agent_mailboxes WHERE id = ?1 AND status != 'archived'",
    )
    .bind(&id_str)
    .fetch_optional(&mut *tx)
    .await
    .map_err(map_sqlx)?;

    let Some(raw) = existing else {
        return Ok(false);
    };

    let mut mailbox: AgentMailbox = from_json(&raw)?;
    if mailbox.status == AgentMailboxStatus::Archived {
        return Ok(false);
    }
    mailbox.status = status;
    mailbox.updated_at = now;
    if status == AgentMailboxStatus::Archived {
        mailbox.archived_at = Some(mailbox.archived_at.unwrap_or(now));
    }

    let res = sqlx::query(
        "UPDATE agent_mailboxes
         SET status = ?2, payload_json = ?3, updated_at = ?4
         WHERE id = ?1 AND status != 'archived'",
    )
    .bind(&id_str)
    .bind(status.as_str())
    .bind(to_json(&mailbox)?)
    .bind(fmt_ts(now))
    .execute(&mut *tx)
    .await
    .map_err(map_sqlx)?;

    tx.commit().await.map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(super) async fn expire_stale_heartbeats(
    pool: &SqlitePool,
    now: DateTime<Utc>,
) -> StorageResult<u64> {
    let mut tx = begin_immediate(pool).await?;
    let rows = sqlx::query("SELECT id, payload_json FROM agent_mailboxes WHERE status = 'active'")
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx)?;

    let now_s = fmt_ts(now);
    let mut expired = 0u64;
    for row in rows {
        let id_str: String = row_get(&row, "id")?;
        let raw: String = row_get(&row, "payload_json")?;
        let mut mailbox: AgentMailbox = from_json(&raw)?;
        if mailbox.liveness_at(now) == AgentLivenessState::Offline {
            mailbox.status = AgentMailboxStatus::Dormant;
            mailbox.updated_at = now;
            let res = sqlx::query(
                "UPDATE agent_mailboxes
                 SET status = 'dormant', payload_json = ?2, updated_at = ?3
                 WHERE id = ?1 AND status = 'active'",
            )
            .bind(&id_str)
            .bind(to_json(&mailbox)?)
            .bind(&now_s)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if res.rows_affected() > 0 {
                expired = expired.saturating_add(1);
            }
        }
    }

    tx.commit().await.map_err(map_sqlx)?;
    Ok(expired)
}

pub(super) async fn upsert_channel(pool: &SqlitePool, channel: &AgentChannel) -> StorageResult<()> {
    let mut tx = begin_immediate(pool).await?;
    let channel_id_str = channel.id.to_string();
    let deduped_members = deduplicate_mailbox_ids(&channel.member_mailbox_ids);
    let mut normalized = channel.clone();
    normalized.member_mailbox_ids.clone_from(&deduped_members);

    let updated_at_s = fmt_ts(normalized.updated_at);
    sqlx::query(
        "INSERT INTO agent_channels (id, slug, swarm_id, archived, payload_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
            slug = excluded.slug,
            swarm_id = excluded.swarm_id,
            archived = excluded.archived,
            payload_json = excluded.payload_json,
            updated_at = excluded.updated_at",
    )
    .bind(&channel_id_str)
    .bind(&normalized.slug)
    .bind(normalized.swarm_id.as_deref())
    .bind(i32::from(normalized.archived))
    .bind(to_json(&normalized)?)
    .bind(fmt_ts(normalized.created_at))
    .bind(&updated_at_s)
    .execute(&mut *tx)
    .await
    .map_err(map_sqlx)?;

    if deduped_members.is_empty() {
        sqlx::query("DELETE FROM agent_channel_members WHERE channel_id = ?1")
            .bind(&channel_id_str)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
    } else {
        let member_id_strings: Vec<String> =
            deduped_members.iter().map(ToString::to_string).collect();
        let member_ids_json = to_json(&member_id_strings)?;
        sqlx::query(
            "DELETE FROM agent_channel_members
             WHERE channel_id = ?1
               AND mailbox_id NOT IN (SELECT value FROM json_each(?2))",
        )
        .bind(&channel_id_str)
        .bind(&member_ids_json)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        for member_id in &member_id_strings {
            sqlx::query(
                "INSERT INTO agent_channel_members (channel_id, mailbox_id, joined_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(channel_id, mailbox_id) DO NOTHING",
            )
            .bind(&channel_id_str)
            .bind(member_id)
            .bind(&updated_at_s)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }
    }

    let synced_members = fetch_channel_members_tx(&mut tx, &channel_id_str).await?;
    if synced_members != normalized.member_mailbox_ids {
        normalized.member_mailbox_ids = synced_members;
        sqlx::query("UPDATE agent_channels SET payload_json = ?2 WHERE id = ?1")
            .bind(&channel_id_str)
            .bind(to_json(&normalized)?)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
    }

    tx.commit().await.map_err(map_sqlx)?;
    Ok(())
}

pub(super) async fn get_channel(
    pool: &SqlitePool,
    id: AgentChannelId,
) -> StorageResult<Option<AgentChannel>> {
    let Some(mut channel) = fetch_json_opt::<AgentChannel>(
        pool,
        "SELECT payload_json FROM agent_channels WHERE id = ?1",
        &id.to_string(),
    )
    .await?
    else {
        return Ok(None);
    };
    channel.member_mailbox_ids = fetch_channel_members(pool, &id.to_string()).await?;
    Ok(Some(channel))
}

pub(super) async fn get_channel_by_slug(
    pool: &SqlitePool,
    slug: &str,
) -> StorageResult<Option<AgentChannel>> {
    let Some(mut channel) = fetch_json_opt::<AgentChannel>(
        pool,
        "SELECT payload_json FROM agent_channels WHERE slug = ?1",
        slug,
    )
    .await?
    else {
        return Ok(None);
    };
    channel.member_mailbox_ids = fetch_channel_members(pool, &channel.id.to_string()).await?;
    Ok(Some(channel))
}

pub(super) async fn list_channels(
    pool: &SqlitePool,
    swarm_id: Option<&str>,
) -> StorageResult<Vec<AgentChannel>> {
    let rows: Vec<String> = if let Some(sid) = swarm_id {
        sqlx::query_scalar(
            "SELECT payload_json FROM agent_channels
             WHERE swarm_id = ?1
             ORDER BY created_at ASC, id ASC",
        )
        .bind(sid)
        .fetch_all(pool)
        .await
        .map_err(map_sqlx)?
    } else {
        sqlx::query_scalar(
            "SELECT payload_json FROM agent_channels ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(pool)
        .await
        .map_err(map_sqlx)?
    };

    let mut channels: Vec<AgentChannel> = rows
        .iter()
        .map(|raw| from_json(raw))
        .collect::<StorageResult<Vec<_>>>()?;

    if channels.is_empty() {
        return Ok(channels);
    }

    let channel_ids_json = to_json(
        &channels
            .iter()
            .map(|ch| ch.id.to_string())
            .collect::<Vec<_>>(),
    )?;
    let member_rows = sqlx::query(
        "SELECT channel_id, mailbox_id
         FROM agent_channel_members
         WHERE channel_id IN (SELECT value FROM json_each(?1))
         ORDER BY joined_at ASC, mailbox_id ASC",
    )
    .bind(&channel_ids_json)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;

    let mut by_channel: HashMap<String, Vec<AgentMailboxId>> = HashMap::new();
    for row in member_rows {
        let cid: String = row_get(&row, "channel_id")?;
        let mid_raw: String = row_get(&row, "mailbox_id")?;
        by_channel.entry(cid).or_default().push(parse_id(&mid_raw)?);
    }

    for ch in &mut channels {
        ch.member_mailbox_ids = by_channel.remove(&ch.id.to_string()).unwrap_or_default();
    }
    Ok(channels)
}

pub(super) async fn add_channel_member(
    pool: &SqlitePool,
    channel_id: AgentChannelId,
    mailbox_id: AgentMailboxId,
    now: DateTime<Utc>,
) -> StorageResult<bool> {
    let mut tx = begin_immediate(pool).await?;
    let cid = channel_id.to_string();
    let existing: Option<String> =
        sqlx::query_scalar("SELECT payload_json FROM agent_channels WHERE id = ?1")
            .bind(&cid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;

    let Some(raw) = existing else {
        return Ok(false);
    };

    let now_s = fmt_ts(now);
    let inserted = sqlx::query(
        "INSERT INTO agent_channel_members (channel_id, mailbox_id, joined_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(channel_id, mailbox_id) DO NOTHING",
    )
    .bind(&cid)
    .bind(mailbox_id.to_string())
    .bind(&now_s)
    .execute(&mut *tx)
    .await
    .map_err(map_sqlx)?;

    if inserted.rows_affected() == 0 {
        tx.commit().await.map_err(map_sqlx)?;
        return Ok(false);
    }

    let mut channel: AgentChannel = from_json(&raw)?;
    channel.member_mailbox_ids = fetch_channel_members_tx(&mut tx, &cid).await?;
    channel.updated_at = now;
    sqlx::query("UPDATE agent_channels SET payload_json = ?2, updated_at = ?3 WHERE id = ?1")
        .bind(&cid)
        .bind(to_json(&channel)?)
        .bind(&now_s)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

    tx.commit().await.map_err(map_sqlx)?;
    Ok(true)
}

pub(super) async fn remove_channel_member(
    pool: &SqlitePool,
    channel_id: AgentChannelId,
    mailbox_id: AgentMailboxId,
    now: DateTime<Utc>,
) -> StorageResult<bool> {
    let mut tx = begin_immediate(pool).await?;
    let cid = channel_id.to_string();
    let removed =
        sqlx::query("DELETE FROM agent_channel_members WHERE channel_id = ?1 AND mailbox_id = ?2")
            .bind(&cid)
            .bind(mailbox_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;

    if removed.rows_affected() == 0 {
        tx.commit().await.map_err(map_sqlx)?;
        return Ok(false);
    }

    let existing: Option<String> =
        sqlx::query_scalar("SELECT payload_json FROM agent_channels WHERE id = ?1")
            .bind(&cid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;

    if let Some(raw) = existing {
        let mut channel: AgentChannel = from_json(&raw)?;
        channel.member_mailbox_ids = fetch_channel_members_tx(&mut tx, &cid).await?;
        channel.updated_at = now;
        sqlx::query("UPDATE agent_channels SET payload_json = ?2, updated_at = ?3 WHERE id = ?1")
            .bind(&cid)
            .bind(to_json(&channel)?)
            .bind(fmt_ts(now))
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
    }

    tx.commit().await.map_err(map_sqlx)?;
    Ok(true)
}

async fn fetch_channel_members(
    pool: &SqlitePool,
    channel_id: &str,
) -> StorageResult<Vec<AgentMailboxId>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT mailbox_id
         FROM agent_channel_members
         WHERE channel_id = ?1
         ORDER BY joined_at ASC, mailbox_id ASC",
    )
    .bind(channel_id)
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|raw| parse_id(raw)).collect()
}

async fn fetch_channel_members_tx(
    tx: &mut Transaction<'_, Sqlite>,
    channel_id: &str,
) -> StorageResult<Vec<AgentMailboxId>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT mailbox_id
         FROM agent_channel_members
         WHERE channel_id = ?1
         ORDER BY joined_at ASC, mailbox_id ASC",
    )
    .bind(channel_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|raw| parse_id(raw)).collect()
}

fn deduplicate_mailbox_ids(ids: &[AgentMailboxId]) -> Vec<AgentMailboxId> {
    let mut seen = HashSet::with_capacity(ids.len());
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if seen.insert(*id) {
            out.push(*id);
        }
    }
    out
}
