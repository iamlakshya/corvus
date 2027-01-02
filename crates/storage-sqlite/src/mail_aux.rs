use core_model::{
    AccountId, AttachmentId, AttachmentMeta, Container, ContainerId, DraftId, EmailTemplate, Label,
    LabelId, MessageId, ReturnedReceipt, SenderIdentity, Signature, TransferId, TransferJob,
};
use sqlx::SqlitePool;
use sqlx::sqlite::SqliteRow;
use storage_core::{ContainerCounts, LocatorKind, LocatorRecord, StorageResult};

use crate::codec::{
    enum_tag, fmt_ts, i64_to_u64, map_sqlx, parse_enum_tag, parse_id, parse_ts, to_json,
};
use crate::db::{
    begin_immediate, delete_by_key, fetch_json_all, fetch_json_by_key, fetch_json_opt, row_get,
};

pub(crate) async fn upsert_container(
    pool: &SqlitePool,
    container: &Container,
) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO containers (id, account_id, full_path, kind, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET
            account_id = excluded.account_id,
            full_path = excluded.full_path,
            kind = excluded.kind,
            payload_json = excluded.payload_json",
    )
    .bind(container.id.to_string())
    .bind(container.account_id.to_string())
    .bind(&container.full_path)
    .bind(enum_tag(&container.kind)?)
    .bind(to_json(container)?)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_container(
    pool: &SqlitePool,
    id: ContainerId,
) -> StorageResult<Option<Container>> {
    fetch_json_opt(
        pool,
        "SELECT payload_json FROM containers WHERE id = ?1",
        &id.to_string(),
    )
    .await
}

pub(crate) async fn list_containers(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<Container>> {
    fetch_json_by_key(
        pool,
        "SELECT payload_json FROM containers WHERE account_id = ?1 ORDER BY full_path ASC, id ASC",
        &account_id.to_string(),
    )
    .await
}

pub(crate) async fn delete_container(pool: &SqlitePool, id: ContainerId) -> StorageResult<bool> {
    delete_by_key(
        pool,
        "DELETE FROM containers WHERE id = ?1",
        &id.to_string(),
    )
    .await
}

pub(crate) async fn upsert_label(pool: &SqlitePool, label: &Label) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO labels (id, account_id, name, payload_json)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET
            account_id = excluded.account_id,
            name = excluded.name,
            payload_json = excluded.payload_json",
    )
    .bind(label.id.to_string())
    .bind(label.account_id.to_string())
    .bind(&label.name)
    .bind(to_json(label)?)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn list_labels(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<Label>> {
    fetch_json_by_key(
        pool,
        "SELECT payload_json FROM labels WHERE account_id = ?1 ORDER BY name ASC, id ASC",
        &account_id.to_string(),
    )
    .await
}

pub(crate) async fn delete_label(pool: &SqlitePool, id: LabelId) -> StorageResult<bool> {
    delete_by_key(pool, "DELETE FROM labels WHERE id = ?1", &id.to_string()).await
}

pub(crate) async fn upsert_sender_identity(
    pool: &SqlitePool,
    identity: &SenderIdentity,
) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO sender_identities (id, account_id, email, is_default, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET
            account_id = excluded.account_id,
            email = excluded.email,
            is_default = excluded.is_default,
            payload_json = excluded.payload_json",
    )
    .bind(&identity.id)
    .bind(identity.account_id.to_string())
    .bind(&identity.email)
    .bind(i32::from(identity.is_default))
    .bind(to_json(identity)?)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn list_sender_identities(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<SenderIdentity>> {
    fetch_json_by_key(
        pool,
        "SELECT payload_json FROM sender_identities WHERE account_id = ?1 ORDER BY is_default DESC, email ASC, id ASC",
        &account_id.to_string(),
    )
    .await
}

pub(crate) async fn delete_sender_identity(pool: &SqlitePool, id: &str) -> StorageResult<bool> {
    delete_by_key(pool, "DELETE FROM sender_identities WHERE id = ?1", id).await
}

pub(crate) async fn upsert_signature(pool: &SqlitePool, sig: &Signature) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO signatures (id, account_id, name, payload_json)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET
            account_id = excluded.account_id,
            name = excluded.name,
            payload_json = excluded.payload_json",
    )
    .bind(&sig.id)
    .bind(sig.account_id.to_string())
    .bind(&sig.name)
    .bind(to_json(sig)?)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn list_signatures(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<Signature>> {
    fetch_json_by_key(
        pool,
        "SELECT payload_json FROM signatures WHERE account_id = ?1 ORDER BY name ASC, id ASC",
        &account_id.to_string(),
    )
    .await
}

pub(crate) async fn delete_signature(pool: &SqlitePool, id: &str) -> StorageResult<bool> {
    delete_by_key(pool, "DELETE FROM signatures WHERE id = ?1", id).await
}

pub(crate) async fn upsert_template(
    pool: &SqlitePool,
    template: &EmailTemplate,
) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO email_templates (id, account_id, name, payload_json)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET
            account_id = excluded.account_id,
            name = excluded.name,
            payload_json = excluded.payload_json",
    )
    .bind(&template.id)
    .bind(template.account_id.map(|a| a.to_string()))
    .bind(&template.name)
    .bind(to_json(template)?)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn list_templates(
    pool: &SqlitePool,
    account_id: Option<AccountId>,
) -> StorageResult<Vec<EmailTemplate>> {
    if let Some(aid) = account_id {
        fetch_json_by_key(
            pool,
            "SELECT payload_json FROM email_templates WHERE account_id = ?1 ORDER BY name ASC, id ASC",
            &aid.to_string(),
        )
        .await
    } else {
        fetch_json_all(
            pool,
            "SELECT payload_json FROM email_templates ORDER BY name ASC, id ASC",
        )
        .await
    }
}

pub(crate) async fn delete_template(pool: &SqlitePool, id: &str) -> StorageResult<bool> {
    delete_by_key(pool, "DELETE FROM email_templates WHERE id = ?1", id).await
}

pub(crate) async fn add_blocked_sender(
    pool: &SqlitePool,
    account_id: AccountId,
    address: &str,
) -> StorageResult<()> {
    sqlx::query("INSERT OR IGNORE INTO blocked_senders (account_id, address) VALUES (?1, ?2)")
        .bind(account_id.to_string())
        .bind(address.trim().to_ascii_lowercase())
        .execute(pool)
        .await
        .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn remove_blocked_sender(
    pool: &SqlitePool,
    account_id: AccountId,
    address: &str,
) -> StorageResult<bool> {
    let res = sqlx::query("DELETE FROM blocked_senders WHERE account_id = ?1 AND address = ?2")
        .bind(account_id.to_string())
        .bind(address.trim().to_ascii_lowercase())
        .execute(pool)
        .await
        .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn list_blocked_senders(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<String>> {
    sqlx::query_scalar(
        "SELECT address FROM blocked_senders WHERE account_id = ?1 ORDER BY address ASC",
    )
    .bind(account_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)
}

pub(crate) async fn upsert_attachment_meta(
    pool: &SqlitePool,
    meta: &AttachmentMeta,
) -> StorageResult<()> {
    let mut tx = begin_immediate(pool).await?;
    let att_id = meta.id.to_string();
    sqlx::query(
        "INSERT INTO attachments (id, message_id, draft_id, account_id, filename, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET
            message_id = excluded.message_id,
            draft_id = excluded.draft_id,
            account_id = excluded.account_id,
            filename = excluded.filename,
            payload_json = excluded.payload_json",
    )
    .bind(&att_id)
    .bind(meta.message_id.map(|m| m.to_string()))
    .bind(meta.draft_id.map(|d| d.to_string()))
    .bind(meta.account_id.to_string())
    .bind(&meta.filename)
    .bind(to_json(meta)?)
    .execute(&mut *tx)
    .await
    .map_err(map_sqlx)?;

    sqlx::query("DELETE FROM attachments_fts WHERE attachment_id = ?1")
        .bind(&att_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
    if let Some(ref fname) = meta.filename {
        sqlx::query(
            "INSERT INTO attachments_fts (attachment_id, message_id, account_id, filename)
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(&att_id)
        .bind(meta.message_id.map(|m| m.to_string()).unwrap_or_default())
        .bind(meta.account_id.to_string())
        .bind(fname)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
    }
    tx.commit().await.map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_attachment_meta(
    pool: &SqlitePool,
    id: AttachmentId,
) -> StorageResult<Option<AttachmentMeta>> {
    fetch_json_opt(
        pool,
        "SELECT payload_json FROM attachments WHERE id = ?1",
        &id.to_string(),
    )
    .await
}

pub(crate) async fn list_attachments_for_message(
    pool: &SqlitePool,
    message_id: MessageId,
) -> StorageResult<Vec<AttachmentMeta>> {
    fetch_json_by_key(
        pool,
        "SELECT payload_json FROM attachments WHERE message_id = ?1 ORDER BY id ASC",
        &message_id.to_string(),
    )
    .await
}

pub(crate) async fn list_attachments_for_draft(
    pool: &SqlitePool,
    draft_id: DraftId,
) -> StorageResult<Vec<AttachmentMeta>> {
    fetch_json_by_key(
        pool,
        "SELECT payload_json FROM attachments WHERE draft_id = ?1 ORDER BY id ASC",
        &draft_id.to_string(),
    )
    .await
}

pub(crate) async fn delete_attachment_meta(
    pool: &SqlitePool,
    id: AttachmentId,
) -> StorageResult<bool> {
    let mut tx = begin_immediate(pool).await?;
    let att_id = id.to_string();
    sqlx::query("DELETE FROM attachments_fts WHERE attachment_id = ?1")
        .bind(&att_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
    let res = sqlx::query("DELETE FROM attachments WHERE id = ?1")
        .bind(&att_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
    tx.commit().await.map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn delete_draft(pool: &SqlitePool, id: DraftId) -> StorageResult<bool> {
    let mut tx = begin_immediate(pool).await?;
    let draft_id = id.to_string();
    sqlx::query(
        "DELETE FROM attachments_fts
         WHERE attachment_id IN (SELECT id FROM attachments WHERE draft_id = ?1)",
    )
    .bind(&draft_id)
    .execute(&mut *tx)
    .await
    .map_err(map_sqlx)?;
    sqlx::query("DELETE FROM attachments WHERE draft_id = ?1")
        .bind(&draft_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
    let res = sqlx::query("DELETE FROM drafts WHERE id = ?1")
        .bind(&draft_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
    tx.commit().await.map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn upsert_transfer_job(pool: &SqlitePool, job: &TransferJob) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO transfer_jobs (id, source_account_id, target_account_id, stage, state, updated_at, payload_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
            stage = excluded.stage,
            state = excluded.state,
            updated_at = excluded.updated_at,
            payload_json = excluded.payload_json",
    )
    .bind(job.id.to_string())
    .bind(job.source_account_id.to_string())
    .bind(job.target_account_id.to_string())
    .bind(enum_tag(&job.stage)?)
    .bind(enum_tag(&job.state)?)
    .bind(fmt_ts(job.updated_at))
    .bind(to_json(job)?)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_transfer_job(
    pool: &SqlitePool,
    id: TransferId,
) -> StorageResult<Option<TransferJob>> {
    fetch_json_opt(
        pool,
        "SELECT payload_json FROM transfer_jobs WHERE id = ?1",
        &id.to_string(),
    )
    .await
}

pub(crate) async fn upsert_returned_receipt(
    pool: &SqlitePool,
    receipt: &ReturnedReceipt,
) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO returned_receipts (message_id, account_id, status, payload_json)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(message_id) DO UPDATE SET
            account_id = excluded.account_id,
            status = excluded.status,
            payload_json = excluded.payload_json",
    )
    .bind(receipt.message_id.to_string())
    .bind(receipt.account_id.to_string())
    .bind(enum_tag(&receipt.status)?)
    .bind(to_json(receipt)?)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_returned_receipt(
    pool: &SqlitePool,
    message_id: MessageId,
) -> StorageResult<Option<ReturnedReceipt>> {
    fetch_json_opt(
        pool,
        "SELECT payload_json FROM returned_receipts WHERE message_id = ?1",
        &message_id.to_string(),
    )
    .await
}

pub(crate) async fn upsert_locator(
    pool: &SqlitePool,
    locator: &LocatorRecord,
) -> StorageResult<()> {
    sqlx::query(
        "INSERT INTO locators (account_id, kind, entity_id, remote_id, secondary_key, etag_or_modseq, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(account_id, kind, entity_id) DO UPDATE SET
            remote_id = excluded.remote_id,
            secondary_key = excluded.secondary_key,
            etag_or_modseq = excluded.etag_or_modseq,
            updated_at = excluded.updated_at",
    )
    .bind(locator.account_id.to_string())
    .bind(enum_tag(&locator.kind)?)
    .bind(&locator.entity_id)
    .bind(&locator.remote_id)
    .bind(&locator.secondary_key)
    .bind(&locator.etag_or_modseq)
    .bind(fmt_ts(locator.updated_at))
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_locator_by_entity(
    pool: &SqlitePool,
    account_id: AccountId,
    kind: LocatorKind,
    entity_id: &str,
) -> StorageResult<Option<LocatorRecord>> {
    let row = sqlx::query(
        "SELECT account_id, kind, entity_id, remote_id, secondary_key, etag_or_modseq, updated_at
         FROM locators WHERE account_id = ?1 AND kind = ?2 AND entity_id = ?3",
    )
    .bind(account_id.to_string())
    .bind(enum_tag(&kind)?)
    .bind(entity_id)
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;
    row.as_ref().map(decode_locator_row).transpose()
}

pub(crate) async fn resolve_entity_by_remote_locator(
    pool: &SqlitePool,
    account_id: AccountId,
    kind: LocatorKind,
    remote_id: &str,
    secondary_key: Option<&str>,
) -> StorageResult<Option<LocatorRecord>> {
    let row = sqlx::query(
        "SELECT account_id, kind, entity_id, remote_id, secondary_key, etag_or_modseq, updated_at
         FROM locators
         WHERE account_id = ?1 AND kind = ?2 AND remote_id = ?3
           AND (?4 IS NULL OR secondary_key = ?4)
         LIMIT 1",
    )
    .bind(account_id.to_string())
    .bind(enum_tag(&kind)?)
    .bind(remote_id)
    .bind(secondary_key)
    .fetch_optional(pool)
    .await
    .map_err(map_sqlx)?;
    row.as_ref().map(decode_locator_row).transpose()
}

pub(crate) async fn delete_locator(
    pool: &SqlitePool,
    account_id: AccountId,
    kind: LocatorKind,
    entity_id: &str,
) -> StorageResult<bool> {
    let res =
        sqlx::query("DELETE FROM locators WHERE account_id = ?1 AND kind = ?2 AND entity_id = ?3")
            .bind(account_id.to_string())
            .bind(enum_tag(&kind)?)
            .bind(entity_id)
            .execute(pool)
            .await
            .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn count_messages(pool: &SqlitePool, account_id: AccountId) -> StorageResult<u64> {
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE account_id = ?1")
        .bind(account_id.to_string())
        .fetch_one(pool)
        .await
        .map_err(map_sqlx)?;
    Ok(i64_to_u64(total))
}

pub(crate) async fn count_container_messages(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<ContainerCounts>> {
    let rows = sqlx::query(
        "SELECT mc.container_id, COUNT(*) AS total, COUNT(*) - COUNT(seen.message_id) AS unread
         FROM messages m
         JOIN message_containers mc ON mc.message_id = m.id
         LEFT JOIN message_keywords seen ON seen.message_id = m.id AND seen.keyword = '$seen'
         WHERE m.account_id = ?1
         GROUP BY mc.container_id
         ORDER BY mc.container_id",
    )
    .bind(account_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter()
        .map(|row| {
            let container_id: String = row_get(row, "container_id")?;
            Ok(ContainerCounts {
                container_id: parse_id(&container_id)?,
                total: i64_to_u64(row_get(row, "total")?),
                unread: i64_to_u64(row_get(row, "unread")?),
            })
        })
        .collect()
}

fn decode_locator_row(row: &SqliteRow) -> StorageResult<LocatorRecord> {
    let aid_str: String = row_get(row, "account_id")?;
    let kind_str: String = row_get(row, "kind")?;
    let updated_raw: String = row_get(row, "updated_at")?;
    Ok(LocatorRecord {
        account_id: parse_id(&aid_str)?,
        kind: parse_enum_tag(&kind_str)?,
        entity_id: row_get(row, "entity_id")?,
        remote_id: row_get(row, "remote_id")?,
        secondary_key: row_get(row, "secondary_key")?,
        etag_or_modseq: row_get(row, "etag_or_modseq")?,
        updated_at: parse_ts(&updated_raw)?,
    })
}
