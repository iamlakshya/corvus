use core_model::{
    AccountId, AttachmentId, AttachmentMeta, Container, ContainerId, DraftId, EmailTemplate, Label,
    LabelId, MessageId, ReturnedReceipt, SenderIdentity, Signature, TransferId, TransferJob,
};
use sqlx::{Row, SqlitePool};
use storage_core::{LocatorKind, LocatorRecord, StorageResult};

use crate::codec::{
    enum_tag, fmt_ts, from_json, map_sqlx, parse_enum_tag, parse_id, parse_ts, to_json,
};

pub(crate) async fn upsert_container(
    pool: &SqlitePool,
    container: &Container,
) -> StorageResult<()> {
    let kind = enum_tag(&container.kind)?;
    let payload_json = to_json(container)?;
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
    .bind(kind)
    .bind(payload_json)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_container(
    pool: &SqlitePool,
    id: ContainerId,
) -> StorageResult<Option<Container>> {
    let row: Option<String> =
        sqlx::query_scalar("SELECT payload_json FROM containers WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(pool)
            .await
            .map_err(map_sqlx)?;
    row.as_deref().map(from_json).transpose()
}

pub(crate) async fn list_containers(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<Container>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json FROM containers WHERE account_id = ?1 ORDER BY full_path ASC, id ASC",
    )
    .bind(account_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|r| from_json(r)).collect()
}

pub(crate) async fn delete_container(pool: &SqlitePool, id: ContainerId) -> StorageResult<bool> {
    let res = sqlx::query("DELETE FROM containers WHERE id = ?1")
        .bind(id.to_string())
        .execute(pool)
        .await
        .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn upsert_label(pool: &SqlitePool, label: &Label) -> StorageResult<()> {
    let payload_json = to_json(label)?;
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
    .bind(payload_json)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn list_labels(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<Label>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json FROM labels WHERE account_id = ?1 ORDER BY name ASC, id ASC",
    )
    .bind(account_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|r| from_json(r)).collect()
}

pub(crate) async fn delete_label(pool: &SqlitePool, id: LabelId) -> StorageResult<bool> {
    let res = sqlx::query("DELETE FROM labels WHERE id = ?1")
        .bind(id.to_string())
        .execute(pool)
        .await
        .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn upsert_sender_identity(
    pool: &SqlitePool,
    identity: &SenderIdentity,
) -> StorageResult<()> {
    let payload_json = to_json(identity)?;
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
    .bind(payload_json)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn list_sender_identities(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<SenderIdentity>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json FROM sender_identities WHERE account_id = ?1 ORDER BY is_default DESC, email ASC, id ASC",
    )
    .bind(account_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|r| from_json(r)).collect()
}

pub(crate) async fn delete_sender_identity(pool: &SqlitePool, id: &str) -> StorageResult<bool> {
    let res = sqlx::query("DELETE FROM sender_identities WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn upsert_signature(pool: &SqlitePool, sig: &Signature) -> StorageResult<()> {
    let payload_json = to_json(sig)?;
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
    .bind(payload_json)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn list_signatures(
    pool: &SqlitePool,
    account_id: AccountId,
) -> StorageResult<Vec<Signature>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json FROM signatures WHERE account_id = ?1 ORDER BY name ASC, id ASC",
    )
    .bind(account_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|r| from_json(r)).collect()
}

pub(crate) async fn delete_signature(pool: &SqlitePool, id: &str) -> StorageResult<bool> {
    let res = sqlx::query("DELETE FROM signatures WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn upsert_template(
    pool: &SqlitePool,
    template: &EmailTemplate,
) -> StorageResult<()> {
    let payload_json = to_json(template)?;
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
    .bind(payload_json)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn list_templates(
    pool: &SqlitePool,
    account_id: Option<AccountId>,
) -> StorageResult<Vec<EmailTemplate>> {
    let rows: Vec<String> = if let Some(aid) = account_id {
        sqlx::query_scalar(
            "SELECT payload_json FROM email_templates WHERE account_id = ?1 ORDER BY name ASC, id ASC",
        )
        .bind(aid.to_string())
        .fetch_all(pool)
        .await
        .map_err(map_sqlx)?
    } else {
        sqlx::query_scalar("SELECT payload_json FROM email_templates ORDER BY name ASC, id ASC")
            .fetch_all(pool)
            .await
            .map_err(map_sqlx)?
    };
    rows.iter().map(|r| from_json(r)).collect()
}

pub(crate) async fn delete_template(pool: &SqlitePool, id: &str) -> StorageResult<bool> {
    let res = sqlx::query("DELETE FROM email_templates WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn add_blocked_sender(
    pool: &SqlitePool,
    account_id: AccountId,
    address: &str,
) -> StorageResult<()> {
    let normalized = address.trim().to_ascii_lowercase();
    sqlx::query("INSERT OR IGNORE INTO blocked_senders (account_id, address) VALUES (?1, ?2)")
        .bind(account_id.to_string())
        .bind(normalized)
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
    let normalized = address.trim().to_ascii_lowercase();
    let res = sqlx::query("DELETE FROM blocked_senders WHERE account_id = ?1 AND address = ?2")
        .bind(account_id.to_string())
        .bind(normalized)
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
    let mut tx = pool.begin().await.map_err(map_sqlx)?;
    let att_id = meta.id.to_string();
    let payload_json = to_json(meta)?;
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
    .bind(payload_json)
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
    let row: Option<String> =
        sqlx::query_scalar("SELECT payload_json FROM attachments WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(pool)
            .await
            .map_err(map_sqlx)?;
    row.as_deref().map(from_json).transpose()
}

pub(crate) async fn list_attachments_for_message(
    pool: &SqlitePool,
    message_id: MessageId,
) -> StorageResult<Vec<AttachmentMeta>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json FROM attachments WHERE message_id = ?1 ORDER BY id ASC",
    )
    .bind(message_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|r| from_json(r)).collect()
}

pub(crate) async fn list_attachments_for_draft(
    pool: &SqlitePool,
    draft_id: DraftId,
) -> StorageResult<Vec<AttachmentMeta>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json FROM attachments WHERE draft_id = ?1 ORDER BY id ASC",
    )
    .bind(draft_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(map_sqlx)?;
    rows.iter().map(|r| from_json(r)).collect()
}

pub(crate) async fn upsert_transfer_job(pool: &SqlitePool, job: &TransferJob) -> StorageResult<()> {
    let stage = enum_tag(&job.stage)?;
    let state = enum_tag(&job.state)?;
    let payload_json = to_json(job)?;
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
    .bind(stage)
    .bind(state)
    .bind(fmt_ts(job.updated_at))
    .bind(payload_json)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_transfer_job(
    pool: &SqlitePool,
    id: TransferId,
) -> StorageResult<Option<TransferJob>> {
    let row: Option<String> =
        sqlx::query_scalar("SELECT payload_json FROM transfer_jobs WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(pool)
            .await
            .map_err(map_sqlx)?;
    row.as_deref().map(from_json).transpose()
}

pub(crate) async fn upsert_returned_receipt(
    pool: &SqlitePool,
    receipt: &ReturnedReceipt,
) -> StorageResult<()> {
    let status = enum_tag(&receipt.status)?;
    let payload_json = to_json(receipt)?;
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
    .bind(status)
    .bind(payload_json)
    .execute(pool)
    .await
    .map_err(map_sqlx)?;
    Ok(())
}

pub(crate) async fn get_returned_receipt(
    pool: &SqlitePool,
    message_id: MessageId,
) -> StorageResult<Option<ReturnedReceipt>> {
    let row: Option<String> =
        sqlx::query_scalar("SELECT payload_json FROM returned_receipts WHERE message_id = ?1")
            .bind(message_id.to_string())
            .fetch_optional(pool)
            .await
            .map_err(map_sqlx)?;
    row.as_deref().map(from_json).transpose()
}

pub(crate) async fn upsert_locator(
    pool: &SqlitePool,
    locator: &LocatorRecord,
) -> StorageResult<()> {
    let kind = enum_tag(&locator.kind)?;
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
    .bind(kind)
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
    let kind_tag = enum_tag(&kind)?;
    let row = sqlx::query(
        "SELECT account_id, kind, entity_id, remote_id, secondary_key, etag_or_modseq, updated_at
         FROM locators WHERE account_id = ?1 AND kind = ?2 AND entity_id = ?3",
    )
    .bind(account_id.to_string())
    .bind(kind_tag)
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
    let kind_tag = enum_tag(&kind)?;
    let row = if let Some(sec) = secondary_key {
        sqlx::query(
            "SELECT account_id, kind, entity_id, remote_id, secondary_key, etag_or_modseq, updated_at
             FROM locators
             WHERE account_id = ?1 AND kind = ?2 AND remote_id = ?3 AND secondary_key = ?4",
        )
        .bind(account_id.to_string())
        .bind(kind_tag)
        .bind(remote_id)
        .bind(sec)
        .fetch_optional(pool)
        .await
        .map_err(map_sqlx)?
    } else {
        sqlx::query(
            "SELECT account_id, kind, entity_id, remote_id, secondary_key, etag_or_modseq, updated_at
             FROM locators
             WHERE account_id = ?1 AND kind = ?2 AND remote_id = ?3 AND secondary_key IS NULL",
        )
        .bind(account_id.to_string())
        .bind(kind_tag)
        .bind(remote_id)
        .fetch_optional(pool)
        .await
        .map_err(map_sqlx)?
    };
    row.as_ref().map(decode_locator_row).transpose()
}

pub(crate) async fn delete_locator(
    pool: &SqlitePool,
    account_id: AccountId,
    kind: LocatorKind,
    entity_id: &str,
) -> StorageResult<bool> {
    let kind_tag = enum_tag(&kind)?;
    let res =
        sqlx::query("DELETE FROM locators WHERE account_id = ?1 AND kind = ?2 AND entity_id = ?3")
            .bind(account_id.to_string())
            .bind(kind_tag)
            .bind(entity_id)
            .execute(pool)
            .await
            .map_err(map_sqlx)?;
    Ok(res.rows_affected() > 0)
}

fn decode_locator_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<LocatorRecord> {
    let aid_str: String = row.try_get("account_id").map_err(map_sqlx)?;
    let kind_str: String = row.try_get("kind").map_err(map_sqlx)?;
    let updated_raw: String = row.try_get("updated_at").map_err(map_sqlx)?;
    Ok(LocatorRecord {
        account_id: parse_id(&aid_str)?,
        kind: parse_enum_tag(&kind_str)?,
        entity_id: row.try_get("entity_id").map_err(map_sqlx)?,
        remote_id: row.try_get("remote_id").map_err(map_sqlx)?,
        secondary_key: row.try_get("secondary_key").map_err(map_sqlx)?,
        etag_or_modseq: row.try_get("etag_or_modseq").map_err(map_sqlx)?,
        updated_at: parse_ts(&updated_raw)?,
    })
}
