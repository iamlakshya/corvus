//! Auxiliary mail persistence helpers (sender identities, signatures, templates,
//! blocked senders, attachment metadata, transfer jobs, MDN receipts, and protocol locators).

use core_model::{
    AccountId, AttachmentId, AttachmentMeta, ContainerId, DraftId, EmailTemplate, MessageId,
    ReturnedReceipt, SenderIdentity, Signature, TransferId, TransferJob,
};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder};
use storage_core::{LocatorKind, LocatorRecord, StorageResult};

use crate::{RowReader, enum_to_str, map_sqlx_error, u64_to_i64};

fn row_to_sender_identity(row: &PgRow) -> StorageResult<SenderIdentity> {
    let r = RowReader::new(row, "sender_identity");
    Ok(SenderIdentity {
        id: r.get("id")?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        email: r.get("email")?,
        display_name: r.get("display_name")?,
        reply_to: r.get("reply_to")?,
        auto_cc: r.get("auto_cc")?,
        auto_bcc: r.get("auto_bcc")?,
        is_wildcard: r.get("is_wildcard")?,
        is_default: r.get("is_default")?,
        verification_state: r.enum_val("verification_state")?,
        delivery_enabled: r.get("delivery_enabled")?,
        signature_id: r.get("signature_id")?,
    })
}

pub(crate) async fn upsert_sender_identity(
    pool: &PgPool,
    identity: &SenderIdentity,
) -> StorageResult<()> {
    let ver_state = enum_to_str(
        &identity.verification_state,
        "sender_identity.verification_state",
    )?;
    sqlx::query(
        r"
        INSERT INTO sender_identities (
            id, account_id, email, display_name, reply_to, auto_cc, auto_bcc,
            is_wildcard, is_default, verification_state, delivery_enabled, signature_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        ON CONFLICT (id) DO UPDATE
        SET account_id = EXCLUDED.account_id,
            email = EXCLUDED.email,
            display_name = EXCLUDED.display_name,
            reply_to = EXCLUDED.reply_to,
            auto_cc = EXCLUDED.auto_cc,
            auto_bcc = EXCLUDED.auto_bcc,
            is_wildcard = EXCLUDED.is_wildcard,
            is_default = EXCLUDED.is_default,
            verification_state = EXCLUDED.verification_state,
            delivery_enabled = EXCLUDED.delivery_enabled,
            signature_id = EXCLUDED.signature_id
        ",
    )
    .bind(&identity.id)
    .bind(identity.account_id.as_uuid())
    .bind(&identity.email)
    .bind(&identity.display_name)
    .bind(&identity.reply_to)
    .bind(&identity.auto_cc)
    .bind(&identity.auto_bcc)
    .bind(identity.is_wildcard)
    .bind(identity.is_default)
    .bind(&ver_state)
    .bind(identity.delivery_enabled)
    .bind(&identity.signature_id)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sender_identity", &identity.id))?;
    Ok(())
}

pub(crate) async fn list_sender_identities(
    pool: &PgPool,
    account_id: AccountId,
) -> StorageResult<Vec<SenderIdentity>> {
    let rows = sqlx::query(
        r"
        SELECT id, account_id, email, display_name, reply_to, auto_cc, auto_bcc,
               is_wildcard, is_default, verification_state, delivery_enabled, signature_id
        FROM sender_identities
        WHERE account_id = $1
        ORDER BY is_default DESC, email ASC, id ASC
        ",
    )
    .bind(account_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "sender_identity", account_id.to_string()))?;
    rows.iter().map(row_to_sender_identity).collect()
}

pub(crate) async fn delete_sender_identity(pool: &PgPool, id: &str) -> StorageResult<bool> {
    crate::delete_by_str(
        pool,
        "DELETE FROM sender_identities WHERE id = $1",
        id,
        "sender_identity",
    )
    .await
}

fn row_to_signature(row: &PgRow) -> StorageResult<Signature> {
    let r = RowReader::new(row, "signature");
    Ok(Signature {
        id: r.get("id")?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        name: r.get("name")?,
        text_body: r.get("text_body")?,
        html_body: r.get("html_body")?,
        is_default_new: r.get("is_default_new")?,
        is_default_reply: r.get("is_default_reply")?,
        updated_at: r.get("updated_at")?,
    })
}

pub(crate) async fn upsert_signature(pool: &PgPool, signature: &Signature) -> StorageResult<()> {
    sqlx::query(
        r"
        INSERT INTO signatures (
            id, account_id, name, text_body, html_body,
            is_default_new, is_default_reply, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (id) DO UPDATE
        SET account_id = EXCLUDED.account_id,
            name = EXCLUDED.name,
            text_body = EXCLUDED.text_body,
            html_body = EXCLUDED.html_body,
            is_default_new = EXCLUDED.is_default_new,
            is_default_reply = EXCLUDED.is_default_reply,
            updated_at = EXCLUDED.updated_at
        ",
    )
    .bind(&signature.id)
    .bind(signature.account_id.as_uuid())
    .bind(&signature.name)
    .bind(&signature.text_body)
    .bind(&signature.html_body)
    .bind(signature.is_default_new)
    .bind(signature.is_default_reply)
    .bind(signature.updated_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "signature", &signature.id))?;
    Ok(())
}

pub(crate) async fn list_signatures(
    pool: &PgPool,
    account_id: AccountId,
) -> StorageResult<Vec<Signature>> {
    let rows = sqlx::query(
        r"
        SELECT id, account_id, name, text_body, html_body,
               is_default_new, is_default_reply, updated_at
        FROM signatures
        WHERE account_id = $1
        ORDER BY name ASC, id ASC
        ",
    )
    .bind(account_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "signature", account_id.to_string()))?;
    rows.iter().map(row_to_signature).collect()
}

pub(crate) async fn delete_signature(pool: &PgPool, id: &str) -> StorageResult<bool> {
    crate::delete_by_str(
        pool,
        "DELETE FROM signatures WHERE id = $1",
        id,
        "signature",
    )
    .await
}

fn row_to_template(row: &PgRow) -> StorageResult<EmailTemplate> {
    let r = RowReader::new(row, "email_template");
    Ok(EmailTemplate {
        id: r.get("id")?,
        account_id: r.opt_id("account_id", AccountId::from_uuid)?,
        name: r.get("name")?,
        subject_template: r.get("subject_template")?,
        body_markdown: r.get("body_markdown")?,
        body_html: r.get("body_html")?,
        placeholders: r.get("placeholders")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

pub(crate) async fn upsert_template(pool: &PgPool, template: &EmailTemplate) -> StorageResult<()> {
    sqlx::query(
        r"
        INSERT INTO email_templates (
            id, account_id, name, subject_template, body_markdown,
            body_html, placeholders, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (id) DO UPDATE
        SET account_id = EXCLUDED.account_id,
            name = EXCLUDED.name,
            subject_template = EXCLUDED.subject_template,
            body_markdown = EXCLUDED.body_markdown,
            body_html = EXCLUDED.body_html,
            placeholders = EXCLUDED.placeholders,
            updated_at = EXCLUDED.updated_at
        ",
    )
    .bind(&template.id)
    .bind(template.account_id.map(|a| a.as_uuid()))
    .bind(&template.name)
    .bind(&template.subject_template)
    .bind(&template.body_markdown)
    .bind(&template.body_html)
    .bind(&template.placeholders)
    .bind(template.created_at)
    .bind(template.updated_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "email_template", &template.id))?;
    Ok(())
}

pub(crate) async fn list_templates(
    pool: &PgPool,
    account_id: Option<AccountId>,
) -> StorageResult<Vec<EmailTemplate>> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT id, account_id, name, subject_template, body_markdown, \
         body_html, placeholders, created_at, updated_at FROM email_templates",
    );
    if let Some(aid) = account_id {
        qb.push(" WHERE account_id = ").push_bind(aid.as_uuid());
    }
    qb.push(" ORDER BY name ASC, id ASC");

    let rows = qb
        .build()
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "email_template", "list"))?;

    rows.iter().map(row_to_template).collect()
}

pub(crate) async fn delete_template(pool: &PgPool, id: &str) -> StorageResult<bool> {
    crate::delete_by_str(
        pool,
        "DELETE FROM email_templates WHERE id = $1",
        id,
        "email_template",
    )
    .await
}

pub(crate) async fn add_blocked_sender(
    pool: &PgPool,
    account_id: AccountId,
    address: &str,
) -> StorageResult<()> {
    let normalized = address.trim().to_ascii_lowercase();
    sqlx::query(
        r"
        INSERT INTO blocked_senders (account_id, address)
        VALUES ($1, $2)
        ON CONFLICT (account_id, address) DO NOTHING
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&normalized)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "blocked_sender", &normalized))?;
    Ok(())
}

pub(crate) async fn remove_blocked_sender(
    pool: &PgPool,
    account_id: AccountId,
    address: &str,
) -> StorageResult<bool> {
    let normalized = address.trim().to_ascii_lowercase();
    let res = sqlx::query("DELETE FROM blocked_senders WHERE account_id = $1 AND address = $2")
        .bind(account_id.as_uuid())
        .bind(&normalized)
        .execute(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "blocked_sender", &normalized))?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn list_blocked_senders(
    pool: &PgPool,
    account_id: AccountId,
) -> StorageResult<Vec<String>> {
    sqlx::query_scalar(
        "SELECT address FROM blocked_senders WHERE account_id = $1 ORDER BY address ASC",
    )
    .bind(account_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "blocked_sender", account_id.to_string()))
}

fn row_to_attachment(row: &PgRow) -> StorageResult<AttachmentMeta> {
    let r = RowReader::new(row, "attachment");
    Ok(AttachmentMeta {
        id: r.id("id", AttachmentId::from_uuid)?,
        message_id: r.opt_id("message_id", MessageId::from_uuid)?,
        draft_id: r.opt_id("draft_id", DraftId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        blob_sha256: r.get("blob_sha256")?,
        filename: r.get("filename")?,
        mime_type: r.get("mime_type")?,
        size_bytes: r.u64_col("size_bytes")?,
        disposition: r.get("disposition")?,
        content_id: r.get("content_id")?,
        location: r.enum_val("location")?,
        is_likely_decorative: r.get("is_likely_decorative")?,
        availability: r.enum_val("availability")?,
    })
}

pub(crate) async fn upsert_attachment_meta(
    pool: &PgPool,
    meta: &AttachmentMeta,
) -> StorageResult<()> {
    let size_bytes = u64_to_i64(meta.size_bytes, "attachment.size_bytes")?;
    let location = enum_to_str(&meta.location, "attachment.location")?;
    let availability = enum_to_str(&meta.availability, "attachment.availability")?;

    sqlx::query(
        r"
        INSERT INTO attachments (
            id, message_id, draft_id, account_id, blob_sha256, filename, mime_type,
            size_bytes, disposition, content_id, location, is_likely_decorative, availability
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (id) DO UPDATE
        SET message_id = EXCLUDED.message_id,
            draft_id = EXCLUDED.draft_id,
            account_id = EXCLUDED.account_id,
            blob_sha256 = EXCLUDED.blob_sha256,
            filename = EXCLUDED.filename,
            mime_type = EXCLUDED.mime_type,
            size_bytes = EXCLUDED.size_bytes,
            disposition = EXCLUDED.disposition,
            content_id = EXCLUDED.content_id,
            location = EXCLUDED.location,
            is_likely_decorative = EXCLUDED.is_likely_decorative,
            availability = EXCLUDED.availability
        ",
    )
    .bind(meta.id.as_uuid())
    .bind(meta.message_id.map(|m| m.as_uuid()))
    .bind(meta.draft_id.map(|d| d.as_uuid()))
    .bind(meta.account_id.as_uuid())
    .bind(&meta.blob_sha256)
    .bind(&meta.filename)
    .bind(&meta.mime_type)
    .bind(size_bytes)
    .bind(&meta.disposition)
    .bind(&meta.content_id)
    .bind(&location)
    .bind(meta.is_likely_decorative)
    .bind(&availability)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "attachment", meta.id.to_string()))?;
    Ok(())
}

pub(crate) async fn get_attachment_meta(
    pool: &PgPool,
    id: AttachmentId,
) -> StorageResult<Option<AttachmentMeta>> {
    let row = sqlx::query(
        r"
        SELECT id, message_id, draft_id, account_id, blob_sha256, filename, mime_type,
               size_bytes, disposition, content_id, location, is_likely_decorative, availability
        FROM attachments
        WHERE id = $1
        ",
    )
    .bind(id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "attachment", id.to_string()))?;
    row.as_ref().map(row_to_attachment).transpose()
}

pub(crate) async fn list_attachments_for_message(
    pool: &PgPool,
    message_id: MessageId,
) -> StorageResult<Vec<AttachmentMeta>> {
    let rows = sqlx::query(
        r"
        SELECT id, message_id, draft_id, account_id, blob_sha256, filename, mime_type,
               size_bytes, disposition, content_id, location, is_likely_decorative, availability
        FROM attachments
        WHERE message_id = $1
        ORDER BY id ASC
        ",
    )
    .bind(message_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "attachment", message_id.to_string()))?;
    rows.iter().map(row_to_attachment).collect()
}

pub(crate) async fn list_attachments_for_draft(
    pool: &PgPool,
    draft_id: DraftId,
) -> StorageResult<Vec<AttachmentMeta>> {
    let rows = sqlx::query(
        r"
        SELECT id, message_id, draft_id, account_id, blob_sha256, filename, mime_type,
               size_bytes, disposition, content_id, location, is_likely_decorative, availability
        FROM attachments
        WHERE draft_id = $1
        ORDER BY id ASC
        ",
    )
    .bind(draft_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "attachment", draft_id.to_string()))?;
    rows.iter().map(row_to_attachment).collect()
}

pub(crate) async fn delete_attachment_meta(pool: &PgPool, id: AttachmentId) -> StorageResult<bool> {
    crate::delete_by_uuid(
        pool,
        "DELETE FROM attachments WHERE id = $1",
        id.as_uuid(),
        "attachment",
        id,
    )
    .await
}

fn row_to_transfer(row: &PgRow) -> StorageResult<TransferJob> {
    let r = RowReader::new(row, "transfer_job");
    Ok(TransferJob {
        id: r.id("id", TransferId::from_uuid)?,
        source_account_id: r.id("source_account_id", AccountId::from_uuid)?,
        source_message_id: r.id("source_message_id", MessageId::from_uuid)?,
        target_account_id: r.id("target_account_id", AccountId::from_uuid)?,
        target_container_id: r.id("target_container_id", ContainerId::from_uuid)?,
        delete_source: r.get("delete_source")?,
        stage: r.enum_val("stage")?,
        state: r.enum_val("state")?,
        blob_sha256: r.get("blob_sha256")?,
        target_message_id: r.opt_id("target_message_id", MessageId::from_uuid)?,
        last_error: r.get("last_error")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

pub(crate) async fn upsert_transfer_job(pool: &PgPool, job: &TransferJob) -> StorageResult<()> {
    let stage = enum_to_str(&job.stage, "transfer_job.stage")?;
    let state = enum_to_str(&job.state, "transfer_job.state")?;
    sqlx::query(
        r"
        INSERT INTO transfer_jobs (
            id, source_account_id, source_message_id, target_account_id,
            target_container_id, delete_source, stage, state, blob_sha256,
            target_message_id, last_error, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (id) DO UPDATE
        SET source_account_id = EXCLUDED.source_account_id,
            source_message_id = EXCLUDED.source_message_id,
            target_account_id = EXCLUDED.target_account_id,
            target_container_id = EXCLUDED.target_container_id,
            delete_source = EXCLUDED.delete_source,
            stage = EXCLUDED.stage,
            state = EXCLUDED.state,
            blob_sha256 = EXCLUDED.blob_sha256,
            target_message_id = EXCLUDED.target_message_id,
            last_error = EXCLUDED.last_error,
            updated_at = EXCLUDED.updated_at
        ",
    )
    .bind(job.id.as_uuid())
    .bind(job.source_account_id.as_uuid())
    .bind(job.source_message_id.as_uuid())
    .bind(job.target_account_id.as_uuid())
    .bind(job.target_container_id.as_uuid())
    .bind(job.delete_source)
    .bind(&stage)
    .bind(&state)
    .bind(&job.blob_sha256)
    .bind(job.target_message_id.map(|m| m.as_uuid()))
    .bind(&job.last_error)
    .bind(job.created_at)
    .bind(job.updated_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "transfer_job", job.id.to_string()))?;
    Ok(())
}

pub(crate) async fn get_transfer_job(
    pool: &PgPool,
    id: TransferId,
) -> StorageResult<Option<TransferJob>> {
    let row = sqlx::query(
        r"
        SELECT id, source_account_id, source_message_id, target_account_id,
               target_container_id, delete_source, stage, state, blob_sha256,
               target_message_id, last_error, created_at, updated_at
        FROM transfer_jobs
        WHERE id = $1
        ",
    )
    .bind(id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "transfer_job", id.to_string()))?;
    row.as_ref().map(row_to_transfer).transpose()
}

fn row_to_receipt(row: &PgRow) -> StorageResult<ReturnedReceipt> {
    let r = RowReader::new(row, "returned_receipt");
    Ok(ReturnedReceipt {
        message_id: r.id("message_id", MessageId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        disposition_notification_to: r.get("disposition_notification_to")?,
        status: r.enum_val("status")?,
        acted_at: r.get("acted_at")?,
    })
}

pub(crate) async fn upsert_returned_receipt(
    pool: &PgPool,
    receipt: &ReturnedReceipt,
) -> StorageResult<()> {
    let status = enum_to_str(&receipt.status, "returned_receipt.status")?;
    sqlx::query(
        r"
        INSERT INTO returned_receipts (
            message_id, account_id, disposition_notification_to, status, acted_at
        )
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (message_id) DO UPDATE
        SET account_id = EXCLUDED.account_id,
            disposition_notification_to = EXCLUDED.disposition_notification_to,
            status = EXCLUDED.status,
            acted_at = EXCLUDED.acted_at
        ",
    )
    .bind(receipt.message_id.as_uuid())
    .bind(receipt.account_id.as_uuid())
    .bind(&receipt.disposition_notification_to)
    .bind(&status)
    .bind(receipt.acted_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "returned_receipt", receipt.message_id.to_string()))?;
    Ok(())
}

pub(crate) async fn get_returned_receipt(
    pool: &PgPool,
    message_id: MessageId,
) -> StorageResult<Option<ReturnedReceipt>> {
    let row = sqlx::query(
        r"
        SELECT message_id, account_id, disposition_notification_to, status, acted_at
        FROM returned_receipts
        WHERE message_id = $1
        ",
    )
    .bind(message_id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "returned_receipt", message_id.to_string()))?;
    row.as_ref().map(row_to_receipt).transpose()
}

fn row_to_locator(row: &PgRow) -> StorageResult<LocatorRecord> {
    let r = RowReader::new(row, "locator");
    Ok(LocatorRecord {
        account_id: r.id("account_id", AccountId::from_uuid)?,
        kind: r.enum_val("kind")?,
        entity_id: r.get("entity_id")?,
        remote_id: r.get("remote_id")?,
        secondary_key: r.get("secondary_key")?,
        etag_or_modseq: r.get("etag_or_modseq")?,
        updated_at: r.get("updated_at")?,
    })
}

pub(crate) async fn upsert_locator(pool: &PgPool, locator: &LocatorRecord) -> StorageResult<()> {
    let kind = enum_to_str(&locator.kind, "locator.kind")?;
    sqlx::query(
        r"
        INSERT INTO protocol_locators (
            account_id, kind, entity_id, remote_id, secondary_key, etag_or_modseq, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (account_id, kind, entity_id) DO UPDATE
        SET remote_id = EXCLUDED.remote_id,
            secondary_key = EXCLUDED.secondary_key,
            etag_or_modseq = EXCLUDED.etag_or_modseq,
            updated_at = EXCLUDED.updated_at
        ",
    )
    .bind(locator.account_id.as_uuid())
    .bind(&kind)
    .bind(&locator.entity_id)
    .bind(&locator.remote_id)
    .bind(&locator.secondary_key)
    .bind(&locator.etag_or_modseq)
    .bind(locator.updated_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "locator", &locator.entity_id))?;
    Ok(())
}

pub(crate) async fn get_locator_by_entity(
    pool: &PgPool,
    account_id: AccountId,
    kind: LocatorKind,
    entity_id: &str,
) -> StorageResult<Option<LocatorRecord>> {
    let kind_str = enum_to_str(&kind, "locator.kind")?;
    let row = sqlx::query(
        r"
        SELECT account_id, kind, entity_id, remote_id, secondary_key, etag_or_modseq, updated_at
        FROM protocol_locators
        WHERE account_id = $1 AND kind = $2 AND entity_id = $3
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&kind_str)
    .bind(entity_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "locator", entity_id))?;
    row.as_ref().map(row_to_locator).transpose()
}

pub(crate) async fn resolve_entity_by_remote_locator(
    pool: &PgPool,
    account_id: AccountId,
    kind: LocatorKind,
    remote_id: &str,
    secondary_key: Option<&str>,
) -> StorageResult<Option<LocatorRecord>> {
    let kind_str = enum_to_str(&kind, "locator.kind")?;
    let row = sqlx::query(
        r"
        SELECT account_id, kind, entity_id, remote_id, secondary_key, etag_or_modseq, updated_at
        FROM protocol_locators
        WHERE account_id = $1
          AND kind = $2
          AND remote_id = $3
          AND ($4::TEXT IS NULL OR secondary_key = $4)
        LIMIT 1
        ",
    )
    .bind(account_id.as_uuid())
    .bind(&kind_str)
    .bind(remote_id)
    .bind(secondary_key)
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "locator", remote_id))?;
    row.as_ref().map(row_to_locator).transpose()
}

pub(crate) async fn delete_locator(
    pool: &PgPool,
    account_id: AccountId,
    kind: LocatorKind,
    entity_id: &str,
) -> StorageResult<bool> {
    let kind_str = enum_to_str(&kind, "locator.kind")?;
    let res = sqlx::query(
        "DELETE FROM protocol_locators WHERE account_id = $1 AND kind = $2 AND entity_id = $3",
    )
    .bind(account_id.as_uuid())
    .bind(&kind_str)
    .bind(entity_id)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "locator", entity_id))?;
    Ok(res.rows_affected() > 0)
}
