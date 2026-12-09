#![forbid(unsafe_code)]

//! Auxiliary mail persistence helpers (sender identities, signatures, templates,
//! blocked senders, attachment metadata, transfer jobs, MDN receipts, and protocol locators).

use core_model::{
    AccountId, AttachmentId, AttachmentMeta, ContainerId, DraftId, EmailTemplate, MessageId,
    ReturnedReceipt, SenderIdentity, Signature, TransferId, TransferJob,
};
use sqlx::PgPool;
use sqlx::postgres::PgRow;
use storage_core::{LocatorKind, LocatorRecord, StorageResult};
use uuid::Uuid;

use crate::{col, enum_from_str, enum_to_str, i64_to_u64, map_sqlx_error, u64_to_i64};

fn row_to_sender_identity(row: &PgRow) -> StorageResult<SenderIdentity> {
    let account_id: Uuid = col(row, "account_id", "sender_identity")?;
    let ver_raw: String = col(row, "verification_state", "sender_identity")?;
    Ok(SenderIdentity {
        id: col(row, "id", "sender_identity")?,
        account_id: AccountId::from_uuid(account_id),
        email: col(row, "email", "sender_identity")?,
        display_name: col(row, "display_name", "sender_identity")?,
        reply_to: col(row, "reply_to", "sender_identity")?,
        auto_cc: col(row, "auto_cc", "sender_identity")?,
        auto_bcc: col(row, "auto_bcc", "sender_identity")?,
        is_wildcard: col(row, "is_wildcard", "sender_identity")?,
        is_default: col(row, "is_default", "sender_identity")?,
        verification_state: enum_from_str(&ver_raw, "sender_identity.verification_state")?,
        delivery_enabled: col(row, "delivery_enabled", "sender_identity")?,
        signature_id: col(row, "signature_id", "sender_identity")?,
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
    let res = sqlx::query("DELETE FROM sender_identities WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "sender_identity", id))?;
    Ok(res.rows_affected() > 0)
}

fn row_to_signature(row: &PgRow) -> StorageResult<Signature> {
    let account_id: Uuid = col(row, "account_id", "signature")?;
    Ok(Signature {
        id: col(row, "id", "signature")?,
        account_id: AccountId::from_uuid(account_id),
        name: col(row, "name", "signature")?,
        text_body: col(row, "text_body", "signature")?,
        html_body: col(row, "html_body", "signature")?,
        is_default_new: col(row, "is_default_new", "signature")?,
        is_default_reply: col(row, "is_default_reply", "signature")?,
        updated_at: col(row, "updated_at", "signature")?,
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
    let res = sqlx::query("DELETE FROM signatures WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "signature", id))?;
    Ok(res.rows_affected() > 0)
}

fn row_to_template(row: &PgRow) -> StorageResult<EmailTemplate> {
    let account_id: Option<Uuid> = col(row, "account_id", "email_template")?;
    Ok(EmailTemplate {
        id: col(row, "id", "email_template")?,
        account_id: account_id.map(AccountId::from_uuid),
        name: col(row, "name", "email_template")?,
        subject_template: col(row, "subject_template", "email_template")?,
        body_markdown: col(row, "body_markdown", "email_template")?,
        body_html: col(row, "body_html", "email_template")?,
        placeholders: col(row, "placeholders", "email_template")?,
        created_at: col(row, "created_at", "email_template")?,
        updated_at: col(row, "updated_at", "email_template")?,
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
    let rows = if let Some(aid) = account_id {
        sqlx::query(
            r"
            SELECT id, account_id, name, subject_template, body_markdown,
                   body_html, placeholders, created_at, updated_at
            FROM email_templates
            WHERE account_id = $1
            ORDER BY name ASC, id ASC
            ",
        )
        .bind(aid.as_uuid())
        .fetch_all(pool)
        .await
    } else {
        sqlx::query(
            r"
            SELECT id, account_id, name, subject_template, body_markdown,
                   body_html, placeholders, created_at, updated_at
            FROM email_templates
            ORDER BY name ASC, id ASC
            ",
        )
        .fetch_all(pool)
        .await
    }
    .map_err(|e| map_sqlx_error(e, "email_template", "list"))?;

    rows.iter().map(row_to_template).collect()
}

pub(crate) async fn delete_template(pool: &PgPool, id: &str) -> StorageResult<bool> {
    let res = sqlx::query("DELETE FROM email_templates WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "email_template", id))?;
    Ok(res.rows_affected() > 0)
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
    let id: Uuid = col(row, "id", "attachment")?;
    let message_id: Option<Uuid> = col(row, "message_id", "attachment")?;
    let draft_id: Option<Uuid> = col(row, "draft_id", "attachment")?;
    let account_id: Uuid = col(row, "account_id", "attachment")?;
    let size_i64: i64 = col(row, "size_bytes", "attachment")?;
    let location_raw: String = col(row, "location", "attachment")?;
    let avail_raw: String = col(row, "availability", "attachment")?;

    Ok(AttachmentMeta {
        id: AttachmentId::from_uuid(id),
        message_id: message_id.map(MessageId::from_uuid),
        draft_id: draft_id.map(DraftId::from_uuid),
        account_id: AccountId::from_uuid(account_id),
        blob_sha256: col(row, "blob_sha256", "attachment")?,
        filename: col(row, "filename", "attachment")?,
        mime_type: col(row, "mime_type", "attachment")?,
        size_bytes: i64_to_u64(size_i64, "attachment.size_bytes")?,
        disposition: col(row, "disposition", "attachment")?,
        content_id: col(row, "content_id", "attachment")?,
        location: enum_from_str(&location_raw, "attachment.location")?,
        is_likely_decorative: col(row, "is_likely_decorative", "attachment")?,
        availability: enum_from_str(&avail_raw, "attachment.availability")?,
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

fn row_to_transfer(row: &PgRow) -> StorageResult<TransferJob> {
    let id: Uuid = col(row, "id", "transfer_job")?;
    let source_account_id: Uuid = col(row, "source_account_id", "transfer_job")?;
    let source_message_id: Uuid = col(row, "source_message_id", "transfer_job")?;
    let target_account_id: Uuid = col(row, "target_account_id", "transfer_job")?;
    let target_container_id: Uuid = col(row, "target_container_id", "transfer_job")?;
    let target_message_id: Option<Uuid> = col(row, "target_message_id", "transfer_job")?;
    let stage_raw: String = col(row, "stage", "transfer_job")?;
    let state_raw: String = col(row, "state", "transfer_job")?;

    Ok(TransferJob {
        id: TransferId::from_uuid(id),
        source_account_id: AccountId::from_uuid(source_account_id),
        source_message_id: MessageId::from_uuid(source_message_id),
        target_account_id: AccountId::from_uuid(target_account_id),
        target_container_id: ContainerId::from_uuid(target_container_id),
        delete_source: col(row, "delete_source", "transfer_job")?,
        stage: enum_from_str(&stage_raw, "transfer_job.stage")?,
        state: enum_from_str(&state_raw, "transfer_job.state")?,
        blob_sha256: col(row, "blob_sha256", "transfer_job")?,
        target_message_id: target_message_id.map(MessageId::from_uuid),
        last_error: col(row, "last_error", "transfer_job")?,
        created_at: col(row, "created_at", "transfer_job")?,
        updated_at: col(row, "updated_at", "transfer_job")?,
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
    let message_id: Uuid = col(row, "message_id", "returned_receipt")?;
    let account_id: Uuid = col(row, "account_id", "returned_receipt")?;
    let status_raw: String = col(row, "status", "returned_receipt")?;
    Ok(ReturnedReceipt {
        message_id: MessageId::from_uuid(message_id),
        account_id: AccountId::from_uuid(account_id),
        disposition_notification_to: col(row, "disposition_notification_to", "returned_receipt")?,
        status: enum_from_str(&status_raw, "returned_receipt.status")?,
        acted_at: col(row, "acted_at", "returned_receipt")?,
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
    let account_id: Uuid = col(row, "account_id", "locator")?;
    let kind_raw: String = col(row, "kind", "locator")?;
    Ok(LocatorRecord {
        account_id: AccountId::from_uuid(account_id),
        kind: enum_from_str(&kind_raw, "locator.kind")?,
        entity_id: col(row, "entity_id", "locator")?,
        remote_id: col(row, "remote_id", "locator")?,
        secondary_key: col(row, "secondary_key", "locator")?,
        etag_or_modseq: col(row, "etag_or_modseq", "locator")?,
        updated_at: col(row, "updated_at", "locator")?,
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
          AND secondary_key IS NOT DISTINCT FROM $4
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
