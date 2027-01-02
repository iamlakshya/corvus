//! PostgreSQL persistence helpers for messages, vertically partitioned LZ4-compressed
//! message bodies, and drafts with CAS principal ownership handoff.

use core_model::{
    AccountId, ContainerId, Draft, DraftId, Keyword, Message, MessageBody, MessageId, Page,
    PrincipalId, ThreadId,
};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder};
use storage_core::{ContainerCounts, MessageListFilter, StorageResult};
use uuid::Uuid;

use crate::{
    RowReader, decode_time_cursor, encode_time_cursor, i64_to_u64, map_sqlx_error, paginate_rows,
    to_json_value, u32_to_i32, u64_to_i64,
};

fn row_to_message(row: &PgRow) -> StorageResult<Message> {
    let r = RowReader::new(row, "message");
    let kw_raw: Vec<String> = r.get("keywords")?;
    Ok(Message {
        id: r.id("id", MessageId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        thread_id: r.id("thread_id", ThreadId::from_uuid)?,
        version: r.u64_col("version")?,
        container_ids: r.id_vec("container_ids", ContainerId::from_uuid)?,
        keywords: kw_raw
            .iter()
            .map(|k| Keyword::parse_normalized(k))
            .collect(),
        rfc_message_id: r.get("rfc_message_id")?,
        in_reply_to: r.get("in_reply_to")?,
        references: r.get("message_references")?,
        subject: r.get("subject")?,
        normalized_subject: r.get("normalized_subject")?,
        from: r.json("from_json")?,
        sender: r.opt_json("sender_json")?,
        to: r.json("to_json")?,
        cc: r.json("cc_json")?,
        bcc: r.json("bcc_json")?,
        reply_to: r.json("reply_to_json")?,
        sent_at: r.get("sent_at")?,
        received_at: r.get("received_at")?,
        size_bytes: r.u64_col("size_bytes")?,
        snippet: r.get("snippet")?,
        has_attachments: r.get("has_attachments")?,
        signals: r.json("signals_json")?,
    })
}

fn row_to_message_body(row: &PgRow) -> StorageResult<MessageBody> {
    let r = RowReader::new(row, "message_body");
    Ok(MessageBody {
        message_id: r.id("message_id", MessageId::from_uuid)?,
        latest_markdown: r.get("latest_markdown")?,
        latest_text: r.get("latest_text")?,
        segments: r.json("segments_json")?,
        sanitized_html: r.get("sanitized_html")?,
        raw_text: r.get("raw_text")?,
        clean_fallback_used: r.get("clean_fallback_used")?,
        projection_version: r.u32_col("projection_version")?,
    })
}

fn row_to_draft(row: &PgRow) -> StorageResult<Draft> {
    let r = RowReader::new(row, "draft");
    Ok(Draft {
        id: r.id("id", DraftId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        thread_id: r.opt_id("thread_id", ThreadId::from_uuid)?,
        in_reply_to_message_id: r.opt_id("in_reply_to_message_id", MessageId::from_uuid)?,
        owner_principal: r.opt_id("owner_principal", PrincipalId::from_uuid)?,
        version: r.u64_col("version")?,
        from: r.opt_json("from_json")?,
        to: r.json("to_json")?,
        cc: r.json("cc_json")?,
        bcc: r.json("bcc_json")?,
        subject: r.get("subject")?,
        body_markdown: r.get("body_markdown")?,
        body_html: r.get("body_html")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

pub(crate) async fn upsert_message(pool: &PgPool, message: &Message) -> StorageResult<()> {
    let version = u64_to_i64(message.version, "message.version")?;
    let size_bytes = u64_to_i64(message.size_bytes, "message.size_bytes")?;
    let container_uuids: Vec<Uuid> = message
        .container_ids
        .iter()
        .map(ContainerId::as_uuid)
        .collect();
    let kw_strings: Vec<String> = message
        .keywords
        .iter()
        .map(|k| k.as_str().to_owned())
        .collect();
    let from_json = to_json_value(&message.from, "message.from")?;
    let sender_json = message
        .sender
        .as_ref()
        .map(|s| to_json_value(s, "message.sender"))
        .transpose()?;
    let to_json = to_json_value(&message.to, "message.to")?;
    let cc_json = to_json_value(&message.cc, "message.cc")?;
    let bcc_json = to_json_value(&message.bcc, "message.bcc")?;
    let reply_to_json = to_json_value(&message.reply_to, "message.reply_to")?;
    let signals_json = to_json_value(&message.signals, "message.signals")?;

    sqlx::query(
        r"
        INSERT INTO messages (
            id, account_id, thread_id, version, container_ids, keywords,
            rfc_message_id, in_reply_to, message_references, subject,
            normalized_subject, from_json, sender_json, to_json, cc_json,
            bcc_json, reply_to_json, sent_at, received_at, size_bytes,
            snippet, has_attachments, signals_json
        )
        VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
            $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23
        )
        ON CONFLICT (id) DO UPDATE
        SET account_id = EXCLUDED.account_id,
            thread_id = EXCLUDED.thread_id,
            version = EXCLUDED.version,
            container_ids = EXCLUDED.container_ids,
            keywords = EXCLUDED.keywords,
            rfc_message_id = EXCLUDED.rfc_message_id,
            in_reply_to = EXCLUDED.in_reply_to,
            message_references = EXCLUDED.message_references,
            subject = EXCLUDED.subject,
            normalized_subject = EXCLUDED.normalized_subject,
            from_json = EXCLUDED.from_json,
            sender_json = EXCLUDED.sender_json,
            to_json = EXCLUDED.to_json,
            cc_json = EXCLUDED.cc_json,
            bcc_json = EXCLUDED.bcc_json,
            reply_to_json = EXCLUDED.reply_to_json,
            sent_at = EXCLUDED.sent_at,
            received_at = EXCLUDED.received_at,
            size_bytes = EXCLUDED.size_bytes,
            snippet = EXCLUDED.snippet,
            has_attachments = EXCLUDED.has_attachments,
            signals_json = EXCLUDED.signals_json
        ",
    )
    .bind(message.id.as_uuid())
    .bind(message.account_id.as_uuid())
    .bind(message.thread_id.as_uuid())
    .bind(version)
    .bind(&container_uuids)
    .bind(&kw_strings)
    .bind(&message.rfc_message_id)
    .bind(&message.in_reply_to)
    .bind(&message.references)
    .bind(&message.subject)
    .bind(&message.normalized_subject)
    .bind(&from_json)
    .bind(&sender_json)
    .bind(&to_json)
    .bind(&cc_json)
    .bind(&bcc_json)
    .bind(&reply_to_json)
    .bind(message.sent_at)
    .bind(message.received_at)
    .bind(size_bytes)
    .bind(&message.snippet)
    .bind(message.has_attachments)
    .bind(&signals_json)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "message", message.id.to_string()))?;
    Ok(())
}

pub(crate) async fn get_message(pool: &PgPool, id: MessageId) -> StorageResult<Option<Message>> {
    let row = sqlx::query(
        r"
        SELECT id, account_id, thread_id, version, container_ids, keywords,
               rfc_message_id, in_reply_to, message_references, subject,
               normalized_subject, from_json, sender_json, to_json, cc_json,
               bcc_json, reply_to_json, sent_at, received_at, size_bytes,
               snippet, has_attachments, signals_json
        FROM messages
        WHERE id = $1
        ",
    )
    .bind(id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "message", id.to_string()))?;
    row.as_ref().map(row_to_message).transpose()
}

pub(crate) async fn count_messages(pool: &PgPool, account_id: AccountId) -> StorageResult<u64> {
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE account_id = $1")
        .bind(account_id.as_uuid())
        .fetch_one(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "message", "count"))?;
    i64_to_u64(total, "messages.count")
}

pub(crate) async fn count_container_messages(
    pool: &PgPool,
    account_id: AccountId,
) -> StorageResult<Vec<ContainerCounts>> {
    let rows = sqlx::query(
        r"
        SELECT cid AS container_id,
               COUNT(*) AS total,
               COUNT(*) FILTER (WHERE NOT ('$seen' = ANY(m.keywords))) AS unread
        FROM messages m, unnest(m.container_ids) AS cid
        WHERE m.account_id = $1
        GROUP BY cid
        ORDER BY cid
        ",
    )
    .bind(account_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "message", "count_by_container"))?;
    rows.iter()
        .map(|row| {
            let r = RowReader::new(row, "container_counts");
            Ok(ContainerCounts {
                container_id: r.id("container_id", ContainerId::from_uuid)?,
                total: r.u64_col("total")?,
                unread: r.u64_col("unread")?,
            })
        })
        .collect()
}

pub(crate) async fn list_messages(
    pool: &PgPool,
    filter: &MessageListFilter,
) -> StorageResult<Page<Message>> {
    if filter.limit == 0 {
        return Ok(Page::empty());
    }
    let decoded_cursor = filter.cursor.as_ref().map(decode_time_cursor).transpose()?;
    let fetch_limit = i64::from(filter.limit) + 1;

    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT m.id, m.account_id, m.thread_id, m.version, m.container_ids, m.keywords, \
         m.rfc_message_id, m.in_reply_to, m.message_references, m.subject, \
         m.normalized_subject, m.from_json, m.sender_json, m.to_json, m.cc_json, \
         m.bcc_json, m.reply_to_json, m.sent_at, m.received_at, m.size_bytes, \
         m.snippet, m.has_attachments, m.signals_json FROM messages m WHERE TRUE",
    );

    if !filter.account_ids.is_empty() {
        let acc_uuids: Vec<Uuid> = filter.account_ids.iter().map(AccountId::as_uuid).collect();
        qb.push(" AND m.account_id = ANY(")
            .push_bind(acc_uuids)
            .push(")");
    }
    if !filter.container_ids.is_empty() {
        let container_uuids: Vec<Uuid> = filter
            .container_ids
            .iter()
            .map(ContainerId::as_uuid)
            .collect();
        qb.push(" AND m.container_ids && ")
            .push_bind(container_uuids);
    }
    if let Some(tid) = filter.thread_id {
        qb.push(" AND m.thread_id = ").push_bind(tid.as_uuid());
    }
    if !filter.required_keywords.is_empty() {
        let req: Vec<String> = filter
            .required_keywords
            .iter()
            .map(|k| k.as_str().to_owned())
            .collect();
        qb.push(" AND m.keywords @> ").push_bind(req);
    }
    if !filter.excluded_keywords.is_empty() {
        let exc: Vec<String> = filter
            .excluded_keywords
            .iter()
            .map(|k| k.as_str().to_owned())
            .collect();
        qb.push(" AND NOT (m.keywords && ").push_bind(exc).push(")");
    }
    if !filter.include_virtual {
        qb.push(
            " AND (array_length(m.container_ids, 1) IS NULL OR EXISTS (\
             SELECT 1 FROM unnest(m.container_ids) AS cid \
             LEFT JOIN containers c ON c.id = cid \
             WHERE c.id IS NULL OR c.kind <> 'virtual'))",
        );
    }
    if let Some(after) = filter.received_after {
        qb.push(" AND m.received_at >= ").push_bind(after);
    }
    if let Some(before) = filter.received_before {
        qb.push(" AND m.received_at <= ").push_bind(before);
    }
    if let Some((cts, cid)) = decoded_cursor {
        qb.push(" AND (m.received_at, m.id) < (")
            .push_bind(cts)
            .push(", ")
            .push_bind(cid)
            .push(")");
    }

    qb.push(" ORDER BY m.received_at DESC, m.id DESC LIMIT ")
        .push_bind(fetch_limit);

    let rows = qb
        .build()
        .fetch_all(pool)
        .await
        .map_err(|e| map_sqlx_error(e, "message", "list"))?;

    paginate_rows(&rows, filter.limit, row_to_message, |last| {
        encode_time_cursor(last.received_at, last.id.as_uuid())
    })
}

pub(crate) async fn delete_message(pool: &PgPool, id: MessageId) -> StorageResult<bool> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_sqlx_error(e, "message", id.to_string()))?;
    sqlx::query("DELETE FROM message_bodies WHERE message_id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "message_body", id.to_string()))?;
    sqlx::query("DELETE FROM message_search_index WHERE message_id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "message_search_index", id.to_string()))?;
    sqlx::query("DELETE FROM message_embeddings WHERE message_id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "message_embedding", id.to_string()))?;
    let res = sqlx::query("DELETE FROM messages WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "message", id.to_string()))?;
    tx.commit()
        .await
        .map_err(|e| map_sqlx_error(e, "message", id.to_string()))?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn upsert_message_body(pool: &PgPool, body: &MessageBody) -> StorageResult<()> {
    let segments_json = to_json_value(&body.segments, "message_body.segments")?;
    let proj_ver = u32_to_i32(body.projection_version, "message_body.projection_version")?;
    sqlx::query(
        r"
        INSERT INTO message_bodies (
            message_id, latest_markdown, latest_text, segments_json,
            sanitized_html, raw_text, clean_fallback_used, projection_version, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
        ON CONFLICT (message_id) DO UPDATE
        SET latest_markdown = EXCLUDED.latest_markdown,
            latest_text = EXCLUDED.latest_text,
            segments_json = EXCLUDED.segments_json,
            sanitized_html = EXCLUDED.sanitized_html,
            raw_text = EXCLUDED.raw_text,
            clean_fallback_used = EXCLUDED.clean_fallback_used,
            projection_version = EXCLUDED.projection_version,
            updated_at = NOW()
        ",
    )
    .bind(body.message_id.as_uuid())
    .bind(&body.latest_markdown)
    .bind(&body.latest_text)
    .bind(&segments_json)
    .bind(&body.sanitized_html)
    .bind(&body.raw_text)
    .bind(body.clean_fallback_used)
    .bind(proj_ver)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "message_body", body.message_id.to_string()))?;
    Ok(())
}

pub(crate) async fn get_message_body(
    pool: &PgPool,
    message_id: MessageId,
) -> StorageResult<Option<MessageBody>> {
    let row = sqlx::query(
        r"
        SELECT message_id, latest_markdown, latest_text, segments_json,
               sanitized_html, raw_text, clean_fallback_used, projection_version
        FROM message_bodies
        WHERE message_id = $1
        ",
    )
    .bind(message_id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "message_body", message_id.to_string()))?;
    row.as_ref().map(row_to_message_body).transpose()
}

pub(crate) async fn upsert_draft(pool: &PgPool, draft: &Draft) -> StorageResult<()> {
    let version = u64_to_i64(draft.version, "draft.version")?;
    let from_json = draft
        .from
        .as_ref()
        .map(|f| to_json_value(f, "draft.from"))
        .transpose()?;
    let to_json = to_json_value(&draft.to, "draft.to")?;
    let cc_json = to_json_value(&draft.cc, "draft.cc")?;
    let bcc_json = to_json_value(&draft.bcc, "draft.bcc")?;

    sqlx::query(
        r"
        INSERT INTO drafts (
            id, account_id, thread_id, in_reply_to_message_id, owner_principal,
            version, from_json, to_json, cc_json, bcc_json, subject,
            body_markdown, body_html, created_at, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
        ON CONFLICT (id) DO UPDATE
        SET account_id = EXCLUDED.account_id,
            thread_id = EXCLUDED.thread_id,
            in_reply_to_message_id = EXCLUDED.in_reply_to_message_id,
            owner_principal = EXCLUDED.owner_principal,
            version = EXCLUDED.version,
            from_json = EXCLUDED.from_json,
            to_json = EXCLUDED.to_json,
            cc_json = EXCLUDED.cc_json,
            bcc_json = EXCLUDED.bcc_json,
            subject = EXCLUDED.subject,
            body_markdown = EXCLUDED.body_markdown,
            body_html = EXCLUDED.body_html,
            updated_at = EXCLUDED.updated_at
        ",
    )
    .bind(draft.id.as_uuid())
    .bind(draft.account_id.as_uuid())
    .bind(draft.thread_id.map(|t| t.as_uuid()))
    .bind(draft.in_reply_to_message_id.map(|m| m.as_uuid()))
    .bind(draft.owner_principal.map(|p| p.as_uuid()))
    .bind(version)
    .bind(&from_json)
    .bind(&to_json)
    .bind(&cc_json)
    .bind(&bcc_json)
    .bind(&draft.subject)
    .bind(&draft.body_markdown)
    .bind(&draft.body_html)
    .bind(draft.created_at)
    .bind(draft.updated_at)
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "draft", draft.id.to_string()))?;
    Ok(())
}

pub(crate) async fn get_draft(pool: &PgPool, id: DraftId) -> StorageResult<Option<Draft>> {
    let row = sqlx::query(
        r"
        SELECT id, account_id, thread_id, in_reply_to_message_id, owner_principal,
               version, from_json, to_json, cc_json, bcc_json, subject,
               body_markdown, body_html, created_at, updated_at
        FROM drafts
        WHERE id = $1
        ",
    )
    .bind(id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "draft", id.to_string()))?;
    row.as_ref().map(row_to_draft).transpose()
}

pub(crate) async fn list_drafts(pool: &PgPool, account_id: AccountId) -> StorageResult<Vec<Draft>> {
    let rows = sqlx::query(
        r"
        SELECT id, account_id, thread_id, in_reply_to_message_id, owner_principal,
               version, from_json, to_json, cc_json, bcc_json, subject,
               body_markdown, body_html, created_at, updated_at
        FROM drafts
        WHERE account_id = $1
        ORDER BY updated_at DESC, id DESC
        ",
    )
    .bind(account_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "draft", account_id.to_string()))?;
    rows.iter().map(row_to_draft).collect()
}

pub(crate) async fn delete_draft(pool: &PgPool, id: DraftId) -> StorageResult<bool> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_sqlx_error(e, "draft", id.to_string()))?;
    sqlx::query("DELETE FROM attachments WHERE draft_id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "attachment", id.to_string()))?;
    let res = sqlx::query("DELETE FROM drafts WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "draft", id.to_string()))?;
    tx.commit()
        .await
        .map_err(|e| map_sqlx_error(e, "draft", id.to_string()))?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn compare_and_swap_draft_owner(
    pool: &PgPool,
    draft_id: DraftId,
    expected_owner: Option<PrincipalId>,
    new_owner: Option<PrincipalId>,
) -> StorageResult<bool> {
    let res = sqlx::query(
        r"
        UPDATE drafts
        SET owner_principal = $3
        WHERE id = $1
          AND owner_principal IS NOT DISTINCT FROM $2
        ",
    )
    .bind(draft_id.as_uuid())
    .bind(expected_owner.map(|p| p.as_uuid()))
    .bind(new_owner.map(|p| p.as_uuid()))
    .execute(pool)
    .await
    .map_err(|e| map_sqlx_error(e, "draft", draft_id.to_string()))?;
    Ok(res.rows_affected() > 0)
}
