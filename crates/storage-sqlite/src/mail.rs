use async_trait::async_trait;
use core_model::{
    AccountId, AttachmentId, AttachmentMeta, Container, ContainerId, Draft, DraftId, EmailTemplate,
    Label, LabelId, Message, MessageBody, MessageId, Page, PrincipalId, ReturnedReceipt,
    SenderIdentity, Signature, Thread, ThreadId, TransferId, TransferJob,
};
use sqlx::{QueryBuilder, Row, Sqlite};
use storage_core::{
    LocatorKind, LocatorRecord, MailStore, MessageListFilter, StorageResult, ThreadListFilter,
};

use crate::SqliteStorage;
use crate::codec::{
    KeysetCursor, enum_tag, fmt_ts, from_json, map_sqlx, parse_id, to_json, u64_to_i64,
};
use crate::mail_aux;

#[async_trait]
impl MailStore for SqliteStorage {
    async fn upsert_container(&self, container: &Container) -> StorageResult<()> {
        mail_aux::upsert_container(&self.pool, container).await
    }
    async fn get_container(&self, id: ContainerId) -> StorageResult<Option<Container>> {
        mail_aux::get_container(&self.pool, id).await
    }
    async fn list_containers(&self, account_id: AccountId) -> StorageResult<Vec<Container>> {
        mail_aux::list_containers(&self.pool, account_id).await
    }
    async fn delete_container(&self, id: ContainerId) -> StorageResult<bool> {
        mail_aux::delete_container(&self.pool, id).await
    }

    async fn upsert_label(&self, label: &Label) -> StorageResult<()> {
        mail_aux::upsert_label(&self.pool, label).await
    }
    async fn list_labels(&self, account_id: AccountId) -> StorageResult<Vec<Label>> {
        mail_aux::list_labels(&self.pool, account_id).await
    }
    async fn delete_label(&self, id: LabelId) -> StorageResult<bool> {
        mail_aux::delete_label(&self.pool, id).await
    }

    async fn upsert_sender_identity(&self, identity: &SenderIdentity) -> StorageResult<()> {
        mail_aux::upsert_sender_identity(&self.pool, identity).await
    }
    async fn list_sender_identities(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<SenderIdentity>> {
        mail_aux::list_sender_identities(&self.pool, account_id).await
    }
    async fn delete_sender_identity(&self, id: &str) -> StorageResult<bool> {
        mail_aux::delete_sender_identity(&self.pool, id).await
    }

    async fn upsert_signature(&self, signature: &Signature) -> StorageResult<()> {
        mail_aux::upsert_signature(&self.pool, signature).await
    }
    async fn list_signatures(&self, account_id: AccountId) -> StorageResult<Vec<Signature>> {
        mail_aux::list_signatures(&self.pool, account_id).await
    }
    async fn delete_signature(&self, id: &str) -> StorageResult<bool> {
        mail_aux::delete_signature(&self.pool, id).await
    }

    async fn upsert_template(&self, template: &EmailTemplate) -> StorageResult<()> {
        mail_aux::upsert_template(&self.pool, template).await
    }
    async fn list_templates(
        &self,
        account_id: Option<AccountId>,
    ) -> StorageResult<Vec<EmailTemplate>> {
        mail_aux::list_templates(&self.pool, account_id).await
    }
    async fn delete_template(&self, id: &str) -> StorageResult<bool> {
        mail_aux::delete_template(&self.pool, id).await
    }

    async fn add_blocked_sender(&self, account_id: AccountId, address: &str) -> StorageResult<()> {
        mail_aux::add_blocked_sender(&self.pool, account_id, address).await
    }
    async fn remove_blocked_sender(
        &self,
        account_id: AccountId,
        address: &str,
    ) -> StorageResult<bool> {
        mail_aux::remove_blocked_sender(&self.pool, account_id, address).await
    }
    async fn list_blocked_senders(&self, account_id: AccountId) -> StorageResult<Vec<String>> {
        mail_aux::list_blocked_senders(&self.pool, account_id).await
    }

    async fn upsert_thread(&self, thread: &Thread) -> StorageResult<()> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let thread_id = thread.id.to_string();
        let payload_json = to_json(thread)?;
        sqlx::query(
            "INSERT INTO threads (id, account_id, unread_count, last_message_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                unread_count = excluded.unread_count,
                last_message_at = excluded.last_message_at,
                payload_json = excluded.payload_json",
        )
        .bind(&thread_id)
        .bind(thread.account_id.to_string())
        .bind(i64::from(thread.unread_count))
        .bind(fmt_ts(thread.last_message_at))
        .bind(payload_json)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        sqlx::query("DELETE FROM thread_containers WHERE thread_id = ?1")
            .bind(&thread_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        for cid in &thread.container_ids {
            sqlx::query(
                "INSERT OR IGNORE INTO thread_containers (thread_id, container_id) VALUES (?1, ?2)",
            )
            .bind(&thread_id)
            .bind(cid.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_thread(&self, id: ThreadId) -> StorageResult<Option<Thread>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM threads WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_threads(&self, filter: &ThreadListFilter) -> StorageResult<Page<Thread>> {
        if filter.limit == 0 {
            return Ok(Page::empty());
        }
        let decoded_cursor = filter
            .cursor
            .as_ref()
            .map(KeysetCursor::decode)
            .transpose()?;
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT t.payload_json, t.last_message_at, t.id FROM threads t WHERE 1=1",
        );
        if !filter.account_ids.is_empty() {
            qb.push(" AND t.account_id IN (");
            let mut sep = qb.separated(", ");
            for aid in &filter.account_ids {
                sep.push_bind(aid.to_string());
            }
            qb.push(")");
        }
        if let Some(cid) = filter.container_id {
            qb.push(
                " AND EXISTS (SELECT 1 FROM thread_containers tc WHERE tc.thread_id = t.id AND tc.container_id = ",
            )
            .push_bind(cid.to_string())
            .push(")");
        }
        if filter.unread_only {
            qb.push(" AND t.unread_count > 0");
        }
        if let Some(cur) = decoded_cursor {
            qb.push(" AND (t.last_message_at < ")
                .push_bind(cur.k.clone())
                .push(" OR (t.last_message_at = ")
                .push_bind(cur.k)
                .push(" AND t.id < ")
                .push_bind(cur.id)
                .push("))");
        }
        qb.push(" ORDER BY t.last_message_at DESC, t.id DESC LIMIT ")
            .push_bind(i64::from(filter.limit) + 1);

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let has_more = rows.len() > filter.limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(filter.limit as usize));
        let mut last_key = None;
        for row in rows.into_iter().take(filter.limit as usize) {
            let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
            let sort_k: String = row.try_get("last_message_at").map_err(map_sqlx)?;
            let id_str: String = row.try_get("id").map_err(map_sqlx)?;
            items.push(from_json(&payload)?);
            last_key = Some((sort_k, id_str));
        }
        let next_cursor = if has_more {
            last_key
                .map(|(k, id)| KeysetCursor::encode(k, id))
                .transpose()?
        } else {
            None
        };
        Ok(Page::new(items, next_cursor, None))
    }

    async fn upsert_message(&self, message: &Message) -> StorageResult<()> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let msg_id = message.id.to_string();
        let category = enum_tag(&message.signals.category)?;
        let sender_email = message
            .from
            .first()
            .map(|addr| addr.address.trim().to_ascii_lowercase());
        let payload_json = to_json(message)?;

        sqlx::query(
            "INSERT INTO messages
             (id, account_id, thread_id, received_at, size_bytes, has_attachments, category, sender_email, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                thread_id = excluded.thread_id,
                received_at = excluded.received_at,
                size_bytes = excluded.size_bytes,
                has_attachments = excluded.has_attachments,
                category = excluded.category,
                sender_email = excluded.sender_email,
                payload_json = excluded.payload_json",
        )
        .bind(&msg_id)
        .bind(message.account_id.to_string())
        .bind(message.thread_id.to_string())
        .bind(fmt_ts(message.received_at))
        .bind(u64_to_i64(message.size_bytes))
        .bind(i32::from(message.has_attachments))
        .bind(category)
        .bind(sender_email)
        .bind(payload_json)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        sqlx::query("DELETE FROM message_containers WHERE message_id = ?1")
            .bind(&msg_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        for cid in &message.container_ids {
            sqlx::query(
                "INSERT OR IGNORE INTO message_containers (message_id, container_id) VALUES (?1, ?2)",
            )
            .bind(&msg_id)
            .bind(cid.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }

        sqlx::query("DELETE FROM message_keywords WHERE message_id = ?1")
            .bind(&msg_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        for kw in &message.keywords {
            sqlx::query(
                "INSERT OR IGNORE INTO message_keywords (message_id, keyword) VALUES (?1, ?2)",
            )
            .bind(&msg_id)
            .bind(kw.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }

        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_message(&self, id: MessageId) -> StorageResult<Option<Message>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM messages WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_messages(&self, filter: &MessageListFilter) -> StorageResult<Page<Message>> {
        if filter.limit == 0 {
            return Ok(Page::empty());
        }
        let decoded_cursor = filter
            .cursor
            .as_ref()
            .map(KeysetCursor::decode)
            .transpose()?;
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT m.payload_json, m.received_at, m.id FROM messages m WHERE 1=1",
        );
        if !filter.account_ids.is_empty() {
            qb.push(" AND m.account_id IN (");
            let mut sep = qb.separated(", ");
            for aid in &filter.account_ids {
                sep.push_bind(aid.to_string());
            }
            qb.push(")");
        }
        if let Some(cid) = filter.container_id {
            qb.push(
                " AND EXISTS (SELECT 1 FROM message_containers mc WHERE mc.message_id = m.id AND mc.container_id = ",
            )
            .push_bind(cid.to_string())
            .push(")");
            if !filter.include_virtual {
                qb.push(" AND NOT EXISTS (SELECT 1 FROM containers c WHERE c.id = ")
                    .push_bind(cid.to_string())
                    .push(" AND c.kind = 'virtual')");
            }
        } else if !filter.include_virtual {
            // Exclude messages whose ONLY containers are virtual views (e.g. All Mail only).
            qb.push(
                " AND (NOT EXISTS (SELECT 1 FROM message_containers mc WHERE mc.message_id = m.id) \
                 OR EXISTS (SELECT 1 FROM message_containers mc LEFT JOIN containers c ON c.id = mc.container_id \
                            WHERE mc.message_id = m.id AND (c.kind IS NULL OR c.kind != 'virtual')))",
            );
        }
        if let Some(tid) = filter.thread_id {
            qb.push(" AND m.thread_id = ").push_bind(tid.to_string());
        }
        for kw in &filter.required_keywords {
            qb.push(
                " AND EXISTS (SELECT 1 FROM message_keywords mk WHERE mk.message_id = m.id AND mk.keyword = ",
            )
            .push_bind(kw.as_str().to_owned())
            .push(")");
        }
        for kw in &filter.excluded_keywords {
            qb.push(
                " AND NOT EXISTS (SELECT 1 FROM message_keywords mk WHERE mk.message_id = m.id AND mk.keyword = ",
            )
            .push_bind(kw.as_str().to_owned())
            .push(")");
        }
        if let Some(after) = filter.received_after {
            qb.push(" AND m.received_at >= ").push_bind(fmt_ts(after));
        }
        if let Some(before) = filter.received_before {
            qb.push(" AND m.received_at < ").push_bind(fmt_ts(before));
        }
        if let Some(cur) = decoded_cursor {
            qb.push(" AND (m.received_at < ")
                .push_bind(cur.k.clone())
                .push(" OR (m.received_at = ")
                .push_bind(cur.k)
                .push(" AND m.id < ")
                .push_bind(cur.id)
                .push("))");
        }
        qb.push(" ORDER BY m.received_at DESC, m.id DESC LIMIT ")
            .push_bind(i64::from(filter.limit) + 1);

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let has_more = rows.len() > filter.limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(filter.limit as usize));
        let mut last_key = None;
        for row in rows.into_iter().take(filter.limit as usize) {
            let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
            let sort_k: String = row.try_get("received_at").map_err(map_sqlx)?;
            let id_str: String = row.try_get("id").map_err(map_sqlx)?;
            items.push(from_json(&payload)?);
            last_key = Some((sort_k, id_str));
        }
        let next_cursor = if has_more {
            last_key
                .map(|(k, id)| KeysetCursor::encode(k, id))
                .transpose()?
        } else {
            None
        };
        Ok(Page::new(items, next_cursor, None))
    }

    async fn delete_message(&self, id: MessageId) -> StorageResult<bool> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let msg_id = id.to_string();
        sqlx::query("DELETE FROM messages_fts WHERE message_id = ?1")
            .bind(&msg_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        sqlx::query("DELETE FROM message_embeddings WHERE message_id = ?1")
            .bind(&msg_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        let res = sqlx::query("DELETE FROM messages WHERE id = ?1")
            .bind(&msg_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_message_body(&self, body: &MessageBody) -> StorageResult<()> {
        let payload_json = to_json(body)?;
        sqlx::query(
            "INSERT INTO message_bodies (message_id, payload_json)
             VALUES (?1, ?2)
             ON CONFLICT(message_id) DO UPDATE SET payload_json = excluded.payload_json",
        )
        .bind(body.message_id.to_string())
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_message_body(&self, message_id: MessageId) -> StorageResult<Option<MessageBody>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM message_bodies WHERE message_id = ?1")
                .bind(message_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn upsert_draft(&self, draft: &Draft) -> StorageResult<()> {
        let payload_json = to_json(draft)?;
        sqlx::query(
            "INSERT INTO drafts (id, account_id, owner_principal, updated_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                owner_principal = excluded.owner_principal,
                updated_at = excluded.updated_at,
                payload_json = excluded.payload_json",
        )
        .bind(draft.id.to_string())
        .bind(draft.account_id.to_string())
        .bind(draft.owner_principal.map(|p| p.to_string()))
        .bind(fmt_ts(draft.updated_at))
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_draft(&self, id: DraftId) -> StorageResult<Option<Draft>> {
        let row = sqlx::query("SELECT payload_json, owner_principal FROM drafts WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx)?;
        row.as_ref().map(decode_draft_row).transpose()
    }

    async fn list_drafts(&self, account_id: AccountId) -> StorageResult<Vec<Draft>> {
        let rows = sqlx::query(
            "SELECT payload_json, owner_principal FROM drafts WHERE account_id = ?1 ORDER BY updated_at DESC, id DESC",
        )
        .bind(account_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(decode_draft_row).collect()
    }

    async fn delete_draft(&self, id: DraftId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM drafts WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn compare_and_swap_draft_owner(
        &self,
        draft_id: DraftId,
        expected_owner: Option<PrincipalId>,
        new_owner: Option<PrincipalId>,
    ) -> StorageResult<bool> {
        let new_str = new_owner.map(|p| p.to_string());
        let res = if let Some(exp) = expected_owner {
            sqlx::query(
                "UPDATE drafts SET owner_principal = ?2 WHERE id = ?1 AND owner_principal = ?3",
            )
            .bind(draft_id.to_string())
            .bind(new_str)
            .bind(exp.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?
        } else {
            sqlx::query(
                "UPDATE drafts SET owner_principal = ?2 WHERE id = ?1 AND owner_principal IS NULL",
            )
            .bind(draft_id.to_string())
            .bind(new_str)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?
        };
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_attachment_meta(&self, meta: &AttachmentMeta) -> StorageResult<()> {
        mail_aux::upsert_attachment_meta(&self.pool, meta).await
    }
    async fn get_attachment_meta(&self, id: AttachmentId) -> StorageResult<Option<AttachmentMeta>> {
        mail_aux::get_attachment_meta(&self.pool, id).await
    }
    async fn list_attachments_for_message(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        mail_aux::list_attachments_for_message(&self.pool, message_id).await
    }
    async fn list_attachments_for_draft(
        &self,
        draft_id: DraftId,
    ) -> StorageResult<Vec<AttachmentMeta>> {
        mail_aux::list_attachments_for_draft(&self.pool, draft_id).await
    }

    async fn upsert_transfer_job(&self, job: &TransferJob) -> StorageResult<()> {
        mail_aux::upsert_transfer_job(&self.pool, job).await
    }
    async fn get_transfer_job(&self, id: TransferId) -> StorageResult<Option<TransferJob>> {
        mail_aux::get_transfer_job(&self.pool, id).await
    }

    async fn upsert_returned_receipt(&self, receipt: &ReturnedReceipt) -> StorageResult<()> {
        mail_aux::upsert_returned_receipt(&self.pool, receipt).await
    }
    async fn get_returned_receipt(
        &self,
        message_id: MessageId,
    ) -> StorageResult<Option<ReturnedReceipt>> {
        mail_aux::get_returned_receipt(&self.pool, message_id).await
    }

    async fn upsert_locator(&self, locator: &LocatorRecord) -> StorageResult<()> {
        mail_aux::upsert_locator(&self.pool, locator).await
    }
    async fn get_locator_by_entity(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        entity_id: &str,
    ) -> StorageResult<Option<LocatorRecord>> {
        mail_aux::get_locator_by_entity(&self.pool, account_id, kind, entity_id).await
    }
    async fn resolve_entity_by_remote_locator(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        remote_id: &str,
        secondary_key: Option<&str>,
    ) -> StorageResult<Option<LocatorRecord>> {
        mail_aux::resolve_entity_by_remote_locator(
            &self.pool,
            account_id,
            kind,
            remote_id,
            secondary_key,
        )
        .await
    }
    async fn delete_locator(
        &self,
        account_id: AccountId,
        kind: LocatorKind,
        entity_id: &str,
    ) -> StorageResult<bool> {
        mail_aux::delete_locator(&self.pool, account_id, kind, entity_id).await
    }
}

fn decode_draft_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<Draft> {
    let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
    let owner: Option<String> = row.try_get("owner_principal").map_err(map_sqlx)?;
    let mut draft: Draft = from_json(&payload)?;
    draft.owner_principal = owner.as_deref().map(parse_id).transpose()?;
    Ok(draft)
}
