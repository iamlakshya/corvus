//! PostgreSQL implementation of [`storage_core::MailStore`] (containers, labels,
//! threads; message/body/draft persistence delegates to `mail_messages`,
//! and auxiliary entities/locators delegate to `mail_aux`).

use async_trait::async_trait;
use core_model::{
    AccountId, AttachmentId, AttachmentMeta, Container, ContainerId, Draft, DraftId, EmailTemplate,
    Keyword, Label, LabelId, Message, MessageBody, MessageId, Page, PrincipalId, ReturnedReceipt,
    SenderIdentity, Signature, Thread, ThreadId, TransferId, TransferJob,
};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, QueryBuilder};
use storage_core::{
    ContainerCounts, LocatorKind, LocatorRecord, MailStore, MessageListFilter, StorageResult,
    ThreadListFilter,
};
use uuid::Uuid;

use crate::{
    PostgresStorage, RowReader, decode_time_cursor, encode_time_cursor, enum_to_str, mail_aux,
    mail_messages, map_sqlx_error, paginate_rows, to_json_value, u32_to_i32, u64_to_i64,
};

fn row_to_container(row: &PgRow) -> StorageResult<Container> {
    let r = RowReader::new(row, "container");
    Ok(Container {
        id: r.id("id", ContainerId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        parent_id: r.opt_id("parent_id", ContainerId::from_uuid)?,
        name: r.get("name")?,
        full_path: r.get("full_path")?,
        kind: r.enum_val("kind")?,
        role: r.opt_enum("role")?,
        role_override: r.opt_enum("role_override")?,
        is_exclusive: r.get("is_exclusive")?,
        is_selectable: r.get("is_selectable")?,
        sync_enabled: r.get("sync_enabled")?,
        visible: r.get("visible")?,
        oldest_first: r.get("oldest_first")?,
        color: r.get("color")?,
        total_messages: r.u64_col("total_messages")?,
        unread_messages: r.u64_col("unread_messages")?,
    })
}

fn row_to_label(row: &PgRow) -> StorageResult<Label> {
    let r = RowReader::new(row, "label");
    Ok(Label {
        id: r.id("id", LabelId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        name: r.get("name")?,
        color: r.get("color")?,
        container_id: r.opt_id("container_id", ContainerId::from_uuid)?,
    })
}

fn row_to_thread(row: &PgRow) -> StorageResult<Thread> {
    let r = RowReader::new(row, "thread");
    let kw_raw: Vec<String> = r.get("keywords")?;
    Ok(Thread {
        id: r.id("id", ThreadId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        subject: r.get("subject")?,
        normalized_subject: r.get("normalized_subject")?,
        message_ids: r.id_vec("message_ids", MessageId::from_uuid)?,
        draft_ids: r.id_vec("draft_ids", DraftId::from_uuid)?,
        participants: r.json("participants_json")?,
        container_ids: r.id_vec("container_ids", ContainerId::from_uuid)?,
        keywords: kw_raw
            .iter()
            .map(|k| Keyword::parse_normalized(k))
            .collect(),
        snippet: r.get("snippet")?,
        message_count: r.u32_col("message_count")?,
        unread_count: r.u32_col("unread_count")?,
        has_attachments: r.get("has_attachments")?,
        first_message_at: r.get("first_message_at")?,
        last_message_at: r.get("last_message_at")?,
    })
}

#[async_trait]
impl MailStore for PostgresStorage {
    async fn upsert_container(&self, container: &Container) -> StorageResult<()> {
        let kind = enum_to_str(&container.kind, "container.kind")?;
        let role = container
            .role
            .as_ref()
            .map(|r| enum_to_str(r, "container.role"))
            .transpose()?;
        let role_override = container
            .role_override
            .as_ref()
            .map(|r| enum_to_str(r, "container.role_override"))
            .transpose()?;
        let total = u64_to_i64(container.total_messages, "container.total_messages")?;
        let unread = u64_to_i64(container.unread_messages, "container.unread_messages")?;

        sqlx::query(
            r"
            INSERT INTO containers (
                id, account_id, parent_id, name, full_path, kind, role, role_override,
                is_exclusive, is_selectable, sync_enabled, visible, oldest_first,
                color, total_messages, unread_messages
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                parent_id = EXCLUDED.parent_id,
                name = EXCLUDED.name,
                full_path = EXCLUDED.full_path,
                kind = EXCLUDED.kind,
                role = EXCLUDED.role,
                role_override = EXCLUDED.role_override,
                is_exclusive = EXCLUDED.is_exclusive,
                is_selectable = EXCLUDED.is_selectable,
                sync_enabled = EXCLUDED.sync_enabled,
                visible = EXCLUDED.visible,
                oldest_first = EXCLUDED.oldest_first,
                color = EXCLUDED.color,
                total_messages = EXCLUDED.total_messages,
                unread_messages = EXCLUDED.unread_messages
            ",
        )
        .bind(container.id.as_uuid())
        .bind(container.account_id.as_uuid())
        .bind(container.parent_id.map(|p| p.as_uuid()))
        .bind(&container.name)
        .bind(&container.full_path)
        .bind(&kind)
        .bind(&role)
        .bind(&role_override)
        .bind(container.is_exclusive)
        .bind(container.is_selectable)
        .bind(container.sync_enabled)
        .bind(container.visible)
        .bind(container.oldest_first)
        .bind(&container.color)
        .bind(total)
        .bind(unread)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "container", container.id.to_string()))?;
        Ok(())
    }

    async fn get_container(&self, id: ContainerId) -> StorageResult<Option<Container>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, parent_id, name, full_path, kind, role, role_override,
                   is_exclusive, is_selectable, sync_enabled, visible, oldest_first,
                   color, total_messages, unread_messages
            FROM containers
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "container", id.to_string()))?;
        row.as_ref().map(row_to_container).transpose()
    }

    async fn list_containers(&self, account_id: AccountId) -> StorageResult<Vec<Container>> {
        let rows = sqlx::query(
            r"
            SELECT id, account_id, parent_id, name, full_path, kind, role, role_override,
                   is_exclusive, is_selectable, sync_enabled, visible, oldest_first,
                   color, total_messages, unread_messages
            FROM containers
            WHERE account_id = $1
            ORDER BY full_path ASC, id ASC
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "container", account_id.to_string()))?;
        rows.iter().map(row_to_container).collect()
    }

    async fn delete_container(&self, id: ContainerId) -> StorageResult<bool> {
        crate::delete_by_uuid(
            &self.pool,
            "DELETE FROM containers WHERE id = $1",
            id.as_uuid(),
            "container",
            id,
        )
        .await
    }

    async fn upsert_label(&self, label: &Label) -> StorageResult<()> {
        sqlx::query(
            r"
            INSERT INTO labels (id, account_id, name, color, container_id)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                name = EXCLUDED.name,
                color = EXCLUDED.color,
                container_id = EXCLUDED.container_id
            ",
        )
        .bind(label.id.as_uuid())
        .bind(label.account_id.as_uuid())
        .bind(&label.name)
        .bind(&label.color)
        .bind(label.container_id.map(|c| c.as_uuid()))
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "label", label.id.to_string()))?;
        Ok(())
    }

    async fn list_labels(&self, account_id: AccountId) -> StorageResult<Vec<Label>> {
        let rows = sqlx::query(
            "SELECT id, account_id, name, color, container_id FROM labels WHERE account_id = $1 ORDER BY name ASC, id ASC",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "label", account_id.to_string()))?;
        rows.iter().map(row_to_label).collect()
    }

    async fn delete_label(&self, id: LabelId) -> StorageResult<bool> {
        crate::delete_by_uuid(
            &self.pool,
            "DELETE FROM labels WHERE id = $1",
            id.as_uuid(),
            "label",
            id,
        )
        .await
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
        let msg_uuids: Vec<Uuid> = thread.message_ids.iter().map(MessageId::as_uuid).collect();
        let draft_uuids: Vec<Uuid> = thread.draft_ids.iter().map(DraftId::as_uuid).collect();
        let container_uuids: Vec<Uuid> = thread
            .container_ids
            .iter()
            .map(ContainerId::as_uuid)
            .collect();
        let kw_strings: Vec<String> = thread
            .keywords
            .iter()
            .map(|k| k.as_str().to_owned())
            .collect();
        let participants_json = to_json_value(&thread.participants, "thread.participants")?;
        let msg_count = u32_to_i32(thread.message_count, "thread.message_count")?;
        let unread_count = u32_to_i32(thread.unread_count, "thread.unread_count")?;

        sqlx::query(
            r"
            INSERT INTO threads (
                id, account_id, subject, normalized_subject, message_ids, draft_ids,
                participants_json, container_ids, keywords, snippet, message_count,
                unread_count, has_attachments, first_message_at, last_message_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                subject = EXCLUDED.subject,
                normalized_subject = EXCLUDED.normalized_subject,
                message_ids = EXCLUDED.message_ids,
                draft_ids = EXCLUDED.draft_ids,
                participants_json = EXCLUDED.participants_json,
                container_ids = EXCLUDED.container_ids,
                keywords = EXCLUDED.keywords,
                snippet = EXCLUDED.snippet,
                message_count = EXCLUDED.message_count,
                unread_count = EXCLUDED.unread_count,
                has_attachments = EXCLUDED.has_attachments,
                first_message_at = EXCLUDED.first_message_at,
                last_message_at = EXCLUDED.last_message_at
            ",
        )
        .bind(thread.id.as_uuid())
        .bind(thread.account_id.as_uuid())
        .bind(&thread.subject)
        .bind(&thread.normalized_subject)
        .bind(&msg_uuids)
        .bind(&draft_uuids)
        .bind(&participants_json)
        .bind(&container_uuids)
        .bind(&kw_strings)
        .bind(&thread.snippet)
        .bind(msg_count)
        .bind(unread_count)
        .bind(thread.has_attachments)
        .bind(thread.first_message_at)
        .bind(thread.last_message_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "thread", thread.id.to_string()))?;
        Ok(())
    }

    async fn get_thread(&self, id: ThreadId) -> StorageResult<Option<Thread>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, subject, normalized_subject, message_ids, draft_ids,
                   participants_json, container_ids, keywords, snippet, message_count,
                   unread_count, has_attachments, first_message_at, last_message_at
            FROM threads
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "thread", id.to_string()))?;
        row.as_ref().map(row_to_thread).transpose()
    }

    async fn list_threads(&self, filter: &ThreadListFilter) -> StorageResult<Page<Thread>> {
        if filter.limit == 0 {
            return Ok(Page::empty());
        }
        let decoded_cursor = filter.cursor.as_ref().map(decode_time_cursor).transpose()?;
        let fetch_limit = i64::from(filter.limit) + 1;

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT id, account_id, subject, normalized_subject, message_ids, draft_ids, \
             participants_json, container_ids, keywords, snippet, message_count, unread_count, \
             has_attachments, first_message_at, last_message_at FROM threads WHERE TRUE",
        );

        if !filter.account_ids.is_empty() {
            let acc_uuids: Vec<Uuid> = filter.account_ids.iter().map(AccountId::as_uuid).collect();
            qb.push(" AND account_id = ANY(")
                .push_bind(acc_uuids)
                .push(")");
        }
        if !filter.container_ids.is_empty() {
            let container_uuids: Vec<Uuid> = filter
                .container_ids
                .iter()
                .map(ContainerId::as_uuid)
                .collect();
            qb.push(" AND container_ids && ").push_bind(container_uuids);
        }
        if filter.unread_only {
            qb.push(" AND unread_count > 0");
        }
        if let Some((cts, cid)) = decoded_cursor {
            qb.push(" AND (last_message_at, id) < (")
                .push_bind(cts)
                .push(", ")
                .push_bind(cid)
                .push(")");
        }
        qb.push(" ORDER BY last_message_at DESC, id DESC LIMIT ")
            .push_bind(fetch_limit);

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "thread", "list"))?;

        paginate_rows(&rows, filter.limit, row_to_thread, |last| {
            encode_time_cursor(last.last_message_at, last.id.as_uuid())
        })
    }

    async fn delete_thread(&self, id: ThreadId) -> StorageResult<bool> {
        crate::delete_by_uuid(
            &self.pool,
            "DELETE FROM threads WHERE id = $1",
            id.as_uuid(),
            "thread",
            id,
        )
        .await
    }

    async fn upsert_message(&self, message: &Message) -> StorageResult<()> {
        mail_messages::upsert_message(&self.pool, message).await
    }

    async fn get_message(&self, id: MessageId) -> StorageResult<Option<Message>> {
        mail_messages::get_message(&self.pool, id).await
    }

    async fn list_messages(&self, filter: &MessageListFilter) -> StorageResult<Page<Message>> {
        mail_messages::list_messages(&self.pool, filter).await
    }

    async fn count_messages(&self, account_id: AccountId) -> StorageResult<u64> {
        mail_messages::count_messages(&self.pool, account_id).await
    }

    async fn count_container_messages(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<ContainerCounts>> {
        mail_messages::count_container_messages(&self.pool, account_id).await
    }

    async fn delete_message(&self, id: MessageId) -> StorageResult<bool> {
        mail_messages::delete_message(&self.pool, id).await
    }

    async fn upsert_message_body(&self, body: &MessageBody) -> StorageResult<()> {
        mail_messages::upsert_message_body(&self.pool, body).await
    }

    async fn get_message_body(&self, message_id: MessageId) -> StorageResult<Option<MessageBody>> {
        mail_messages::get_message_body(&self.pool, message_id).await
    }

    async fn upsert_draft(&self, draft: &Draft) -> StorageResult<()> {
        mail_messages::upsert_draft(&self.pool, draft).await
    }

    async fn get_draft(&self, id: DraftId) -> StorageResult<Option<Draft>> {
        mail_messages::get_draft(&self.pool, id).await
    }

    async fn list_drafts(&self, account_id: AccountId) -> StorageResult<Vec<Draft>> {
        mail_messages::list_drafts(&self.pool, account_id).await
    }

    async fn delete_draft(&self, id: DraftId) -> StorageResult<bool> {
        mail_messages::delete_draft(&self.pool, id).await
    }

    async fn compare_and_swap_draft_owner(
        &self,
        draft_id: DraftId,
        expected_owner: Option<PrincipalId>,
        new_owner: Option<PrincipalId>,
    ) -> StorageResult<bool> {
        mail_messages::compare_and_swap_draft_owner(&self.pool, draft_id, expected_owner, new_owner)
            .await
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

    async fn delete_attachment_meta(&self, id: AttachmentId) -> StorageResult<bool> {
        mail_aux::delete_attachment_meta(&self.pool, id).await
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
