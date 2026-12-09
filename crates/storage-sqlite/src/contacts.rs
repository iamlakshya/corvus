use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, ContactConflict, ContactId, LearnedContact,
    LearnedContactId, Page, PageCursor, SavedContact,
};
use sqlx::{QueryBuilder, Row, Sqlite};
use storage_core::{ContactsStore, StorageResult};

use crate::SqliteStorage;
use crate::codec::{
    KeysetCursor, fmt_ts, from_json, i64_to_u64, map_sqlx, parse_id, parse_ts, to_json,
};

#[async_trait]
impl ContactsStore for SqliteStorage {
    async fn upsert_address_book(&self, book: &AddressBook) -> StorageResult<()> {
        let payload_json = to_json(book)?;
        sqlx::query(
            "INSERT INTO address_books (id, account_id, name, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                name = excluded.name,
                payload_json = excluded.payload_json",
        )
        .bind(book.id.to_string())
        .bind(book.account_id.to_string())
        .bind(&book.name)
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_address_book(&self, id: AddressBookId) -> StorageResult<Option<AddressBook>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM address_books WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_address_books(&self, account_id: AccountId) -> StorageResult<Vec<AddressBook>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json FROM address_books WHERE account_id = ?1 ORDER BY name ASC, id ASC",
        )
        .bind(account_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn delete_address_book(&self, id: AddressBookId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM address_books WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_contact(&self, contact: &SavedContact) -> StorageResult<()> {
        let payload_json = to_json(contact)?;
        let search_blob = build_contact_search_blob(contact);
        sqlx::query(
            "INSERT INTO saved_contacts (id, address_book_id, account_id, full_name, search_blob, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                address_book_id = excluded.address_book_id,
                account_id = excluded.account_id,
                full_name = excluded.full_name,
                search_blob = excluded.search_blob,
                payload_json = excluded.payload_json",
        )
        .bind(contact.id.to_string())
        .bind(contact.address_book_id.to_string())
        .bind(contact.account_id.to_string())
        .bind(&contact.full_name)
        .bind(search_blob)
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_contact(&self, id: ContactId) -> StorageResult<Option<SavedContact>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM saved_contacts WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_contacts(
        &self,
        address_book_id: AddressBookId,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<SavedContact>> {
        if limit == 0 {
            return Ok(Page::empty());
        }
        let decoded_cursor = cursor.map(KeysetCursor::decode).transpose()?;
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT payload_json, full_name, id FROM saved_contacts WHERE address_book_id = ",
        );
        qb.push_bind(address_book_id.to_string());
        if let Some(cur) = decoded_cursor {
            qb.push(" AND (full_name > ")
                .push_bind(cur.k.clone())
                .push(" OR (full_name = ")
                .push_bind(cur.k)
                .push(" AND id > ")
                .push_bind(cur.id)
                .push("))");
        }
        qb.push(" ORDER BY full_name ASC, id ASC LIMIT ")
            .push_bind(i64::from(limit) + 1);

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        let mut last_key = None;
        for row in rows.into_iter().take(limit as usize) {
            let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
            let name: String = row.try_get("full_name").map_err(map_sqlx)?;
            let id_str: String = row.try_get("id").map_err(map_sqlx)?;
            items.push(from_json(&payload)?);
            last_key = Some((name, id_str));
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

    async fn search_contacts(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<SavedContact>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let pattern = format!("%{}%", query.trim().to_ascii_lowercase());
        let mut qb: QueryBuilder<Sqlite> =
            QueryBuilder::new("SELECT payload_json FROM saved_contacts WHERE search_blob LIKE ");
        qb.push_bind(pattern);
        if !account_ids.is_empty() {
            qb.push(" AND account_id IN (");
            let mut sep = qb.separated(", ");
            for aid in account_ids {
                sep.push_bind(aid.to_string());
            }
            qb.push(")");
        }
        qb.push(" ORDER BY full_name ASC, id ASC LIMIT ")
            .push_bind(i64::from(limit));

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
            out.push(from_json(&payload)?);
        }
        Ok(out)
    }

    async fn delete_contact(&self, id: ContactId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM saved_contacts WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn record_contact_conflict(&self, conflict: &ContactConflict) -> StorageResult<()> {
        let payload_json = to_json(conflict)?;
        sqlx::query(
            "INSERT INTO contact_conflicts (contact_id, account_id, payload_json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(contact_id) DO UPDATE SET
                account_id = excluded.account_id,
                payload_json = excluded.payload_json",
        )
        .bind(conflict.contact_id.to_string())
        .bind(conflict.account_id.to_string())
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_contact_conflict(
        &self,
        contact_id: ContactId,
    ) -> StorageResult<Option<ContactConflict>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM contact_conflicts WHERE contact_id = ?1")
                .bind(contact_id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn resolve_contact_conflict(&self, contact_id: ContactId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM contact_conflicts WHERE contact_id = ?1")
            .bind(contact_id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn record_learned_interaction(
        &self,
        account_id: AccountId,
        email: &str,
        display_name: Option<&str>,
        is_outbound_send: bool,
        seen_at: DateTime<Utc>,
    ) -> StorageResult<LearnedContact> {
        let normalized_email = email.trim().to_ascii_lowercase();
        let id = LearnedContactId::new_v7();
        let send_inc: i64 = if is_outbound_send { 1 } else { 0 };
        let recv_inc: i64 = if is_outbound_send { 0 } else { 1 };
        let seen_s = fmt_ts(seen_at);

        let row = sqlx::query(
            "INSERT INTO learned_contacts (id, account_id, email, display_name, send_count, recv_count, last_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(account_id, email) DO UPDATE SET
                display_name = COALESCE(excluded.display_name, learned_contacts.display_name),
                send_count = learned_contacts.send_count + excluded.send_count,
                recv_count = learned_contacts.recv_count + excluded.recv_count,
                last_seen_at = MAX(learned_contacts.last_seen_at, excluded.last_seen_at)
             RETURNING id, account_id, email, display_name, send_count, recv_count, last_seen_at",
        )
        .bind(id.to_string())
        .bind(account_id.to_string())
        .bind(&normalized_email)
        .bind(display_name)
        .bind(send_inc)
        .bind(recv_inc)
        .bind(&seen_s)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx)?;
        decode_learned_row(&row)
    }

    async fn get_learned_contact_by_email(
        &self,
        account_id: AccountId,
        email: &str,
    ) -> StorageResult<Option<LearnedContact>> {
        let normalized = email.trim().to_ascii_lowercase();
        let row = sqlx::query(
            "SELECT id, account_id, email, display_name, send_count, recv_count, last_seen_at
             FROM learned_contacts WHERE account_id = ?1 AND email = ?2",
        )
        .bind(account_id.to_string())
        .bind(normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.as_ref().map(decode_learned_row).transpose()
    }

    async fn search_learned_contacts(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<LearnedContact>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let pattern = format!("%{}%", query.trim().to_ascii_lowercase());
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT id, account_id, email, display_name, send_count, recv_count, last_seen_at
             FROM learned_contacts
             WHERE (LOWER(email) LIKE ",
        );
        qb.push_bind(pattern.clone())
            .push(" OR LOWER(COALESCE(display_name, '')) LIKE ")
            .push_bind(pattern)
            .push(")");
        if !account_ids.is_empty() {
            qb.push(" AND account_id IN (");
            let mut sep = qb.separated(", ");
            for aid in account_ids {
                sep.push_bind(aid.to_string());
            }
            qb.push(")");
        }
        qb.push(" ORDER BY (send_count * 3 + recv_count) DESC, last_seen_at DESC, id ASC LIMIT ")
            .push_bind(i64::from(limit));

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        rows.iter().map(decode_learned_row).collect()
    }
}

fn build_contact_search_blob(c: &SavedContact) -> String {
    let mut parts = vec![c.full_name.to_ascii_lowercase()];
    if let Some(ref s) = c.given_name {
        parts.push(s.to_ascii_lowercase());
    }
    if let Some(ref s) = c.family_name {
        parts.push(s.to_ascii_lowercase());
    }
    if let Some(ref s) = c.nickname {
        parts.push(s.to_ascii_lowercase());
    }
    if let Some(ref s) = c.organization {
        parts.push(s.to_ascii_lowercase());
    }
    for v in &c.values {
        parts.push(v.value.to_ascii_lowercase());
    }
    parts.join(" ")
}

fn decode_learned_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<LearnedContact> {
    let id_str: String = row.try_get("id").map_err(map_sqlx)?;
    let aid_str: String = row.try_get("account_id").map_err(map_sqlx)?;
    let send_count: i64 = row.try_get("send_count").map_err(map_sqlx)?;
    let recv_count: i64 = row.try_get("recv_count").map_err(map_sqlx)?;
    let last_seen: String = row.try_get("last_seen_at").map_err(map_sqlx)?;
    Ok(LearnedContact {
        id: parse_id(&id_str)?,
        account_id: parse_id(&aid_str)?,
        email: row.try_get("email").map_err(map_sqlx)?,
        display_name: row.try_get("display_name").map_err(map_sqlx)?,
        send_count: i64_to_u64(send_count),
        recv_count: i64_to_u64(recv_count),
        last_seen_at: parse_ts(&last_seen)?,
    })
}
