use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, ContactConflict, ContactId, LearnedContact,
    LearnedContactId, Page, PageCursor, SavedContact,
};
use sqlx::sqlite::SqliteRow;
use sqlx::{QueryBuilder, Sqlite};
use storage_core::{ContactsStore, StorageResult};

use crate::SqliteStorage;
use crate::codec::{
    KeysetCursor, fmt_ts, i64_to_u64, like_contains_pattern, map_sqlx, parse_id, parse_ts, to_json,
};
use crate::db::{
    KeysetOrder, decode_payload_json, delete_by_key, fetch_json_by_key, fetch_json_opt,
    finish_keyset_page, push_in_clause, push_keyset_pagination, row_get,
};

#[async_trait]
impl ContactsStore for SqliteStorage {
    async fn upsert_address_book(&self, book: &AddressBook) -> StorageResult<()> {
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
        .bind(to_json(book)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_address_book(&self, id: AddressBookId) -> StorageResult<Option<AddressBook>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM address_books WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn list_address_books(&self, account_id: AccountId) -> StorageResult<Vec<AddressBook>> {
        fetch_json_by_key(
            &self.pool,
            "SELECT payload_json FROM address_books WHERE account_id = ?1 ORDER BY name ASC, id ASC",
            &account_id.to_string(),
        )
        .await
    }

    async fn delete_address_book(&self, id: AddressBookId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM address_books WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_contact(&self, contact: &SavedContact) -> StorageResult<()> {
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
        .bind(build_contact_search_blob(contact))
        .bind(to_json(contact)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_contact(&self, id: ContactId) -> StorageResult<Option<SavedContact>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM saved_contacts WHERE id = ?1",
            &id.to_string(),
        )
        .await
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
        push_keyset_pagination(
            &mut qb,
            "full_name",
            "id",
            KeysetOrder::Asc,
            decoded_cursor,
            limit,
        );

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        finish_keyset_page(rows, limit, "full_name", "id", decode_payload_json)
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
        let pattern = like_contains_pattern(query);
        let mut qb: QueryBuilder<Sqlite> =
            QueryBuilder::new("SELECT payload_json FROM saved_contacts WHERE search_blob LIKE ");
        qb.push_bind(pattern).push(" ESCAPE '\\'");
        push_in_clause(&mut qb, "account_id", account_ids);
        qb.push(" ORDER BY full_name ASC, id ASC LIMIT ")
            .push_bind(i64::from(limit));

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        rows.iter().map(decode_payload_json).collect()
    }

    async fn delete_contact(&self, id: ContactId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM saved_contacts WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn record_contact_conflict(&self, conflict: &ContactConflict) -> StorageResult<()> {
        sqlx::query(
            "INSERT INTO contact_conflicts (contact_id, account_id, payload_json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(contact_id) DO UPDATE SET
                account_id = excluded.account_id,
                payload_json = excluded.payload_json",
        )
        .bind(conflict.contact_id.to_string())
        .bind(conflict.account_id.to_string())
        .bind(to_json(conflict)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_contact_conflict(
        &self,
        contact_id: ContactId,
    ) -> StorageResult<Option<ContactConflict>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM contact_conflicts WHERE contact_id = ?1",
            &contact_id.to_string(),
        )
        .await
    }

    async fn resolve_contact_conflict(&self, contact_id: ContactId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM contact_conflicts WHERE contact_id = ?1",
            &contact_id.to_string(),
        )
        .await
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
        let send_inc: i64 = i64::from(is_outbound_send);
        let recv_inc: i64 = i64::from(!is_outbound_send);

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
        .bind(fmt_ts(seen_at))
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
        let row = sqlx::query(
            "SELECT id, account_id, email, display_name, send_count, recv_count, last_seen_at
             FROM learned_contacts WHERE account_id = ?1 AND email = ?2",
        )
        .bind(account_id.to_string())
        .bind(email.trim().to_ascii_lowercase())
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
        let pattern = like_contains_pattern(query);
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT id, account_id, email, display_name, send_count, recv_count, last_seen_at
             FROM learned_contacts
             WHERE (LOWER(email) LIKE ",
        );
        qb.push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR LOWER(COALESCE(display_name, '')) LIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '\\')");
        push_in_clause(&mut qb, "account_id", account_ids);
        qb.push(" ORDER BY (send_count * 3 + recv_count) DESC, last_seen_at DESC, id ASC LIMIT ")
            .push_bind(i64::from(limit));

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        rows.iter().map(decode_learned_row).collect()
    }
}

fn build_contact_search_blob(c: &SavedContact) -> String {
    let mut parts = vec![c.full_name.to_ascii_lowercase()];
    for s in [&c.given_name, &c.family_name, &c.nickname, &c.organization]
        .into_iter()
        .flatten()
    {
        parts.push(s.to_ascii_lowercase());
    }
    for v in &c.values {
        parts.push(v.value.to_ascii_lowercase());
    }
    parts.join(" ")
}

fn decode_learned_row(row: &SqliteRow) -> StorageResult<LearnedContact> {
    let id_str: String = row_get(row, "id")?;
    let aid_str: String = row_get(row, "account_id")?;
    let last_seen: String = row_get(row, "last_seen_at")?;
    Ok(LearnedContact {
        id: parse_id(&id_str)?,
        account_id: parse_id(&aid_str)?,
        email: row_get(row, "email")?,
        display_name: row_get(row, "display_name")?,
        send_count: i64_to_u64(row_get(row, "send_count")?),
        recv_count: i64_to_u64(row_get(row, "recv_count")?),
        last_seen_at: parse_ts(&last_seen)?,
    })
}
