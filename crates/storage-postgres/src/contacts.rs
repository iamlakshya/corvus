#![forbid(unsafe_code)]

//! PostgreSQL implementation of [`storage_core::ContactsStore`].

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, ContactConflict, ContactId, LearnedContact,
    LearnedContactId, Page, PageCursor, SavedContact,
};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, QueryBuilder, Row};
use storage_core::{ContactsStore, StorageResult};
use uuid::Uuid;

use crate::{
    PostgresStorage, decode_name_cursor, encode_name_cursor, escape_like_pattern, from_json_value,
    i64_to_u64, map_sqlx_error, to_json_value,
};

fn build_contact_search_blob(contact: &SavedContact) -> String {
    let mut parts = vec![contact.full_name.clone()];
    if let Some(v) = &contact.given_name {
        parts.push(v.clone());
    }
    if let Some(v) = &contact.family_name {
        parts.push(v.clone());
    }
    if let Some(v) = &contact.nickname {
        parts.push(v.clone());
    }
    if let Some(v) = &contact.organization {
        parts.push(v.clone());
    }
    if let Some(v) = &contact.title {
        parts.push(v.clone());
    }
    for line in &contact.values {
        parts.push(line.value.clone());
    }
    parts.join(" ")
}

fn row_to_address_book(row: &PgRow) -> StorageResult<AddressBook> {
    let id: Uuid = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "address_book", "id"))?;
    let account_id: Uuid = row
        .try_get("account_id")
        .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?;

    Ok(AddressBook {
        id: AddressBookId::from_uuid(id),
        account_id: AccountId::from_uuid(account_id),
        name: row
            .try_get("name")
            .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?,
        description: row
            .try_get("description")
            .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?,
        read_only: row
            .try_get("read_only")
            .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?,
        is_primary: row
            .try_get("is_primary")
            .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?,
        sync_enabled: row
            .try_get("sync_enabled")
            .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?,
    })
}

fn row_to_contact(row: &PgRow) -> StorageResult<SavedContact> {
    let id: Uuid = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "saved_contact", "id"))?;
    let address_book_id: Uuid = row
        .try_get("address_book_id")
        .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?;
    let account_id: Uuid = row
        .try_get("account_id")
        .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?;
    let values_val: serde_json::Value = row
        .try_get("values_json")
        .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?;

    Ok(SavedContact {
        id: ContactId::from_uuid(id),
        address_book_id: AddressBookId::from_uuid(address_book_id),
        account_id: AccountId::from_uuid(account_id),
        uid: row
            .try_get("uid")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        full_name: row
            .try_get("full_name")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        given_name: row
            .try_get("given_name")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        family_name: row
            .try_get("family_name")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        nickname: row
            .try_get("nickname")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        organization: row
            .try_get("organization")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        title: row
            .try_get("title")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        notes: row
            .try_get("notes")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        values: from_json_value(values_val, "saved_contact.values")?,
        groups: row
            .try_get("groups")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        photo_blob_sha256: row
            .try_get("photo_blob_sha256")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        etag: row
            .try_get("etag")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        has_conflict: row
            .try_get("has_conflict")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?,
    })
}

fn row_to_conflict(row: &PgRow) -> StorageResult<ContactConflict> {
    let contact_id: Uuid = row
        .try_get("contact_id")
        .map_err(|e| map_sqlx_error(e, "contact_conflict", "contact_id"))?;
    let account_id: Uuid = row
        .try_get("account_id")
        .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?;
    let local_val: serde_json::Value = row
        .try_get("local_snapshot_json")
        .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?;
    let remote_val: serde_json::Value = row
        .try_get("remote_snapshot_json")
        .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?;

    Ok(ContactConflict {
        contact_id: ContactId::from_uuid(contact_id),
        account_id: AccountId::from_uuid(account_id),
        local_etag: row
            .try_get("local_etag")
            .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?,
        remote_etag: row
            .try_get("remote_etag")
            .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?,
        local_snapshot: from_json_value(local_val, "contact_conflict.local_snapshot")?,
        remote_snapshot: from_json_value(remote_val, "contact_conflict.remote_snapshot")?,
        detected_at: row
            .try_get("detected_at")
            .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?,
    })
}

fn row_to_learned(row: &PgRow) -> StorageResult<LearnedContact> {
    let id: Uuid = row
        .try_get("id")
        .map_err(|e| map_sqlx_error(e, "learned_contact", "id"))?;
    let account_id: Uuid = row
        .try_get("account_id")
        .map_err(|e| map_sqlx_error(e, "learned_contact", id.to_string()))?;
    let send_i64: i64 = row
        .try_get("send_count")
        .map_err(|e| map_sqlx_error(e, "learned_contact", id.to_string()))?;
    let recv_i64: i64 = row
        .try_get("recv_count")
        .map_err(|e| map_sqlx_error(e, "learned_contact", id.to_string()))?;

    Ok(LearnedContact {
        id: LearnedContactId::from_uuid(id),
        account_id: AccountId::from_uuid(account_id),
        email: row
            .try_get("email")
            .map_err(|e| map_sqlx_error(e, "learned_contact", id.to_string()))?,
        display_name: row
            .try_get("display_name")
            .map_err(|e| map_sqlx_error(e, "learned_contact", id.to_string()))?,
        send_count: i64_to_u64(send_i64, "learned_contact.send_count")?,
        recv_count: i64_to_u64(recv_i64, "learned_contact.recv_count")?,
        last_seen_at: row
            .try_get("last_seen_at")
            .map_err(|e| map_sqlx_error(e, "learned_contact", id.to_string()))?,
    })
}

#[async_trait]
impl ContactsStore for PostgresStorage {
    async fn upsert_address_book(&self, book: &AddressBook) -> StorageResult<()> {
        sqlx::query(
            r"
            INSERT INTO address_books (
                id, account_id, name, description, read_only, is_primary,
                sync_enabled, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                name = EXCLUDED.name,
                description = EXCLUDED.description,
                read_only = EXCLUDED.read_only,
                is_primary = EXCLUDED.is_primary,
                sync_enabled = EXCLUDED.sync_enabled,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(book.id.as_uuid())
        .bind(book.account_id.as_uuid())
        .bind(&book.name)
        .bind(&book.description)
        .bind(book.read_only)
        .bind(book.is_primary)
        .bind(book.sync_enabled)
        .bind(book.created_at)
        .bind(book.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "address_book", book.id.to_string()))?;
        Ok(())
    }

    async fn get_address_book(&self, id: AddressBookId) -> StorageResult<Option<AddressBook>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, name, description, read_only, is_primary,
                   sync_enabled, created_at, updated_at
            FROM address_books
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?;
        row.as_ref().map(row_to_address_book).transpose()
    }

    async fn list_address_books(&self, account_id: AccountId) -> StorageResult<Vec<AddressBook>> {
        let rows = sqlx::query(
            r"
            SELECT id, account_id, name, description, read_only, is_primary,
                   sync_enabled, created_at, updated_at
            FROM address_books
            WHERE account_id = $1
            ORDER BY is_primary DESC, name ASC, id ASC
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "address_book", account_id.to_string()))?;
        rows.iter().map(row_to_address_book).collect()
    }

    async fn delete_address_book(&self, id: AddressBookId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM address_books WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "address_book", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_contact(&self, contact: &SavedContact) -> StorageResult<()> {
        let values_json = to_json_value(&contact.values, "saved_contact.values")?;
        let search_blob = build_contact_search_blob(contact);

        sqlx::query(
            r"
            INSERT INTO saved_contacts (
                id, address_book_id, account_id, uid, full_name, given_name, family_name,
                nickname, organization, title, notes, values_json, groups, photo_blob_sha256,
                etag, has_conflict, search_blob, created_at, updated_at
            )
            VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                $13, $14, $15, $16, $17, $18, $19
            )
            ON CONFLICT (id) DO UPDATE
            SET address_book_id = EXCLUDED.address_book_id,
                account_id = EXCLUDED.account_id,
                uid = EXCLUDED.uid,
                full_name = EXCLUDED.full_name,
                given_name = EXCLUDED.given_name,
                family_name = EXCLUDED.family_name,
                nickname = EXCLUDED.nickname,
                organization = EXCLUDED.organization,
                title = EXCLUDED.title,
                notes = EXCLUDED.notes,
                values_json = EXCLUDED.values_json,
                groups = EXCLUDED.groups,
                photo_blob_sha256 = EXCLUDED.photo_blob_sha256,
                etag = EXCLUDED.etag,
                has_conflict = EXCLUDED.has_conflict,
                search_blob = EXCLUDED.search_blob,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(contact.id.as_uuid())
        .bind(contact.address_book_id.as_uuid())
        .bind(contact.account_id.as_uuid())
        .bind(&contact.uid)
        .bind(&contact.full_name)
        .bind(&contact.given_name)
        .bind(&contact.family_name)
        .bind(&contact.nickname)
        .bind(&contact.organization)
        .bind(&contact.title)
        .bind(&contact.notes)
        .bind(&values_json)
        .bind(&contact.groups)
        .bind(&contact.photo_blob_sha256)
        .bind(&contact.etag)
        .bind(contact.has_conflict)
        .bind(&search_blob)
        .bind(contact.created_at)
        .bind(contact.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "saved_contact", contact.id.to_string()))?;
        Ok(())
    }

    async fn get_contact(&self, id: ContactId) -> StorageResult<Option<SavedContact>> {
        let row = sqlx::query(
            r"
            SELECT id, address_book_id, account_id, uid, full_name, given_name, family_name,
                   nickname, organization, title, notes, values_json, groups, photo_blob_sha256,
                   etag, has_conflict, created_at, updated_at
            FROM saved_contacts
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?;
        row.as_ref().map(row_to_contact).transpose()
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
        let decoded = cursor.map(decode_name_cursor).transpose()?;
        let fetch_limit = i64::from(limit) + 1;

        let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
            "SELECT id, address_book_id, account_id, uid, full_name, given_name, family_name, \
             nickname, organization, title, notes, values_json, groups, photo_blob_sha256, \
             etag, has_conflict, created_at, updated_at FROM saved_contacts WHERE address_book_id = ",
        );
        qb.push_bind(address_book_id.as_uuid());

        if let Some((cname, cid)) = decoded {
            qb.push(" AND (full_name, id) > (")
                .push_bind(cname)
                .push(", ")
                .push_bind(cid)
                .push(")");
        }
        qb.push(" ORDER BY full_name ASC, id ASC LIMIT ")
            .push_bind(fetch_limit);

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "saved_contact", address_book_id.to_string()))?;

        let mut items: Vec<SavedContact> = rows
            .iter()
            .map(row_to_contact)
            .collect::<StorageResult<_>>()?;
        let has_more = items.len() > limit as usize;
        if has_more {
            items.truncate(limit as usize);
        }
        let next_cursor = if has_more {
            items
                .last()
                .map(|last| encode_name_cursor(&last.full_name, last.id.as_uuid()))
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
        let like_pat = escape_like_pattern(query.trim());
        let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
            "SELECT id, address_book_id, account_id, uid, full_name, given_name, family_name, \
             nickname, organization, title, notes, values_json, groups, photo_blob_sha256, \
             etag, has_conflict, created_at, updated_at FROM saved_contacts WHERE search_blob ILIKE ",
        );
        qb.push_bind(like_pat).push(" ESCAPE '\\'");

        if !account_ids.is_empty() {
            let acc_uuids: Vec<Uuid> = account_ids.iter().map(AccountId::as_uuid).collect();
            qb.push(" AND account_id = ANY(")
                .push_bind(acc_uuids)
                .push(")");
        }
        qb.push(" ORDER BY full_name ASC, id ASC LIMIT ")
            .push_bind(i64::from(limit));

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "saved_contact", "search"))?;
        rows.iter().map(row_to_contact).collect()
    }

    async fn delete_contact(&self, id: ContactId) -> StorageResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?;
        sqlx::query("DELETE FROM contact_conflicts WHERE contact_id = $1")
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "contact_conflict", id.to_string()))?;
        let res = sqlx::query("DELETE FROM saved_contacts WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "saved_contact", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn record_contact_conflict(&self, conflict: &ContactConflict) -> StorageResult<()> {
        let local_json =
            to_json_value(&conflict.local_snapshot, "contact_conflict.local_snapshot")?;
        let remote_json = to_json_value(
            &conflict.remote_snapshot,
            "contact_conflict.remote_snapshot",
        )?;

        let mut tx =
            self.pool.begin().await.map_err(|e| {
                map_sqlx_error(e, "contact_conflict", conflict.contact_id.to_string())
            })?;

        sqlx::query(
            r"
            INSERT INTO contact_conflicts (
                contact_id, account_id, local_etag, remote_etag,
                local_snapshot_json, remote_snapshot_json, detected_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (contact_id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                local_etag = EXCLUDED.local_etag,
                remote_etag = EXCLUDED.remote_etag,
                local_snapshot_json = EXCLUDED.local_snapshot_json,
                remote_snapshot_json = EXCLUDED.remote_snapshot_json,
                detected_at = EXCLUDED.detected_at
            ",
        )
        .bind(conflict.contact_id.as_uuid())
        .bind(conflict.account_id.as_uuid())
        .bind(&conflict.local_etag)
        .bind(&conflict.remote_etag)
        .bind(&local_json)
        .bind(&remote_json)
        .bind(conflict.detected_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "contact_conflict", conflict.contact_id.to_string()))?;

        sqlx::query("UPDATE saved_contacts SET has_conflict = TRUE WHERE id = $1")
            .bind(conflict.contact_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "saved_contact", conflict.contact_id.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "contact_conflict", conflict.contact_id.to_string()))?;
        Ok(())
    }

    async fn get_contact_conflict(
        &self,
        contact_id: ContactId,
    ) -> StorageResult<Option<ContactConflict>> {
        let row = sqlx::query(
            r"
            SELECT contact_id, account_id, local_etag, remote_etag,
                   local_snapshot_json, remote_snapshot_json, detected_at
            FROM contact_conflicts
            WHERE contact_id = $1
            ",
        )
        .bind(contact_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?;
        row.as_ref().map(row_to_conflict).transpose()
    }

    async fn resolve_contact_conflict(&self, contact_id: ContactId) -> StorageResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?;
        let res = sqlx::query("DELETE FROM contact_conflicts WHERE contact_id = $1")
            .bind(contact_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?;
        sqlx::query("UPDATE saved_contacts SET has_conflict = FALSE WHERE id = $1")
            .bind(contact_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "saved_contact", contact_id.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "contact_conflict", contact_id.to_string()))?;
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
        let normalized = email.trim().to_ascii_lowercase();
        let new_id = LearnedContactId::new_v7();
        let send_inc: i64 = i64::from(is_outbound_send);
        let recv_inc: i64 = i64::from(!is_outbound_send);

        let row = sqlx::query(
            r"
            INSERT INTO learned_contacts (
                id, account_id, email, display_name, send_count, recv_count, last_seen_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (account_id, email) DO UPDATE
            SET display_name = COALESCE(EXCLUDED.display_name, learned_contacts.display_name),
                send_count = learned_contacts.send_count + EXCLUDED.send_count,
                recv_count = learned_contacts.recv_count + EXCLUDED.recv_count,
                last_seen_at = GREATEST(learned_contacts.last_seen_at, EXCLUDED.last_seen_at)
            RETURNING id, account_id, email, display_name, send_count, recv_count, last_seen_at
            ",
        )
        .bind(new_id.as_uuid())
        .bind(account_id.as_uuid())
        .bind(&normalized)
        .bind(display_name)
        .bind(send_inc)
        .bind(recv_inc)
        .bind(seen_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "learned_contact", &normalized))?;

        row_to_learned(&row)
    }

    async fn get_learned_contact_by_email(
        &self,
        account_id: AccountId,
        email: &str,
    ) -> StorageResult<Option<LearnedContact>> {
        let normalized = email.trim().to_ascii_lowercase();
        let row = sqlx::query(
            r"
            SELECT id, account_id, email, display_name, send_count, recv_count, last_seen_at
            FROM learned_contacts
            WHERE account_id = $1 AND email = $2
            ",
        )
        .bind(account_id.as_uuid())
        .bind(&normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "learned_contact", &normalized))?;
        row.as_ref().map(row_to_learned).transpose()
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
        let like_pat = escape_like_pattern(query.trim());
        let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
            "SELECT id, account_id, email, display_name, send_count, recv_count, last_seen_at \
             FROM learned_contacts WHERE (email ILIKE ",
        );
        qb.push_bind(like_pat.clone())
            .push(" ESCAPE '\\' OR COALESCE(display_name, '') ILIKE ")
            .push_bind(like_pat)
            .push(" ESCAPE '\\')");

        if !account_ids.is_empty() {
            let acc_uuids: Vec<Uuid> = account_ids.iter().map(AccountId::as_uuid).collect();
            qb.push(" AND account_id = ANY(")
                .push_bind(acc_uuids)
                .push(")");
        }
        qb.push(" ORDER BY (send_count * 3 + recv_count) DESC, last_seen_at DESC, id ASC LIMIT ")
            .push_bind(i64::from(limit));

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "learned_contact", "search"))?;
        rows.iter().map(row_to_learned).collect()
    }
}
