#![forbid(unsafe_code)]

//! PostgreSQL implementation of [`storage_core::ContactsStore`].

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBook, AddressBookId, ContactConflict, ContactId, LearnedContact,
    LearnedContactId, Page, PageCursor, SavedContact,
};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, QueryBuilder};
use storage_core::{ContactsStore, StorageResult};
use uuid::Uuid;

use crate::{
    PostgresStorage, RowReader, decode_name_cursor, encode_name_cursor, escape_like_pattern,
    map_sqlx_error, paginate_rows, to_json_value,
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
    let r = RowReader::new(row, "address_book");
    Ok(AddressBook {
        id: r.id("id", AddressBookId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        name: r.get("name")?,
        description: r.get("description")?,
        read_only: r.get("read_only")?,
        is_primary: r.get("is_primary")?,
        sync_enabled: r.get("sync_enabled")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_contact(row: &PgRow) -> StorageResult<SavedContact> {
    let r = RowReader::new(row, "saved_contact");
    Ok(SavedContact {
        id: r.id("id", ContactId::from_uuid)?,
        address_book_id: r.id("address_book_id", AddressBookId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        uid: r.get("uid")?,
        full_name: r.get("full_name")?,
        given_name: r.get("given_name")?,
        family_name: r.get("family_name")?,
        nickname: r.get("nickname")?,
        organization: r.get("organization")?,
        title: r.get("title")?,
        notes: r.get("notes")?,
        values: r.json("values_json")?,
        groups: r.get("groups")?,
        photo_blob_sha256: r.get("photo_blob_sha256")?,
        etag: r.get("etag")?,
        has_conflict: r.get("has_conflict")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_conflict(row: &PgRow) -> StorageResult<ContactConflict> {
    let r = RowReader::new(row, "contact_conflict");
    Ok(ContactConflict {
        contact_id: r.id("contact_id", ContactId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        local_etag: r.get("local_etag")?,
        remote_etag: r.get("remote_etag")?,
        local_snapshot: r.json("local_snapshot_json")?,
        remote_snapshot: r.json("remote_snapshot_json")?,
        detected_at: r.get("detected_at")?,
    })
}

fn row_to_learned(row: &PgRow) -> StorageResult<LearnedContact> {
    let r = RowReader::new(row, "learned_contact");
    Ok(LearnedContact {
        id: r.id("id", LearnedContactId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        email: r.get("email")?,
        display_name: r.get("display_name")?,
        send_count: r.u64_col("send_count")?,
        recv_count: r.u64_col("recv_count")?,
        last_seen_at: r.get("last_seen_at")?,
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

        paginate_rows(&rows, limit, row_to_contact, |last| {
            encode_name_cursor(&last.full_name, last.id.as_uuid())
        })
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
