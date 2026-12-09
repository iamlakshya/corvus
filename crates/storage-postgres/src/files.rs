#![forbid(unsafe_code)]

//! PostgreSQL implementation of [`storage_core::FilesStore`].

use async_trait::async_trait;
use core_model::{
    AccountId, CloudShareLink, FileNode, FileNodeId, FileOpRecord, FileSpace, FileSpaceId, Page,
    PageCursor,
};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, QueryBuilder};
use storage_core::{FilesStore, StorageResult};
use uuid::Uuid;

use crate::{
    PostgresStorage, RowReader, decode_name_cursor, encode_name_cursor, enum_to_str,
    escape_like_pattern, map_sqlx_error, paginate_rows, u64_to_i64,
};

fn row_to_file_space(row: &PgRow) -> StorageResult<FileSpace> {
    let r = RowReader::new(row, "file_space");
    Ok(FileSpace {
        id: r.id("id", FileSpaceId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        name: r.get("name")?,
        kind: r.enum_val("kind")?,
        root_path: r.get("root_path")?,
        quota_used_bytes: r.opt_u64("quota_used_bytes")?,
        quota_total_bytes: r.opt_u64("quota_total_bytes")?,
        read_only: r.get("read_only")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_file_node(row: &PgRow) -> StorageResult<FileNode> {
    let r = RowReader::new(row, "file_node");
    Ok(FileNode {
        id: r.id("id", FileNodeId::from_uuid)?,
        space_id: r.id("space_id", FileSpaceId::from_uuid)?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        parent_id: r.opt_id("parent_id", FileNodeId::from_uuid)?,
        name: r.get("name")?,
        full_path: r.get("full_path")?,
        kind: r.enum_val("kind")?,
        mime_type: r.get("mime_type")?,
        size_bytes: r.u64_col("size_bytes")?,
        blob_sha256: r.get("blob_sha256")?,
        etag: r.get("etag")?,
        locked_by: r.get("locked_by")?,
        lock_expires_at: r.get("lock_expires_at")?,
        modified_at: r.get("modified_at")?,
        created_at: r.get("created_at")?,
    })
}

fn row_to_file_op(row: &PgRow) -> StorageResult<FileOpRecord> {
    let r = RowReader::new(row, "file_op");
    Ok(FileOpRecord {
        id: r.get("id")?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        space_id: r.id("space_id", FileSpaceId::from_uuid)?,
        node_id: r.opt_id("node_id", FileNodeId::from_uuid)?,
        kind: r.enum_val("kind")?,
        state: r.enum_val("state")?,
        bytes_transferred: r.u64_col("bytes_transferred")?,
        total_bytes: r.opt_u64("total_bytes")?,
        error_message: r.get("error_message")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn row_to_share_link(row: &PgRow) -> StorageResult<CloudShareLink> {
    let r = RowReader::new(row, "cloud_share_link");
    Ok(CloudShareLink {
        id: r.get("id")?,
        account_id: r.id("account_id", AccountId::from_uuid)?,
        provider: r.enum_val("provider")?,
        file_node_id: r.opt_id("file_node_id", FileNodeId::from_uuid)?,
        filename: r.get("filename")?,
        size_bytes: r.u64_col("size_bytes")?,
        url: r.get("url")?,
        password_protected: r.get("password_protected")?,
        expires_at: r.get("expires_at")?,
        revoked: r.get("revoked")?,
        created_at: r.get("created_at")?,
    })
}

#[async_trait]
impl FilesStore for PostgresStorage {
    async fn upsert_file_space(&self, space: &FileSpace) -> StorageResult<()> {
        let kind = enum_to_str(&space.kind, "file_space.kind")?;
        let quota_used = space
            .quota_used_bytes
            .map(|v| u64_to_i64(v, "file_space.quota_used_bytes"))
            .transpose()?;
        let quota_total = space
            .quota_total_bytes
            .map(|v| u64_to_i64(v, "file_space.quota_total_bytes"))
            .transpose()?;

        sqlx::query(
            r"
            INSERT INTO file_spaces (
                id, account_id, name, kind, root_path, quota_used_bytes,
                quota_total_bytes, read_only, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                name = EXCLUDED.name,
                kind = EXCLUDED.kind,
                root_path = EXCLUDED.root_path,
                quota_used_bytes = EXCLUDED.quota_used_bytes,
                quota_total_bytes = EXCLUDED.quota_total_bytes,
                read_only = EXCLUDED.read_only,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(space.id.as_uuid())
        .bind(space.account_id.as_uuid())
        .bind(&space.name)
        .bind(&kind)
        .bind(&space.root_path)
        .bind(quota_used)
        .bind(quota_total)
        .bind(space.read_only)
        .bind(space.created_at)
        .bind(space.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "file_space", space.id.to_string()))?;
        Ok(())
    }

    async fn get_file_space(&self, id: FileSpaceId) -> StorageResult<Option<FileSpace>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, name, kind, root_path, quota_used_bytes,
                   quota_total_bytes, read_only, created_at, updated_at
            FROM file_spaces
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "file_space", id.to_string()))?;
        row.as_ref().map(row_to_file_space).transpose()
    }

    async fn list_file_spaces(&self, account_id: AccountId) -> StorageResult<Vec<FileSpace>> {
        let rows = sqlx::query(
            r"
            SELECT id, account_id, name, kind, root_path, quota_used_bytes,
                   quota_total_bytes, read_only, created_at, updated_at
            FROM file_spaces
            WHERE account_id = $1
            ORDER BY name ASC, id ASC
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "file_space", account_id.to_string()))?;
        rows.iter().map(row_to_file_space).collect()
    }

    async fn delete_file_space(&self, id: FileSpaceId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM file_spaces WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "file_space", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_file_node(&self, node: &FileNode) -> StorageResult<()> {
        let kind = enum_to_str(&node.kind, "file_node.kind")?;
        let size_bytes = u64_to_i64(node.size_bytes, "file_node.size_bytes")?;

        sqlx::query(
            r"
            INSERT INTO file_nodes (
                id, space_id, account_id, parent_id, name, full_path, kind, mime_type,
                size_bytes, blob_sha256, etag, locked_by, lock_expires_at,
                modified_at, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
            ON CONFLICT (id) DO UPDATE
            SET space_id = EXCLUDED.space_id,
                account_id = EXCLUDED.account_id,
                parent_id = EXCLUDED.parent_id,
                name = EXCLUDED.name,
                full_path = EXCLUDED.full_path,
                kind = EXCLUDED.kind,
                mime_type = EXCLUDED.mime_type,
                size_bytes = EXCLUDED.size_bytes,
                blob_sha256 = EXCLUDED.blob_sha256,
                etag = EXCLUDED.etag,
                locked_by = EXCLUDED.locked_by,
                lock_expires_at = EXCLUDED.lock_expires_at,
                modified_at = EXCLUDED.modified_at
            ",
        )
        .bind(node.id.as_uuid())
        .bind(node.space_id.as_uuid())
        .bind(node.account_id.as_uuid())
        .bind(node.parent_id.map(|p| p.as_uuid()))
        .bind(&node.name)
        .bind(&node.full_path)
        .bind(&kind)
        .bind(&node.mime_type)
        .bind(size_bytes)
        .bind(&node.blob_sha256)
        .bind(&node.etag)
        .bind(&node.locked_by)
        .bind(node.lock_expires_at)
        .bind(node.modified_at)
        .bind(node.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "file_node", node.id.to_string()))?;
        Ok(())
    }

    async fn get_file_node(&self, id: FileNodeId) -> StorageResult<Option<FileNode>> {
        let row = sqlx::query(
            r"
            SELECT id, space_id, account_id, parent_id, name, full_path, kind, mime_type,
                   size_bytes, blob_sha256, etag, locked_by, lock_expires_at,
                   modified_at, created_at
            FROM file_nodes
            WHERE id = $1
            ",
        )
        .bind(id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "file_node", id.to_string()))?;
        row.as_ref().map(row_to_file_node).transpose()
    }

    async fn list_child_nodes(
        &self,
        space_id: FileSpaceId,
        parent_id: Option<FileNodeId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<FileNode>> {
        if limit == 0 {
            return Ok(Page::empty());
        }
        let decoded = cursor.map(decode_name_cursor).transpose()?;
        let fetch_limit = i64::from(limit) + 1;

        let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
            "SELECT id, space_id, account_id, parent_id, name, full_path, kind, mime_type, \
             size_bytes, blob_sha256, etag, locked_by, lock_expires_at, modified_at, created_at \
             FROM file_nodes WHERE space_id = ",
        );
        qb.push_bind(space_id.as_uuid())
            .push(" AND parent_id IS NOT DISTINCT FROM ")
            .push_bind(parent_id.map(|p| p.as_uuid()));

        if let Some((cname, cid)) = decoded {
            qb.push(" AND (name, id) > (")
                .push_bind(cname)
                .push(", ")
                .push_bind(cid)
                .push(")");
        }
        qb.push(" ORDER BY name ASC, id ASC LIMIT ")
            .push_bind(fetch_limit);

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "file_node", space_id.to_string()))?;

        paginate_rows(&rows, limit, row_to_file_node, |last| {
            encode_name_cursor(&last.name, last.id.as_uuid())
        })
    }

    async fn search_file_nodes(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<FileNode>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let like_pat = escape_like_pattern(query.trim());
        let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
            "SELECT id, space_id, account_id, parent_id, name, full_path, kind, mime_type, \
             size_bytes, blob_sha256, etag, locked_by, lock_expires_at, modified_at, created_at \
             FROM file_nodes WHERE (name ILIKE ",
        );
        qb.push_bind(like_pat.clone())
            .push(" ESCAPE '\\' OR full_path ILIKE ")
            .push_bind(like_pat)
            .push(" ESCAPE '\\')");

        if !account_ids.is_empty() {
            let acc_uuids: Vec<Uuid> = account_ids.iter().map(AccountId::as_uuid).collect();
            qb.push(" AND account_id = ANY(")
                .push_bind(acc_uuids)
                .push(")");
        }
        qb.push(" ORDER BY modified_at DESC, id ASC LIMIT ")
            .push_bind(i64::from(limit));

        let rows = qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "file_node", "search"))?;
        rows.iter().map(row_to_file_node).collect()
    }

    async fn delete_file_node(&self, id: FileNodeId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM file_nodes WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(|e| map_sqlx_error(e, "file_node", id.to_string()))?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_file_op(&self, op: &FileOpRecord) -> StorageResult<()> {
        let kind = enum_to_str(&op.kind, "file_op.kind")?;
        let state = enum_to_str(&op.state, "file_op.state")?;
        let transferred = u64_to_i64(op.bytes_transferred, "file_op.bytes_transferred")?;
        let total = op
            .total_bytes
            .map(|v| u64_to_i64(v, "file_op.total_bytes"))
            .transpose()?;

        sqlx::query(
            r"
            INSERT INTO file_operations (
                id, account_id, space_id, node_id, kind, state, bytes_transferred,
                total_bytes, error_message, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                space_id = EXCLUDED.space_id,
                node_id = EXCLUDED.node_id,
                kind = EXCLUDED.kind,
                state = EXCLUDED.state,
                bytes_transferred = EXCLUDED.bytes_transferred,
                total_bytes = EXCLUDED.total_bytes,
                error_message = EXCLUDED.error_message,
                updated_at = EXCLUDED.updated_at
            ",
        )
        .bind(&op.id)
        .bind(op.account_id.as_uuid())
        .bind(op.space_id.as_uuid())
        .bind(op.node_id.map(|n| n.as_uuid()))
        .bind(&kind)
        .bind(&state)
        .bind(transferred)
        .bind(total)
        .bind(&op.error_message)
        .bind(op.created_at)
        .bind(op.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "file_op", &op.id))?;
        Ok(())
    }

    async fn get_file_op(&self, id: &str) -> StorageResult<Option<FileOpRecord>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, space_id, node_id, kind, state, bytes_transferred,
                   total_bytes, error_message, created_at, updated_at
            FROM file_operations
            WHERE id = $1
            ",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "file_op", id))?;
        row.as_ref().map(row_to_file_op).transpose()
    }

    async fn list_file_ops(
        &self,
        account_id: AccountId,
        limit: u32,
    ) -> StorageResult<Vec<FileOpRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            r"
            SELECT id, account_id, space_id, node_id, kind, state, bytes_transferred,
                   total_bytes, error_message, created_at, updated_at
            FROM file_operations
            WHERE account_id = $1
            ORDER BY created_at DESC, id DESC
            LIMIT $2
            ",
        )
        .bind(account_id.as_uuid())
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "file_op", account_id.to_string()))?;
        rows.iter().map(row_to_file_op).collect()
    }

    async fn upsert_cloud_share_link(&self, link: &CloudShareLink) -> StorageResult<()> {
        let provider = enum_to_str(&link.provider, "cloud_share_link.provider")?;
        let size_bytes = u64_to_i64(link.size_bytes, "cloud_share_link.size_bytes")?;

        sqlx::query(
            r"
            INSERT INTO cloud_share_links (
                id, account_id, provider, file_node_id, filename, size_bytes,
                url, password_protected, expires_at, revoked, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            ON CONFLICT (id) DO UPDATE
            SET account_id = EXCLUDED.account_id,
                provider = EXCLUDED.provider,
                file_node_id = EXCLUDED.file_node_id,
                filename = EXCLUDED.filename,
                size_bytes = EXCLUDED.size_bytes,
                url = EXCLUDED.url,
                password_protected = EXCLUDED.password_protected,
                expires_at = EXCLUDED.expires_at,
                revoked = EXCLUDED.revoked
            ",
        )
        .bind(&link.id)
        .bind(link.account_id.as_uuid())
        .bind(&provider)
        .bind(link.file_node_id.map(|f| f.as_uuid()))
        .bind(&link.filename)
        .bind(size_bytes)
        .bind(&link.url)
        .bind(link.password_protected)
        .bind(link.expires_at)
        .bind(link.revoked)
        .bind(link.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "cloud_share_link", &link.id))?;
        Ok(())
    }

    async fn get_cloud_share_link(&self, id: &str) -> StorageResult<Option<CloudShareLink>> {
        let row = sqlx::query(
            r"
            SELECT id, account_id, provider, file_node_id, filename, size_bytes,
                   url, password_protected, expires_at, revoked, created_at
            FROM cloud_share_links
            WHERE id = $1
            ",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "cloud_share_link", id))?;
        row.as_ref().map(row_to_share_link).transpose()
    }

    async fn list_cloud_share_links(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<CloudShareLink>> {
        let rows = sqlx::query(
            r"
            SELECT id, account_id, provider, file_node_id, filename, size_bytes,
                   url, password_protected, expires_at, revoked, created_at
            FROM cloud_share_links
            WHERE account_id = $1
            ORDER BY created_at DESC, id DESC
            ",
        )
        .bind(account_id.as_uuid())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "cloud_share_link", account_id.to_string()))?;
        rows.iter().map(row_to_share_link).collect()
    }

    async fn revoke_cloud_share_link(&self, id: &str) -> StorageResult<bool> {
        let res = sqlx::query(
            "UPDATE cloud_share_links SET revoked = TRUE WHERE id = $1 AND revoked = FALSE",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| map_sqlx_error(e, "cloud_share_link", id))?;
        Ok(res.rows_affected() > 0)
    }
}
