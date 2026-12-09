use async_trait::async_trait;
use core_model::{
    AccountId, CloudShareLink, FileNode, FileNodeId, FileOpRecord, FileSpace, FileSpaceId, Page,
    PageCursor,
};
use sqlx::{QueryBuilder, Row, Sqlite};
use storage_core::{FilesStore, StorageResult};

use crate::SqliteStorage;
use crate::codec::{KeysetCursor, fmt_ts, from_json, map_sqlx, to_json};

#[async_trait]
impl FilesStore for SqliteStorage {
    async fn upsert_file_space(&self, space: &FileSpace) -> StorageResult<()> {
        let payload_json = to_json(space)?;
        sqlx::query(
            "INSERT INTO file_spaces (id, account_id, name, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                name = excluded.name,
                payload_json = excluded.payload_json",
        )
        .bind(space.id.to_string())
        .bind(space.account_id.to_string())
        .bind(&space.name)
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_file_space(&self, id: FileSpaceId) -> StorageResult<Option<FileSpace>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM file_spaces WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_file_spaces(&self, account_id: AccountId) -> StorageResult<Vec<FileSpace>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json FROM file_spaces WHERE account_id = ?1 ORDER BY name ASC, id ASC",
        )
        .bind(account_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn delete_file_space(&self, id: FileSpaceId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM file_spaces WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_file_node(&self, node: &FileNode) -> StorageResult<()> {
        let payload_json = to_json(node)?;
        sqlx::query(
            "INSERT INTO file_nodes (id, space_id, account_id, parent_id, name, full_path, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                space_id = excluded.space_id,
                account_id = excluded.account_id,
                parent_id = excluded.parent_id,
                name = excluded.name,
                full_path = excluded.full_path,
                payload_json = excluded.payload_json",
        )
        .bind(node.id.to_string())
        .bind(node.space_id.to_string())
        .bind(node.account_id.to_string())
        .bind(node.parent_id.map(|p| p.to_string()))
        .bind(&node.name)
        .bind(&node.full_path)
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_file_node(&self, id: FileNodeId) -> StorageResult<Option<FileNode>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM file_nodes WHERE id = ?1")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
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
        let decoded_cursor = cursor.map(KeysetCursor::decode).transpose()?;
        let mut qb: QueryBuilder<Sqlite> =
            QueryBuilder::new("SELECT payload_json, name, id FROM file_nodes WHERE space_id = ");
        qb.push_bind(space_id.to_string());
        if let Some(pid) = parent_id {
            qb.push(" AND parent_id = ").push_bind(pid.to_string());
        } else {
            qb.push(" AND parent_id IS NULL");
        }
        if let Some(cur) = decoded_cursor {
            qb.push(" AND (name > ")
                .push_bind(cur.k.clone())
                .push(" OR (name = ")
                .push_bind(cur.k)
                .push(" AND id > ")
                .push_bind(cur.id)
                .push("))");
        }
        qb.push(" ORDER BY name ASC, id ASC LIMIT ")
            .push_bind(i64::from(limit) + 1);

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        let mut last_key = None;
        for row in rows.into_iter().take(limit as usize) {
            let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
            let name: String = row.try_get("name").map_err(map_sqlx)?;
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

    async fn search_file_nodes(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<FileNode>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let pattern = format!("%{}%", query.trim().to_ascii_lowercase());
        let mut qb: QueryBuilder<Sqlite> =
            QueryBuilder::new("SELECT payload_json FROM file_nodes WHERE (LOWER(name) LIKE ");
        qb.push_bind(pattern.clone())
            .push(" OR LOWER(full_path) LIKE ")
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
        qb.push(" ORDER BY name ASC, id ASC LIMIT ")
            .push_bind(i64::from(limit));

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
            out.push(from_json(&payload)?);
        }
        Ok(out)
    }

    async fn delete_file_node(&self, id: FileNodeId) -> StorageResult<bool> {
        let res = sqlx::query("DELETE FROM file_nodes WHERE id = ?1")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_file_op(&self, op: &FileOpRecord) -> StorageResult<()> {
        let payload_json = to_json(op)?;
        sqlx::query(
            "INSERT INTO file_ops (id, account_id, updated_at, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                updated_at = excluded.updated_at,
                payload_json = excluded.payload_json",
        )
        .bind(&op.id)
        .bind(op.account_id.to_string())
        .bind(fmt_ts(op.updated_at))
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_file_op(&self, id: &str) -> StorageResult<Option<FileOpRecord>> {
        let row: Option<String> =
            sqlx::query_scalar("SELECT payload_json FROM file_ops WHERE id = ?1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx)?;
        row.as_deref().map(from_json).transpose()
    }

    async fn list_file_ops(
        &self,
        account_id: AccountId,
        limit: u32,
    ) -> StorageResult<Vec<FileOpRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT payload_json FROM file_ops
             WHERE account_id = ?1
             ORDER BY updated_at DESC, id DESC
             LIMIT ?2",
        )
        .bind(account_id.to_string())
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(|r| from_json(r)).collect()
    }

    async fn upsert_cloud_share_link(&self, link: &CloudShareLink) -> StorageResult<()> {
        let payload_json = to_json(link)?;
        sqlx::query(
            "INSERT INTO cloud_share_links (id, account_id, revoked, created_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                account_id = excluded.account_id,
                revoked = excluded.revoked,
                payload_json = excluded.payload_json",
        )
        .bind(&link.id)
        .bind(link.account_id.to_string())
        .bind(i32::from(link.revoked))
        .bind(fmt_ts(link.created_at))
        .bind(payload_json)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_cloud_share_link(&self, id: &str) -> StorageResult<Option<CloudShareLink>> {
        let row = sqlx::query("SELECT payload_json, revoked FROM cloud_share_links WHERE id = ?1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx)?;
        row.as_ref().map(decode_share_link_row).transpose()
    }

    async fn list_cloud_share_links(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<CloudShareLink>> {
        let rows = sqlx::query(
            "SELECT payload_json, revoked FROM cloud_share_links
             WHERE account_id = ?1 ORDER BY created_at DESC, id DESC",
        )
        .bind(account_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.iter().map(decode_share_link_row).collect()
    }

    async fn revoke_cloud_share_link(&self, id: &str) -> StorageResult<bool> {
        let res =
            sqlx::query("UPDATE cloud_share_links SET revoked = 1 WHERE id = ?1 AND revoked = 0")
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
    }
}

fn decode_share_link_row(row: &sqlx::sqlite::SqliteRow) -> StorageResult<CloudShareLink> {
    let payload: String = row.try_get("payload_json").map_err(map_sqlx)?;
    let revoked: i32 = row.try_get("revoked").map_err(map_sqlx)?;
    let mut link: CloudShareLink = from_json(&payload)?;
    link.revoked = revoked != 0;
    Ok(link)
}
