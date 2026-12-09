use async_trait::async_trait;
use core_model::{
    AccountId, CloudShareLink, FileNode, FileNodeId, FileOpRecord, FileSpace, FileSpaceId, Page,
    PageCursor,
};
use sqlx::sqlite::SqliteRow;
use sqlx::{QueryBuilder, Sqlite};
use storage_core::{FilesStore, StorageResult};

use crate::SqliteStorage;
use crate::codec::{KeysetCursor, fmt_ts, from_json, like_contains_pattern, map_sqlx, to_json};
use crate::db::{
    KeysetOrder, decode_payload_json, delete_by_key, fetch_json_by_key, fetch_json_opt,
    finish_keyset_page, push_in_clause, push_keyset_pagination, row_get,
};

#[async_trait]
impl FilesStore for SqliteStorage {
    async fn upsert_file_space(&self, space: &FileSpace) -> StorageResult<()> {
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
        .bind(to_json(space)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_file_space(&self, id: FileSpaceId) -> StorageResult<Option<FileSpace>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM file_spaces WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn list_file_spaces(&self, account_id: AccountId) -> StorageResult<Vec<FileSpace>> {
        fetch_json_by_key(
            &self.pool,
            "SELECT payload_json FROM file_spaces WHERE account_id = ?1 ORDER BY name ASC, id ASC",
            &account_id.to_string(),
        )
        .await
    }

    async fn delete_file_space(&self, id: FileSpaceId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM file_spaces WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_file_node(&self, node: &FileNode) -> StorageResult<()> {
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
        .bind(to_json(node)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_file_node(&self, id: FileNodeId) -> StorageResult<Option<FileNode>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM file_nodes WHERE id = ?1",
            &id.to_string(),
        )
        .await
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
        push_keyset_pagination(
            &mut qb,
            "name",
            "id",
            KeysetOrder::Asc,
            decoded_cursor,
            limit,
        );

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        finish_keyset_page(rows, limit, "name", "id", decode_payload_json)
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
        let pattern = like_contains_pattern(query);
        let mut qb: QueryBuilder<Sqlite> =
            QueryBuilder::new("SELECT payload_json FROM file_nodes WHERE (LOWER(name) LIKE ");
        qb.push_bind(pattern.clone())
            .push(" ESCAPE '\\' OR LOWER(full_path) LIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '\\')");
        push_in_clause(&mut qb, "account_id", account_ids);
        qb.push(" ORDER BY name ASC, id ASC LIMIT ")
            .push_bind(i64::from(limit));

        let rows = qb.build().fetch_all(&self.pool).await.map_err(map_sqlx)?;
        rows.iter().map(decode_payload_json).collect()
    }

    async fn delete_file_node(&self, id: FileNodeId) -> StorageResult<bool> {
        delete_by_key(
            &self.pool,
            "DELETE FROM file_nodes WHERE id = ?1",
            &id.to_string(),
        )
        .await
    }

    async fn upsert_file_op(&self, op: &FileOpRecord) -> StorageResult<()> {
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
        .bind(to_json(op)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_file_op(&self, id: &str) -> StorageResult<Option<FileOpRecord>> {
        fetch_json_opt(
            &self.pool,
            "SELECT payload_json FROM file_ops WHERE id = ?1",
            id,
        )
        .await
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
        .bind(to_json(link)?)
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

fn decode_share_link_row(row: &SqliteRow) -> StorageResult<CloudShareLink> {
    let payload: String = row_get(row, "payload_json")?;
    let revoked: i32 = row_get(row, "revoked")?;
    let mut link: CloudShareLink = from_json(&payload)?;
    link.revoked = revoked != 0;
    Ok(link)
}
