use async_trait::async_trait;
use core_model::{
    AccountId, CloudShareLink, FileNode, FileNodeId, FileOpRecord, FileSpace, FileSpaceId, Page,
    PageCursor,
};

use crate::StorageResult;

/// Segregated persistence port for mounted file spaces, tree nodes, async file
/// operation logs, and cloud share links.
#[async_trait]
pub trait FilesStore: Send + Sync {
    async fn upsert_file_space(&self, space: &FileSpace) -> StorageResult<()>;
    async fn get_file_space(&self, id: FileSpaceId) -> StorageResult<Option<FileSpace>>;
    async fn list_file_spaces(&self, account_id: AccountId) -> StorageResult<Vec<FileSpace>>;
    async fn delete_file_space(&self, id: FileSpaceId) -> StorageResult<bool>;

    async fn upsert_file_node(&self, node: &FileNode) -> StorageResult<()>;
    async fn get_file_node(&self, id: FileNodeId) -> StorageResult<Option<FileNode>>;
    async fn list_child_nodes(
        &self,
        space_id: FileSpaceId,
        parent_id: Option<FileNodeId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> StorageResult<Page<FileNode>>;
    async fn search_file_nodes(
        &self,
        account_ids: &[AccountId],
        query: &str,
        limit: u32,
    ) -> StorageResult<Vec<FileNode>>;
    async fn delete_file_node(&self, id: FileNodeId) -> StorageResult<bool>;

    async fn upsert_file_op(&self, op: &FileOpRecord) -> StorageResult<()>;
    async fn get_file_op(&self, id: &str) -> StorageResult<Option<FileOpRecord>>;
    async fn list_file_ops(
        &self,
        account_id: AccountId,
        limit: u32,
    ) -> StorageResult<Vec<FileOpRecord>>;

    async fn upsert_cloud_share_link(&self, link: &CloudShareLink) -> StorageResult<()>;
    async fn get_cloud_share_link(&self, id: &str) -> StorageResult<Option<CloudShareLink>>;
    async fn list_cloud_share_links(
        &self,
        account_id: AccountId,
    ) -> StorageResult<Vec<CloudShareLink>>;
    async fn revoke_cloud_share_link(&self, id: &str) -> StorageResult<bool>;
}
