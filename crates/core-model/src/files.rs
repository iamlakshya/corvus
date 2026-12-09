use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::{AccountId, FileNodeId, FileSpaceId};

/// Backing transport classification for a [`FileSpace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileSpaceKind {
    WebDav,
    Jmap,
    CloudDrive,
    VirtualAttachments,
}

/// Root file collection mounted under a [`crate::ConnectedAccount`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSpace {
    pub id: FileSpaceId,
    pub account_id: AccountId,
    pub name: String,
    pub kind: FileSpaceKind,
    pub root_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_used_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_total_bytes: Option<u64>,
    pub read_only: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Entry kind for a [`FileNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileNodeKind {
    Directory,
    File,
}

/// Directory or file node inside a [`FileSpace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileNode {
    pub id: FileNodeId,
    pub space_id: FileSpaceId,
    pub account_id: AccountId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<FileNodeId>,
    pub name: String,
    pub full_path: String,
    pub kind: FileNodeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_expires_at: Option<DateTime<Utc>>,
    pub modified_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Type of tracked asynchronous file operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOpKind {
    Upload,
    Download,
    Copy,
    Move,
    Delete,
    Mkdir,
    Lock,
    Unlock,
    Share,
}

/// State machine for a [`FileOpRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOpState {
    Preparing,
    Queued,
    Running,
    Completed,
    Failed,
    Uncertain,
    Cancelled,
}

/// Durable progress record for long-running file transfers or mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOpRecord {
    pub id: String,
    pub account_id: AccountId,
    pub space_id: FileSpaceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<FileNodeId>,
    pub kind: FileOpKind,
    pub state: FileOpState,
    pub bytes_transferred: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Upstream provider hosting a [`CloudShareLink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudShareProvider {
    GoogleDrive,
    OneDrive,
    Nextcloud,
    WebDav,
    Jmap,
}

/// Expirable share link generated for large outbound attachments or drive files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudShareLink {
    pub id: String,
    pub account_id: AccountId,
    pub provider: CloudShareProvider,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_node_id: Option<FileNodeId>,
    pub filename: String,
    pub size_bytes: u64,
    pub url: String,
    pub password_protected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
}
