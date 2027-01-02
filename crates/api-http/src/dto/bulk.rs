//! One action applied to many messages or threads, and undoing many changes at once.

use core_model::{AuditId, ContainerId, CorvusError};
use engine::{BulkTriageReceipt, BulkUndoReceipt, TriageAction, TriageFailure};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{AuditEntryDto, TriageReceiptDto};
use crate::problem::{ApiError, parse_id};

/// What a bulk request does to each message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BulkActionDto {
    MarkRead,
    MarkUnread,
    Star,
    Unstar,
    Archive,
    Trash,
    Spam,
    /// Back to the inbox, out of the archive, trash, and spam.
    MoveToInbox,
    /// Uses `add_container_ids` and `remove_container_ids`.
    ModifyContainers,
}

/// Request payload for `POST /v1/accounts/{acc}/messages/bulk`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BulkTriageRequest {
    pub action: BulkActionDto,
    #[serde(default)]
    pub message_ids: Vec<String>,
    /// Every message of these threads is changed, except those that need no change.
    #[serde(default)]
    pub thread_ids: Vec<String>,
    #[serde(default)]
    pub add_container_ids: Vec<String>,
    #[serde(default)]
    pub remove_container_ids: Vec<String>,
}

impl BulkTriageRequest {
    pub(crate) fn triage_action(&self) -> Result<TriageAction, ApiError> {
        let parse_containers = |ids: &[String]| {
            ids.iter()
                .map(|id| parse_id::<ContainerId>(id))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(match self.action {
            BulkActionDto::MarkRead => TriageAction::MarkRead(true),
            BulkActionDto::MarkUnread => TriageAction::MarkRead(false),
            BulkActionDto::Star => TriageAction::Star(true),
            BulkActionDto::Unstar => TriageAction::Star(false),
            BulkActionDto::Archive => TriageAction::Archive,
            BulkActionDto::Trash => TriageAction::Trash,
            BulkActionDto::Spam => TriageAction::Spam,
            BulkActionDto::MoveToInbox => TriageAction::MoveToInbox,
            BulkActionDto::ModifyContainers => TriageAction::ModifyContainers {
                add: parse_containers(&self.add_container_ids)?,
                remove: parse_containers(&self.remove_container_ids)?,
            },
        })
    }
}

/// One item of a bulk request that could not be changed.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BulkFailureDto {
    pub id: String,
    /// Same codes as in error responses, such as `resource.not_found`.
    pub error_code: String,
    pub detail: String,
}

impl BulkFailureDto {
    fn new(id: impl ToString, error: &CorvusError) -> Self {
        let problem = error.to_problem_detail();
        Self {
            id: id.to_string(),
            error_code: problem.code,
            detail: problem.detail,
        }
    }
}

impl From<TriageFailure> for BulkFailureDto {
    fn from(failure: TriageFailure) -> Self {
        Self::new(failure.message_id, &failure.error)
    }
}

impl From<(AuditId, CorvusError)> for BulkFailureDto {
    fn from((id, error): (AuditId, CorvusError)) -> Self {
        Self::new(id, &error)
    }
}

/// Result of a bulk request. Keep the `audit_id`s to offer an undo.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BulkTriageResponse {
    pub changed: Vec<TriageReceiptDto>,
    pub failed: Vec<BulkFailureDto>,
}

impl From<BulkTriageReceipt> for BulkTriageResponse {
    fn from(receipt: BulkTriageReceipt) -> Self {
        Self {
            changed: receipt.changed.into_iter().map(Into::into).collect(),
            failed: receipt.failed.into_iter().map(Into::into).collect(),
        }
    }
}

/// Request payload for `POST /v1/audit/undo`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BulkUndoRequest {
    pub audit_ids: Vec<String>,
}

/// Result of undoing several changes.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BulkUndoResponse {
    pub undone: Vec<AuditEntryDto>,
    pub failed: Vec<BulkFailureDto>,
}

impl From<BulkUndoReceipt> for BulkUndoResponse {
    fn from(receipt: BulkUndoReceipt) -> Self {
        Self {
            undone: receipt.undone.into_iter().map(Into::into).collect(),
            failed: receipt.failed.into_iter().map(Into::into).collect(),
        }
    }
}
