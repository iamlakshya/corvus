//! Sync progress, the event position, and saved searches.

use chrono::{DateTime, Utc};
use core_model::{AccountId, SavedSearch};
use engine::{SyncPhase, SyncStatus};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// What mail sync is doing for an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SyncPhaseDto {
    /// No sync has finished yet.
    Waiting,
    /// Older mail is still being fetched.
    Importing,
    UpToDate,
    /// The last sync failed. The next one may succeed.
    Failing,
    /// The mail provider no longer accepts the login, so the account must be connected again.
    ReauthorizationRequired,
}

/// State of an account's mail sync.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SyncStatusDto {
    pub account_id: String,
    pub phase: SyncPhaseDto,
    /// Messages of this account stored in Corvus.
    pub stored_messages: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<DateTime<Utc>>,
    /// Why the last sync failed. Absent after a success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl SyncStatusDto {
    #[must_use]
    pub fn new(account_id: AccountId, status: SyncStatus, stored_messages: u64) -> Self {
        Self {
            account_id: account_id.to_string(),
            phase: match status.phase {
                SyncPhase::Waiting => SyncPhaseDto::Waiting,
                SyncPhase::Importing => SyncPhaseDto::Importing,
                SyncPhase::UpToDate => SyncPhaseDto::UpToDate,
                SyncPhase::Failing => SyncPhaseDto::Failing,
                SyncPhase::ReauthorizationRequired => SyncPhaseDto::ReauthorizationRequired,
            },
            stored_messages,
            last_attempt_at: status.last_attempt_at,
            last_success_at: status.last_success_at,
            last_error: status.last_error,
        }
    }
}

/// Position of the newest event.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EventCursorDto {
    /// Pass this as `after_seq` to receive only later events.
    pub latest_seq: u64,
}

/// A search kept under a name, for example as a smart folder.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SavedSearchDto {
    pub id: String,
    pub name: String,
    pub query: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// Empty means every account.
    pub account_ids: Vec<String>,
    pub created_at: DateTime<Utc>,
}

impl From<SavedSearch> for SavedSearchDto {
    fn from(s: SavedSearch) -> Self {
        Self {
            id: s.id,
            name: s.name,
            query: s.query,
            profile_id: s.profile_id.map(|id| id.to_string()),
            account_ids: s.account_ids.iter().map(ToString::to_string).collect(),
            created_at: s.created_at,
        }
    }
}

/// Request payload for `POST /v1/saved-searches`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateSavedSearchRequest {
    pub name: String,
    /// Same syntax as `q` in `GET /v1/search`.
    pub query: String,
    #[serde(default)]
    pub profile_id: Option<String>,
    /// Empty means every account.
    #[serde(default)]
    pub account_ids: Vec<String>,
}
