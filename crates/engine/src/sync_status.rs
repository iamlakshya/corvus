//! What an account's mail sync is doing, kept in storage so that any process can report it.

use chrono::{DateTime, Utc};
use core_model::{AccountId, CorvusError, ResourceDomain};
use serde::{Deserialize, Serialize};
use storage_core::{StorageBundle, SyncCheckpoint};

use crate::audit::emit_outbox_event;
use crate::sync_supervisor::SyncPassOutcome;

/// Key of the status among an account's sync checkpoints.
const STATUS_SCOPE: &str = "status";

/// What mail sync is doing for an account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncPhase {
    /// No sync has finished yet.
    #[default]
    Waiting,
    /// Older mail is still being fetched. New mail follows once that is done.
    Importing,
    UpToDate,
    /// The last sync failed. The next one may succeed.
    Failing,
    /// The mail provider no longer accepts the login, so the account must be connected again.
    ReauthorizationRequired,
}

/// The state of an account's mail sync.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStatus {
    pub phase: SyncPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<DateTime<Utc>>,
    /// Why the last sync failed. Absent after a success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

pub(crate) async fn load_sync_status(
    storage: &StorageBundle,
    account_id: AccountId,
) -> Result<SyncStatus, CorvusError> {
    let stored = storage
        .workflows
        .get_sync_checkpoint(account_id, ResourceDomain::Mail, STATUS_SCOPE)
        .await?;
    // A status this version cannot read is replaced by the next sync.
    Ok(stored
        .and_then(|checkpoint| serde_json::from_str(&checkpoint.cursor).ok())
        .unwrap_or_default())
}

/// Saves the result of a sync, and announces when an account's login stops or starts working.
pub(crate) async fn record_sync_result(
    storage: &StorageBundle,
    account_id: AccountId,
    result: &Result<SyncPassOutcome, CorvusError>,
) -> Result<(), CorvusError> {
    let phase = match result {
        Ok(outcome) if outcome.has_more => SyncPhase::Importing,
        Ok(_) => SyncPhase::UpToDate,
        // Waiting for a quota, or for another worker, is not a failure.
        Err(CorvusError::RateLimited { .. } | CorvusError::Conflict { .. }) => return Ok(()),
        Err(CorvusError::ReauthorizationRequired { .. }) => SyncPhase::ReauthorizationRequired,
        Err(_) => SyncPhase::Failing,
    };
    let previous = load_sync_status(storage, account_id).await?;
    let now = Utc::now();
    let status = SyncStatus {
        phase,
        last_attempt_at: Some(now),
        last_success_at: result
            .as_ref()
            .map_or(previous.last_success_at, |_| Some(now)),
        last_error: result.as_ref().err().map(ToString::to_string),
    };
    let cursor = serde_json::to_string(&status).map_err(|err| CorvusError::Internal {
        detail: format!("failed to serialize sync status: {err}"),
    })?;
    storage
        .workflows
        .upsert_sync_checkpoint(&SyncCheckpoint {
            account_id,
            domain: ResourceDomain::Mail,
            scope_key: STATUS_SCOPE.to_owned(),
            cursor,
            updated_at: now,
        })
        .await?;

    let needs_login = |phase| phase == SyncPhase::ReauthorizationRequired;
    let event = match (needs_login(previous.phase), phase) {
        (false, SyncPhase::ReauthorizationRequired) => "account.reauthorization_required",
        (true, SyncPhase::Importing | SyncPhase::UpToDate) => "account.reauthorized",
        _ => return Ok(()),
    };
    emit_outbox_event(
        storage,
        Some(account_id),
        event,
        "account",
        &account_id.to_string(),
        serde_json::json!({ "account_id": account_id }),
        now,
    )
    .await
}
