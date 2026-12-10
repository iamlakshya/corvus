//! Crash-safe `uncertain` file operation WAL state machine and deterministic reconciliation.
//!
//! Models multi-step / non-idempotent file operations (`Upload`, `Move`, `Copy`, `Delete`)
//! across `Pending -> Dispatched -> Uncertain -> Reconciled | Failed` using
//! `storage-core`'s [`storage_core::WorkflowAndLeaseStore`] (`ScheduledAutomation` with
//! `AutomationState::MaybeSent`), [`storage_core::FilesStore`] (`FileOpRecord`), and
//! [`storage_core::BlobCasStore`] (staged upload payloads).
//!
//! Mid-wire failures (`Transport`, timeout, 5xx) NEVER blindly retry; they park the
//! operation in `Uncertain` state until [`reconcile_uncertain_operations`] probes remote
//! state (`PROPFIND`/`stat_node` + ETag/size/SHA-256) to determine whether the mutation
//! already landed or is safe to retry with optimistic CAS guards.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, CorvusError, EventSeqId, FileNode, FileOpKind, FileOpRecord, FileOpState,
    FileSpaceId,
};
use engine::{DriverCtx, DriverError};
use serde::{Deserialize, Serialize};
use storage_core::{
    AutomationKind, AutomationState, NewOutboxEvent, ScheduledAutomation, StorageBundle,
};

use crate::drivers::{ConditionalUpload, ExtendedFilesDriver, OverwritePolicy};
use crate::path::normalize_relative_path;

/// Maximum remote bytes downloaded during SHA-256 verification probes (64 MiB).
pub const MAX_RECONCILE_PROBE_BYTES: u64 = 64 * 1024 * 1024;

/// Discriminator tag embedded in `ScheduledAutomation::payload_json`.
pub const FILE_OP_WAL_TYPE: &str = "corvus.file_op_wal.v1";

/// Non-idempotent file operation kinds tracked by the crash-safe WAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalOpKind {
    Upload,
    Move,
    Copy,
    Delete,
}

impl WalOpKind {
    #[must_use]
    pub const fn to_file_op_kind(self) -> FileOpKind {
        match self {
            Self::Upload => FileOpKind::Upload,
            Self::Move => FileOpKind::Move,
            Self::Copy => FileOpKind::Copy,
            Self::Delete => FileOpKind::Delete,
        }
    }
}

/// Durable WAL state machine for crash-safe file mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalOpState {
    Pending,
    Dispatched,
    Uncertain,
    Reconciled,
    Failed,
}

impl WalOpState {
    #[must_use]
    pub const fn to_file_op_state(self) -> FileOpState {
        match self {
            Self::Pending => FileOpState::Queued,
            Self::Dispatched => FileOpState::Running,
            Self::Uncertain => FileOpState::Uncertain,
            Self::Reconciled => FileOpState::Completed,
            Self::Failed => FileOpState::Failed,
        }
    }
}

/// Durable write-ahead log record persisted in `WorkflowAndLeaseStore` (`ScheduledAutomation`)
/// and mirrored into `FilesStore` (`FileOpRecord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOpWalEntry {
    pub op_id: String,
    pub account_id: AccountId,
    pub space_id: FileSpaceId,
    pub space_remote_id: String,
    pub kind: WalOpKind,
    pub state: WalOpState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    pub target_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_op_source_etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_op_target_etag: Option<String>,
    pub overwrite: OverwritePolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciled_etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Outcome of executing a crash-safe file mutation through the WAL.
#[derive(Debug, Clone)]
pub enum SafeOpOutcome<T> {
    /// Upstream mutation completed cleanly and WAL transitioned to `Reconciled`.
    Completed { wal: FileOpWalEntry, result: T },
    /// Wire dropped / timed out / 5xx after dispatch; parked in `Uncertain` (no blind retry).
    Uncertain { wal: FileOpWalEntry },
}

/// Deterministic reconciliation resolution for a single `Uncertain` WAL entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileResolution {
    /// Remote probe confirmed the operation already took effect -> `Reconciled`.
    AlreadyApplied,
    /// Remote probe confirmed the operation did not land, and safe retry succeeded -> `Reconciled`.
    RetriedAndCompleted,
    /// Remote probe confirmed the operation did not land; awaiting retry (`allow_retry = false`).
    SafeToRetry,
    /// Remote probe detected concurrent modification / split-brain -> `Failed`.
    ConflictDetected,
    /// Remote probe itself suffered a transport failure -> remains `Uncertain`.
    StillUncertain,
}

/// Summary report item emitted by [`reconcile_uncertain_operations`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOutcome {
    pub op_id: String,
    pub kind: WalOpKind,
    pub target_path: String,
    pub resolution: ReconcileResolution,
    pub final_state: WalOpState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Returns `true` when `err` indicates an ambiguous post-dispatch wire failure
/// (TCP drop, timeout, 5xx, or explicit `AmbiguousSend`) that MUST park in `Uncertain`.
#[must_use]
pub const fn is_ambiguous_wire_error(err: &DriverError) -> bool {
    matches!(
        err,
        DriverError::Transport { .. }
            | DriverError::Transient { .. }
            | DriverError::AmbiguousSend { .. }
    )
}

/// Executes a crash-safe upload:
/// 1. Stages payload into `BlobCasStore` (computing SHA-256 & byte size)
/// 2. Persists `Pending` WAL entry in `WorkflowAndLeaseStore` + `FilesStore`
/// 3. Transitions to `Dispatched` (claimed automation) before hitting the wire
/// 4. On success -> `Reconciled`; on mid-wire drop -> `Uncertain` (`AutomationState::MaybeSent`)
#[allow(clippy::too_many_arguments)]
pub async fn execute_safe_upload(
    storage: &StorageBundle,
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    space_id: FileSpaceId,
    space_remote_id: &str,
    path: &str,
    body: Bytes,
    cond: &ConditionalUpload,
) -> Result<SafeOpOutcome<FileNode>, CorvusError> {
    let norm_path = normalize_relative_path(path)?;
    if cond.if_match_etag.is_some() && cond.if_none_match_any {
        return Err(CorvusError::Validation {
            code: "files.conflicting_preconditions".to_owned(),
            detail: "if_match_etag and if_none_match_any are mutually exclusive".to_owned(),
        });
    }
    let size_bytes = body.len() as u64;
    let blob_meta = storage.blobs.put_bytes(body.clone()).await?;
    let payload_sha256 = blob_meta.sha256;

    // Capture pre-operation ETag if not explicitly supplied (and not create-only `If-None-Match: *`)
    // so reconciliation can distinguish an unchanged pre-op file from a newly written one.
    let pre_target_etag = if cond.if_none_match_any {
        None
    } else {
        match &cond.if_match_etag {
            Some(etag) => Some(etag.clone()),
            None => driver
                .stat_node(ctx, space_remote_id, &norm_path)
                .await
                .ok()
                .flatten()
                .and_then(|s| s.etag),
        }
    };

    let now = Utc::now();
    let mut wal = FileOpWalEntry {
        op_id: format!("fop_{}", uuid::Uuid::now_v7()),
        account_id: ctx.account_id,
        space_id,
        space_remote_id: space_remote_id.to_owned(),
        kind: WalOpKind::Upload,
        state: WalOpState::Pending,
        source_path: None,
        target_path: norm_path.clone(),
        content_type: cond.content_type.clone(),
        payload_sha256: Some(payload_sha256),
        expected_size_bytes: Some(size_bytes),
        pre_op_source_etag: None,
        pre_op_target_etag: pre_target_etag,
        overwrite: OverwritePolicy::Allow,
        lock_token: cond.lock_token.clone(),
        reconciled_etag: None,
        last_error: None,
        created_at: now,
        updated_at: now,
    };

    let claim_token = persist_pending_and_dispatch(storage, &mut wal).await?;

    match driver
        .upload_bytes_conditional(ctx, space_remote_id, &norm_path, body, cond)
        .await
    {
        Ok(node) => {
            wal.reconciled_etag = node.etag.clone();
            mark_reconciled(storage, &mut wal, &claim_token, Some(size_bytes)).await?;
            Ok(SafeOpOutcome::Completed { wal, result: node })
        }
        Err(err) if is_ambiguous_wire_error(&err) => {
            mark_uncertain(storage, &mut wal, &claim_token, &err.to_string()).await?;
            Ok(SafeOpOutcome::Uncertain { wal })
        }
        Err(err) => {
            mark_failed(storage, &mut wal, &claim_token, &err.to_string()).await?;
            Err(CorvusError::from(err))
        }
    }
}

/// Executes a crash-safe `MOVE` or `COPY` with durable pre-op ETag capture and `Uncertain` parking.
#[allow(clippy::too_many_arguments)]
pub async fn execute_safe_move_or_copy(
    storage: &StorageBundle,
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    space_id: FileSpaceId,
    space_remote_id: &str,
    kind: WalOpKind,
    source_path: &str,
    dest_path: &str,
    overwrite: OverwritePolicy,
    lock_token: Option<&str>,
) -> Result<SafeOpOutcome<FileNode>, CorvusError> {
    if !matches!(kind, WalOpKind::Move | WalOpKind::Copy) {
        return Err(CorvusError::Validation {
            code: "files.invalid_wal_kind".to_owned(),
            detail: "execute_safe_move_or_copy requires Move or Copy".to_owned(),
        });
    }
    let norm_src = normalize_relative_path(source_path)?;
    let norm_dst = normalize_relative_path(dest_path)?;

    let src_stat = driver
        .stat_node(ctx, space_remote_id, &norm_src)
        .await
        .ok()
        .flatten();
    let dst_stat = driver
        .stat_node(ctx, space_remote_id, &norm_dst)
        .await
        .ok()
        .flatten();

    let now = Utc::now();
    let mut wal = FileOpWalEntry {
        op_id: format!("fop_{}", uuid::Uuid::now_v7()),
        account_id: ctx.account_id,
        space_id,
        space_remote_id: space_remote_id.to_owned(),
        kind,
        state: WalOpState::Pending,
        source_path: Some(norm_src.clone()),
        target_path: norm_dst.clone(),
        content_type: src_stat.as_ref().and_then(|s| s.mime_type.clone()),
        payload_sha256: None,
        expected_size_bytes: src_stat.as_ref().map(|s| s.size_bytes),
        pre_op_source_etag: src_stat.and_then(|s| s.etag),
        pre_op_target_etag: dst_stat.and_then(|s| s.etag),
        overwrite,
        lock_token: lock_token.map(ToOwned::to_owned),
        reconciled_etag: None,
        last_error: None,
        created_at: now,
        updated_at: now,
    };

    let claim_token = persist_pending_and_dispatch(storage, &mut wal).await?;

    let wire_res = match kind {
        WalOpKind::Move => {
            driver
                .move_node(
                    ctx,
                    space_remote_id,
                    &norm_src,
                    &norm_dst,
                    overwrite,
                    lock_token,
                )
                .await
        }
        WalOpKind::Copy => {
            driver
                .copy_node(ctx, space_remote_id, &norm_src, &norm_dst, overwrite)
                .await
        }
        _ => {
            return Err(CorvusError::Validation {
                code: "files.invalid_wal_kind".to_owned(),
                detail: "execute_safe_move_or_copy requires Move or Copy".to_owned(),
            });
        }
    };

    match wire_res {
        Ok(node) => {
            wal.reconciled_etag = node.etag.clone();
            mark_reconciled(storage, &mut wal, &claim_token, Some(node.size_bytes)).await?;
            Ok(SafeOpOutcome::Completed { wal, result: node })
        }
        Err(err) if is_ambiguous_wire_error(&err) => {
            mark_uncertain(storage, &mut wal, &claim_token, &err.to_string()).await?;
            Ok(SafeOpOutcome::Uncertain { wal })
        }
        Err(err) => {
            mark_failed(storage, &mut wal, &claim_token, &err.to_string()).await?;
            Err(CorvusError::from(err))
        }
    }
}

/// Executes a crash-safe `DELETE` with durable pre-op ETag capture and `Uncertain` parking.
#[allow(clippy::too_many_arguments)]
pub async fn execute_safe_delete(
    storage: &StorageBundle,
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    space_id: FileSpaceId,
    space_remote_id: &str,
    path: &str,
    if_match_etag: Option<&str>,
    lock_token: Option<&str>,
) -> Result<SafeOpOutcome<()>, CorvusError> {
    let norm_path = normalize_relative_path(path)?;
    let pre_target_etag = match if_match_etag {
        Some(etag) => Some(etag.to_owned()),
        None => driver
            .stat_node(ctx, space_remote_id, &norm_path)
            .await
            .ok()
            .flatten()
            .and_then(|s| s.etag),
    };

    let now = Utc::now();
    let mut wal = FileOpWalEntry {
        op_id: format!("fop_{}", uuid::Uuid::now_v7()),
        account_id: ctx.account_id,
        space_id,
        space_remote_id: space_remote_id.to_owned(),
        kind: WalOpKind::Delete,
        state: WalOpState::Pending,
        source_path: None,
        target_path: norm_path.clone(),
        content_type: None,
        payload_sha256: None,
        expected_size_bytes: None,
        pre_op_source_etag: None,
        pre_op_target_etag: pre_target_etag,
        overwrite: OverwritePolicy::Forbid,
        lock_token: lock_token.map(ToOwned::to_owned),
        reconciled_etag: None,
        last_error: None,
        created_at: now,
        updated_at: now,
    };

    let claim_token = persist_pending_and_dispatch(storage, &mut wal).await?;

    match driver
        .delete_node_conditional(ctx, space_remote_id, &norm_path, if_match_etag, lock_token)
        .await
    {
        Ok(()) => {
            mark_reconciled(storage, &mut wal, &claim_token, None).await?;
            Ok(SafeOpOutcome::Completed { wal, result: () })
        }
        Err(err) if is_ambiguous_wire_error(&err) => {
            mark_uncertain(storage, &mut wal, &claim_token, &err.to_string()).await?;
            Ok(SafeOpOutcome::Uncertain { wal })
        }
        Err(err) => {
            mark_failed(storage, &mut wal, &claim_token, &err.to_string()).await?;
            Err(CorvusError::from(err))
        }
    }
}

pub use crate::recovery_reconcile::reconcile_uncertain_operations;

/// Loads a [`FileOpWalEntry`] from `WorkflowAndLeaseStore` by `op_id`.
pub async fn load_wal_entry(
    storage: &StorageBundle,
    op_id: &str,
) -> Result<Option<FileOpWalEntry>, CorvusError> {
    let Some(job) = storage.workflows.get_automation(op_id).await? else {
        return Ok(None);
    };
    let Some(wal_type) = job
        .payload_json
        .get("wal_type")
        .and_then(serde_json::Value::as_str)
    else {
        return Ok(None);
    };
    if wal_type != FILE_OP_WAL_TYPE {
        return Ok(None);
    }
    let entry_val = job
        .payload_json
        .get("entry")
        .ok_or_else(|| CorvusError::Internal {
            detail: format!("file_op WAL '{op_id}' missing 'entry' payload"),
        })?;
    let entry: FileOpWalEntry =
        serde_json::from_value(entry_val.clone()).map_err(|err| CorvusError::Internal {
            detail: format!("failed to deserialize file_op WAL '{op_id}': {err}"),
        })?;
    Ok(Some(entry))
}

async fn persist_pending_and_dispatch(
    storage: &StorageBundle,
    wal: &mut FileOpWalEntry,
) -> Result<String, CorvusError> {
    // Stage 1: Pending
    upsert_wal_records(storage, wal, AutomationState::Pending, None, 0).await?;
    // Stage 2: Dispatched (claimed with a unique fence token before any wire I/O)
    let claim_token = format!("claim_{}", uuid::Uuid::now_v7());
    wal.state = WalOpState::Dispatched;
    wal.updated_at = Utc::now();
    upsert_wal_records(
        storage,
        wal,
        AutomationState::Claimed,
        Some(claim_token.clone()),
        0,
    )
    .await?;
    Ok(claim_token)
}

async fn mark_reconciled(
    storage: &StorageBundle,
    wal: &mut FileOpWalEntry,
    claim_token: &str,
    bytes_transferred: Option<u64>,
) -> Result<(), CorvusError> {
    wal.state = WalOpState::Reconciled;
    wal.last_error = None;
    wal.updated_at = Utc::now();
    let _ = storage
        .workflows
        .complete_automation(&wal.op_id, claim_token)
        .await?;
    upsert_wal_records(
        storage,
        wal,
        AutomationState::Completed,
        None,
        bytes_transferred.unwrap_or(0),
    )
    .await?;
    Ok(())
}

async fn mark_uncertain(
    storage: &StorageBundle,
    wal: &mut FileOpWalEntry,
    claim_token: &str,
    reason: &str,
) -> Result<(), CorvusError> {
    wal.state = WalOpState::Uncertain;
    wal.last_error = Some(reason.to_owned());
    wal.updated_at = Utc::now();
    let _ = storage
        .workflows
        .mark_automation_maybe_sent(&wal.op_id, claim_token, reason)
        .await?;
    upsert_wal_records(storage, wal, AutomationState::MaybeSent, None, 0).await?;
    let _ = storage
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: "file_op.uncertain".to_owned(),
            schema_version: "1".to_owned(),
            account_id: Some(wal.account_id),
            resource_kind: "file_op".to_owned(),
            resource_id: wal.op_id.clone(),
            payload_json: serde_json::json!({
                "op_id": wal.op_id,
                "kind": wal.kind,
                "target_path": wal.target_path,
                "reason": reason,
            }),
            occurred_at: wal.updated_at,
        })
        .await?;
    Ok(())
}

async fn mark_failed(
    storage: &StorageBundle,
    wal: &mut FileOpWalEntry,
    claim_token: &str,
    error: &str,
) -> Result<(), CorvusError> {
    wal.state = WalOpState::Failed;
    wal.last_error = Some(error.to_owned());
    wal.updated_at = Utc::now();
    let _ = storage
        .workflows
        .fail_automation(&wal.op_id, claim_token, error, None)
        .await?;
    upsert_wal_records(storage, wal, AutomationState::Failed, None, 0).await?;
    Ok(())
}

pub(crate) async fn finalize_reconciled(
    storage: &StorageBundle,
    wal: &mut FileOpWalEntry,
    bytes_transferred: Option<u64>,
) -> Result<(), CorvusError> {
    wal.state = WalOpState::Reconciled;
    wal.last_error = None;
    wal.updated_at = Utc::now();
    upsert_wal_records(
        storage,
        wal,
        AutomationState::Completed,
        None,
        bytes_transferred.unwrap_or(0),
    )
    .await?;
    Ok(())
}

pub(crate) async fn finalize_failed(
    storage: &StorageBundle,
    wal: &mut FileOpWalEntry,
    error: &str,
) -> Result<(), CorvusError> {
    wal.state = WalOpState::Failed;
    wal.last_error = Some(error.to_owned());
    wal.updated_at = Utc::now();
    upsert_wal_records(storage, wal, AutomationState::Failed, None, 0).await?;
    Ok(())
}

async fn upsert_wal_records(
    storage: &StorageBundle,
    wal: &FileOpWalEntry,
    auto_state: AutomationState,
    claim_token: Option<String>,
    bytes_transferred: u64,
) -> Result<(), CorvusError> {
    let payload_json = serde_json::json!({
        "wal_type": FILE_OP_WAL_TYPE,
        "entry": wal,
    });
    let job = ScheduledAutomation {
        id: wal.op_id.clone(),
        account_id: wal.account_id,
        kind: AutomationKind::CleanupContainer,
        state: auto_state,
        run_at: wal.updated_at,
        payload_json,
        attempt: 1,
        max_attempts: 1,
        claim_token,
        claim_expires_at: None,
        last_error: wal.last_error.clone(),
        created_at: wal.created_at,
        updated_at: wal.updated_at,
    };
    storage.workflows.enqueue_automation(&job).await?;
    upsert_file_op_record(storage, wal, bytes_transferred).await?;
    Ok(())
}

async fn upsert_file_op_record(
    storage: &StorageBundle,
    wal: &FileOpWalEntry,
    bytes_transferred: u64,
) -> Result<(), CorvusError> {
    let rec = FileOpRecord {
        id: wal.op_id.clone(),
        account_id: wal.account_id,
        space_id: wal.space_id,
        node_id: None,
        kind: wal.kind.to_file_op_kind(),
        state: wal.state.to_file_op_state(),
        bytes_transferred,
        total_bytes: wal.expected_size_bytes,
        error_message: wal.last_error.clone(),
        created_at: wal.created_at,
        updated_at: wal.updated_at,
    };
    storage.files.upsert_file_op(&rec).await?;
    Ok(())
}
