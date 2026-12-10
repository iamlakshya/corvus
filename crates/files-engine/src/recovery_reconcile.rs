//! Deterministic remote probe and reconciliation logic for `Uncertain` file WAL operations.

use core_model::{CorvusError, FileOpState, FileSpaceId};
use engine::{DriverCtx, DriverError};
use sha2::{Digest, Sha256};
use storage_core::StorageBundle;
use tokio::io::AsyncReadExt as _;

use crate::drivers::{ConditionalUpload, ExtendedFilesDriver, OverwritePolicy};
use crate::path::hex_encode;
use crate::recovery::{
    FileOpWalEntry, MAX_RECONCILE_PROBE_BYTES, ReconcileOutcome, ReconcileResolution, WalOpKind,
    WalOpState, finalize_failed, finalize_reconciled, is_ambiguous_wire_error, load_wal_entry,
};

/// Scans all `Uncertain` file operations for `ctx.account_id` (optionally scoped to `space_id`),
/// probes remote paths (`PROPFIND`/`stat_node`/ETag/size/SHA-256), and deterministically
/// reconciles each entry into `Reconciled`, safe conditional retry, or `Failed`.
pub async fn reconcile_uncertain_operations(
    storage: &StorageBundle,
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    space_id: Option<FileSpaceId>,
    allow_safe_retry: bool,
) -> Result<Vec<ReconcileOutcome>, CorvusError> {
    let ops = storage.files.list_file_ops(ctx.account_id, 256).await?;
    let mut outcomes = Vec::new();

    for op in ops {
        if op.state != FileOpState::Uncertain {
            continue;
        }
        if let Some(filter_space) = space_id
            && op.space_id != filter_space
        {
            continue;
        }
        let Some(mut wal) = load_wal_entry(storage, &op.id).await? else {
            continue;
        };
        if wal.state != WalOpState::Uncertain {
            continue;
        }
        let outcome =
            reconcile_single_entry(storage, driver, ctx, &mut wal, allow_safe_retry).await?;
        outcomes.push(outcome);
    }

    Ok(outcomes)
}

async fn reconcile_single_entry(
    storage: &StorageBundle,
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    wal: &mut FileOpWalEntry,
    allow_safe_retry: bool,
) -> Result<ReconcileOutcome, CorvusError> {
    match wal.kind {
        WalOpKind::Upload => reconcile_upload(storage, driver, ctx, wal, allow_safe_retry).await,
        WalOpKind::Move => reconcile_move(storage, driver, ctx, wal, allow_safe_retry).await,
        WalOpKind::Copy => reconcile_copy(storage, driver, ctx, wal, allow_safe_retry).await,
        WalOpKind::Delete => reconcile_delete(storage, driver, ctx, wal, allow_safe_retry).await,
    }
}

async fn reconcile_upload(
    storage: &StorageBundle,
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    wal: &mut FileOpWalEntry,
    allow_safe_retry: bool,
) -> Result<ReconcileOutcome, CorvusError> {
    let remote = match driver
        .stat_node(ctx, &wal.space_remote_id, &wal.target_path)
        .await
    {
        Ok(stat) => stat,
        Err(err) => {
            return Ok(still_uncertain(
                wal,
                format!("remote stat probe failed: {err}"),
            ));
        }
    };

    if let Some(stat) = remote {
        let size_matches = wal.expected_size_bytes == Some(stat.size_bytes);
        let etag_unchanged =
            wal.pre_op_target_etag.is_some() && wal.pre_op_target_etag == stat.etag;

        if size_matches && let Some(expected_sha) = wal.payload_sha256.as_deref() {
            match probe_remote_sha256(driver, ctx, &wal.space_remote_id, &wal.target_path).await {
                Ok(actual_sha) if actual_sha == expected_sha => {
                    wal.reconciled_etag = stat.etag;
                    return finish_reconciled(
                        storage,
                        wal,
                        ReconcileResolution::AlreadyApplied,
                        wal.expected_size_bytes,
                        "remote SHA-256 and size match staged CAS blob",
                    )
                    .await;
                }
                Ok(_) if !etag_unchanged => {
                    return finish_conflict(
                        storage,
                        wal,
                        "remote file exists with differing SHA-256 and changed ETag",
                    )
                    .await;
                }
                Ok(_) => {
                    // File still has exact pre-op ETag and old bytes -> upload did not land.
                }
                Err(err) => {
                    return Ok(still_uncertain(
                        wal,
                        format!("remote SHA-256 probe failed: {err}"),
                    ));
                }
            }
        } else if !etag_unchanged {
            return finish_conflict(
                storage,
                wal,
                format!(
                    "remote file size/ETag diverged from staged upload (expected {:?}, remote {})",
                    wal.expected_size_bytes, stat.size_bytes
                ),
            )
            .await;
        }
    }

    if !allow_safe_retry {
        return Ok(make_outcome(
            wal,
            ReconcileResolution::SafeToRetry,
            WalOpState::Uncertain,
            "remote target absent or unchanged; safe to retry from CAS",
        ));
    }

    let Some(sha) = wal.payload_sha256.as_deref() else {
        return finish_conflict(
            storage,
            wal,
            "missing staged payload_sha256 in WAL for upload retry",
        )
        .await;
    };
    let Some(bytes) = storage.blobs.get_bytes(sha).await? else {
        return finish_conflict(
            storage,
            wal,
            format!("staged CAS blob '{sha}' no longer present for retry"),
        )
        .await;
    };

    // Enforce optimistic CAS (`If-Match` when replacing pre-op ETag, `If-None-Match: *` when
    // creating) so a concurrent writer racing between probe and retry can NEVER be overwritten.
    let retry_cond = ConditionalUpload {
        content_type: wal.content_type.clone(),
        if_match_etag: wal.pre_op_target_etag.clone(),
        if_none_match_any: wal.pre_op_target_etag.is_none(),
        lock_token: wal.lock_token.clone(),
    };
    match driver
        .upload_bytes_conditional(
            ctx,
            &wal.space_remote_id,
            &wal.target_path,
            bytes,
            &retry_cond,
        )
        .await
    {
        Ok(node) => {
            wal.reconciled_etag = node.etag;
            finish_reconciled(
                storage,
                wal,
                ReconcileResolution::RetriedAndCompleted,
                Some(node.size_bytes),
                "safely retried upload from CAS with optimistic precondition",
            )
            .await
        }
        Err(err) if is_ambiguous_wire_error(&err) => {
            Ok(still_uncertain(wal, format!("retry wire drop: {err}")))
        }
        Err(err) => {
            finish_conflict(storage, wal, format!("safe upload retry rejected: {err}")).await
        }
    }
}

async fn reconcile_move(
    storage: &StorageBundle,
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    wal: &mut FileOpWalEntry,
    allow_safe_retry: bool,
) -> Result<ReconcileOutcome, CorvusError> {
    let Some(src_path) = wal.source_path.clone() else {
        return finish_conflict(storage, wal, "move WAL entry missing source_path").await;
    };

    let src_stat = match driver.stat_node(ctx, &wal.space_remote_id, &src_path).await {
        Ok(s) => s,
        Err(err) => return Ok(still_uncertain(wal, format!("source probe error: {err}"))),
    };
    let dst_stat = match driver
        .stat_node(ctx, &wal.space_remote_id, &wal.target_path)
        .await
    {
        Ok(s) => s,
        Err(err) => return Ok(still_uncertain(wal, format!("target probe error: {err}"))),
    };

    match (src_stat, dst_stat) {
        (None, Some(dst)) => {
            if wal.pre_op_target_etag.is_some() && wal.pre_op_target_etag == dst.etag {
                return finish_conflict(
                    storage,
                    wal,
                    "source disappeared while target still holds pre-op ETag after MOVE",
                )
                .await;
            }
            wal.reconciled_etag = dst.etag;
            finish_reconciled(
                storage,
                wal,
                ReconcileResolution::AlreadyApplied,
                Some(dst.size_bytes),
                "source absent and destination present; move already landed",
            )
            .await
        }
        (Some(src), None) => {
            if wal.pre_op_source_etag.is_some() && wal.pre_op_source_etag != src.etag {
                return finish_conflict(
                    storage,
                    wal,
                    "source ETag changed after ambiguous MOVE; refusing to move newer version",
                )
                .await;
            }
            if !allow_safe_retry {
                return Ok(make_outcome(
                    wal,
                    ReconcileResolution::SafeToRetry,
                    WalOpState::Uncertain,
                    "source still exists and target absent; safe to retry MOVE",
                ));
            }
            // Probe confirmed destination is absent; ALWAYS enforce `OverwritePolicy::Forbid` on
            // retry so a concurrent writer racing into `target_path` cannot be clobbered.
            match driver
                .move_node(
                    ctx,
                    &wal.space_remote_id,
                    &src_path,
                    &wal.target_path,
                    OverwritePolicy::Forbid,
                    wal.lock_token.as_deref(),
                )
                .await
            {
                Ok(node) => {
                    wal.reconciled_etag = node.etag;
                    finish_reconciled(
                        storage,
                        wal,
                        ReconcileResolution::RetriedAndCompleted,
                        Some(node.size_bytes),
                        "safely retried MOVE after confirming target absent",
                    )
                    .await
                }
                Err(err) if is_ambiguous_wire_error(&err) => {
                    Ok(still_uncertain(wal, format!("MOVE retry drop: {err}")))
                }
                Err(err) => {
                    finish_conflict(storage, wal, format!("MOVE retry rejected: {err}")).await
                }
            }
        }
        (Some(_), Some(_)) => {
            finish_conflict(
                storage,
                wal,
                "both source and destination exist after ambiguous MOVE (split-brain)",
            )
            .await
        }
        (None, None) => {
            finish_conflict(
                storage,
                wal,
                "neither source nor destination exists after ambiguous MOVE",
            )
            .await
        }
    }
}

async fn reconcile_copy(
    storage: &StorageBundle,
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    wal: &mut FileOpWalEntry,
    allow_safe_retry: bool,
) -> Result<ReconcileOutcome, CorvusError> {
    let dst_stat = match driver
        .stat_node(ctx, &wal.space_remote_id, &wal.target_path)
        .await
    {
        Ok(s) => s,
        Err(err) => return Ok(still_uncertain(wal, format!("copy probe error: {err}"))),
    };

    if let Some(dst) = dst_stat {
        if wal.pre_op_target_etag.is_some() && wal.pre_op_target_etag == dst.etag {
            return finish_conflict(
                storage,
                wal,
                "copy destination still holds pre-op ETag; refusing blind overwrite",
            )
            .await;
        }
        let size_ok = wal
            .expected_size_bytes
            .is_none_or(|exp| exp == dst.size_bytes);
        if size_ok {
            wal.reconciled_etag = dst.etag;
            return finish_reconciled(
                storage,
                wal,
                ReconcileResolution::AlreadyApplied,
                Some(dst.size_bytes),
                "copy destination already exists with matching size",
            )
            .await;
        }
        return finish_conflict(storage, wal, "copy destination exists with mismatched size").await;
    }

    if !allow_safe_retry {
        return Ok(make_outcome(
            wal,
            ReconcileResolution::SafeToRetry,
            WalOpState::Uncertain,
            "copy target absent; safe to retry COPY",
        ));
    }

    let Some(src_path) = wal.source_path.clone() else {
        return finish_conflict(storage, wal, "copy WAL entry missing source_path").await;
    };

    // Probe confirmed destination is absent; ALWAYS enforce `OverwritePolicy::Forbid` on retry.
    match driver
        .copy_node(
            ctx,
            &wal.space_remote_id,
            &src_path,
            &wal.target_path,
            OverwritePolicy::Forbid,
        )
        .await
    {
        Ok(node) => {
            wal.reconciled_etag = node.etag;
            finish_reconciled(
                storage,
                wal,
                ReconcileResolution::RetriedAndCompleted,
                Some(node.size_bytes),
                "safely retried COPY",
            )
            .await
        }
        Err(err) if is_ambiguous_wire_error(&err) => {
            Ok(still_uncertain(wal, format!("COPY retry drop: {err}")))
        }
        Err(err) => finish_conflict(storage, wal, format!("COPY retry rejected: {err}")).await,
    }
}

async fn reconcile_delete(
    storage: &StorageBundle,
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    wal: &mut FileOpWalEntry,
    allow_safe_retry: bool,
) -> Result<ReconcileOutcome, CorvusError> {
    let remote = match driver
        .stat_node(ctx, &wal.space_remote_id, &wal.target_path)
        .await
    {
        Ok(s) => s,
        Err(err) => return Ok(still_uncertain(wal, format!("delete probe error: {err}"))),
    };

    let Some(stat) = remote else {
        return finish_reconciled(
            storage,
            wal,
            ReconcileResolution::AlreadyApplied,
            None,
            "target already absent; delete succeeded before wire drop",
        )
        .await;
    };

    let etag_changed = wal.pre_op_target_etag.is_some() && wal.pre_op_target_etag != stat.etag;
    let missing_etag_proof = wal.pre_op_target_etag.is_none() && stat.etag.is_some();
    if etag_changed || missing_etag_proof {
        return finish_conflict(
            storage,
            wal,
            "target ETag changed or unverified after ambiguous DELETE; refusing to delete newer version",
        )
        .await;
    }

    if !allow_safe_retry {
        return Ok(make_outcome(
            wal,
            ReconcileResolution::SafeToRetry,
            WalOpState::Uncertain,
            "target unchanged; safe to retry DELETE with If-Match",
        ));
    }

    match driver
        .delete_node_conditional(
            ctx,
            &wal.space_remote_id,
            &wal.target_path,
            wal.pre_op_target_etag.as_deref(),
            wal.lock_token.as_deref(),
        )
        .await
    {
        Ok(()) | Err(DriverError::NotFound { .. }) => {
            finish_reconciled(
                storage,
                wal,
                ReconcileResolution::RetriedAndCompleted,
                None,
                "safely retried DELETE with ETag precondition",
            )
            .await
        }
        Err(err) if is_ambiguous_wire_error(&err) => {
            Ok(still_uncertain(wal, format!("DELETE retry drop: {err}")))
        }
        Err(err) => finish_conflict(storage, wal, format!("DELETE retry rejected: {err}")).await,
    }
}

async fn probe_remote_sha256(
    driver: &dyn ExtendedFilesDriver,
    ctx: &DriverCtx,
    space_remote_id: &str,
    path: &str,
) -> Result<String, DriverError> {
    let mut reader = driver
        .download_range_capped(ctx, space_remote_id, path, None, MAX_RECONCILE_PROBE_BYTES)
        .await?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|err| DriverError::Transport {
                detail: format!("failed reading remote probe stream: {err}"),
            })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(hex_encode(&digest))
}

async fn finish_reconciled(
    storage: &StorageBundle,
    wal: &mut FileOpWalEntry,
    resolution: ReconcileResolution,
    bytes: Option<u64>,
    detail: impl Into<String>,
) -> Result<ReconcileOutcome, CorvusError> {
    finalize_reconciled(storage, wal, bytes).await?;
    Ok(make_outcome(
        wal,
        resolution,
        WalOpState::Reconciled,
        detail,
    ))
}

async fn finish_conflict(
    storage: &StorageBundle,
    wal: &mut FileOpWalEntry,
    detail: impl Into<String>,
) -> Result<ReconcileOutcome, CorvusError> {
    let msg = detail.into();
    finalize_failed(storage, wal, &msg).await?;
    Ok(make_outcome(
        wal,
        ReconcileResolution::ConflictDetected,
        WalOpState::Failed,
        msg,
    ))
}

fn still_uncertain(wal: &FileOpWalEntry, detail: String) -> ReconcileOutcome {
    make_outcome(
        wal,
        ReconcileResolution::StillUncertain,
        WalOpState::Uncertain,
        detail,
    )
}

fn make_outcome(
    wal: &FileOpWalEntry,
    resolution: ReconcileResolution,
    final_state: WalOpState,
    detail: impl Into<String>,
) -> ReconcileOutcome {
    ReconcileOutcome {
        op_id: wal.op_id.clone(),
        kind: wal.kind,
        target_path: wal.target_path.clone(),
        resolution,
        final_state,
        detail: Some(detail.into()),
    }
}
