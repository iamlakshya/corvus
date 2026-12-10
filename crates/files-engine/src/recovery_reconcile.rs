//! Deterministic remote probe and reconciliation logic for `Uncertain` file WAL operations.

use core_model::{CorvusError, FileOpState, FileSpaceId};
use engine::{DriverCtx, DriverError};
use sha2::{Digest, Sha256};
use storage_core::StorageBundle;
use tokio::io::AsyncReadExt as _;

use crate::drivers::{ConditionalUpload, ExtendedFilesDriver};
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
            return Ok(still_uncertain_outcome(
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
                    finalize_reconciled(storage, wal, wal.expected_size_bytes).await?;
                    return Ok(ReconcileOutcome {
                        op_id: wal.op_id.clone(),
                        kind: wal.kind,
                        target_path: wal.target_path.clone(),
                        resolution: ReconcileResolution::AlreadyApplied,
                        final_state: WalOpState::Reconciled,
                        detail: Some("remote SHA-256 and size match staged CAS blob".to_owned()),
                    });
                }
                Ok(_) if !etag_unchanged => {
                    let msg =
                        "remote file exists with differing SHA-256 and changed ETag".to_owned();
                    finalize_failed(storage, wal, &msg).await?;
                    return Ok(ReconcileOutcome {
                        op_id: wal.op_id.clone(),
                        kind: wal.kind,
                        target_path: wal.target_path.clone(),
                        resolution: ReconcileResolution::ConflictDetected,
                        final_state: WalOpState::Failed,
                        detail: Some(msg),
                    });
                }
                Ok(_) => {
                    // File still has exact pre-op ETag and old bytes -> upload did not land; safe to retry.
                }
                Err(err) => {
                    return Ok(still_uncertain_outcome(
                        wal,
                        format!("remote SHA-256 probe failed: {err}"),
                    ));
                }
            }
        } else if !etag_unchanged {
            let msg = format!(
                "remote file size/ETag diverged from staged upload (expected {:?}, remote {})",
                wal.expected_size_bytes, stat.size_bytes
            );
            finalize_failed(storage, wal, &msg).await?;
            return Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::ConflictDetected,
                final_state: WalOpState::Failed,
                detail: Some(msg),
            });
        }
    }

    if !allow_safe_retry {
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::SafeToRetry,
            final_state: WalOpState::Uncertain,
            detail: Some("remote target absent or unchanged; safe to retry from CAS".to_owned()),
        });
    }

    let Some(sha) = wal.payload_sha256.as_deref() else {
        let msg = "missing staged payload_sha256 in WAL for upload retry".to_owned();
        finalize_failed(storage, wal, &msg).await?;
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::ConflictDetected,
            final_state: WalOpState::Failed,
            detail: Some(msg),
        });
    };
    let Some(bytes) = storage.blobs.get_bytes(sha).await? else {
        let msg = format!("staged CAS blob '{sha}' no longer present for retry");
        finalize_failed(storage, wal, &msg).await?;
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::ConflictDetected,
            final_state: WalOpState::Failed,
            detail: Some(msg),
        });
    };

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
            finalize_reconciled(storage, wal, Some(node.size_bytes)).await?;
            Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::RetriedAndCompleted,
                final_state: WalOpState::Reconciled,
                detail: Some(
                    "safely retried upload from CAS with optimistic precondition".to_owned(),
                ),
            })
        }
        Err(err) if is_ambiguous_wire_error(&err) => Ok(still_uncertain_outcome(
            wal,
            format!("retry wire drop: {err}"),
        )),
        Err(err) => {
            let msg = format!("safe upload retry rejected: {err}");
            finalize_failed(storage, wal, &msg).await?;
            Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::ConflictDetected,
                final_state: WalOpState::Failed,
                detail: Some(msg),
            })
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
        let msg = "move WAL entry missing source_path".to_owned();
        finalize_failed(storage, wal, &msg).await?;
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::ConflictDetected,
            final_state: WalOpState::Failed,
            detail: Some(msg),
        });
    };

    let src_stat = match driver.stat_node(ctx, &wal.space_remote_id, &src_path).await {
        Ok(s) => s,
        Err(err) => {
            return Ok(still_uncertain_outcome(
                wal,
                format!("source probe error: {err}"),
            ));
        }
    };
    let dst_stat = match driver
        .stat_node(ctx, &wal.space_remote_id, &wal.target_path)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            return Ok(still_uncertain_outcome(
                wal,
                format!("target probe error: {err}"),
            ));
        }
    };

    match (src_stat, dst_stat) {
        (None, Some(dst)) => {
            wal.reconciled_etag = dst.etag;
            finalize_reconciled(storage, wal, Some(dst.size_bytes)).await?;
            Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::AlreadyApplied,
                final_state: WalOpState::Reconciled,
                detail: Some(
                    "source absent and destination present; move already landed".to_owned(),
                ),
            })
        }
        (Some(_), None) => {
            if !allow_safe_retry {
                return Ok(ReconcileOutcome {
                    op_id: wal.op_id.clone(),
                    kind: wal.kind,
                    target_path: wal.target_path.clone(),
                    resolution: ReconcileResolution::SafeToRetry,
                    final_state: WalOpState::Uncertain,
                    detail: Some(
                        "source still exists and target absent; safe to retry MOVE".to_owned(),
                    ),
                });
            }
            match driver
                .move_node(
                    ctx,
                    &wal.space_remote_id,
                    &src_path,
                    &wal.target_path,
                    wal.overwrite,
                    wal.lock_token.as_deref(),
                )
                .await
            {
                Ok(node) => {
                    wal.reconciled_etag = node.etag;
                    finalize_reconciled(storage, wal, Some(node.size_bytes)).await?;
                    Ok(ReconcileOutcome {
                        op_id: wal.op_id.clone(),
                        kind: wal.kind,
                        target_path: wal.target_path.clone(),
                        resolution: ReconcileResolution::RetriedAndCompleted,
                        final_state: WalOpState::Reconciled,
                        detail: Some(
                            "safely retried MOVE after confirming target absent".to_owned(),
                        ),
                    })
                }
                Err(err) if is_ambiguous_wire_error(&err) => Ok(still_uncertain_outcome(
                    wal,
                    format!("MOVE retry drop: {err}"),
                )),
                Err(err) => {
                    let msg = format!("MOVE retry rejected: {err}");
                    finalize_failed(storage, wal, &msg).await?;
                    Ok(ReconcileOutcome {
                        op_id: wal.op_id.clone(),
                        kind: wal.kind,
                        target_path: wal.target_path.clone(),
                        resolution: ReconcileResolution::ConflictDetected,
                        final_state: WalOpState::Failed,
                        detail: Some(msg),
                    })
                }
            }
        }
        (Some(_), Some(_)) => {
            let msg =
                "both source and destination exist after ambiguous MOVE (split-brain)".to_owned();
            finalize_failed(storage, wal, &msg).await?;
            Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::ConflictDetected,
                final_state: WalOpState::Failed,
                detail: Some(msg),
            })
        }
        (None, None) => {
            let msg = "neither source nor destination exists after ambiguous MOVE".to_owned();
            finalize_failed(storage, wal, &msg).await?;
            Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::ConflictDetected,
                final_state: WalOpState::Failed,
                detail: Some(msg),
            })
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
        Err(err) => {
            return Ok(still_uncertain_outcome(
                wal,
                format!("copy probe error: {err}"),
            ));
        }
    };

    if let Some(dst) = dst_stat {
        let size_ok = wal
            .expected_size_bytes
            .is_none_or(|exp| exp == dst.size_bytes);
        if size_ok {
            wal.reconciled_etag = dst.etag;
            finalize_reconciled(storage, wal, Some(dst.size_bytes)).await?;
            return Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::AlreadyApplied,
                final_state: WalOpState::Reconciled,
                detail: Some("copy destination already exists with matching size".to_owned()),
            });
        }
        let msg = "copy destination exists with mismatched size".to_owned();
        finalize_failed(storage, wal, &msg).await?;
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::ConflictDetected,
            final_state: WalOpState::Failed,
            detail: Some(msg),
        });
    }

    if !allow_safe_retry {
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::SafeToRetry,
            final_state: WalOpState::Uncertain,
            detail: Some("copy target absent; safe to retry COPY".to_owned()),
        });
    }

    let Some(src_path) = wal.source_path.clone() else {
        let msg = "copy WAL entry missing source_path".to_owned();
        finalize_failed(storage, wal, &msg).await?;
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::ConflictDetected,
            final_state: WalOpState::Failed,
            detail: Some(msg),
        });
    };

    match driver
        .copy_node(
            ctx,
            &wal.space_remote_id,
            &src_path,
            &wal.target_path,
            wal.overwrite,
        )
        .await
    {
        Ok(node) => {
            wal.reconciled_etag = node.etag;
            finalize_reconciled(storage, wal, Some(node.size_bytes)).await?;
            Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::RetriedAndCompleted,
                final_state: WalOpState::Reconciled,
                detail: Some("safely retried COPY".to_owned()),
            })
        }
        Err(err) if is_ambiguous_wire_error(&err) => Ok(still_uncertain_outcome(
            wal,
            format!("COPY retry drop: {err}"),
        )),
        Err(err) => {
            let msg = format!("COPY retry rejected: {err}");
            finalize_failed(storage, wal, &msg).await?;
            Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::ConflictDetected,
                final_state: WalOpState::Failed,
                detail: Some(msg),
            })
        }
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
        Err(err) => {
            return Ok(still_uncertain_outcome(
                wal,
                format!("delete probe error: {err}"),
            ));
        }
    };

    let Some(stat) = remote else {
        finalize_reconciled(storage, wal, None).await?;
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::AlreadyApplied,
            final_state: WalOpState::Reconciled,
            detail: Some("target already absent; delete succeeded before wire drop".to_owned()),
        });
    };

    if wal.pre_op_target_etag.is_some() && wal.pre_op_target_etag != stat.etag {
        let msg = "target ETag changed after ambiguous DELETE; refusing to delete newer version"
            .to_owned();
        finalize_failed(storage, wal, &msg).await?;
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::ConflictDetected,
            final_state: WalOpState::Failed,
            detail: Some(msg),
        });
    }

    if !allow_safe_retry {
        return Ok(ReconcileOutcome {
            op_id: wal.op_id.clone(),
            kind: wal.kind,
            target_path: wal.target_path.clone(),
            resolution: ReconcileResolution::SafeToRetry,
            final_state: WalOpState::Uncertain,
            detail: Some("target unchanged; safe to retry DELETE with If-Match".to_owned()),
        });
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
            finalize_reconciled(storage, wal, None).await?;
            Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::RetriedAndCompleted,
                final_state: WalOpState::Reconciled,
                detail: Some("safely retried DELETE with ETag precondition".to_owned()),
            })
        }
        Err(err) if is_ambiguous_wire_error(&err) => Ok(still_uncertain_outcome(
            wal,
            format!("DELETE retry drop: {err}"),
        )),
        Err(err) => {
            let msg = format!("DELETE retry rejected: {err}");
            finalize_failed(storage, wal, &msg).await?;
            Ok(ReconcileOutcome {
                op_id: wal.op_id.clone(),
                kind: wal.kind,
                target_path: wal.target_path.clone(),
                resolution: ReconcileResolution::ConflictDetected,
                final_state: WalOpState::Failed,
                detail: Some(msg),
            })
        }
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
    Ok(sha256_hex_from_bytes(&digest))
}

fn sha256_hex_from_bytes(digest: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn still_uncertain_outcome(wal: &FileOpWalEntry, detail: String) -> ReconcileOutcome {
    ReconcileOutcome {
        op_id: wal.op_id.clone(),
        kind: wal.kind,
        target_path: wal.target_path.clone(),
        resolution: ReconcileResolution::StillUncertain,
        final_state: WalOpState::Uncertain,
        detail: Some(detail),
    }
}
