//! Fenced [`SyncSupervisor`] with coalesced wakeup sequencing.
//!
//! Coordinates multi-worker account synchronization via `WorkflowAndLeaseStore`:
//! mid-sync push notifications bump `pending_wakeup_seq` atomically, and the
//! lease holder verifies its fencing token (`lease_epoch`) before persisting
//! checkpoints and loops immediately whenever `pending_wakeup_seq > processed_wakeup_seq`
//! so zero push wakeups are ever dropped.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use core_model::{AccountId, CorvusError, ResourceDomain};
use runtime_net::EndpointRuntime;
use storage_core::{StorageBundle, SyncCheckpoint};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::drivers::{DriverCtx, DriverRegistry, SyncBatch};
use crate::sync_status::record_sync_result;

/// Default lease duration in seconds for fenced sync loops.
pub const DEFAULT_SYNC_LEASE_TTL_SECS: u64 = 60;

/// Default maximum coalesced passes executed within a single lease acquisition
/// to prevent starvation across accounts under continuous push storms.
pub const DEFAULT_MAX_PASSES_PER_LEASE: u32 = 16;

/// Summary returned after [`SyncSupervisor`] completes a coalesced sync run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPassOutcome {
    pub account_id: AccountId,
    pub domain: ResourceDomain,
    pub lease_epoch: u64,
    pub passes_executed: u32,
    pub final_checkpoint: Option<String>,
    pub processed_wakeup_seq: u64,
    pub pending_wakeup_seq: u64,
    pub cursor_reset: bool,
    /// The provider had more to fetch when this run stopped, as in a long import.
    pub has_more: bool,
}

/// Fenced multi-worker sync coordinator guaranteeing zero dropped mid-sync wakeups.
#[derive(Clone)]
pub struct SyncSupervisor {
    storage: StorageBundle,
    drivers: Arc<DriverRegistry>,
    runtime: Arc<EndpointRuntime>,
    holder_id: String,
    lease_ttl_secs: u64,
    max_passes_per_lease: u32,
    cancel: CancellationToken,
}

impl SyncSupervisor {
    #[must_use]
    pub fn new(
        storage: StorageBundle,
        drivers: Arc<DriverRegistry>,
        runtime: Arc<EndpointRuntime>,
        holder_id: impl Into<String>,
    ) -> Self {
        Self {
            storage,
            drivers,
            runtime,
            holder_id: holder_id.into(),
            lease_ttl_secs: DEFAULT_SYNC_LEASE_TTL_SECS,
            max_passes_per_lease: DEFAULT_MAX_PASSES_PER_LEASE,
            cancel: CancellationToken::new(),
        }
    }

    /// Stops in-flight driver calls when `cancel` fires, so shutdown need not wait for a page.
    #[must_use]
    pub fn with_cancellation(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    #[must_use]
    pub const fn with_lease_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.lease_ttl_secs = if ttl_secs == 0 { 1 } else { ttl_secs };
        self
    }

    #[must_use]
    pub const fn with_max_passes_per_lease(mut self, max_passes: u32) -> Self {
        self.max_passes_per_lease = if max_passes == 0 { 1 } else { max_passes };
        self
    }

    /// Atomically records an incoming push / manual wakeup for `(account_id, domain)`.
    ///
    /// If a worker currently holds the sync lease, its post-pass check observes
    /// `pending_wakeup_seq > processed_wakeup_seq` and immediately executes another pass.
    pub async fn notify_wakeup(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
    ) -> Result<u64, CorvusError> {
        Ok(self
            .storage
            .workflows
            .bump_wakeup_seq(account_id, domain)
            .await?)
    }

    /// Runs a fenced, coalesced mail delta sync using the registered [`crate::drivers::MailDriver`].
    pub async fn sync_mail_account(
        &self,
        account_id: AccountId,
    ) -> Result<Option<SyncPassOutcome>, CorvusError> {
        let driver = self
            .drivers
            .mail_driver(account_id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "mail_driver",
                id: account_id.to_string(),
            })?;

        let runtime = Arc::clone(&self.runtime);
        let result = self
            .run_coalesced_sync(
                account_id,
                ResourceDomain::Mail,
                move |_epoch, checkpoint| {
                    let driver = Arc::clone(&driver);
                    let ctx = DriverCtx::with_cancel(
                        account_id,
                        Arc::clone(&runtime),
                        self.cancel.clone(),
                    );
                    async move {
                        driver
                            .sync_delta(&ctx, checkpoint.as_deref())
                            .await
                            .map_err(CorvusError::from)
                    }
                },
            )
            .await
            .transpose();
        if let Some(result) = &result
            && !self.cancel.is_cancelled()
            && let Err(err) = record_sync_result(&self.storage, account_id, result).await
        {
            warn!(%account_id, %err, "failed to save the sync status");
        }
        result.transpose()
    }

    /// Acquires a two-tier concurrency permit and fenced [`storage_core::SyncLease`],
    /// then executes `sync_pass` in a loop until `processed_wakeup_seq == pending_wakeup_seq`
    /// (and `batch.has_more == false`) or `max_passes_per_lease` is reached.
    ///
    /// Returns `Ok(None)` if another worker currently holds an unexpired lease, or
    /// `Err(CorvusError::Conflict)` with code `"sync.lease_fenced"` if this worker's
    /// lease epoch is superseded mid-sync (never writing stale checkpoints).
    pub async fn run_coalesced_sync<F, Fut>(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        mut sync_pass: F,
    ) -> Result<Option<SyncPassOutcome>, CorvusError>
    where
        F: FnMut(u64, Option<String>) -> Fut,
        Fut: Future<Output = Result<SyncBatch, CorvusError>>,
    {
        let _permit = self
            .runtime
            .acquire_sync_permit(&account_id.to_string())
            .await
            .map_err(|err| CorvusError::Internal {
                detail: format!("failed to acquire sync concurrency permit: {err}"),
            })?;

        let now = Utc::now();
        let Some(mut lease) = self
            .storage
            .workflows
            .acquire_sync_lease(
                account_id,
                domain,
                &self.holder_id,
                now,
                self.lease_ttl_secs,
            )
            .await?
        else {
            return Ok(None);
        };

        let lease_epoch = lease.lease_epoch;
        let mut passes_executed = 0u32;
        let mut fenced_out = false;
        let mut cursor_reset = false;
        let mut has_more = false;
        let mut final_checkpoint = self
            .storage
            .workflows
            .get_sync_checkpoint(account_id, domain, "delta")
            .await?
            .map(|cp| cp.cursor);

        let loop_result: Result<(), CorvusError> = async {
            loop {
                let target_seq = lease.pending_wakeup_seq;
                let pass = sync_pass(lease_epoch, final_checkpoint.clone());
                let Some(pass_result) = self
                    .run_pass_holding_lease(account_id, domain, lease_epoch, pass)
                    .await
                else {
                    fenced_out = true;
                    break;
                };
                let batch = match pass_result {
                    Ok(batch) => batch,
                    Err(CorvusError::Conflict { ref code, .. })
                        if code == "driver.cursor_expired"
                            && final_checkpoint.is_some()
                            && !cursor_reset =>
                    {
                        // Verify lease fencing BEFORE clearing the stored delta cursor so a
                        // superseded worker can never wipe a newer worker's checkpoint.
                        let Some(pre_reset) = self
                            .storage
                            .workflows
                            .renew_sync_lease(
                                account_id,
                                domain,
                                &self.holder_id,
                                lease_epoch,
                                Utc::now(),
                                self.lease_ttl_secs,
                            )
                            .await?
                        else {
                            warn!(
                                %account_id,
                                ?domain,
                                lease_epoch,
                                "sync lease epoch fenced out before cursor reset"
                            );
                            fenced_out = true;
                            break;
                        };
                        lease = pre_reset;

                        warn!(
                            %account_id,
                            ?domain,
                            lease_epoch,
                            "upstream sync cursor expired; clearing stale delta checkpoint for full resync"
                        );
                        self.storage
                            .workflows
                            .delete_sync_checkpoint(account_id, domain, "delta")
                            .await?;
                        final_checkpoint = None;
                        cursor_reset = true;
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                passes_executed = passes_executed.saturating_add(1);
                has_more = batch.has_more;

                // Verify fencing token BEFORE persisting any checkpoint so a stalled
                // worker whose lease expired can never overwrite a newer worker's cursor.
                if let Some(next_cursor) = batch.next_checkpoint {
                    let Some(pre_commit) = self
                        .storage
                        .workflows
                        .renew_sync_lease(
                            account_id,
                            domain,
                            &self.holder_id,
                            lease_epoch,
                            Utc::now(),
                            self.lease_ttl_secs,
                        )
                        .await?
                    else {
                        warn!(
                            %account_id,
                            ?domain,
                            lease_epoch,
                            "sync lease epoch fenced out before checkpoint commit"
                        );
                        fenced_out = true;
                        break;
                    };
                    lease = pre_commit;

                    self.storage
                        .workflows
                        .upsert_sync_checkpoint(&SyncCheckpoint {
                            account_id,
                            domain,
                            scope_key: "delta".to_owned(),
                            cursor: next_cursor.clone(),
                            updated_at: Utc::now(),
                        })
                        .await?;
                    final_checkpoint = Some(next_cursor);
                }

                let acked = self
                    .storage
                    .workflows
                    .ack_wakeup_seq(account_id, domain, lease_epoch, target_seq)
                    .await?;
                if !acked {
                    warn!(
                        %account_id,
                        ?domain,
                        lease_epoch,
                        "sync lease epoch fenced out during wakeup ack"
                    );
                    fenced_out = true;
                    break;
                }

                let Some(renewed) = self
                    .storage
                    .workflows
                    .renew_sync_lease(
                        account_id,
                        domain,
                        &self.holder_id,
                        lease_epoch,
                        Utc::now(),
                        self.lease_ttl_secs,
                    )
                    .await?
                else {
                    warn!(
                        %account_id,
                        ?domain,
                        lease_epoch,
                        "sync lease lost during renewal"
                    );
                    fenced_out = true;
                    break;
                };
                lease = renewed;

                let needs_more = lease.has_pending_wakeup() || has_more;
                if !needs_more || passes_executed >= self.max_passes_per_lease {
                    debug!(
                        %account_id,
                        ?domain,
                        passes_executed,
                        pending = lease.pending_wakeup_seq,
                        processed = lease.processed_wakeup_seq,
                        "coalesced sync loop completed"
                    );
                    break;
                }
            }
            Ok(())
        }
        .await;

        let _ = self
            .storage
            .workflows
            .release_sync_lease(account_id, domain, &self.holder_id, lease_epoch)
            .await;

        loop_result?;
        if fenced_out {
            return Err(CorvusError::Conflict {
                code: "sync.lease_fenced".to_owned(),
                detail: format!(
                    "sync lease epoch {lease_epoch} for account '{account_id}' was superseded"
                ),
            });
        }

        self.runtime
            .staleness()
            .record_progress(&account_id.to_string());

        Ok(Some(SyncPassOutcome {
            account_id,
            domain,
            lease_epoch,
            passes_executed,
            final_checkpoint,
            processed_wakeup_seq: lease.processed_wakeup_seq,
            pending_wakeup_seq: lease.pending_wakeup_seq,
            cursor_reset,
            has_more,
        }))
    }

    /// Runs one sync pass while renewing its lease every third of the TTL, so a pass slowed by
    /// provider quotas or large messages keeps the lease until its checkpoint is saved.
    ///
    /// Returns `None`, abandoning the pass, if the lease was lost to another worker.
    async fn run_pass_holding_lease<Fut>(
        &self,
        account_id: AccountId,
        domain: ResourceDomain,
        lease_epoch: u64,
        pass: Fut,
    ) -> Option<Result<SyncBatch, CorvusError>>
    where
        Fut: Future<Output = Result<SyncBatch, CorvusError>>,
    {
        let renew_every = Duration::from_secs(self.lease_ttl_secs) / 3;
        let hold_lease = async {
            loop {
                tokio::time::sleep(renew_every).await;
                let renewed = self
                    .storage
                    .workflows
                    .renew_sync_lease(
                        account_id,
                        domain,
                        &self.holder_id,
                        lease_epoch,
                        Utc::now(),
                        self.lease_ttl_secs,
                    )
                    .await;
                match renewed {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        warn!(
                            %account_id,
                            ?domain,
                            lease_epoch,
                            "sync lease lost mid-pass; abandoning pass"
                        );
                        return;
                    }
                    // The next renewal or the fenced checkpoint commit settles ownership.
                    Err(err) => warn!(%account_id, %err, "sync lease renewal failed; will retry"),
                }
            }
        };

        tokio::select! {
            biased;
            result = pass => Some(result),
            () = hold_lease => None,
        }
    }
}
