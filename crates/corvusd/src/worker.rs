//! Background worker loop driving `SyncSupervisor`, `wake_due_snoozes`,
//! `check_due_reminders`, `process_due_scheduled_sends`,
//! `sweep_agent_mail_maintenance`, and `WebhookDispatcher` with graceful cancellation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use api_http::{EventBroadcaster, WebhookDispatcher, WebhookDispatcherConfig};
use chrono::Utc;
use core_model::AccountStatus;
use engine::{
    CorvusEngine, SyncSupervisor, check_due_reminders, process_due_scheduled_sends,
    sweep_agent_mail_maintenance, wake_due_snoozes,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

/// Counters emitted by a single [`WorkerLoop::tick_once`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkerTickReport {
    pub snoozes_woken: usize,
    pub reminders_triggered: usize,
    pub scheduled_sends_dispatched: usize,
    pub scheduled_sends_cancelled_on_reply: usize,
    pub scheduled_sends_maybe_sent: usize,
    pub scheduled_sends_retried: usize,
    pub scheduled_sends_failed: usize,
    pub accounts_synced: usize,
    pub agent_heartbeats_expired: u64,
    pub agent_deliveries_expired: u64,
    pub webhook_deliveries_enqueued: usize,
    pub webhook_deliveries_succeeded: usize,
    pub webhook_deliveries_retried: usize,
    pub webhook_deliveries_dead_lettered: usize,
}

/// Cooperative background worker executing scheduled workflows, account syncs, and webhook delivery.
pub struct WorkerLoop {
    engine: CorvusEngine,
    supervisor: SyncSupervisor,
    webhooks: WebhookDispatcher,
    broadcaster: Arc<EventBroadcaster>,
    worker_id: String,
    interval: Duration,
    last_webhook_event_seq: AtomicU64,
}

impl WorkerLoop {
    /// Constructs a new [`WorkerLoop`] bound to `engine` and `broadcaster`.
    #[must_use]
    pub fn new(
        engine: CorvusEngine,
        broadcaster: Arc<EventBroadcaster>,
        worker_id: impl Into<String>,
        interval: Duration,
    ) -> Self {
        let worker_id = worker_id.into();
        let supervisor = SyncSupervisor::new(
            engine.storage().clone(),
            Arc::clone(engine.drivers()),
            Arc::clone(engine.runtime()),
            worker_id.clone(),
        );
        let webhooks = WebhookDispatcher::new(engine.clone(), WebhookDispatcherConfig::default());
        Self {
            engine,
            supervisor,
            webhooks,
            broadcaster,
            worker_id,
            interval,
            last_webhook_event_seq: AtomicU64::new(0),
        }
    }

    /// Replaces the [`WebhookDispatcher`] (e.g. with custom backoff or test HTTP client).
    #[must_use]
    pub fn with_webhook_dispatcher(mut self, dispatcher: WebhookDispatcher) -> Self {
        self.webhooks = dispatcher;
        self
    }

    /// Executes one full deterministic worker tick (snoozes -> reminders -> scheduled sends
    /// -> sync -> agent-mail maintenance -> webhooks).
    pub async fn tick_once(&self) -> WorkerTickReport {
        let now = Utc::now();
        let mut report = WorkerTickReport::default();

        match wake_due_snoozes(&self.engine, now, 100).await {
            Ok(woken) => report.snoozes_woken = woken.len(),
            Err(err) => warn!(%err, "worker wake_due_snoozes failed"),
        }

        match check_due_reminders(&self.engine, now, 100).await {
            Ok(fired) => report.reminders_triggered = fired.len(),
            Err(err) => warn!(%err, "worker check_due_reminders failed"),
        }

        match process_due_scheduled_sends(&self.engine, &self.worker_id, now, 50).await {
            Ok(sends) => {
                report.scheduled_sends_dispatched = sends.dispatched;
                report.scheduled_sends_cancelled_on_reply = sends.cancelled_on_reply;
                report.scheduled_sends_maybe_sent = sends.maybe_sent;
                report.scheduled_sends_retried = sends.retried;
                report.scheduled_sends_failed = sends.failed;
            }
            Err(err) => warn!(%err, "worker process_due_scheduled_sends failed"),
        }

        match self.engine.storage().accounts.list_accounts(None).await {
            Ok(accounts) => {
                for acc in accounts {
                    if acc.status != AccountStatus::Active
                        || self.engine.drivers().mail_driver(acc.id).is_none()
                    {
                        continue;
                    }
                    match self.supervisor.sync_mail_account(acc.id).await {
                        Ok(Some(_)) => report.accounts_synced += 1,
                        Ok(None) => {}
                        Err(err) => {
                            warn!(account_id = %acc.id, %err, "worker sync_mail_account failed")
                        }
                    }
                }
            }
            Err(err) => warn!(%err, "worker list_accounts failed"),
        }

        match sweep_agent_mail_maintenance(self.engine.storage(), now).await {
            Ok((heartbeats_expired, deliveries_expired)) => {
                report.agent_heartbeats_expired = heartbeats_expired;
                report.agent_deliveries_expired = deliveries_expired;
            }
            Err(err) => warn!(%err, "worker sweep_agent_mail_maintenance failed"),
        }

        let after_seq = self.last_webhook_event_seq.load(Ordering::SeqCst);
        match self
            .engine
            .storage()
            .outbox
            .list_events_after(after_seq, 256)
            .await
        {
            Ok(events) => {
                for event in events {
                    self.broadcaster.publish(event.clone());
                    match self.webhooks.enqueue_matching_deliveries(&event).await {
                        Ok(n) => {
                            report.webhook_deliveries_enqueued += n;
                            self.last_webhook_event_seq
                                .fetch_max(event.seq, Ordering::SeqCst);
                        }
                        Err(err) => {
                            warn!(seq = event.seq, %err, "worker enqueue_matching_deliveries failed; will retry on next tick");
                            break;
                        }
                    }
                }
            }
            Err(err) => warn!(%err, "worker list_events_after failed"),
        }

        match self
            .webhooks
            .process_due_deliveries(&self.worker_id, 50)
            .await
        {
            Ok(wh) => {
                report.webhook_deliveries_succeeded = wh.succeeded;
                report.webhook_deliveries_retried = wh.retried;
                report.webhook_deliveries_dead_lettered = wh.dead_lettered;
            }
            Err(err) => warn!(%err, "worker process_due_deliveries failed"),
        }

        report
    }

    /// Runs the worker loop until `cancel` is triggered.
    pub async fn run_until_cancelled(self: Arc<Self>, cancel: CancellationToken) {
        let mut ticker = tokio::time::interval(self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    debug!(worker_id = %self.worker_id, "background worker shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    let _ = self.tick_once().await;
                }
            }
        }
    }
}
