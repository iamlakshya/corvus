//! When `WorkerLoop` syncs each account, and how it copes with a slow or refusing provider.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use api_http::EventBroadcaster;
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use core_model::{
    AccountId, AccountStatus, AgentMailboxStatus, ConnectedAccount, Container, Keyword,
    PermissionPreset, PermissionSet, PolicyLayer, ResourceDomain, SearchQueryAst,
};
use corvusd::{CorvusDaemon, CorvusRole, WorkerLoop};
use engine::{
    AccountDrivers, BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult,
    DriverCtx, DriverError, DriverResult, EnableMailboxInput, MailDriver, MailDriverCapabilities,
    MessageMutation, RawMimePayload, SendResult, SyncBatch, VerifiedOutbound,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

use common::{base_config, pick_ephemeral_addr};

#[derive(Clone, Copy)]
enum Provider {
    /// Sync runs until the worker cancels it, like a long quota-paced import.
    Slow,
    RateLimited,
    /// Has this many pages to import, then reports itself up to date.
    Pages(u32),
}

struct ProviderDriver {
    provider: Provider,
    sync_calls: AtomicU32,
}

fn unused<T>() -> DriverResult<T> {
    Err(DriverError::NotSupported {
        detail: "unused".to_owned(),
    })
}

#[async_trait]
impl MailDriver for ProviderDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        MailDriverCapabilities::default()
    }

    async fn sync_delta(&self, ctx: &DriverCtx, _: Option<&str>) -> DriverResult<SyncBatch> {
        let call = self.sync_calls.fetch_add(1, Ordering::SeqCst) + 1;
        match self.provider {
            Provider::Pages(pages) => Ok(SyncBatch {
                next_checkpoint: Some(format!("page-{call}")),
                has_more: call < pages,
                ..SyncBatch::default()
            }),
            Provider::Slow => {
                ctx.cancel.cancelled().await;
                ctx.check_cancelled()?;
                Ok(SyncBatch::default())
            }
            Provider::RateLimited => Err(DriverError::RateLimited {
                detail: "User rate limit exceeded".to_owned(),
                retry_after_secs: Some(600),
            }),
        }
    }

    async fn sync_containers(&self, _: &DriverCtx) -> DriverResult<Vec<Container>> {
        unused()
    }
    async fn create_container(
        &self,
        _: &DriverCtx,
        _: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        unused()
    }
    async fn update_container(
        &self,
        _: &DriverCtx,
        _: &str,
        _: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        unused()
    }
    async fn delete_container(&self, _: &DriverCtx, _: &str) -> DriverResult<()> {
        unused()
    }
    async fn fetch_raw_message(&self, _: &DriverCtx, _: &str) -> DriverResult<Bytes> {
        unused()
    }
    async fn fetch_attachment_stream(
        &self,
        _: &DriverCtx,
        _: &str,
        _: &str,
    ) -> DriverResult<BoxAsyncRead> {
        unused()
    }
    async fn mutate_message(
        &self,
        _: &DriverCtx,
        _: &str,
        _: &MessageMutation,
    ) -> DriverResult<()> {
        unused()
    }
    async fn append_raw_message(
        &self,
        _: &DriverCtx,
        _: &str,
        _: Bytes,
        _: &[Keyword],
    ) -> DriverResult<String> {
        unused()
    }
    async fn purge_message(&self, _: &DriverCtx, _: &str) -> DriverResult<()> {
        unused()
    }
    async fn upsert_draft(
        &self,
        _: &DriverCtx,
        _: Option<&str>,
        _: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        unused()
    }
    async fn delete_draft(&self, _: &DriverCtx, _: &str) -> DriverResult<()> {
        unused()
    }
    async fn send_raw(
        &self,
        _: &DriverCtx,
        _: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        unused()
    }
    async fn cancel_held_send(&self, _: &DriverCtx, _: &str) -> DriverResult<bool> {
        unused()
    }
    async fn server_search(&self, _: &DriverCtx, _: &SearchQueryAst) -> DriverResult<Vec<String>> {
        unused()
    }
}

struct Fixture {
    daemon: CorvusDaemon,
    driver: Arc<ProviderDriver>,
    account_id: AccountId,
    worker: Arc<WorkerLoop>,
    _dir: TempDir,
}

impl Fixture {
    fn sync_calls(&self) -> u32 {
        self.driver.sync_calls.load(Ordering::SeqCst)
    }

    async fn wait_for_sync_calls(&self, calls: u32) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.sync_calls() < calls {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected {calls} syncs, saw {}", self.sync_calls()));
    }

    async fn push_notification(&self) {
        self.daemon
            .engine
            .storage()
            .workflows
            .bump_wakeup_seq(self.account_id, ResourceDomain::Mail)
            .await
            .unwrap();
    }
}

const TICK: Duration = Duration::from_millis(50);
const HOUR: Duration = Duration::from_secs(3600);

async fn worker_syncing_from(provider: Provider) -> Fixture {
    worker_with_intervals(provider, TICK, HOUR).await
}

async fn worker_with_intervals(
    provider: Provider,
    tick: Duration,
    mail_sync_interval: Duration,
) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let daemon = CorvusDaemon::init(base_config(
        dir.path(),
        CorvusRole::Worker,
        pick_ephemeral_addr(),
        "cvk_worker_sync_admin_token",
        "sync-worker",
    ))
    .await
    .unwrap();

    let now = Utc::now();
    let account = ConnectedAccount {
        id: AccountId::new_v7(),
        display_name: "Alice".to_owned(),
        primary_email: "alice@example.com".to_owned(),
        provider_hint: None,
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Full),
        grant_ceiling: PermissionSet::all(),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    let storage = daemon.engine.storage();
    storage.accounts.upsert_account(&account).await.unwrap();

    let driver = Arc::new(ProviderDriver {
        provider,
        sync_calls: AtomicU32::new(0),
    });
    daemon.engine.drivers().register_account(
        account.id,
        AccountDrivers {
            mail: Some(Arc::clone(&driver) as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );
    let worker = Arc::new(
        WorkerLoop::new(
            daemon.engine.clone(),
            Arc::new(EventBroadcaster::default()),
            "sync-worker",
            tick,
        )
        .with_mail_sync_interval(mail_sync_interval),
    );
    Fixture {
        daemon,
        driver,
        account_id: account.id,
        worker,
        _dir: dir,
    }
}

#[tokio::test]
async fn slow_sync_does_not_hold_up_other_work_or_shutdown() {
    let f = worker_syncing_from(Provider::Slow).await;
    let storage = f.daemon.engine.storage();
    let cancel = CancellationToken::new();
    let running = tokio::spawn(Arc::clone(&f.worker).run_until_cancelled(cancel.clone()));
    f.wait_for_sync_calls(1).await;

    // A mailbox that goes stale while the sync is still running.
    let admin = &f.daemon.bootstrap_admin.as_ref().unwrap().principal;
    let mut mailbox = f
        .daemon
        .engine
        .scope(admin)
        .agent_mail()
        .enable_mailbox(EnableMailboxInput {
            handle: "stale-agent".to_owned(),
            session_id: "sess-stale".to_owned(),
            heartbeat_ttl_secs: Some(60),
            ..EnableMailboxInput::default()
        })
        .await
        .unwrap();
    mailbox.last_heartbeat_at = Utc::now() - ChronoDuration::minutes(5);
    storage.agent_mail.upsert_mailbox(&mailbox).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let current = storage.agent_mail.get_mailbox(mailbox.id).await.unwrap();
            if current.unwrap().status == AgentMailboxStatus::Dormant {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("maintenance runs while a sync is in progress");
    assert_eq!(f.sync_calls(), 1);

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), running)
        .await
        .expect("shutdown interrupts the sync")
        .unwrap();
    let lease = storage
        .workflows
        .acquire_sync_lease(
            f.account_id,
            ResourceDomain::Mail,
            "restarted-worker",
            Utc::now(),
            60,
        )
        .await
        .unwrap();
    assert!(lease.is_some(), "shutdown releases the sync lease");
}

#[tokio::test]
async fn rate_limited_account_is_left_alone_until_the_provider_allows_retry() {
    let f = worker_syncing_from(Provider::RateLimited).await;
    for _ in 0..3 {
        f.push_notification().await;
        assert_eq!(f.worker.tick_once().await.accounts_synced, 0);
    }
    assert_eq!(f.sync_calls(), 1);
}

#[tokio::test]
async fn import_runs_without_waiting_for_the_next_tick() {
    let f = worker_with_intervals(Provider::Pages(5), HOUR, HOUR).await;
    let cancel = CancellationToken::new();
    let running = tokio::spawn(Arc::clone(&f.worker).run_until_cancelled(cancel.clone()));

    f.wait_for_sync_calls(5).await;

    cancel.cancel();
    running.await.unwrap();
}

#[tokio::test]
async fn up_to_date_account_syncs_on_notification_instead_of_every_tick() {
    let f = worker_syncing_from(Provider::Pages(1)).await;
    let cancel = CancellationToken::new();
    let running = tokio::spawn(Arc::clone(&f.worker).run_until_cancelled(cancel.clone()));
    f.wait_for_sync_calls(1).await;

    tokio::time::sleep(TICK * 10).await;
    assert_eq!(f.sync_calls(), 1, "no polling between scheduled syncs");

    f.push_notification().await;
    f.wait_for_sync_calls(2).await;
    tokio::time::sleep(TICK * 10).await;
    assert_eq!(f.sync_calls(), 2, "one notification causes one sync");

    cancel.cancel();
    running.await.unwrap();
}

#[tokio::test]
async fn up_to_date_account_still_syncs_on_schedule_without_notifications() {
    let f = worker_with_intervals(Provider::Pages(1), TICK, TICK * 2).await;
    let cancel = CancellationToken::new();
    let running = tokio::spawn(Arc::clone(&f.worker).run_until_cancelled(cancel.clone()));

    f.wait_for_sync_calls(3).await;

    cancel.cancel();
    running.await.unwrap();
}
