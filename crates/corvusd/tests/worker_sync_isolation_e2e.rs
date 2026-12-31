//! `WorkerLoop` behaviour when a provider makes mail sync slow or refuses it.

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
        self.sync_calls.fetch_add(1, Ordering::SeqCst);
        match self.provider {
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

async fn worker_syncing_from(provider: Provider) -> Fixture {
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
    let worker = Arc::new(WorkerLoop::new(
        daemon.engine.clone(),
        Arc::new(EventBroadcaster::default()),
        "sync-worker",
        Duration::from_millis(50),
    ));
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
    tokio::time::timeout(Duration::from_secs(5), async {
        while f.driver.sync_calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sync starts");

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
    assert_eq!(f.driver.sync_calls.load(Ordering::SeqCst), 1);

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
        assert_eq!(f.worker.tick_once().await.accounts_synced, 0);
    }
    assert_eq!(f.driver.sync_calls.load(Ordering::SeqCst), 1);
}
