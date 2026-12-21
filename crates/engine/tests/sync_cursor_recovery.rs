#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use core_model::{Container, CorvusError, Keyword, ResourceDomain, SearchQueryAst};
use engine::{
    AccountDrivers, BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DraftUploadResult,
    DriverCtx, DriverError, DriverResult, MailDriver, MailDriverCapabilities, MessageMutation,
    RawMimePayload, SendResult, SyncBatch, SyncSupervisor, VerifiedOutbound,
};
use storage_core::SyncCheckpoint;

use common::build_harness;

/// Minimal test [`MailDriver`] whose `sync_delta` returns scripted responses so we can
/// exercise [`SyncSupervisor::sync_mail_account`] cursor-expiry recovery end-to-end.
struct ScriptedCursorDriver {
    calls: Arc<AtomicU32>,
    seen_checkpoints: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    fail_on_none: bool,
    fail_twice: bool,
}

impl ScriptedCursorDriver {
    fn new(fail_on_none: bool, fail_twice: bool) -> Self {
        Self {
            calls: Arc::new(AtomicU32::new(0)),
            seen_checkpoints: Arc::new(std::sync::Mutex::new(Vec::new())),
            fail_on_none,
            fail_twice,
        }
    }
}

#[async_trait]
impl MailDriver for ScriptedCursorDriver {
    fn capabilities(&self) -> MailDriverCapabilities {
        MailDriverCapabilities::default()
    }

    async fn sync_containers(&self, _ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
        Ok(Vec::new())
    }

    async fn create_container(
        &self,
        _ctx: &DriverCtx,
        _input: &ContainerCreateInput,
    ) -> DriverResult<Container> {
        Err(DriverError::NotSupported {
            detail: "unused".to_owned(),
        })
    }

    async fn update_container(
        &self,
        _ctx: &DriverCtx,
        _remote_id: &str,
        _input: &ContainerUpdateInput,
    ) -> DriverResult<Container> {
        Err(DriverError::NotSupported {
            detail: "unused".to_owned(),
        })
    }

    async fn delete_container(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Err(DriverError::NotSupported {
            detail: "unused".to_owned(),
        })
    }

    async fn sync_delta(
        &self,
        _ctx: &DriverCtx,
        checkpoint: Option<&str>,
    ) -> DriverResult<SyncBatch> {
        let attempt = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.seen_checkpoints
            .lock()
            .unwrap()
            .push(checkpoint.map(ToOwned::to_owned));

        if checkpoint.is_none() && self.fail_on_none {
            return Err(DriverError::CursorExpired {
                detail: "upstream broken even without checkpoint".to_owned(),
            });
        }
        if checkpoint == Some("stale-history-100") {
            return Err(DriverError::CursorExpired {
                detail: "startHistoryId 100 expired (404)".to_owned(),
            });
        }
        if self.fail_twice && attempt <= 2 {
            return Err(DriverError::CursorExpired {
                detail: format!("persistent cursor expiry on attempt {attempt}"),
            });
        }

        Ok(SyncBatch {
            next_checkpoint: Some(format!("fresh-history-{attempt}")),
            has_more: false,
            upserted_count: 5,
            deleted_count: 1,
        })
    }

    async fn fetch_raw_message(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<Bytes> {
        Err(DriverError::NotSupported {
            detail: "unused".to_owned(),
        })
    }

    async fn fetch_attachment_stream(
        &self,
        _ctx: &DriverCtx,
        _remote_message_id: &str,
        _part_id: &str,
    ) -> DriverResult<BoxAsyncRead> {
        Err(DriverError::NotSupported {
            detail: "unused".to_owned(),
        })
    }

    async fn mutate_message(
        &self,
        _ctx: &DriverCtx,
        _remote_id: &str,
        _mutation: &MessageMutation,
    ) -> DriverResult<()> {
        Ok(())
    }

    async fn append_raw_message(
        &self,
        _ctx: &DriverCtx,
        _remote_container_id: &str,
        _raw_mime: Bytes,
        _keywords: &[Keyword],
    ) -> DriverResult<String> {
        Err(DriverError::NotSupported {
            detail: "unused".to_owned(),
        })
    }

    async fn purge_message(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }

    async fn upsert_draft(
        &self,
        _ctx: &DriverCtx,
        _existing_remote_id: Option<&str>,
        _raw_mime: Bytes,
    ) -> DriverResult<DraftUploadResult> {
        Err(DriverError::NotSupported {
            detail: "unused".to_owned(),
        })
    }

    async fn delete_draft(&self, _ctx: &DriverCtx, _remote_id: &str) -> DriverResult<()> {
        Ok(())
    }

    async fn send_raw(
        &self,
        _ctx: &DriverCtx,
        _outbound: VerifiedOutbound<RawMimePayload>,
    ) -> DriverResult<SendResult> {
        Err(DriverError::NotSupported {
            detail: "unused".to_owned(),
        })
    }

    async fn cancel_held_send(
        &self,
        _ctx: &DriverCtx,
        _remote_submission_id: &str,
    ) -> DriverResult<bool> {
        Ok(false)
    }

    async fn server_search(
        &self,
        _ctx: &DriverCtx,
        _query: &SearchQueryAst,
    ) -> DriverResult<Vec<String>> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn expired_cursor_deletes_stale_checkpoint_and_runs_immediate_full_resync() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let driver = Arc::new(ScriptedCursorDriver::new(false, false));
    h.drivers.register_account(
        h.account.id,
        AccountDrivers {
            mail: Some(Arc::clone(&driver) as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );

    // Seed a stale delta checkpoint before sync starts.
    h.engine
        .storage()
        .workflows
        .upsert_sync_checkpoint(&SyncCheckpoint {
            account_id: h.account.id,
            domain: ResourceDomain::Mail,
            scope_key: "delta".to_owned(),
            cursor: "stale-history-100".to_owned(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

    let supervisor = SyncSupervisor::new(
        h.engine.storage().clone(),
        Arc::clone(&h.drivers),
        Arc::clone(h.engine.runtime()),
        "worker-recovery",
    );

    let outcome = supervisor
        .sync_mail_account(h.account.id)
        .await
        .unwrap()
        .expect("lease acquired");

    assert!(outcome.cursor_reset, "expected cursor_reset == true");
    assert_eq!(outcome.passes_executed, 1);
    assert_eq!(outcome.final_checkpoint.as_deref(), Some("fresh-history-2"));

    // Driver was invoked first with stale cursor, then immediately with None.
    let seen = driver.seen_checkpoints.lock().unwrap().clone();
    assert_eq!(seen, vec![Some("stale-history-100".to_owned()), None]);

    // Persisted checkpoint in workflow store now holds the fresh cursor.
    let stored = h
        .engine
        .storage()
        .workflows
        .get_sync_checkpoint(h.account.id, ResourceDomain::Mail, "delta")
        .await
        .unwrap()
        .expect("fresh checkpoint persisted");
    assert_eq!(stored.cursor, "fresh-history-2");
}

#[tokio::test]
async fn double_cursor_expired_fails_fast_without_infinite_loop() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let driver = Arc::new(ScriptedCursorDriver::new(true, true));
    h.drivers.register_account(
        h.account.id,
        AccountDrivers {
            mail: Some(Arc::clone(&driver) as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );

    h.engine
        .storage()
        .workflows
        .upsert_sync_checkpoint(&SyncCheckpoint {
            account_id: h.account.id,
            domain: ResourceDomain::Mail,
            scope_key: "delta".to_owned(),
            cursor: "stale-history-100".to_owned(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

    let supervisor = SyncSupervisor::new(
        h.engine.storage().clone(),
        Arc::clone(&h.drivers),
        Arc::clone(h.engine.runtime()),
        "worker-double-fail",
    );

    let err = supervisor
        .sync_mail_account(h.account.id)
        .await
        .unwrap_err();
    match err {
        CorvusError::Conflict { code, .. } => assert_eq!(code, "driver.cursor_expired"),
        other => panic!("expected CorvusError::Conflict(driver.cursor_expired), got {other:?}"),
    }

    // Bounded to exactly 2 attempts: stale cursor -> delete checkpoint -> None -> fail fast.
    assert_eq!(driver.calls.load(Ordering::SeqCst), 2);
    let seen = driver.seen_checkpoints.lock().unwrap().clone();
    assert_eq!(seen, vec![Some("stale-history-100".to_owned()), None]);

    // Stale checkpoint was cleared and never overwritten with a bogus value.
    let stored = h
        .engine
        .storage()
        .workflows
        .get_sync_checkpoint(h.account.id, ResourceDomain::Mail, "delta")
        .await
        .unwrap();
    assert!(stored.is_none());
}

#[tokio::test]
async fn second_cursor_expired_after_reset_within_same_lease_does_not_reset_again() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    h.engine
        .storage()
        .workflows
        .upsert_sync_checkpoint(&SyncCheckpoint {
            account_id: h.account.id,
            domain: ResourceDomain::Mail,
            scope_key: "delta".to_owned(),
            cursor: "stale-1".to_owned(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

    let supervisor = SyncSupervisor::new(
        h.engine.storage().clone(),
        Arc::clone(&h.drivers),
        Arc::clone(h.engine.runtime()),
        "worker-single-reset-cap",
    );

    let attempts = Arc::new(AtomicU32::new(0));
    let attempts_bg = Arc::clone(&attempts);
    let err = supervisor
        .run_coalesced_sync(h.account.id, ResourceDomain::Mail, move |_epoch, cp| {
            let attempts = Arc::clone(&attempts_bg);
            async move {
                let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                match n {
                    // Attempt 1: stale cursor expires -> triggers the 1 allowed reset.
                    1 => {
                        assert_eq!(cp.as_deref(), Some("stale-1"));
                        Err(CorvusError::Conflict {
                            code: "driver.cursor_expired".to_owned(),
                            detail: "expired 1".to_owned(),
                        })
                    }
                    // Attempt 2: full resync page 1 commits a cursor and requests another pass.
                    2 => {
                        assert_eq!(cp, None);
                        Ok(SyncBatch {
                            next_checkpoint: Some("page-2".to_owned()),
                            has_more: true,
                            upserted_count: 10,
                            deleted_count: 0,
                        })
                    }
                    // Attempt 3: cursor expires AGAIN in the same lease -> MUST fail fast!
                    3 => {
                        assert_eq!(cp.as_deref(), Some("page-2"));
                        Err(CorvusError::Conflict {
                            code: "driver.cursor_expired".to_owned(),
                            detail: "expired 2".to_owned(),
                        })
                    }
                    other => panic!("unexpected attempt {other}: loop was not bounded!"),
                }
            }
        })
        .await
        .unwrap_err();

    match err {
        CorvusError::Conflict { code, .. } => assert_eq!(code, "driver.cursor_expired"),
        other => panic!("expected driver.cursor_expired, got {other:?}"),
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // The valid checkpoint from attempt 2 was NOT wiped by a second reset.
    let stored = h
        .engine
        .storage()
        .workflows
        .get_sync_checkpoint(h.account.id, ResourceDomain::Mail, "delta")
        .await
        .unwrap()
        .expect("page-2 checkpoint preserved");
    assert_eq!(stored.cursor, "page-2");
}

#[tokio::test]
async fn cursor_expired_without_existing_checkpoint_fails_immediately() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let driver = Arc::new(ScriptedCursorDriver::new(true, false));
    h.drivers.register_account(
        h.account.id,
        AccountDrivers {
            mail: Some(Arc::clone(&driver) as Arc<dyn MailDriver>),
            ..AccountDrivers::default()
        },
    );

    let supervisor = SyncSupervisor::new(
        h.engine.storage().clone(),
        Arc::clone(&h.drivers),
        Arc::clone(h.engine.runtime()),
        "worker-no-checkpoint",
    );

    let err = supervisor
        .sync_mail_account(h.account.id)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        CorvusError::Conflict { ref code, .. } if code == "driver.cursor_expired"
    ));
    assert_eq!(driver.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fenced_worker_cannot_delete_checkpoint_during_cursor_reset() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    h.engine
        .storage()
        .workflows
        .upsert_sync_checkpoint(&SyncCheckpoint {
            account_id: h.account.id,
            domain: ResourceDomain::Mail,
            scope_key: "delta".to_owned(),
            cursor: "stale-for-worker-1".to_owned(),
            updated_at: Utc::now(),
        })
        .await
        .unwrap();

    let storage = h.engine.storage().clone();
    let acc_id = h.account.id;
    let supervisor = SyncSupervisor::new(
        storage.clone(),
        Arc::clone(&h.drivers),
        Arc::clone(h.engine.runtime()),
        "worker-1",
    )
    .with_lease_ttl_secs(1);

    let err = supervisor
        .run_coalesced_sync(acc_id, ResourceDomain::Mail, move |_epoch, _cp| {
            let storage = storage.clone();
            async move {
                // Simulate worker-1 stalling past its lease TTL and worker-2 taking over
                // with a newer epoch and writing a fresh checkpoint.
                let future = Utc::now() + chrono::Duration::seconds(10);
                let stolen = storage
                    .workflows
                    .acquire_sync_lease(acc_id, ResourceDomain::Mail, "worker-2", future, 60)
                    .await
                    .unwrap()
                    .expect("worker-2 acquires superseded lease");
                assert!(stolen.lease_epoch >= 2);
                storage
                    .workflows
                    .upsert_sync_checkpoint(&SyncCheckpoint {
                        account_id: acc_id,
                        domain: ResourceDomain::Mail,
                        scope_key: "delta".to_owned(),
                        cursor: "worker-2-fresh-cursor".to_owned(),
                        updated_at: Utc::now(),
                    })
                    .await
                    .unwrap();

                Err(CorvusError::Conflict {
                    code: "driver.cursor_expired".to_owned(),
                    detail: "worker-1 saw expired cursor".to_owned(),
                })
            }
        })
        .await
        .unwrap_err();

    assert!(
        matches!(err, CorvusError::Conflict { ref code, .. } if code == "sync.lease_fenced"),
        "expected sync.lease_fenced, got {err:?}"
    );

    // Worker-2's checkpoint MUST remain untouched!
    let stored = h
        .engine
        .storage()
        .workflows
        .get_sync_checkpoint(acc_id, ResourceDomain::Mail, "delta")
        .await
        .unwrap()
        .expect("worker-2 checkpoint intact");
    assert_eq!(stored.cursor, "worker-2-fresh-cursor");
}
