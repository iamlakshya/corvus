#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Sync passes that outlast their lease TTL, as quota-paced Gmail imports do.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use core_model::{CorvusError, ResourceDomain};
use engine::{MailDriverCapabilities, SyncBatch, SyncSupervisor};

use common::{TestHarness, build_harness};

const LEASE_TTL_SECS: u64 = 1;

fn short_lease_supervisor(h: &TestHarness, holder_id: &str) -> SyncSupervisor {
    SyncSupervisor::new(
        h.engine.storage().clone(),
        Arc::clone(&h.drivers),
        Arc::clone(h.engine.runtime()),
        holder_id,
    )
    .with_lease_ttl_secs(LEASE_TTL_SECS)
}

fn page_saved_at(cursor: &str) -> SyncBatch {
    SyncBatch {
        next_checkpoint: Some(cursor.to_owned()),
        ..SyncBatch::default()
    }
}

#[tokio::test]
async fn pass_longer_than_lease_ttl_still_saves_its_checkpoint() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let outcome = short_lease_supervisor(&h, "slow-worker")
        .run_coalesced_sync(h.account.id, ResourceDomain::Mail, |_, _| async {
            tokio::time::sleep(Duration::from_millis(1_600)).await;
            Ok(page_saved_at("page-2"))
        })
        .await
        .expect("a slow pass keeps its lease")
        .expect("lease acquired");

    assert_eq!(outcome.final_checkpoint.as_deref(), Some("page-2"));
    let saved = h
        .engine
        .storage()
        .workflows
        .get_sync_checkpoint(h.account.id, ResourceDomain::Mail, "delta")
        .await
        .unwrap()
        .expect("checkpoint saved");
    assert_eq!(saved.cursor, "page-2");
}

#[tokio::test]
async fn pass_is_abandoned_when_another_worker_takes_the_lease() {
    let h = build_harness(MailDriverCapabilities::default()).await;
    let workflows = Arc::clone(&h.engine.storage().workflows);
    let account_id = h.account.id;
    let started = Instant::now();

    let result = short_lease_supervisor(&h, "superseded-worker")
        .run_coalesced_sync(account_id, ResourceDomain::Mail, |epoch, _| {
            let workflows = Arc::clone(&workflows);
            async move {
                let mail = ResourceDomain::Mail;
                assert!(
                    workflows
                        .release_sync_lease(account_id, mail, "superseded-worker", epoch)
                        .await?
                );
                workflows
                    .acquire_sync_lease(account_id, mail, "new-worker", Utc::now(), 60)
                    .await?
                    .expect("new worker takes over");
                tokio::time::sleep(Duration::from_secs(20)).await;
                Ok(page_saved_at("stale-page"))
            }
        })
        .await;

    assert!(
        matches!(result, Err(CorvusError::Conflict { ref code, .. }) if code == "sync.lease_fenced"),
        "unexpected result: {result:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    let saved = workflows
        .get_sync_checkpoint(account_id, ResourceDomain::Mail, "delta")
        .await
        .unwrap();
    assert!(
        saved.is_none(),
        "a superseded worker must not save a cursor"
    );
}
