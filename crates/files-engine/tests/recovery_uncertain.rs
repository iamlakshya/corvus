#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use bytes::Bytes;
use core_model::{FileOpState, FileSpaceKind};
use engine::FilesDriver;
use files_engine::{
    ConditionalUpload, ExtendedFilesDriver, OverwritePolicy, ReconcileResolution, SafeOpOutcome,
    ScopedFiles, WalOpState, WebDavConfig, WebDavFilesDriver, load_wal_entry,
};
use storage_core::AutomationState;

use common::{MockWebDavServer, MockWebDavState, build_test_engine, make_loopback_files_transport};

async fn setup_webdav_scoped(
    state: MockWebDavState,
) -> (
    MockWebDavServer,
    ScopedFiles,
    core_model::FileSpaceId,
    engine::CorvusEngine,
) {
    let server = MockWebDavServer::start(state).await;
    let driver = Arc::new(
        WebDavFilesDriver::with_transport(
            WebDavConfig::bearer(server.base_url(), "tok"),
            make_loopback_files_transport(),
        )
        .expect("build WebDavFilesDriver"),
    );
    let (engine, _mem, account, principal) =
        build_test_engine(Some(Arc::clone(&driver) as Arc<dyn FilesDriver>)).await;
    let ws = engine.scope(&principal);
    let scoped = ScopedFiles::open(&ws, account.id)
        .await
        .expect("open ScopedFiles")
        .with_extended_driver(driver as Arc<dyn ExtendedFilesDriver>);
    let spaces = scoped.list_spaces().await.expect("list_spaces");
    let dav_space = spaces
        .iter()
        .find(|s| s.kind == FileSpaceKind::WebDav)
        .expect("webdav space");
    (server, scoped, dav_space.id, engine)
}

#[tokio::test]
async fn upload_wire_drop_after_apply_parks_uncertain_then_reconciles_without_duplicate_put() {
    let state = MockWebDavState {
        drop_next_put_after_apply: true,
        ..MockWebDavState::default()
    };
    let (server, scoped, space_id, engine) = setup_webdav_scoped(state).await;

    let payload = Bytes::from_static(b"critical financial report bytes");
    let outcome = scoped
        .upload_safe(
            space_id,
            "/reports/q4.txt",
            payload.clone(),
            &ConditionalUpload {
                content_type: Some("text/plain".to_owned()),
                ..ConditionalUpload::default()
            },
        )
        .await
        .expect("wire drop must park Uncertain, not panic");

    let SafeOpOutcome::Uncertain { wal } = outcome else {
        panic!("expected SafeOpOutcome::Uncertain after mid-wire TCP drop");
    };
    assert_eq!(wal.state, WalOpState::Uncertain);
    assert_eq!(server.state.lock().unwrap().put_count, 1);

    // Verify durable FileOpState::Uncertain + AutomationState::MaybeSent + BlobCasStore staged!
    let rec = engine
        .storage()
        .files
        .get_file_op(&wal.op_id)
        .await
        .unwrap()
        .expect("FileOpRecord persisted");
    assert_eq!(rec.state, FileOpState::Uncertain);

    let auto = engine
        .storage()
        .workflows
        .get_automation(&wal.op_id)
        .await
        .unwrap()
        .expect("ScheduledAutomation WAL persisted");
    assert_eq!(auto.state, AutomationState::MaybeSent);

    // Reconcile probes remote PROPFIND + SHA-256 -> AlreadyApplied, ZERO second PUT!
    let results = scoped
        .reconcile_uncertain(Some(space_id), true)
        .await
        .expect("reconcile_uncertain");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].resolution, ReconcileResolution::AlreadyApplied);
    assert_eq!(results[0].final_state, WalOpState::Reconciled);
    assert_eq!(server.state.lock().unwrap().put_count, 1);

    let wal_after = load_wal_entry(engine.storage(), &wal.op_id)
        .await
        .unwrap()
        .expect("WAL entry");
    assert_eq!(wal_after.state, WalOpState::Reconciled);
}

#[tokio::test]
async fn upload_wire_drop_before_apply_retries_safely_from_cas_and_detects_concurrent_conflict() {
    let state = MockWebDavState {
        drop_next_put_before_apply: true,
        ..MockWebDavState::default()
    };
    let (server, scoped, space_id, _engine) = setup_webdav_scoped(state).await;

    let payload = Bytes::from_static(b"staged-in-cas-for-safe-retry");
    let SafeOpOutcome::Uncertain { wal } = scoped
        .upload_safe(
            space_id,
            "/staged.txt",
            payload.clone(),
            &ConditionalUpload::default(),
        )
        .await
        .expect("parks uncertain")
    else {
        panic!("expected Uncertain");
    };
    assert!(
        !server
            .state
            .lock()
            .unwrap()
            .items
            .contains_key("/dav/alice/staged.txt")
    );

    // Probe-only reconciliation reports SafeToRetry without mutating
    let dry = scoped
        .reconcile_uncertain(Some(space_id), false)
        .await
        .expect("dry reconcile");
    assert_eq!(dry[0].resolution, ReconcileResolution::SafeToRetry);
    assert_eq!(dry[0].final_state, WalOpState::Uncertain);

    // Safe retry reloads exact payload from BlobCasStore and completes upload!
    let retried = scoped
        .reconcile_uncertain(Some(space_id), true)
        .await
        .expect("retry reconcile");
    assert_eq!(retried[0].op_id, wal.op_id);
    assert_eq!(
        retried[0].resolution,
        ReconcileResolution::RetriedAndCompleted
    );
    assert_eq!(retried[0].final_state, WalOpState::Reconciled);
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .items
            .get("/dav/alice/staged.txt")
            .unwrap()
            .body,
        payload.as_ref()
    );

    // Conflict scenario: wire drops before apply, ANOTHER writer creates a different file -> ConflictDetected (never clobbers!)
    server.state.lock().unwrap().drop_next_put_before_apply = true;
    let SafeOpOutcome::Uncertain { .. } = scoped
        .upload_safe(
            space_id,
            "/race.txt",
            Bytes::from_static(b"writer-A-data"),
            &ConditionalUpload::default(),
        )
        .await
        .unwrap()
    else {
        panic!("expected Uncertain");
    };
    server
        .state
        .lock()
        .unwrap()
        .seed_file("/dav/alice/race.txt", "text/plain", b"writer-B-wins");

    let conflict = scoped
        .reconcile_uncertain(Some(space_id), true)
        .await
        .expect("conflict reconcile");
    assert_eq!(
        conflict[0].resolution,
        ReconcileResolution::ConflictDetected
    );
    assert_eq!(conflict[0].final_state, WalOpState::Failed);
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .items
            .get("/dav/alice/race.txt")
            .unwrap()
            .body,
        b"writer-B-wins"
    );
}

#[tokio::test]
async fn move_and_delete_wire_drops_reconcile_deterministically() {
    let mut state = MockWebDavState::default();
    state.seed_file("/dav/alice/a.txt", "text/plain", b"alpha");
    state.seed_file("/dav/alice/b.txt", "text/plain", b"beta");
    state.seed_file("/dav/alice/c.txt", "text/plain", b"gamma");
    state.drop_next_move_after_apply = true;
    let (server, scoped, space_id, _engine) = setup_webdav_scoped(state).await;

    // 1. MOVE dropped AFTER server moved a.txt -> a-moved.txt
    let SafeOpOutcome::Uncertain { .. } = scoped
        .move_safe(
            space_id,
            "/a.txt",
            "/a-moved.txt",
            OverwritePolicy::Forbid,
            None,
        )
        .await
        .unwrap()
    else {
        panic!("expected Uncertain move");
    };
    let res1 = scoped
        .reconcile_uncertain(Some(space_id), true)
        .await
        .unwrap();
    assert_eq!(res1.len(), 1);
    assert_eq!(res1[0].resolution, ReconcileResolution::AlreadyApplied);
    assert_eq!(server.state.lock().unwrap().move_count, 1);

    // 2. MOVE dropped BEFORE server moved b.txt -> b-moved.txt -> safe retry completes!
    server.state.lock().unwrap().drop_next_move_before_apply = true;
    let SafeOpOutcome::Uncertain { .. } = scoped
        .move_safe(
            space_id,
            "/b.txt",
            "/b-moved.txt",
            OverwritePolicy::Forbid,
            None,
        )
        .await
        .unwrap()
    else {
        panic!("expected Uncertain move");
    };
    let res2 = scoped
        .reconcile_uncertain(Some(space_id), true)
        .await
        .unwrap();
    assert_eq!(res2[0].resolution, ReconcileResolution::RetriedAndCompleted);
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .items
            .contains_key("/dav/alice/b-moved.txt")
    );

    // 3. DELETE dropped AFTER server deleted c.txt -> AlreadyApplied!
    server.state.lock().unwrap().drop_next_delete_after_apply = true;
    let SafeOpOutcome::Uncertain { .. } = scoped
        .delete_safe(space_id, "/c.txt", None, None)
        .await
        .unwrap()
    else {
        panic!("expected Uncertain delete");
    };
    let res3 = scoped
        .reconcile_uncertain(Some(space_id), true)
        .await
        .unwrap();
    assert_eq!(res3[0].resolution, ReconcileResolution::AlreadyApplied);
    assert_eq!(server.state.lock().unwrap().delete_count, 1);
}

#[tokio::test]
async fn delete_wire_drop_refuses_to_clobber_concurrently_recreated_file() {
    let mut state = MockWebDavState::default();
    state.seed_file("/dav/alice/ephemeral.txt", "text/plain", b"old-v1");
    state.drop_next_delete_before_apply = true;
    let (server, scoped, space_id, _engine) = setup_webdav_scoped(state).await;

    let SafeOpOutcome::Uncertain { .. } = scoped
        .delete_safe(space_id, "/ephemeral.txt", None, None)
        .await
        .unwrap()
    else {
        panic!("expected Uncertain delete");
    };

    // Another actor concurrently overwrites /ephemeral.txt with a brand new ETag.
    server.state.lock().unwrap().seed_file(
        "/dav/alice/ephemeral.txt",
        "text/plain",
        b"new-v2-precious",
    );

    // Reconcile MUST detect ETag change and refuse to delete the newer version!
    let res = scoped
        .reconcile_uncertain(Some(space_id), true)
        .await
        .unwrap();
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].resolution, ReconcileResolution::ConflictDetected);
    assert_eq!(res[0].final_state, WalOpState::Failed);
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .items
            .get("/dav/alice/ephemeral.txt")
            .unwrap()
            .body,
        b"new-v2-precious"
    );
}

#[tokio::test]
async fn reconcile_blocks_concurrent_source_change_on_move_and_stale_copy_overwrite() {
    let mut state = MockWebDavState::default();
    state.seed_file("/dav/alice/src.txt", "text/plain", b"src-v1");
    state.seed_file("/dav/alice/copy-src.txt", "text/plain", b"abcdef");
    state.seed_file("/dav/alice/copy-dst.txt", "text/plain", b"123456"); // same size!
    state.drop_next_move_before_apply = true;
    let (server, scoped, space_id, _engine) = setup_webdav_scoped(state).await;

    // 1. MOVE drops before apply, then another writer updates /src.txt -> ConflictDetected!
    let SafeOpOutcome::Uncertain { .. } = scoped
        .move_safe(
            space_id,
            "/src.txt",
            "/dst.txt",
            OverwritePolicy::Allow,
            None,
        )
        .await
        .unwrap()
    else {
        panic!("expected Uncertain move");
    };
    server.state.lock().unwrap().seed_file(
        "/dav/alice/src.txt",
        "text/plain",
        b"src-v2-concurrent",
    );

    let move_res = scoped
        .reconcile_uncertain(Some(space_id), true)
        .await
        .unwrap();
    assert_eq!(move_res.len(), 1);
    assert_eq!(
        move_res[0].resolution,
        ReconcileResolution::ConflictDetected
    );
    assert_eq!(move_res[0].final_state, WalOpState::Failed);
    assert!(
        !server
            .state
            .lock()
            .unwrap()
            .items
            .contains_key("/dav/alice/dst.txt")
    );

    // 2. COPY with Overwrite::Allow onto same-size existing target drops BEFORE apply:
    //    reconcile MUST NOT misclassify unchanged pre-op target ETag as AlreadyApplied!
    server.state.lock().unwrap().drop_next_copy_before_apply = true;
    let SafeOpOutcome::Uncertain { .. } = scoped
        .copy_safe(
            space_id,
            "/copy-src.txt",
            "/copy-dst.txt",
            OverwritePolicy::Allow,
        )
        .await
        .unwrap()
    else {
        panic!("expected Uncertain copy");
    };
    let copy_res = scoped
        .reconcile_uncertain(Some(space_id), true)
        .await
        .unwrap();
    assert_eq!(copy_res.len(), 1);
    assert_eq!(
        copy_res[0].resolution,
        ReconcileResolution::ConflictDetected
    );
    assert_eq!(
        server
            .state
            .lock()
            .unwrap()
            .items
            .get("/dav/alice/copy-dst.txt")
            .unwrap()
            .body,
        b"123456"
    );
}
