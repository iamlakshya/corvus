#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use bytes::Bytes;
use core_model::{
    AccountId, CloudShareProvider, CorvusError, FileNodeKind, FileSpaceKind, PermissionPreset,
    PolicyLayer,
};
use engine::{FilesDriver, ShareLinkRequest};
use files_engine::{
    ConditionalUpload, ExtendedFilesDriver, JmapFileNodeQuery, JmapFilesConfig, JmapFilesDriver,
    OverwritePolicy, ScopedFiles,
};
use tokio::io::AsyncReadExt as _;

use common::{
    MockJmapFilesServer, MockJmapFilesState, build_test_engine, make_ctx,
    make_loopback_jmap_transport, make_principal,
};

#[tokio::test]
async fn jmap_filenode_changes_upload_download_move_dedup_copy_and_share() {
    let server = MockJmapFilesServer::start(MockJmapFilesState::default()).await;
    let driver = Arc::new(
        JmapFilesDriver::with_transport(
            JmapFilesConfig::bearer(server.session_url(), "jmap-files-token"),
            make_loopback_jmap_transport(),
        )
        .expect("build JmapFilesDriver"),
    );

    let ctx = make_ctx(AccountId::new_v7());

    // 1. Session discovery + list_spaces
    let spaces = driver.list_spaces(&ctx).await.expect("list_spaces");
    assert_eq!(spaces.len(), 1);
    assert_eq!(spaces[0].kind, FileSpaceKind::Jmap);
    assert_eq!(spaces[0].name, "Alice JMAP Drive");
    assert!(driver.capabilities().supports_share_links);

    // 2. list_children & FileNode/query
    let root_children = driver.list_children(&ctx, "/", "/").await.expect("root");
    assert_eq!(root_children.len(), 1);
    assert_eq!(root_children[0].name, "Projects");
    assert_eq!(root_children[0].kind, FileNodeKind::Directory);

    let queried = driver
        .query_nodes(
            &ctx,
            &JmapFileNodeQuery {
                name: Some("readme.txt".to_owned()),
                ..JmapFileNodeQuery::default()
            },
        )
        .await
        .expect("FileNode/query");
    assert_eq!(queried, vec!["fn-file-1".to_owned()]);

    // 3. Create folder + upload blob via uploadUrl + FileNode/set
    let dir = driver
        .mkdir(&ctx, "/", "/Projects/Q4")
        .await
        .expect("mkdir Q4");
    assert_eq!(dir.full_path, "/Projects/Q4");

    let uploaded = driver
        .upload_bytes_conditional(
            &ctx,
            "/",
            "/Projects/Q4/budget.csv",
            Bytes::from_static(b"dept,amount\neng,120000\n"),
            &ConditionalUpload {
                content_type: Some("text/csv".to_owned()),
                ..ConditionalUpload::default()
            },
        )
        .await
        .expect("upload budget.csv");
    assert_eq!(uploaded.size_bytes, 23);
    assert_eq!(server.state.lock().unwrap().upload_count, 1);

    // 4. Streaming download via downloadUrl
    let mut stream = driver
        .download_stream(&ctx, "/", "/Projects/Q4/budget.csv")
        .await
        .expect("download_stream");
    let mut downloaded = Vec::new();
    stream.read_to_end(&mut downloaded).await.unwrap();
    assert_eq!(downloaded, b"dept,amount\neng,120000\n");

    // 5. blobId-dedup COPY reuses existing blob with ZERO extra uploadUrl POST!
    let copied = driver
        .copy_node(
            &ctx,
            "/",
            "/Projects/Q4/budget.csv",
            "/Projects/Q4/budget-copy.csv",
            OverwritePolicy::Forbid,
        )
        .await
        .expect("dedup copy");
    assert_eq!(copied.full_path, "/Projects/Q4/budget-copy.csv");
    assert_eq!(server.state.lock().unwrap().upload_count, 1);

    // 6. Move / rename via FileNode/set update
    let moved = driver
        .move_node(
            &ctx,
            "/",
            "/Projects/Q4/budget-copy.csv",
            "/Projects/budget-final.csv",
            OverwritePolicy::Forbid,
            None,
        )
        .await
        .expect("move/rename");
    assert_eq!(moved.full_path, "/Projects/budget-final.csv");

    // 7. FileNode/changes delta sync + cannotCalculateChanges graceful fallback!
    let delta = driver
        .sync_changes(&ctx, Some("s1"), None)
        .await
        .expect("FileNode/changes delta");
    assert!(!delta.full_resync);
    assert!(!delta.upserted.is_empty());

    server.state.lock().unwrap().force_cannot_calculate_changes = true;
    let resync = driver
        .sync_changes(&ctx, Some("expired-state"), None)
        .await
        .expect("cannotCalculateChanges fallback");
    assert!(resync.full_resync);
    assert!(resync.upserted.len() >= 4);

    // 8. VerifiedOutbound<ShareLinkRequest> through ScopedFiles (FILES_SHARE enforced!)
    let (engine, _mem, account, human_principal) =
        build_test_engine(Some(Arc::clone(&driver) as Arc<dyn FilesDriver>)).await;
    let ws_human = engine.scope(&human_principal);
    let scoped = ScopedFiles::open(&ws_human, account.id)
        .await
        .expect("open ScopedFiles")
        .with_extended_driver(Arc::clone(&driver) as Arc<dyn ExtendedFilesDriver>);
    let synced_spaces = scoped.list_spaces().await.expect("list_spaces");
    let jmap_space = synced_spaces
        .iter()
        .find(|s| s.kind == FileSpaceKind::Jmap)
        .expect("jmap space");

    let link = scoped
        .create_share_link(ShareLinkRequest {
            space_id: jmap_space.id,
            node_id: moved.id,
            filename: "budget-final.csv".to_owned(),
            expires_at: None,
            password: Some("s3cr3t".to_owned()),
        })
        .await
        .expect("create_share_link via VerifiedOutbound");
    assert_eq!(link.provider, CloudShareProvider::Jmap);
    assert!(link.password_protected);
    assert!(link.url.contains("/share/shr-jmap-"));

    // Read-only principal MUST be denied FILES_SHARE by GuardrailGate!
    let ro_principal = make_principal(
        "reader",
        PolicyLayer::from_preset(PermissionPreset::ReadOnly),
    );
    let ws_ro = engine.scope(&ro_principal);
    let scoped_ro = ScopedFiles::open(&ws_ro, account.id)
        .await
        .expect("open ro")
        .with_extended_driver(Arc::clone(&driver) as Arc<dyn ExtendedFilesDriver>);
    let denied = scoped_ro
        .create_share_link(ShareLinkRequest {
            space_id: jmap_space.id,
            node_id: moved.id,
            filename: "budget-final.csv".to_owned(),
            expires_at: None,
            password: None,
        })
        .await
        .expect_err("read-only principal cannot mint share link");
    assert!(matches!(denied, CorvusError::PolicyDenied { .. }));

    // Revoke share link
    assert!(scoped.revoke_share_link(&link.id).await.unwrap());
    assert!(server.state.lock().unwrap().shares.is_empty());

    // Destroy node
    driver
        .delete_node(&ctx, "/", "/Projects/budget-final.csv")
        .await
        .expect("destroy node");
    assert!(
        driver
            .stat_node(&ctx, "/", "/Projects/budget-final.csv")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn jmap_filenode_zero_retry_on_503_quarantines_traversal_names_and_guards_ranges() {
    use engine::DriverError;
    use files_engine::{SafeOpOutcome, WalOpState};
    use serde_json::json;

    let server = MockJmapFilesServer::start(MockJmapFilesState::default()).await;
    let driver = Arc::new(
        JmapFilesDriver::with_transport(
            JmapFilesConfig::bearer(server.session_url(), "jmap-files-token"),
            make_loopback_jmap_transport(),
        )
        .expect("build JmapFilesDriver"),
    );

    let (engine, _mem, account, principal) =
        build_test_engine(Some(Arc::clone(&driver) as Arc<dyn FilesDriver>)).await;
    let ws = engine.scope(&principal);
    let scoped = ScopedFiles::open(&ws, account.id)
        .await
        .expect("open ScopedFiles")
        .with_extended_driver(Arc::clone(&driver) as Arc<dyn ExtendedFilesDriver>);
    let jmap_space = scoped
        .list_spaces()
        .await
        .expect("list_spaces")
        .into_iter()
        .find(|s| s.kind == FileSpaceKind::Jmap)
        .expect("jmap space");

    // 1. Ambiguous HTTP 503 on FileNode/set MUST NOT blindly retry and MUST park Uncertain!
    server.state.lock().unwrap().fail_next_set_with_503 = true;
    server.state.lock().unwrap().set_call_count = 0;
    let outcome = scoped
        .upload_safe(
            jmap_space.id,
            "/Projects/critical.txt",
            Bytes::from_static(b"do-not-double-write"),
            &ConditionalUpload::default(),
        )
        .await
        .expect("503 on FileNode/set must park Uncertain");
    let SafeOpOutcome::Uncertain { wal } = outcome else {
        panic!("expected SafeOpOutcome::Uncertain on FileNode/set 503");
    };
    assert_eq!(wal.state, WalOpState::Uncertain);
    assert_eq!(
        server.state.lock().unwrap().set_call_count,
        1,
        "FileNode/set MUST perform ZERO retries on ambiguous 503"
    );

    // 2. Untrusted remote node with dot-segment traversal name is quarantined from list_children!
    server.state.lock().unwrap().nodes.insert(
        "fn-evil".to_owned(),
        json!({
            "id": "fn-evil",
            "parentId": "fn-dir-1",
            "blobId": "b-initial",
            "size": 17,
            "name": "../escape.txt",
            "type": "text/plain"
        }),
    );
    let ctx = make_ctx(account.id);
    let children = driver.list_children(&ctx, "/", "/Projects").await.unwrap();
    assert!(
        children.iter().all(|n| !n.name.contains("..")),
        "untrusted remote traversal node name must never be exposed"
    );

    // 3. Range download slices cleanly without prefix OOM, and self-move is rejected!
    let mut range_reader = driver
        .download_range_capped(&ctx, "/", "/Projects/readme.txt", Some((8, 11)), 8)
        .await
        .expect("range download");
    let mut slice = Vec::new();
    range_reader.read_to_end(&mut slice).await.unwrap();
    assert_eq!(slice, b"jmap");

    let self_move = driver
        .move_node(
            &ctx,
            "/",
            "/Projects/readme.txt",
            "/Projects/readme.txt",
            OverwritePolicy::Allow,
            None,
        )
        .await
        .expect_err("self-move must be rejected");
    assert!(matches!(self_move, DriverError::InvalidInput { .. }));

    // 4. Non-HTTP(S) share URL from compromised server is rejected!
    server.state.lock().unwrap().override_share_url = Some("javascript:alert(1)".to_owned());
    let bad_share = scoped
        .create_share_link(ShareLinkRequest {
            space_id: jmap_space.id,
            node_id: children[0].id,
            filename: "readme.txt".to_owned(),
            expires_at: None,
            password: None,
        })
        .await;
    assert!(bad_share.is_err());
}
