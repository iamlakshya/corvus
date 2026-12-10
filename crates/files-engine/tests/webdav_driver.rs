#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use bytes::Bytes;
use core_model::{AccountId, FileNodeKind, FileSpaceKind};
use engine::{DriverError, FilesDriver};
use files_engine::{
    ConditionalUpload, ExtendedFilesDriver, LockRequest, OverwritePolicy, WebDavConfig,
    WebDavDepth, WebDavFilesDriver, validate_same_origin_destination,
};
use tokio::io::AsyncReadExt as _;
use url::Url;

use common::{MockWebDavServer, MockWebDavState, make_ctx, make_loopback_files_transport};

#[tokio::test]
async fn webdav_propfind_multistatus_quota_and_rfc3744_acls() {
    let mut state = MockWebDavState::default();
    state.seed_dir("/dav/alice/docs");
    state.seed_file("/dav/alice/hello.txt", "text/plain", b"hello webdav!");
    let server = MockWebDavServer::start(state).await;

    let driver = WebDavFilesDriver::with_transport(
        WebDavConfig::bearer(server.base_url(), "tok"),
        make_loopback_files_transport(),
    )
    .expect("build WebDavFilesDriver");
    let ctx = make_ctx(AccountId::new_v7());

    // PROPFIND Depth: 0 -> FileSpace with quota & writable ACL
    let spaces = driver.list_spaces(&ctx).await.expect("list_spaces");
    assert_eq!(spaces.len(), 1);
    let sp = &spaces[0];
    assert_eq!(sp.kind, FileSpaceKind::WebDav);
    assert_eq!(sp.root_path, "/dav/alice");
    assert_eq!(sp.quota_used_bytes, Some(2048));
    assert_eq!(sp.quota_total_bytes, Some(2048 + 1_048_576));
    assert!(!sp.read_only);

    // PROPFIND Depth: 1 -> children exclude self and parse dir + file
    let children = driver
        .list_children(&ctx, "/dav/alice", "/")
        .await
        .expect("list_children");
    assert_eq!(children.len(), 2);
    assert!(
        children
            .iter()
            .any(|n| n.full_path == "/docs" && n.kind == FileNodeKind::Directory)
    );
    let hello = children
        .iter()
        .find(|n| n.full_path == "/hello.txt")
        .expect("hello.txt");
    assert_eq!(hello.kind, FileNodeKind::File);
    assert_eq!(hello.size_bytes, 13);
    assert_eq!(hello.mime_type.as_deref(), Some("text/plain"));

    // RFC 3744 read-only ACL flips FileSpace.read_only = true
    server.state.lock().unwrap().root_privileges = vec!["read".to_owned()];
    let ro_spaces = driver.list_spaces(&ctx).await.expect("ro list_spaces");
    assert!(ro_spaces[0].read_only);

    let entries = driver
        .propfind(&ctx, "/hello.txt", WebDavDepth::Zero)
        .await
        .expect("propfind depth 0");
    let privs = entries[0].privileges.as_ref().expect("RFC 3744 ACLs");
    assert!(privs.can_read());
    assert!(!privs.can_write());
    assert!(!privs.can_delete());
}

#[tokio::test]
async fn webdav_lock_if_conditional_put_etag_412_and_unlock() {
    let mut state = MockWebDavState::default();
    let initial_etag = state.seed_file("/dav/alice/spec.md", "text/markdown", b"# v1");
    let server = MockWebDavServer::start(state).await;

    let driver = WebDavFilesDriver::with_transport(
        WebDavConfig::bearer(server.base_url(), "tok"),
        make_loopback_files_transport(),
    )
    .expect("build driver");
    let ctx = make_ctx(AccountId::new_v7());

    // Acquire exclusive write LOCK
    let grant = driver
        .lock(
            &ctx,
            "/spec.md",
            &LockRequest {
                owner: "alice@example.com".to_owned(),
                timeout_secs: 600,
                exclusive: true,
            },
        )
        .await
        .expect("LOCK succeeds");
    assert!(grant.lock_token.starts_with("urn:uuid:mock-lock-"));
    assert!(grant.exclusive);

    // PUT without lock token MUST fail with 423 Locked -> DriverError::Conflict
    let err_locked = driver
        .put_conditional(
            &ctx,
            "/spec.md",
            Bytes::from_static(b"# intruder"),
            &ConditionalUpload::default(),
        )
        .await
        .expect_err("PUT without lock token must be rejected");
    assert!(matches!(err_locked, DriverError::Conflict { .. }));

    // PUT with valid lock token BUT stale ETag MUST fail with 412 PreconditionFailed
    let err_412 = driver
        .put_conditional(
            &ctx,
            "/spec.md",
            Bytes::from_static(b"# stale"),
            &ConditionalUpload {
                content_type: Some("text/markdown".to_owned()),
                if_match_etag: Some("\"stale-etag\"".to_owned()),
                if_none_match_any: false,
                lock_token: Some(grant.lock_token.clone()),
            },
        )
        .await
        .expect_err("stale ETag must yield 412");
    assert!(matches!(err_412, DriverError::PreconditionFailed { .. }));

    // PUT with BOTH matching If-Match ETag AND RFC 4918 `If: (<lock-token>)` succeeds!
    let updated = driver
        .put_conditional(
            &ctx,
            "/spec.md",
            Bytes::from_static(b"# v2 locked update"),
            &ConditionalUpload {
                content_type: Some("text/markdown".to_owned()),
                if_match_etag: Some(initial_etag),
                if_none_match_any: false,
                lock_token: Some(grant.lock_token.clone()),
            },
        )
        .await
        .expect("conditional locked PUT succeeds");
    assert_eq!(updated.size_bytes, 18);

    // UNLOCK releases lock so subsequent unlocked PUT succeeds
    driver
        .unlock(&ctx, "/spec.md", &grant.lock_token)
        .await
        .expect("UNLOCK succeeds");
    let v3 = driver
        .put_conditional(
            &ctx,
            "/spec.md",
            Bytes::from_static(b"# v3 unlocked"),
            &ConditionalUpload::default(),
        )
        .await
        .expect("unlocked PUT succeeds");
    assert_eq!(v3.size_bytes, 13);
}

#[tokio::test]
async fn webdav_mkcol_move_copy_range_download_and_traversal_guards() {
    let mut state = MockWebDavState::default();
    state.seed_file(
        "/dav/alice/draft.txt",
        "text/plain",
        b"0123456789abcdefghijklmnopqrstuvwxyz",
    );
    state.seed_file("/dav/alice/existing.txt", "text/plain", b"keep-me");
    let server = MockWebDavServer::start(state).await;

    let driver = WebDavFilesDriver::with_transport(
        WebDavConfig::bearer(server.base_url(), "tok").with_max_download_bytes(20),
        make_loopback_files_transport(),
    )
    .expect("build driver");
    let ctx = make_ctx(AccountId::new_v7());

    // MKCOL
    let dir = driver
        .mkdir(&ctx, "/dav/alice", "/archive")
        .await
        .expect("MKCOL /archive");
    assert_eq!(dir.kind, FileNodeKind::Directory);

    // Range GET within cap succeeds; full GET exceeding 20-byte cap is rejected!
    let mut range_stream = driver
        .download_range_capped(&ctx, "/dav/alice", "/draft.txt", Some((10, 19)), 20)
        .await
        .expect("Range GET 10..=19");
    let mut slice = Vec::new();
    range_stream.read_to_end(&mut slice).await.unwrap();
    assert_eq!(slice, b"abcdefghij");

    let err_cap = driver
        .download_stream(&ctx, "/dav/alice", "/draft.txt")
        .await;
    assert!(matches!(err_cap, Err(DriverError::InvalidInput { .. })));

    // MOVE with Overwrite: F against existing target returns 412 PreconditionFailed
    let err_overwrite = driver
        .move_node(
            &ctx,
            "/dav/alice",
            "/draft.txt",
            "/existing.txt",
            OverwritePolicy::Forbid,
            None,
        )
        .await
        .expect_err("Overwrite: F must reject collision");
    assert!(matches!(
        err_overwrite,
        DriverError::PreconditionFailed { .. }
    ));

    // COPY to new path, then MOVE to /archive/final.txt
    let copied = driver
        .copy_node(
            &ctx,
            "/dav/alice",
            "/draft.txt",
            "/draft-copy.txt",
            OverwritePolicy::Forbid,
        )
        .await
        .expect("COPY succeeds");
    assert_eq!(copied.full_path, "/draft-copy.txt");

    let moved = driver
        .move_node(
            &ctx,
            "/dav/alice",
            "/draft-copy.txt",
            "/archive/final.txt",
            OverwritePolicy::Forbid,
            None,
        )
        .await
        .expect("MOVE succeeds");
    assert_eq!(moved.full_path, "/archive/final.txt");
    assert!(
        driver
            .stat_node(&ctx, "/dav/alice", "/draft-copy.txt")
            .await
            .unwrap()
            .is_none()
    );

    // Path traversal & NUL rejections
    for evil in [
        "/../bob/secret.txt",
        "/archive/../../etc/passwd",
        "/archive/%2e%2e/secret.txt",
        "/archive/bad\0name.txt",
    ] {
        let err = driver
            .stat_node(&ctx, "/dav/alice", evil)
            .await
            .expect_err("path traversal must be rejected");
        assert!(matches!(err, DriverError::InvalidInput { .. }));
    }

    // Same-origin Destination validation rejects cross-host & root escapes
    let base = Url::parse(&server.base_url()).unwrap();
    let evil_dest = Url::parse("http://evil.example.com/dav/alice/pwn.txt").unwrap();
    assert!(validate_same_origin_destination(&base, &evil_dest, "/dav/alice").is_err());

    // Production SSRF transport unconditionally blocks loopback IP!
    let prod_driver = WebDavFilesDriver::new(WebDavConfig::bearer(server.base_url(), "tok"))
        .expect("construct prod driver");
    let ssrf_err = prod_driver
        .list_spaces(&ctx)
        .await
        .expect_err("SSRF transport must block 127.0.0.1");
    assert!(matches!(ssrf_err, DriverError::InvalidInput { .. }));
}

#[tokio::test]
async fn webdav_blocks_header_injection_cross_origin_href_and_multi_encoded_traversal() {
    let mut state = MockWebDavState::default();
    state.seed_file("/dav/alice/note.txt", "text/plain", b"hello");
    let server = MockWebDavServer::start(state).await;

    let driver = WebDavFilesDriver::with_transport(
        WebDavConfig::bearer(server.base_url(), "tok"),
        make_loopback_files_transport(),
    )
    .expect("build driver");
    let ctx = make_ctx(AccountId::new_v7());

    // 1. RFC 4918 If: lock-token clause injection & CR/LF injection rejected upfront
    for evil_token in [
        "urn:uuid:123>) (<urn:uuid:injected",
        "urn:uuid:123\r\nX-Injected: true",
        "urn:uuid:123 bad-space",
    ] {
        let err = driver
            .put_conditional(
                &ctx,
                "/note.txt",
                Bytes::from_static(b"x"),
                &ConditionalUpload {
                    lock_token: Some(evil_token.to_owned()),
                    ..ConditionalUpload::default()
                },
            )
            .await
            .expect_err("lock token injection must fail");
        assert!(matches!(err, DriverError::InvalidInput { .. }));

        let unlock_err = driver
            .unlock(&ctx, "/note.txt", evil_token)
            .await
            .expect_err("unlock token injection must fail");
        assert!(matches!(unlock_err, DriverError::InvalidInput { .. }));
    }

    // 2. CR/LF in If-Match / Content-Type / LOCK owner and conflicting preconditions rejected
    let crlf_etag = driver
        .put_conditional(
            &ctx,
            "/note.txt",
            Bytes::from_static(b"x"),
            &ConditionalUpload {
                if_match_etag: Some("\"v1\"\r\nX-Evil: 1".to_owned()),
                ..ConditionalUpload::default()
            },
        )
        .await
        .expect_err("CR/LF in If-Match must fail");
    assert!(matches!(crlf_etag, DriverError::InvalidInput { .. }));

    let conflict_cond = driver
        .put_conditional(
            &ctx,
            "/note.txt",
            Bytes::from_static(b"x"),
            &ConditionalUpload {
                if_match_etag: Some("\"v1\"".to_owned()),
                if_none_match_any: true,
                ..ConditionalUpload::default()
            },
        )
        .await
        .expect_err("conflicting preconditions must fail");
    assert!(matches!(conflict_cond, DriverError::InvalidInput { .. }));

    let bad_owner = driver
        .lock(
            &ctx,
            "/note.txt",
            &LockRequest {
                owner: "alice\r\n</d:href>".to_owned(),
                timeout_secs: 60,
                exclusive: true,
            },
        )
        .await
        .expect_err("control chars in LOCK owner must fail");
    assert!(matches!(bad_owner, DriverError::InvalidInput { .. }));

    // 3. Double-encoded traversal, Windows drive prefixes, and self-MOVE rejected
    for evil_path in [
        "/docs/%252e%252e/secret.txt",
        "C:/Windows/win.ini",
        "/C:/Windows/win.ini",
    ] {
        let err = driver
            .stat_node(&ctx, "/dav/alice", evil_path)
            .await
            .expect_err("traversal must fail");
        assert!(matches!(err, DriverError::InvalidInput { .. }));
    }
    let self_move = driver
        .move_node(
            &ctx,
            "/dav/alice",
            "/note.txt",
            "/note.txt",
            OverwritePolicy::Allow,
            None,
        )
        .await
        .expect_err("self-move must fail");
    assert!(matches!(self_move, DriverError::InvalidInput { .. }));

    // 4. Cross-origin absolute <d:href> in PROPFIND multistatus rejected!
    server.state.lock().unwrap().inject_cross_origin_href =
        Some("https://evil.example.com/dav/alice/spoof.txt".to_owned());
    let cross_origin_err = driver
        .list_children(&ctx, "/dav/alice", "/")
        .await
        .expect_err("cross-origin href in multistatus must be rejected");
    assert!(matches!(cross_origin_err, DriverError::InvalidInput { .. }));
}
