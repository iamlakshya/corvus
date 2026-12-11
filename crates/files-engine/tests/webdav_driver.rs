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

#[tokio::test]
async fn webdav_repeated_401_triggers_circuit_breaker_auth_lockout() {
    let state = MockWebDavState {
        expected_auth: Some("Bearer valid-token".to_owned()),
        ..MockWebDavState::default()
    };
    let server = MockWebDavServer::start(state).await;

    let driver = WebDavFilesDriver::with_transport(
        WebDavConfig::bearer(server.base_url(), "invalid-token"),
        make_loopback_files_transport(),
    )
    .expect("build driver");
    let ctx = make_ctx(AccountId::new_v7());

    // First 401 records an auth refusal instead of recording success.
    let first_err = driver
        .list_spaces(&ctx)
        .await
        .expect_err("401 must fail with AuthRequired");
    assert!(matches!(first_err, DriverError::AuthRequired { .. }));

    let breaker = ctx.runtime.circuit_breaker("webdav:127.0.0.1");
    assert!(matches!(
        breaker.check_allowed(),
        Err(runtime_net::NetError::AuthLockedOut { .. })
    ));

    // Subsequent call is immediately short-circuited by AuthLockedOut.
    let second_err = driver
        .list_spaces(&ctx)
        .await
        .expect_err("locked-out breaker must block subsequent call");
    match second_err {
        DriverError::AuthRequired { detail } => {
            assert!(
                detail.contains("authentication locked out"),
                "expected auth lockout detail, got: {detail}"
            );
        }
        other => panic!("expected DriverError::AuthRequired lockout, got {other:?}"),
    }
}

#[tokio::test]
async fn webdav_oauth_post_refresh_401_triggers_auth_lockout() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct AlwaysRejectedOAuth(AtomicUsize);

    #[async_trait::async_trait]
    impl drivers_jmap::JmapTokenProvider for AlwaysRejectedOAuth {
        async fn get_access_token(
            &self,
            _account_key: &str,
            _audience_key: &str,
        ) -> Result<String, runtime_net::NetError> {
            Ok("stale-tok".to_owned())
        }

        async fn refresh_after_rejection(
            &self,
            _account_key: &str,
            _audience_key: &str,
            _rejected_token: &str,
        ) -> Result<String, runtime_net::NetError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok("still-bad-tok".to_owned())
        }
    }

    let state = MockWebDavState {
        expected_auth: Some("Bearer valid-token".to_owned()),
        ..MockWebDavState::default()
    };
    let server = MockWebDavServer::start(state).await;

    let provider = Arc::new(AlwaysRejectedOAuth(AtomicUsize::new(0)));
    let mut cfg = WebDavConfig::bearer(server.base_url(), "unused");
    cfg.auth = files_engine::FilesAuth::OAuth {
        broker: provider.clone(),
        account_key: "acct".to_owned(),
        audience_key: "webdav".to_owned(),
    };
    let driver = WebDavFilesDriver::with_transport(cfg, make_loopback_files_transport())
        .expect("build oauth driver");
    let ctx = make_ctx(AccountId::new_v7());

    let err = driver
        .list_spaces(&ctx)
        .await
        .expect_err("post-refresh 401 must return AuthRequired");
    assert!(matches!(err, DriverError::AuthRequired { .. }));
    assert_eq!(provider.0.load(Ordering::SeqCst), 1);

    // Retry branch must have recorded auth refusal, locking out the endpoint.
    let breaker = ctx.runtime.circuit_breaker("webdav:127.0.0.1");
    assert!(matches!(
        breaker.check_allowed(),
        Err(runtime_net::NetError::AuthLockedOut { .. })
    ));
}

#[test]
fn webdav_xml_enforces_response_count_cap_and_rejects_bad_entities() {
    use files_engine::drivers::webdav_xml::{
        MAX_WEBDAV_RESPONSES, parse_lock_response_xml, parse_multistatus_xml,
    };

    // 1. Unknown XML entity must be rejected as InvalidInput (not echoed verbatim).
    let unknown_entity = br#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href><d:propstat><d:prop><d:displayname>&evil_entity;</d:displayname></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#;
    let err_unknown =
        parse_multistatus_xml(unknown_entity).expect_err("unknown XML entity must be rejected");
    assert!(matches!(err_unknown, DriverError::InvalidInput { .. }));

    let unknown_lock_entity = br#"<?xml version="1.0"?><d:prop xmlns:d="DAV:"><d:lockdiscovery><d:activelock><d:owner>&nope;</d:owner></d:activelock></d:lockdiscovery></d:prop>"#;
    let err_lock_unknown = parse_lock_response_xml(unknown_lock_entity)
        .expect_err("unknown XML entity in LOCK response must be rejected");
    assert!(matches!(err_lock_unknown, DriverError::InvalidInput { .. }));

    // 2. Invalid character references (out-of-range / surrogate / non-numeric) must fail with InvalidInput.
    for bad_char_ref in [
        "&#x110000;", // above Unicode max
        "&#xD800;",   // UTF-16 surrogate
        "&#99999999;",
        "&#xZZ;",
    ] {
        let xml = format!(
            r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href><d:propstat><d:prop><d:displayname>{bad_char_ref}</d:displayname></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#
        );
        let err = parse_multistatus_xml(xml.as_bytes())
            .expect_err("invalid character reference must be rejected");
        assert!(
            matches!(err, DriverError::InvalidInput { .. }),
            "expected InvalidInput for '{bad_char_ref}', got {err:?}"
        );
    }

    // Valid numeric character ref & standard XML entities still decode properly.
    let valid_xml = br#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href><d:propstat><d:prop><d:displayname>A &#x26; B &lt;C&gt; &quot;D&quot; &apos;E&apos;</d:displayname></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#;
    let parsed = parse_multistatus_xml(valid_xml).expect("valid entities must parse");
    assert_eq!(parsed.len(), 1);
    assert_eq!(
        parsed[0].display_name.as_deref(),
        Some("A & B <C> \"D\" 'E'")
    );

    // 3. Response-count cap (MAX_WEBDAV_RESPONSES) rejects payloads with > 100,000 responses
    // even when total XML byte size is well below MAX_WEBDAV_XML_BYTES (16 MiB).
    let item = "<response><href>/</href></response>";
    let mut big_xml = String::with_capacity(64 + item.len() * (MAX_WEBDAV_RESPONSES + 1));
    big_xml.push_str("<multistatus>");
    for _ in 0..=MAX_WEBDAV_RESPONSES {
        big_xml.push_str(item);
    }
    big_xml.push_str("</multistatus>");
    let err_cap = parse_multistatus_xml(big_xml.as_bytes())
        .expect_err("response count exceeding MAX_WEBDAV_RESPONSES must fail");
    assert!(matches!(err_cap, DriverError::InvalidInput { .. }));
}
