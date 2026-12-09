#![forbid(unsafe_code)]

use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use blob_cas::{
    CasBackend, CasError, LocalPosixCas, ObjectStoreCas, S3CasConfig, Sha256Digest,
    compute_sha256_bytes,
};
use bytes::Bytes;
use futures::TryStreamExt;
use object_store::PutPayload;
use object_store::path::Path as ObjectPath;
use secrecy::SecretString;
use tokio::fs;
use tokio::io::AsyncReadExt;

fn deterministic_payload(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        // Simple xorshift64* for deterministic non-compressible test bytes.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let next = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push((next >> 56) as u8);
    }
    out
}

async fn count_dir_entries(dir: &std::path::Path) -> usize {
    let mut rd = fs::read_dir(dir).await.expect("read dir");
    let mut count = 0usize;
    while rd.next_entry().await.expect("next entry").is_some() {
        count += 1;
    }
    count
}

#[test]
fn digest_rejects_uppercase_short_long_and_path_traversal() {
    let valid = compute_sha256_bytes(b"corvus").to_hex();
    let uppercase = valid.to_uppercase();

    let invalid_inputs = [
        "",
        "abcd",
        &valid[..63],
        &format!("{valid}0"),
        &uppercase,
        "../../etc/passwd",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/../",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/aa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\aa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\0aa",
        " aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    ];

    for bad in invalid_inputs {
        let err = Sha256Digest::from_hex(bad).expect_err("must reject invalid digest");
        assert!(matches!(err, CasError::InvalidDigest(_)), "bad={bad:?}");

        let json = serde_json::to_string(bad).expect("serialize bad string");
        assert!(
            serde_json::from_str::<Sha256Digest>(&json).is_err(),
            "serde must reject bad={bad:?}"
        );
    }
}

#[test]
fn digest_accepts_valid_lowercase_hex_and_fanout_paths() {
    let digest = compute_sha256_bytes(b"hello corvus cas");
    let hex_str = digest.to_hex();
    assert_eq!(hex_str.len(), 64);

    let parsed: Sha256Digest = hex_str.parse().expect("valid lowercase sha256");
    assert_eq!(parsed, digest);
    assert_eq!(parsed.as_bytes(), digest.as_bytes());

    let (p1, p2) = parsed.fanout_prefix();
    assert_eq!(p1, &hex_str[0..2]);
    assert_eq!(p2, &hex_str[2..4]);
    assert_eq!(parsed.relative_path(), format!("{p1}/{p2}/{hex_str}"));

    let json = serde_json::to_string(&parsed).expect("serialize");
    let roundtrip: Sha256Digest = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(roundtrip, parsed);
}

#[tokio::test]
async fn posix_cas_multi_mb_streaming_and_deduplication() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = LocalPosixCas::open(tmp.path()).await.expect("open cas");

    // 3.2 MiB payload (> 50 chunks of 64 KiB).
    let payload = deterministic_payload(3 * 1024 * 1024 + 200_000, 0xCAFE_BABE_1234_5678);
    let expected_digest = compute_sha256_bytes(&payload);

    let first = cas
        .put_reader(Cursor::new(payload.clone()), 10 * 1024 * 1024)
        .await
        .expect("first put");
    assert_eq!(first.digest, expected_digest);
    assert_eq!(first.size_bytes, payload.len() as u64);
    assert!(!first.deduplicated);

    // Verify 2-level fanout path <root>/ab/cd/<sha256> and clean staging dir.
    let blob_path = cas.blob_path(&expected_digest);
    assert!(blob_path.exists());
    assert!(
        blob_path
            .to_string_lossy()
            .ends_with(&expected_digest.relative_path())
    );
    assert_eq!(count_dir_entries(cas.staging_dir()).await, 0);

    // Second upload of the same content must deduplicate cleanly.
    let second = cas
        .put_reader(payload.as_slice(), 10 * 1024 * 1024)
        .await
        .expect("second put");
    assert_eq!(second.digest, expected_digest);
    assert_eq!(second.size_bytes, payload.len() as u64);
    assert!(second.deduplicated);
    assert_eq!(count_dir_entries(cas.staging_dir()).await, 0);

    // Stream back via get_reader and verify byte-exact equality.
    let mut reader = cas.get_reader(&expected_digest).await.expect("get_reader");
    let mut streamed = Vec::with_capacity(payload.len());
    reader
        .read_to_end(&mut streamed)
        .await
        .expect("read_to_end");
    assert_eq!(streamed, payload);

    let fetched = cas.get_bytes(&expected_digest).await.expect("get_bytes");
    assert_eq!(fetched.as_ref(), payload.as_slice());
}

#[tokio::test]
async fn posix_cas_empty_blob_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = LocalPosixCas::open(tmp.path()).await.expect("open cas");

    let meta = cas
        .put_reader(Cursor::new(Vec::<u8>::new()), 1024)
        .await
        .expect("put empty");
    assert_eq!(
        meta.digest.to_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(meta.size_bytes, 0);
    assert!(!meta.deduplicated);
    assert!(cas.exists(&meta.digest).await.expect("exists"));
    assert!(cas.get_bytes(&meta.digest).await.expect("get").is_empty());
}

#[tokio::test]
async fn posix_cas_max_bytes_exact_boundary_succeeds() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = LocalPosixCas::open(tmp.path()).await.expect("open cas");

    let payload = deterministic_payload(128 * 1024, 0x1111_2222);
    let meta = cas
        .put_reader(payload.as_slice(), payload.len() as u64)
        .await
        .expect("exact limit should succeed");
    assert_eq!(meta.size_bytes, payload.len() as u64);
    assert!(cas.exists(&meta.digest).await.expect("exists"));
}

#[tokio::test]
async fn posix_cas_max_bytes_overflow_aborts_and_cleans_staging() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = LocalPosixCas::open(tmp.path()).await.expect("open cas");

    let payload = deterministic_payload(512 * 1024, 0xDEAD_BEEF);
    let expected_digest = compute_sha256_bytes(&payload);

    let err = cas
        .put_reader(payload.as_slice(), 200_000)
        .await
        .expect_err("must reject overflow");
    assert!(matches!(
        err,
        CasError::MaxSizeExceeded {
            limit_bytes: 200_000
        }
    ));

    assert!(!cas.exists(&expected_digest).await.expect("exists"));
    assert_eq!(
        count_dir_entries(cas.staging_dir()).await,
        0,
        "staging file must be cleaned up after overflow abort"
    );
}

#[tokio::test]
async fn posix_cas_exists_delete_and_not_found_semantics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = LocalPosixCas::open(tmp.path()).await.expect("open cas");

    let missing = compute_sha256_bytes(b"never stored");
    assert!(!cas.exists(&missing).await.expect("exists"));
    assert!(!cas.delete(&missing).await.expect("delete missing"));
    assert!(matches!(
        cas.get_reader(&missing).await,
        Err(CasError::BlobNotFound(d)) if d == missing
    ));
    assert!(matches!(
        cas.get_bytes(&missing).await,
        Err(CasError::BlobNotFound(d)) if d == missing
    ));

    let meta = cas
        .put_bytes(Bytes::from_static(b"ephemeral"), 1024)
        .await
        .expect("put");
    assert!(cas.exists(&meta.digest).await.expect("exists"));
    assert!(cas.delete(&meta.digest).await.expect("delete existing"));
    assert!(!cas.delete(&meta.digest).await.expect("delete again"));
    assert!(!cas.exists(&meta.digest).await.expect("exists after delete"));
}

#[tokio::test]
async fn posix_cas_verify_blob_detects_bitrot_corruption() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = LocalPosixCas::open(tmp.path()).await.expect("open cas");

    let payload = b"important email attachment payload";
    let meta = cas.put_reader(payload.as_slice(), 4096).await.expect("put");
    assert_eq!(
        cas.verify_blob(&meta.digest).await.expect("verify intact"),
        payload.len() as u64
    );

    // Corrupt a single byte on disk.
    let path = cas.blob_path(&meta.digest);
    let mut on_disk = fs::read(&path).await.expect("read blob");
    on_disk[0] ^= 0xFF;
    fs::write(&path, on_disk).await.expect("corrupt blob");

    let err = cas
        .verify_blob(&meta.digest)
        .await
        .expect_err("must detect corruption");
    assert!(matches!(
        err,
        CasError::IntegrityMismatch { expected, actual }
            if expected == meta.digest && actual != meta.digest
    ));
}

#[tokio::test]
async fn posix_cas_sweep_orphaned_staging_removes_stale_and_retains_fresh() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = LocalPosixCas::open(tmp.path()).await.expect("open cas");

    let orphan_a = cas.staging_dir().join("tmp-crash-a");
    let orphan_b = cas.staging_dir().join("tmp-crash-b");
    let unrelated = cas.staging_dir().join("keep-me.note");

    fs::write(&orphan_a, vec![1u8; 100]).await.expect("write a");
    fs::write(&orphan_b, vec![2u8; 250]).await.expect("write b");
    fs::write(&unrelated, b"ignore").await.expect("write note");

    // With a 60-second threshold, freshly written files must be retained.
    let first_sweep = cas
        .sweep_orphaned_staging(Duration::from_secs(60))
        .await
        .expect("first sweep");
    assert_eq!(first_sweep.removed_files, 0);
    assert_eq!(first_sweep.reclaimed_bytes, 0);
    assert_eq!(first_sweep.retained_files, 2);

    // With a zero threshold, all tmp-* orphans are reclaimed while non-tmp files remain untouched.
    let second_sweep = cas
        .sweep_orphaned_staging(Duration::ZERO)
        .await
        .expect("second sweep");
    assert_eq!(second_sweep.removed_files, 2);
    assert_eq!(second_sweep.reclaimed_bytes, 350);
    assert_eq!(second_sweep.retained_files, 0);
    assert!(!orphan_a.exists());
    assert!(!orphan_b.exists());
    assert!(unrelated.exists());
}

#[tokio::test]
async fn posix_cas_concurrent_identical_puts_succeed_cleanly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = Arc::new(LocalPosixCas::open(tmp.path()).await.expect("open cas"));

    let payload = Arc::new(deterministic_payload(256 * 1024, 0x9988_7766));
    let expected_digest = compute_sha256_bytes(&payload);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let cas_clone = Arc::clone(&cas);
        let data_clone = Arc::clone(&payload);
        handles.push(tokio::spawn(async move {
            cas_clone
                .put_reader(Cursor::new((*data_clone).clone()), 1024 * 1024)
                .await
        }));
    }

    for handle in handles {
        let meta = handle.await.expect("join").expect("concurrent put");
        assert_eq!(meta.digest, expected_digest);
        assert_eq!(meta.size_bytes, payload.len() as u64);
    }

    assert_eq!(
        cas.verify_blob(&expected_digest).await.expect("verify"),
        payload.len() as u64
    );
    assert_eq!(count_dir_entries(cas.staging_dir()).await, 0);
}

#[tokio::test]
async fn object_store_cas_in_memory_parity_with_posix() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let posix: Arc<dyn CasBackend> =
        Arc::new(LocalPosixCas::open(tmp.path()).await.expect("open posix"));
    let mem_cas = ObjectStoreCas::in_memory();
    let mem: Arc<dyn CasBackend> = Arc::new(mem_cas.clone());

    let payload = deterministic_payload(192 * 1024, 0xABCD_EF01);
    let expected_digest = compute_sha256_bytes(&payload);

    for backend in [&posix, &mem] {
        assert!(!backend.exists(&expected_digest).await.expect("exists 0"));

        let first = backend
            .put_stream(Box::pin(Cursor::new(payload.clone())), 1024 * 1024)
            .await
            .expect("put 1");
        assert_eq!(first.digest, expected_digest);
        assert_eq!(first.size_bytes, payload.len() as u64);
        assert!(!first.deduplicated);

        let second = backend
            .put_stream(Box::pin(Cursor::new(payload.clone())), 1024 * 1024)
            .await
            .expect("put 2");
        assert_eq!(second.digest, expected_digest);
        assert!(second.deduplicated);

        assert!(backend.exists(&expected_digest).await.expect("exists 1"));

        let mut reader = backend
            .get_reader(&expected_digest)
            .await
            .expect("get_reader");
        let mut read_back = Vec::new();
        reader.read_to_end(&mut read_back).await.expect("read");
        assert_eq!(read_back, payload);

        let bytes = backend
            .get_bytes(&expected_digest)
            .await
            .expect("get_bytes");
        assert_eq!(bytes.as_ref(), payload.as_slice());

        assert_eq!(
            backend.verify_blob(&expected_digest).await.expect("verify"),
            payload.len() as u64
        );

        assert!(backend.delete(&expected_digest).await.expect("delete 1"));
        assert!(!backend.delete(&expected_digest).await.expect("delete 2"));
        assert!(matches!(
            backend.get_reader(&expected_digest).await,
            Err(CasError::BlobNotFound(d)) if d == expected_digest
        ));

        // Verify put_bytes is also callable through dynamic CasBackend dispatch.
        let small = backend
            .put_bytes(Bytes::from_static(b"dyn-put-bytes"), 1024)
            .await
            .expect("dyn put_bytes");
        assert_eq!(small.size_bytes, 13);
        assert!(backend.delete(&small.digest).await.expect("delete small"));
    }

    // Verify canonical key prefix format `blobs/ab/cd/<sha256>`.
    let obj_path = mem_cas.object_path(&expected_digest);
    assert_eq!(
        obj_path.as_ref(),
        format!("blobs/{}", expected_digest.relative_path())
    );
}

#[tokio::test]
async fn object_store_cas_multipart_streaming_upload_dedup_and_cleanup() {
    let cas = ObjectStoreCas::in_memory()
        .with_multipart_chunk_size(64 * 1024)
        .expect("set chunk size");

    // 320 KiB -> 5 multipart parts of 64 KiB, exercising staging -> copy_if_not_exists -> delete.
    let payload = deterministic_payload(320 * 1024, 0x55AA_55AA);
    let expected_digest = compute_sha256_bytes(&payload);

    let first = cas
        .put_reader(payload.as_slice(), 1024 * 1024)
        .await
        .expect("multipart put 1");
    assert_eq!(first.digest, expected_digest);
    assert_eq!(first.size_bytes, payload.len() as u64);
    assert!(!first.deduplicated);

    // Ensure no staging objects remain in object_store.
    let staging_prefix = ObjectPath::from("blobs/.staging");
    let remaining_staging: Vec<_> = cas
        .inner_store()
        .list(Some(&staging_prefix))
        .try_collect()
        .await
        .expect("list staging");
    assert!(remaining_staging.is_empty());

    // Second multipart upload of identical content deduplicates and leaves zero staging files.
    let second = cas
        .put_reader(payload.as_slice(), 1024 * 1024)
        .await
        .expect("multipart put 2");
    assert!(second.deduplicated);
    assert_eq!(second.digest, expected_digest);

    let mut reader = cas.get_reader(&expected_digest).await.expect("get_reader");
    let mut streamed = Vec::new();
    reader.read_to_end(&mut streamed).await.expect("read");
    assert_eq!(streamed, payload);
}

#[tokio::test]
async fn object_store_cas_multipart_max_bytes_overflow_aborts_cleanly() {
    let cas = ObjectStoreCas::in_memory()
        .with_multipart_chunk_size(64 * 1024)
        .expect("set chunk size");

    let payload = deterministic_payload(256 * 1024, 0x7777_8888);
    let err = cas
        .put_reader(payload.as_slice(), 150_000)
        .await
        .expect_err("must abort multipart on overflow");
    assert!(matches!(
        err,
        CasError::MaxSizeExceeded {
            limit_bytes: 150_000
        }
    ));

    let all_objects: Vec<_> = cas
        .inner_store()
        .list(None)
        .try_collect()
        .await
        .expect("list all");
    assert!(
        all_objects.is_empty(),
        "aborted multipart upload must not leave objects behind"
    );
}

#[tokio::test]
async fn object_store_cas_local_filesystem_backend_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = ObjectStoreCas::from_local_fs(tmp.path()).expect("local fs object store");

    let payload = deterministic_payload(96 * 1024, 0x4242_4242);
    let meta = cas
        .put_reader(payload.as_slice(), 512 * 1024)
        .await
        .expect("put");
    assert_eq!(meta.size_bytes, payload.len() as u64);

    let fetched = cas.get_bytes(&meta.digest).await.expect("get");
    assert_eq!(fetched.as_ref(), payload.as_slice());
    assert!(cas.delete(&meta.digest).await.expect("delete"));
    assert!(!cas.exists(&meta.digest).await.expect("exists"));
}

#[test]
fn object_store_cas_s3_config_builder_and_validation() {
    let valid_cfg = S3CasConfig {
        bucket: "corvus-blobs".to_owned(),
        region: "auto".to_owned(),
        endpoint: Some("http://127.0.0.1:9000".to_owned()),
        access_key_id: Some("minioadmin".to_owned()),
        secret_access_key: Some(SecretString::from("super-secret-minio-key".to_owned())),
        allow_http: true,
        virtual_hosted_style_request: false,
        key_prefix: "/blobs/".to_owned(),
    };

    let debug_text = format!("{valid_cfg:?}");
    assert!(!debug_text.contains("super-secret-minio-key"));
    assert!(!debug_text.contains("minioadmin"));

    let s3_cas = ObjectStoreCas::from_s3_config(valid_cfg).expect("build s3 cas");
    assert_eq!(s3_cas.prefix(), "blobs");

    let empty_bucket = S3CasConfig {
        bucket: "   ".to_owned(),
        region: "us-east-1".to_owned(),
        endpoint: None,
        access_key_id: None,
        secret_access_key: None,
        allow_http: false,
        virtual_hosted_style_request: false,
        key_prefix: "blobs".to_owned(),
    };
    assert!(matches!(
        ObjectStoreCas::from_s3_config(empty_bucket),
        Err(CasError::InvalidConfig(_))
    ));

    let bad_prefix = S3CasConfig {
        bucket: "corvus-blobs".to_owned(),
        region: "us-east-1".to_owned(),
        endpoint: None,
        access_key_id: None,
        secret_access_key: None,
        allow_http: false,
        virtual_hosted_style_request: false,
        key_prefix: "../escape".to_owned(),
    };
    assert!(matches!(
        ObjectStoreCas::from_s3_config(bad_prefix),
        Err(CasError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn object_store_cas_sweep_orphaned_staging_reclaims_stale_objects() {
    let cas = ObjectStoreCas::in_memory();
    let orphan_path = ObjectPath::from("blobs/.staging/tmp-abandoned-upload");
    let unrelated_path = ObjectPath::from("blobs/.staging/keep-me.note");
    cas.inner_store()
        .put(&orphan_path, PutPayload::from(Bytes::from(vec![9u8; 512])))
        .await
        .expect("seed orphan");
    cas.inner_store()
        .put(
            &unrelated_path,
            PutPayload::from(Bytes::from_static(b"note")),
        )
        .await
        .expect("seed unrelated");

    let report = cas
        .sweep_orphaned_staging(Duration::ZERO)
        .await
        .expect("sweep");
    assert_eq!(report.removed_files, 1);
    assert_eq!(report.reclaimed_bytes, 512);
    assert_eq!(report.retained_files, 0);
    assert!(cas.inner_store().head(&orphan_path).await.is_err());
    assert!(cas.inner_store().head(&unrelated_path).await.is_ok());
}

#[tokio::test]
async fn posix_cas_cancelled_put_future_cleans_staging_via_drop_guard() {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    struct StallingReader {
        sent_first: bool,
    }

    impl AsyncRead for StallingReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if !self.sent_first {
                self.sent_first = true;
                buf.put_slice(b"partial-in-flight-chunk");
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let cas = LocalPosixCas::open(tmp.path()).await.expect("open cas");

    let timed_out = tokio::time::timeout(
        Duration::from_millis(50),
        cas.put_reader(StallingReader { sent_first: false }, 1024),
    )
    .await;
    assert!(timed_out.is_err(), "upload should time out and drop future");

    assert_eq!(
        count_dir_entries(cas.staging_dir()).await,
        0,
        "StagingFileGuard::drop must clean up staging file when put future is cancelled"
    );
}
