#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::io::{Cursor, Write};
use std::sync::Arc;

use blob_cas::{KeyringVault, LocalPosixCas};
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ConnectedAccount, Container, ContainerId, ContainerKind,
    PermissionPreset, PermissionSet, PolicyLayer, StandardContainerRole,
};
use migration_snapshots::{
    ImportOptions, MboxrdReader, MigrationError, SnapshotManifest, ZipImportLimits,
    discover_thunderbird_mboxes, export_snapshot, import_eml_directory, import_emlx_directory,
    import_maildir, import_zip_archive, parse_emlx_bytes, parse_k9s_settings, restore_snapshot,
    validate_zip_entry_path, verify_snapshot,
};
use sha2::{Digest, Sha256};
use storage_core::StorageBundle;
use storage_sqlite::SqliteStorage;
use tempfile::TempDir;
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

struct TestEnv {
    _tmp: TempDir,
    bundle: StorageBundle,
    account_id: AccountId,
    inbox_id: ContainerId,
}

async fn setup_env() -> TestEnv {
    let tmp = TempDir::new().unwrap();
    let sqlite = SqliteStorage::open_handle("sqlite::memory:").await.unwrap();
    let cas = Arc::new(LocalPosixCas::open(tmp.path().join("blobs")).await.unwrap());
    let vault = Arc::new(KeyringVault::from_raw_keys("k1", [0x22u8; 32], HashMap::new()).unwrap());
    let bundle = sqlite.into_bundle(vault, cas);

    let now = Utc::now();
    let account_id = AccountId::new_v7();
    let inbox_id = ContainerId::new_v7();

    bundle
        .accounts
        .upsert_account(&ConnectedAccount {
            id: account_id,
            display_name: "Sec Test".to_owned(),
            primary_email: "sec@corvus.example".to_owned(),
            provider_hint: Some("local".to_owned()),
            status: AccountStatus::Active,
            policy: PolicyLayer::from_preset(PermissionPreset::Standard),
            grant_ceiling: PermissionSet::all(),
            profile_ids: Vec::new(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    bundle
        .mail
        .upsert_container(&Container {
            id: inbox_id,
            account_id,
            parent_id: None,
            name: "Inbox".to_owned(),
            full_path: "INBOX".to_owned(),
            kind: ContainerKind::Folder,
            role: Some(StandardContainerRole::Inbox),
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: None,
            total_messages: 0,
            unread_messages: 0,
        })
        .await
        .unwrap();

    TestEnv {
        _tmp: tmp,
        bundle,
        account_id,
        inbox_id,
    }
}

#[tokio::test]
async fn zip_importer_rejects_symlinks_entry_count_cap_and_total_byte_cap() {
    assert!(validate_zip_entry_path("sub/C:/evil.eml").is_err());

    let env = setup_env().await;
    let opts = ImportOptions::new(env.account_id, env.inbox_id);

    // 1. ZIP containing a symlink entry MUST be rejected with PathTraversal!
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        writer
            .add_symlink(
                "mail/link.eml",
                "/etc/passwd",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
        writer.finish().unwrap();
    }
    let symlink_zip = cursor.into_inner();
    let err = import_zip_archive(&env.bundle, &opts, &symlink_zip, ZipImportLimits::default())
        .await
        .unwrap_err();
    assert!(matches!(err, MigrationError::PathTraversal { .. }));

    // 2. Entry count cap MUST be enforced!
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        for i in 0..5 {
            writer
                .start_file(
                    format!("m{i}.eml"),
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(b"From: a@b.com\r\n\r\nhi").unwrap();
        }
        writer.finish().unwrap();
    }
    let many_zip = cursor.into_inner();
    let err = import_zip_archive(
        &env.bundle,
        &opts,
        &many_zip,
        ZipImportLimits {
            max_entries: 3,
            ..ZipImportLimits::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, MigrationError::ZipBombDetected { .. }));

    // 3. Cumulative total uncompressed bytes cap MUST be enforced!
    let err = import_zip_archive(
        &env.bundle,
        &opts,
        &many_zip,
        ZipImportLimits {
            max_total_bytes: 32,
            ..ZipImportLimits::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, MigrationError::ZipBombDetected { .. }));
}

#[cfg(unix)]
#[tokio::test]
async fn directory_importers_strictly_reject_symlink_escapes() {
    use std::os::unix::fs::symlink;

    let env = setup_env().await;
    let opts = ImportOptions::new(env.account_id, env.inbox_id);

    let outside = TempDir::new().unwrap();
    let secret_file = outside.path().join("vault.key");
    std::fs::write(&secret_file, b"SUPER_SECRET_VAULT_KEY").unwrap();

    // 1. Maildir symlink inside `cur/` -> PathTraversal
    let maildir = TempDir::new().unwrap();
    std::fs::create_dir_all(maildir.path().join("cur")).unwrap();
    symlink(&secret_file, maildir.path().join("cur/17000.mail:2,S")).unwrap();
    let err = import_maildir(&env.bundle, &opts, maildir.path())
        .await
        .unwrap_err();
    assert!(matches!(err, MigrationError::PathTraversal { .. }));

    // 2. Thunderbird symlink inside `ImapMail/` -> PathTraversal
    let tb = TempDir::new().unwrap();
    std::fs::create_dir_all(tb.path().join("ImapMail")).unwrap();
    symlink(&secret_file, tb.path().join("ImapMail/INBOX")).unwrap();
    let err = discover_thunderbird_mboxes(tb.path()).unwrap_err();
    assert!(matches!(err, MigrationError::PathTraversal { .. }));

    // 3. EML directory symlink -> PathTraversal
    let eml_dir = TempDir::new().unwrap();
    symlink(&secret_file, eml_dir.path().join("escape.eml")).unwrap();
    let err = import_eml_directory(&env.bundle, &opts, eml_dir.path())
        .await
        .unwrap_err();
    assert!(matches!(err, MigrationError::PathTraversal { .. }));

    // 4. EMLX directory symlink -> PathTraversal
    let emlx_dir = TempDir::new().unwrap();
    symlink(&secret_file, emlx_dir.path().join("escape.emlx")).unwrap();
    let err = import_emlx_directory(&env.bundle, &opts, emlx_dir.path())
        .await
        .unwrap_err();
    assert!(matches!(err, MigrationError::PathTraversal { .. }));
}

#[test]
fn emlx_malicious_byte_counts_and_mboxrd_oversized_line_are_rejected() {
    // Huge u64 overflow / absurd byte count
    assert!(matches!(
        parse_emlx_bytes(b"999999999999999999999999999\nFrom: a@b\n"),
        Err(MigrationError::InvalidFormat(_))
    ));
    // Byte count exceeding MAX_RAW_MIME_BYTES (25 MiB)
    assert!(matches!(
        parse_emlx_bytes(b"99999999\nFrom: a@b\n"),
        Err(MigrationError::InvalidFormat(_))
    ));
    // Zero byte count
    assert!(matches!(
        parse_emlx_bytes(b"0\n"),
        Err(MigrationError::InvalidFormat(_))
    ));
    // No newline within first 64 header bytes
    assert!(matches!(
        parse_emlx_bytes(&[b'9'; 128]),
        Err(MigrationError::InvalidFormat(_))
    ));

    // mboxrd single line with no newline exceeding `max_message_bytes` fails cleanly!
    let huge_line = vec![b'X'; 2048];
    let mut reader = MboxrdReader::new(Cursor::new(huge_line), 256);
    assert!(matches!(
        reader.next_message(),
        Err(MigrationError::InvalidFormat(_))
    ));
}

#[tokio::test]
async fn snapshot_rejects_traversal_extra_files_symlinks_and_corrupt_jsonl_without_partial_restore()
{
    let src = setup_env().await;
    let snap_dir = TempDir::new().unwrap();
    let manifest = export_snapshot(&src.bundle, snap_dir.path()).await.unwrap();

    // 1. Extra unlisted file in snapshot directory MUST be rejected!
    let rogue_file = snap_dir.path().join("unlisted_payload.txt");
    std::fs::write(&rogue_file, b"rogue").unwrap();
    assert!(matches!(
        verify_snapshot(snap_dir.path()).await,
        Err(MigrationError::InvalidFormat(_))
    ));
    std::fs::remove_file(&rogue_file).unwrap();

    // 2. Manifest path traversal (`../`) MUST be rejected!
    let manifest_path = snap_dir.path().join("manifest.json");
    let orig_manifest_bytes = std::fs::read(&manifest_path).unwrap();
    let mut evil_manifest: SnapshotManifest = serde_json::from_slice(&orig_manifest_bytes).unwrap();
    evil_manifest.db_export_file = "../outside.jsonl".to_owned();
    std::fs::write(&manifest_path, serde_json::to_vec(&evil_manifest).unwrap()).unwrap();
    assert!(matches!(
        verify_snapshot(snap_dir.path()).await,
        Err(MigrationError::PathTraversal { .. })
    ));
    std::fs::write(&manifest_path, &orig_manifest_bytes).unwrap();

    // 3. Corrupt JSONL (even with matching SHA-256!) MUST fail BEFORE mutating destination storage!
    let db_path = snap_dir.path().join(&manifest.db_export_file);
    let orig_db = std::fs::read(&db_path).unwrap();
    let mut bad_db = orig_db.clone();
    bad_db.extend_from_slice(b"{not valid json\n");
    std::fs::write(&db_path, &bad_db).unwrap();
    let mut patched_manifest: SnapshotManifest =
        serde_json::from_slice(&orig_manifest_bytes).unwrap();
    patched_manifest.db_export_sha256 = core_model::hex_encode(&Sha256::digest(&bad_db));
    patched_manifest.total_records += 1;
    std::fs::write(
        &manifest_path,
        serde_json::to_vec(&patched_manifest).unwrap(),
    )
    .unwrap();

    let dst = TempDir::new().unwrap();
    let dst_sqlite = SqliteStorage::open_handle("sqlite::memory:").await.unwrap();
    let dst_cas = Arc::new(LocalPosixCas::open(dst.path().join("blobs")).await.unwrap());
    let dst_vault =
        Arc::new(KeyringVault::from_raw_keys("k1", [0x22u8; 32], HashMap::new()).unwrap());
    let dst_bundle = dst_sqlite.into_bundle(dst_vault, dst_cas);

    assert!(
        restore_snapshot(&dst_bundle, snap_dir.path())
            .await
            .is_err()
    );
    // Destination DB MUST have zero accounts restored (no partial-restore corruption!).
    assert!(
        dst_bundle
            .accounts
            .list_accounts(None)
            .await
            .unwrap()
            .is_empty()
    );

    // Restore clean files & confirm verification passes again.
    std::fs::write(&db_path, &orig_db).unwrap();
    std::fs::write(&manifest_path, &orig_manifest_bytes).unwrap();
    assert!(verify_snapshot(snap_dir.path()).await.is_ok());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = TempDir::new().unwrap();
        let outside_f = outside.path().join("evil");
        std::fs::write(&outside_f, b"x").unwrap();
        let link = snap_dir.path().join("evil_link");
        symlink(&outside_f, &link).unwrap();
        assert!(matches!(
            verify_snapshot(snap_dir.path()).await,
            Err(MigrationError::PathTraversal { .. })
        ));
    }
}

#[test]
fn k9s_and_emlx_xml_parsers_resolve_entities_and_enforce_xxe_and_depth_guards() {
    // 1. K-9 rejects DOCTYPE declarations (XXE protection).
    let k9_xxe = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE k9settings [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<k9settings><accounts><account uuid="1"><name>&xxe;</name></account></accounts></k9settings>"#;
    assert!(matches!(
        parse_k9s_settings(k9_xxe),
        Err(MigrationError::Xml(_))
    ));

    // 2. K-9 resolves &amp; and preserves surrounding spaces without truncation.
    let k9_entities = r#"<?xml version="1.0" encoding="UTF-8"?>
<k9settings>
  <accounts>
    <account uuid="acc-amp">
      <name>Work &amp; Personal</name>
      <incoming-server type="IMAP">
        <host>imap.example.com</host>
        <port>993</port>
        <username>alice &amp; bob@example.com</username>
      </incoming-server>
      <identities>
        <identity>
          <name>R&amp;D Team</name>
          <email>rd@example.com</email>
        </identity>
      </identities>
    </account>
  </accounts>
</k9settings>"#;
    let parsed = parse_k9s_settings(k9_entities).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].name, "Work & Personal");
    assert_eq!(
        parsed[0].incoming.as_ref().unwrap().username.as_deref(),
        Some("alice & bob@example.com")
    );
    assert_eq!(parsed[0].identities[0].name.as_deref(), Some("R&D Team"));

    // 3. K-9 rejects unknown entities and excessive XML nesting depth.
    let k9_unknown_entity =
        r#"<k9settings><accounts><account><name>&custom;</name></account></accounts></k9settings>"#;
    assert!(matches!(
        parse_k9s_settings(k9_unknown_entity),
        Err(MigrationError::Xml(_))
    ));
    let k9_deep = format!("{}<name>x</name>{}", "<a>".repeat(70), "</a>".repeat(70));
    assert!(matches!(
        parse_k9s_settings(&k9_deep),
        Err(MigrationError::Xml(_))
    ));

    // 4. Benign Apple .emlx plist DOCTYPE is still accepted.
    let mime = b"From: a@example.com\r\nSubject: Hi\r\n\r\nHello\r\n";
    let benign_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>flags</key><integer>1</integer></dict></plist>"#;
    let mut benign_emlx = format!("{}\n", mime.len()).into_bytes();
    benign_emlx.extend_from_slice(mime);
    benign_emlx.extend_from_slice(benign_plist.as_bytes());
    let emlx = parse_emlx_bytes(&benign_emlx).unwrap();
    assert_eq!(emlx.raw_flags, Some(1));

    // 5. .emlx plist rejects internal DTD subset / <!ENTITY> declarations.
    let xxe_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist [ <!entity xxe SYSTEM "file:///etc/passwd"> ]>
<plist version="1.0"><dict><key>flags</key><integer>1</integer></dict></plist>"#;
    let mut xxe_emlx = format!("{}\n", mime.len()).into_bytes();
    xxe_emlx.extend_from_slice(mime);
    xxe_emlx.extend_from_slice(xxe_plist.as_bytes());
    assert!(matches!(
        parse_emlx_bytes(&xxe_emlx),
        Err(MigrationError::Xml(_))
    ));

    // 6. .emlx plist rejects excessive nesting depth (>64).
    let deep_plist = format!(
        "<plist>{}<key>flags</key>{}</plist>",
        "<dict>".repeat(66),
        "</dict>".repeat(66)
    );
    let mut deep_emlx = format!("{}\n", mime.len()).into_bytes();
    deep_emlx.extend_from_slice(mime);
    deep_emlx.extend_from_slice(deep_plist.as_bytes());
    assert!(matches!(
        parse_emlx_bytes(&deep_emlx),
        Err(MigrationError::Xml(_))
    ));
}
