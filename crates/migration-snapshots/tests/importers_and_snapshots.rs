#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::io::{Cursor, Write};
use std::sync::Arc;

use blob_cas::{KeyringVault, LocalPosixCas};
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ConnectedAccount, Container, ContainerId, ContainerKind, Keyword,
    PermissionPreset, PermissionSet, PolicyLayer, StandardContainerRole,
};
use migration_snapshots::{
    ImportOptions, MigrationError, ZipImportLimits, discover_thunderbird_mboxes, export_snapshot,
    import_eml_directory, import_emlx_directory, import_maildir, import_mboxrd_reader,
    import_thunderbird_profile, import_zip_archive, parse_emlx_bytes, parse_k9s_settings,
    parse_maildir_flags, restore_snapshot, validate_zip_entry_path, verify_snapshot,
};
use storage_core::{MessageListFilter, StorageBundle};
use storage_sqlite::SqliteStorage;
use tempfile::TempDir;
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

struct TestStorage {
    _tmp: TempDir,
    bundle: StorageBundle,
    account_id: AccountId,
    inbox_id: ContainerId,
}

async fn setup_storage() -> TestStorage {
    let tmp = TempDir::new().unwrap();
    let sqlite = SqliteStorage::open_handle("sqlite::memory:").await.unwrap();
    let cas = Arc::new(LocalPosixCas::open(tmp.path().join("blobs")).await.unwrap());
    let vault = Arc::new(KeyringVault::from_raw_keys("k1", [0x11u8; 32], HashMap::new()).unwrap());
    let bundle = sqlite.into_bundle(vault, cas);

    let now = Utc::now();
    let account_id = AccountId::new_v7();
    let inbox_id = ContainerId::new_v7();

    bundle
        .accounts
        .upsert_account(&ConnectedAccount {
            id: account_id,
            display_name: "Import User".to_owned(),
            primary_email: "user@corvus.example".to_owned(),
            provider_hint: Some("local_archive".to_owned()),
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

    TestStorage {
        _tmp: tmp,
        bundle,
        account_id,
        inbox_id,
    }
}

fn sample_eml(message_id: &str, subject: &str, body: &str) -> Vec<u8> {
    format!(
        "From: Alice <alice@example.com>\r\n\
         To: Bob <bob@example.com>\r\n\
         Date: Wed, 10 Dec 2026 10:00:00 +0000\r\n\
         Message-ID: <{message_id}>\r\n\
         Subject: {subject}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {body}\r\n"
    )
    .into_bytes()
}

fn sample_multipart_eml_with_attachment(message_id: &str) -> Vec<u8> {
    format!(
        "From: Billing <billing@example.com>\r\n\
         To: User <user@corvus.example>\r\n\
         Date: Wed, 10 Dec 2026 12:00:00 +0000\r\n\
         Message-ID: <{message_id}>\r\n\
         Subject: Monthly Invoice\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"bnd_corvus\"\r\n\
         \r\n\
         --bnd_corvus\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         Please see the attached invoice.\r\n\
         --bnd_corvus\r\n\
         Content-Type: application/pdf; name=\"invoice.pdf\"\r\n\
         Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         JVBERi0xLjQKJUZBS0UtUERGLUNPTlRFTlQK\r\n\
         --bnd_corvus--\r\n"
    )
    .into_bytes()
}

#[tokio::test]
async fn mboxrd_streaming_unescapes_from_lines_and_is_idempotent() {
    let st = setup_storage().await;
    let opts = ImportOptions::new(st.account_id, st.inbox_id);

    let mboxrd_data = "\
From alice@example.com Wed Dec 10 10:00:00 2026\n\
From: Alice <alice@example.com>\n\
To: User <user@corvus.example>\n\
Message-ID: <m1@example.com>\n\
Subject: Mboxrd Test 1\n\
\n\
Hello!\n\
>From time to time we quote lines.\n\
>>From deeply nested quotes.\n\
\n\
From bob@example.com Wed Dec 10 11:00:00 2026\n\
From: Bob <bob@example.com>\n\
To: User <user@corvus.example>\n\
Message-ID: <m2@example.com>\n\
In-Reply-To: <m1@example.com>\n\
Subject: Re: Mboxrd Test 1\n\
\n\
Second message body.\n";

    let summary1 = import_mboxrd_reader(
        &st.bundle,
        &opts,
        Cursor::new(mboxrd_data.as_bytes()),
        "inbox.mbox",
    )
    .await
    .unwrap();
    assert_eq!(summary1.messages_scanned, 2);
    assert_eq!(summary1.messages_imported, 2);
    assert_eq!(summary1.messages_skipped_duplicate, 0);
    assert!(summary1.errors.is_empty());

    // Verify RFC 4155 mboxrd unescaping (`>From ` -> `From `, `>>From ` -> `>From `)!
    let page = st
        .bundle
        .mail
        .list_messages(&MessageListFilter {
            account_ids: vec![st.account_id],
            ..MessageListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(page.items.len(), 2);

    let first_msg = page
        .items
        .iter()
        .find(|m| m.rfc_message_id.as_deref() == Some("m1@example.com"))
        .unwrap();
    let body = st
        .bundle
        .mail
        .get_message_body(first_msg.id)
        .await
        .unwrap()
        .unwrap();
    let raw_text = body.raw_text.unwrap();
    assert!(raw_text.contains("From time to time we quote lines."));
    assert!(raw_text.contains(">From deeply nested quotes."));
    assert!(!raw_text.contains(">>From deeply nested quotes."));

    // Re-importing identical mboxrd is 100% idempotent!
    let summary2 = import_mboxrd_reader(
        &st.bundle,
        &opts,
        Cursor::new(mboxrd_data.as_bytes()),
        "inbox.mbox",
    )
    .await
    .unwrap();
    assert_eq!(summary2.messages_imported, 0);
    assert_eq!(summary2.messages_skipped_duplicate, 2);
}

#[tokio::test]
async fn maildir_parses_cur_new_and_dfprst_flags() {
    let flags = parse_maildir_flags("1700000001.M123P456.host:2,DFPRST");
    assert!(flags.contains(&Keyword::Draft));
    assert!(flags.contains(&Keyword::Flagged));
    assert!(flags.contains(&Keyword::Forwarded));
    assert!(flags.contains(&Keyword::Answered));
    assert!(flags.contains(&Keyword::Seen));
    assert!(flags.contains(&Keyword::Custom("$trashed".to_owned())));

    let st = setup_storage().await;
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("cur")).unwrap();
    std::fs::create_dir_all(dir.path().join("new")).unwrap();
    std::fs::create_dir_all(dir.path().join("tmp")).unwrap();

    std::fs::write(
        dir.path().join("cur/1700000001.mail:2,FRS"),
        sample_eml("md1@example.com", "Flagged Replied Seen", "Body 1"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("new/1700000002.mail"),
        sample_eml("md2@example.com", "Brand New Mail", "Body 2"),
    )
    .unwrap();
    // tmp/ must be ignored!
    std::fs::write(
        dir.path().join("tmp/1700000003.mail"),
        sample_eml("md3@example.com", "Ignored Temp", "Temp"),
    )
    .unwrap();

    let opts = ImportOptions::new(st.account_id, st.inbox_id);
    let summary = import_maildir(&st.bundle, &opts, dir.path()).await.unwrap();
    assert_eq!(summary.messages_imported, 2);
    assert!(summary.errors.is_empty());

    let msgs = st
        .bundle
        .mail
        .list_messages(&MessageListFilter {
            account_ids: vec![st.account_id],
            ..MessageListFilter::default()
        })
        .await
        .unwrap()
        .items;
    let cur_msg = msgs
        .iter()
        .find(|m| m.rfc_message_id.as_deref() == Some("md1@example.com"))
        .unwrap();
    assert!(cur_msg.keywords.contains(&Keyword::Flagged));
    assert!(cur_msg.keywords.contains(&Keyword::Answered));
    assert!(cur_msg.keywords.contains(&Keyword::Seen));
}

#[tokio::test]
async fn thunderbird_k9_emlx_and_eml_importers_work_end_to_end() {
    // 1. K-9 Mail `.k9s` XML importer
    let k9_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<k9settings version="92" format="1">
  <accounts>
    <account uuid="acc-k9-1">
      <name>Work IMAP</name>
      <incoming-server type="IMAP">
        <host>imap.fastmail.com</host>
        <port>993</port>
        <connection-security>SSL_TLS_REQUIRED</connection-security>
        <authentication-type>PLAIN</authentication-type>
        <username>alice@fastmail.com</username>
      </incoming-server>
      <outgoing-server type="SMTP">
        <host>smtp.fastmail.com</host>
        <port>465</port>
        <connection-security>SSL_TLS_REQUIRED</connection-security>
        <username>alice@fastmail.com</username>
      </outgoing-server>
      <identities>
        <identity>
          <name>Alice</name>
          <email>alice@fastmail.com</email>
        </identity>
      </identities>
    </account>
  </accounts>
</k9settings>"#;
    let k9_accounts = parse_k9s_settings(k9_xml).unwrap();
    assert_eq!(k9_accounts.len(), 1);
    assert_eq!(k9_accounts[0].name, "Work IMAP");
    assert_eq!(
        k9_accounts[0].incoming.as_ref().unwrap().host,
        "imap.fastmail.com"
    );
    assert_eq!(k9_accounts[0].incoming.as_ref().unwrap().port, Some(993));
    assert_eq!(
        k9_accounts[0].outgoing.as_ref().unwrap().host,
        "smtp.fastmail.com"
    );
    assert_eq!(k9_accounts[0].identities[0].email, "alice@fastmail.com");

    // 2. Apple Mail `.emlx` byte-count + plist flag parsing & import
    let raw_eml = sample_eml("emlx1@apple.example", "Apple Mail Note", "Hello from macOS");
    // Bitmask: Read (1) | Answered (4) | Flagged (16) = 21
    let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>date-received</key>
  <integer>1733824800</integer>
  <key>flags</key>
  <integer>21</integer>
</dict>
</plist>"#;
    let mut emlx_bytes = format!("{}\n", raw_eml.len()).into_bytes();
    emlx_bytes.extend_from_slice(&raw_eml);
    emlx_bytes.extend_from_slice(plist.as_bytes());

    let parsed_emlx = parse_emlx_bytes(&emlx_bytes).unwrap();
    assert_eq!(parsed_emlx.raw_mime, raw_eml);
    assert!(parsed_emlx.keywords.contains(&Keyword::Seen));
    assert!(parsed_emlx.keywords.contains(&Keyword::Answered));
    assert!(parsed_emlx.keywords.contains(&Keyword::Flagged));

    let st = setup_storage().await;
    let opts = ImportOptions::new(st.account_id, st.inbox_id);

    let emlx_dir = TempDir::new().unwrap();
    std::fs::write(emlx_dir.path().join("1001.emlx"), &emlx_bytes).unwrap();
    let emlx_sum = import_emlx_directory(&st.bundle, &opts, emlx_dir.path())
        .await
        .unwrap();
    assert_eq!(emlx_sum.messages_imported, 1);

    // 3. Thunderbird profile discovery (skips .msf and msgFilterRules.dat)
    let tb_dir = TempDir::new().unwrap();
    let imap_dir = tb_dir.path().join("ImapMail/imap.example.com");
    std::fs::create_dir_all(&imap_dir).unwrap();
    std::fs::write(
        imap_dir.join("INBOX"),
        format!(
            "From alice@example.com Wed Dec 10 10:00:00 2026\n{}",
            String::from_utf8(sample_eml("tb1@example.com", "TB Mail", "From Thunderbird"))
                .unwrap()
        ),
    )
    .unwrap();
    std::fs::write(imap_dir.join("INBOX.msf"), b"// mork index").unwrap();
    std::fs::write(imap_dir.join("msgFilterRules.dat"), b"version=\"9\"").unwrap();

    let discovered = discover_thunderbird_mboxes(tb_dir.path()).unwrap();
    assert_eq!(discovered.len(), 1);
    assert!(discovered[0].ends_with("INBOX"));

    let tb_sum = import_thunderbird_profile(&st.bundle, &opts, tb_dir.path())
        .await
        .unwrap();
    assert_eq!(tb_sum.messages_imported, 1);

    // 4. Raw `.eml` directory importer
    let eml_dir = TempDir::new().unwrap();
    std::fs::write(
        eml_dir.path().join("hello.eml"),
        sample_eml("raweml1@example.com", "Raw EML", "Raw body"),
    )
    .unwrap();
    let eml_sum = import_eml_directory(&st.bundle, &opts, eml_dir.path())
        .await
        .unwrap();
    assert_eq!(eml_sum.messages_imported, 1);
}

fn build_zip(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        for (name, data, method) in entries {
            let options = SimpleFileOptions::default().compression_method(*method);
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

#[tokio::test]
async fn zip_importer_handles_valid_archives_and_blocks_zip_slip_and_zip_bombs() {
    assert!(validate_zip_entry_path("../etc/passwd").is_err());
    assert!(validate_zip_entry_path("/etc/shadow").is_err());
    assert!(validate_zip_entry_path("C:\\Windows\\system.ini").is_err());
    assert!(validate_zip_entry_path("mail/valid.eml").is_ok());

    let st = setup_storage().await;
    let opts = ImportOptions::new(st.account_id, st.inbox_id);

    // 1. Valid archive with `.eml` and Maildir entry
    let eml1 = sample_eml("zip1@example.com", "Zip Email 1", "Inside zip");
    let eml2 = sample_eml("zip2@example.com", "Zip Maildir", "Inside maildir zip");
    let good_zip = build_zip(&[
        ("export/msg1.eml", &eml1, CompressionMethod::Deflated),
        (
            "export/cur/17000.mail:2,FS",
            &eml2,
            CompressionMethod::Deflated,
        ),
    ]);
    let summary = import_zip_archive(&st.bundle, &opts, &good_zip, ZipImportLimits::default())
        .await
        .unwrap();
    assert_eq!(summary.messages_imported, 2);

    // 2. Zip-slip path traversal archive MUST be rejected before touching storage!
    let evil_slip = build_zip(&[("../../evil.eml", &eml1, CompressionMethod::Stored)]);
    let err = import_zip_archive(&st.bundle, &opts, &evil_slip, ZipImportLimits::default())
        .await
        .unwrap_err();
    assert!(matches!(err, MigrationError::PathTraversal { .. }));

    // 3. Zip-bomb (256 KiB of zeros compressed to ~300 bytes -> ~800x ratio) MUST be rejected!
    let zeros = vec![b'A'; 256 * 1024];
    let bomb_zip = build_zip(&[("bomb.eml", &zeros, CompressionMethod::Deflated)]);
    let err = import_zip_archive(
        &st.bundle,
        &opts,
        &bomb_zip,
        ZipImportLimits {
            max_compression_ratio: 50.0,
            min_bytes_for_ratio_check: 32 * 1024,
            ..ZipImportLimits::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, MigrationError::ZipBombDetected { .. }));
}

#[tokio::test]
async fn snapshot_export_corrupt_checksum_rejection_and_clean_restore_roundtrip() {
    let src = setup_storage().await;
    let opts = ImportOptions::new(src.account_id, src.inbox_id);

    // Ingest a multipart message with a PDF attachment so both DB + CAS blobs are populated!
    let eml_dir = TempDir::new().unwrap();
    std::fs::write(
        eml_dir.path().join("invoice.eml"),
        sample_multipart_eml_with_attachment("snap-att-1@example.com"),
    )
    .await_or_sync();
    let import_sum = import_eml_directory(&src.bundle, &opts, eml_dir.path())
        .await
        .unwrap();
    assert_eq!(import_sum.messages_imported, 1);
    assert_eq!(import_sum.attachments_stored, 1);

    let snap_dir = TempDir::new().unwrap();
    let manifest = export_snapshot(&src.bundle, snap_dir.path()).await.unwrap();
    assert!(manifest.total_records >= 5);
    assert!(manifest.blobs.len() >= 2); // raw MIME blob + PDF attachment blob!

    // Verify clean snapshot passes integrity check
    let verified = verify_snapshot(snap_dir.path()).await.unwrap();
    assert_eq!(verified.db_export_sha256, manifest.db_export_sha256);

    // Corrupt a blob byte -> verify_snapshot & restore_snapshot MUST fail closed with ChecksumMismatch!
    let first_blob_path = snap_dir.path().join(&manifest.blobs[0].relative_path);
    let original_blob_bytes = std::fs::read(&first_blob_path).unwrap();
    let mut tampered = original_blob_bytes.clone();
    tampered[0] ^= 0xFF;
    std::fs::write(&first_blob_path, &tampered).unwrap();

    let dst_tmp = TempDir::new().unwrap();
    let dst_sqlite = SqliteStorage::open_handle("sqlite::memory:").await.unwrap();
    let dst_cas = Arc::new(
        LocalPosixCas::open(dst_tmp.path().join("blobs"))
            .await
            .unwrap(),
    );
    let dst_vault =
        Arc::new(KeyringVault::from_raw_keys("k1", [0x11u8; 32], HashMap::new()).unwrap());
    let dst_bundle = dst_sqlite.into_bundle(dst_vault, dst_cas);

    let err = restore_snapshot(&dst_bundle, snap_dir.path())
        .await
        .unwrap_err();
    assert!(matches!(err, MigrationError::ChecksumMismatch { .. }));
    // Target DB was untouched on failed verification!
    assert!(
        dst_bundle
            .accounts
            .list_accounts(None)
            .await
            .unwrap()
            .is_empty()
    );

    // Restore original blob bytes -> full restore succeeds!
    std::fs::write(&first_blob_path, &original_blob_bytes).unwrap();
    let restore_sum = restore_snapshot(&dst_bundle, snap_dir.path())
        .await
        .unwrap();
    assert_eq!(restore_sum.records_restored, manifest.total_records);
    assert_eq!(restore_sum.blobs_restored, manifest.blobs.len());

    // Verify restored account, message, body, and attachment blob bytes match 100%!
    let restored_acc = dst_bundle
        .accounts
        .get_account(src.account_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restored_acc.primary_email, "user@corvus.example");

    let restored_msgs = dst_bundle
        .mail
        .list_messages(&MessageListFilter {
            account_ids: vec![src.account_id],
            ..MessageListFilter::default()
        })
        .await
        .unwrap()
        .items;
    assert_eq!(restored_msgs.len(), 1);
    assert_eq!(restored_msgs[0].subject.as_deref(), Some("Monthly Invoice"));

    let restored_atts = dst_bundle
        .mail
        .list_attachments_for_message(restored_msgs[0].id)
        .await
        .unwrap();
    assert_eq!(restored_atts.len(), 1);
    let att_sha = restored_atts[0].blob_sha256.as_deref().unwrap();
    let att_bytes = dst_bundle.blobs.get_bytes(att_sha).await.unwrap().unwrap();
    assert!(att_bytes.starts_with(b"%PDF-1.4"));
}

trait UnwrapSyncExt {
    fn await_or_sync(self);
}
impl UnwrapSyncExt for std::io::Result<()> {
    fn await_or_sync(self) {
        self.unwrap();
    }
}
