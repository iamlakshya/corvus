#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;

use bytes::Bytes;
use chrono::{TimeZone as _, Utc};
use core_model::{
    AccountId, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta, Container,
    ContainerId, ContainerKind, CorvusError, EmailAddress, FileSpaceKind, Message, MessageId,
    MessageSignals, PermissionPreset, PolicyLayer, ResourceScope, StandardContainerRole, ThreadId,
};
use files_engine::{AttachmentSearchRequest, ConditionalUpload, MailAttachmentDrive, ScopedFiles};
use tokio::io::AsyncReadExt as _;

use common::{build_test_engine, make_principal};

async fn seed_container(
    engine: &engine::CorvusEngine,
    account_id: AccountId,
    name: &str,
    kind: ContainerKind,
    role: Option<StandardContainerRole>,
) -> ContainerId {
    let id = ContainerId::new_v7();
    engine
        .storage()
        .mail
        .upsert_container(&Container {
            id,
            account_id,
            parent_id: None,
            name: name.to_owned(),
            full_path: name.to_owned(),
            kind,
            role,
            role_override: None,
            is_exclusive: true,
            is_selectable: true,
            sync_enabled: true,
            visible: true,
            oldest_first: false,
            color: None,
            total_messages: 1,
            unread_messages: 0,
        })
        .await
        .unwrap();
    id
}

#[allow(clippy::too_many_arguments)]
async fn seed_message_with_attachment(
    engine: &engine::CorvusEngine,
    account_id: AccountId,
    container_ids: Vec<ContainerId>,
    from_email: &str,
    subject: &str,
    received_at: chrono::DateTime<Utc>,
    filename: &str,
    mime_type: &str,
    payload: &[u8],
) -> (MessageId, ThreadId, AttachmentId) {
    let msg_id = MessageId::new_v7();
    let thread_id = ThreadId::new_v7();
    let blob = engine
        .storage()
        .blobs
        .put_bytes(Bytes::copy_from_slice(payload))
        .await
        .unwrap();

    engine
        .storage()
        .mail
        .upsert_message(&Message {
            id: msg_id,
            account_id,
            thread_id,
            version: 1,
            container_ids,
            keywords: Vec::new(),
            rfc_message_id: Some(format!("<{msg_id}@example.com>")),
            in_reply_to: Vec::new(),
            references: Vec::new(),
            subject: Some(subject.to_owned()),
            normalized_subject: subject.to_ascii_lowercase(),
            from: vec![EmailAddress::new(from_email)],
            sender: None,
            to: vec![EmailAddress::new("alice@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            sent_at: Some(received_at),
            received_at,
            size_bytes: payload.len() as u64,
            snippet: None,
            has_attachments: true,
            signals: MessageSignals::default(),
        })
        .await
        .unwrap();

    let att_id = AttachmentId::new_v7();
    engine
        .storage()
        .mail
        .upsert_attachment_meta(&AttachmentMeta {
            id: att_id,
            message_id: Some(msg_id),
            draft_id: None,
            account_id,
            blob_sha256: Some(blob.sha256),
            filename: Some(filename.to_owned()),
            mime_type: mime_type.to_owned(),
            size_bytes: payload.len() as u64,
            disposition: "attachment".to_owned(),
            content_id: None,
            location: AttachmentLocation::StandaloneAttachment,
            is_likely_decorative: false,
            availability: AttachmentAvailability::Stored,
        })
        .await
        .unwrap();

    (msg_id, thread_id, att_id)
}

#[tokio::test]
async fn virtual_attachment_drive_browsing_fulltext_search_and_strict_scope_hiding() {
    let (engine, mem, account, mut principal) = build_test_engine(None).await;
    let inbox_id = seed_container(
        &engine,
        account.id,
        "INBOX",
        ContainerKind::Folder,
        Some(StandardContainerRole::Inbox),
    )
    .await;
    let spam_id = seed_container(
        &engine,
        account.id,
        "Spam",
        ContainerKind::Folder,
        Some(StandardContainerRole::Junk),
    )
    .await;
    let all_mail_id = seed_container(
        &engine,
        account.id,
        "[Gmail]/All Mail",
        ContainerKind::Virtual,
        Some(StandardContainerRole::All),
    )
    .await;

    let dt = Utc.with_ymd_and_hms(2026, 11, 15, 10, 0, 0).unwrap();
    let (_msg1, thread1, att1) = seed_message_with_attachment(
        &engine,
        account.id,
        vec![all_mail_id, inbox_id],
        "cfo@acme.example",
        "Q4 Forecast",
        dt,
        "forecast.csv",
        "text/csv",
        b"quarter,product,revenue\nQ4,Hyperion-Engine,984500\n",
    )
    .await;

    let (_msg2, _thread2, _att2) = seed_message_with_attachment(
        &engine,
        account.id,
        vec![all_mail_id, inbox_id],
        "legal@partner.org",
        "Forwarded Contract",
        dt,
        "forwarded.eml",
        "message/rfc822",
        b"From: counsel@partner.org\r\nSubject: Addendum\r\nContent-Type: text/html\r\n\r\n<html><body><script>evil()</script><p>Indemnity Clause Quantum-42</p></body></html>",
    )
    .await;

    // Hidden Spam message carrying a secret attachment (even though it is also in All Mail virtual container!)
    let (_spam_msg, spam_thread, spam_att) = seed_message_with_attachment(
        &engine,
        account.id,
        vec![all_mail_id, spam_id],
        "phisher@evil.test",
        "Hidden Spam Attachment",
        dt,
        "secret-spam.txt",
        "text/plain",
        b"SUPER_SECRET_SPAM_TOKEN Hyperion-Engine",
    )
    .await;

    // Restrict principal scope to deny Spam container!
    principal.scope = ResourceScope {
        denied_containers: BTreeSet::from([spam_id]),
        ..ResourceScope::default()
    };

    let ws = engine.scope(&principal);
    let scoped = ScopedFiles::open(&ws, account.id)
        .await
        .expect("open ScopedFiles");

    // 1. Virtual space appears in list_spaces as read_only VirtualAttachments
    let spaces = scoped.list_spaces().await.expect("list_spaces");
    let vspace = spaces
        .iter()
        .find(|s| s.kind == FileSpaceKind::VirtualAttachments)
        .expect("VirtualAttachments space");
    assert!(vspace.read_only);

    // 2. Browse all 4 virtual trees: /by-date, /by-sender, /by-thread, /by-type
    let root = scoped.list_children(vspace.id, "/").await.unwrap();
    let root_names: Vec<&str> = root.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(
        root_names,
        vec!["by-date", "by-sender", "by-thread", "by-type"]
    );

    let by_date_files = scoped
        .list_children(vspace.id, "/by-date/2026/11")
        .await
        .unwrap();
    assert_eq!(by_date_files.len(), 2);
    assert!(
        by_date_files
            .iter()
            .all(|n| !n.name.contains("secret-spam.txt")),
        "Spam attachment must be completely hidden from /by-date"
    );

    let sender_dirs = scoped.list_children(vspace.id, "/by-sender").await.unwrap();
    let domains: Vec<&str> = sender_dirs.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(domains, vec!["acme.example", "partner.org"]);
    assert!(!domains.contains(&"evil.test"));

    let thread_files = scoped
        .list_children(vspace.id, &format!("/by-thread/{thread1}"))
        .await
        .unwrap();
    assert_eq!(thread_files.len(), 1);
    assert!(thread_files[0].name.ends_with("_forecast.csv"));

    let type_dirs = scoped.list_children(vspace.id, "/by-type").await.unwrap();
    let groups: Vec<&str> = type_dirs.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(groups, vec!["email", "spreadsheets"]);

    // 3. Download visible attachment via virtual path works; hidden Spam attachment returns NotFound!
    let mut reader = scoped
        .download_stream(
            vspace.id,
            &format!("/by-sender/acme.example/{att1}_forecast.csv"),
        )
        .await
        .expect("stream visible attachment");
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).await.unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("Hyperion-Engine"));

    let hidden_err = scoped
        .download_stream(
            vspace.id,
            &format!("/by-thread/{spam_thread}/{spam_att}_secret-spam.txt"),
        )
        .await;
    assert!(matches!(hidden_err, Err(CorvusError::NotFound { .. })));

    // 4. Full-text indexing into SearchAndVectorStore + search across CSV & .eml HTML (no Spam leak!)
    let index_report = scoped.index_attachments().await.expect("index_attachments");
    assert_eq!(index_report.messages_scanned, 2);
    assert_eq!(index_report.attachments_indexed, 2);

    let csv_hits = scoped
        .search_attachments(&AttachmentSearchRequest {
            query: "Hyperion-Engine".to_owned(),
            ..AttachmentSearchRequest::default()
        })
        .await
        .expect("search Hyperion-Engine");
    assert_eq!(csv_hits.len(), 1);
    assert_eq!(csv_hits[0].attachment_id, att1);
    assert!(csv_hits[0].matched_full_text);
    assert!(csv_hits[0].matched_lexical_index);

    let eml_hits = scoped
        .search_attachments(&AttachmentSearchRequest {
            query: "Quantum-42".to_owned(),
            mime_group: Some("email".to_owned()),
            ..AttachmentSearchRequest::default()
        })
        .await
        .expect("search Quantum-42");
    assert_eq!(eml_hits.len(), 1);
    assert_eq!(eml_hits[0].filename, "forwarded.eml");

    let spam_hits = scoped
        .search_attachments(&AttachmentSearchRequest {
            query: "SUPER_SECRET_SPAM_TOKEN".to_owned(),
            ..AttachmentSearchRequest::default()
        })
        .await
        .expect("search spam token");
    assert!(
        spam_hits.is_empty(),
        "Spam content must never leak in search"
    );

    // 5. Read-only VirtualAttachments space rejects upload & delete!
    let ro_upload = scoped
        .upload_safe(
            vspace.id,
            "/by-date/evil.txt",
            Bytes::from_static(b"nope"),
            &ConditionalUpload::default(),
        )
        .await
        .expect_err("virtual drive must reject writes");
    assert!(matches!(ro_upload, CorvusError::PolicyDenied { .. }));

    // 6. Out-of-scope account returns NotFound!
    let mut outsider = make_principal("outsider", PolicyLayer::from_preset(PermissionPreset::Full));
    outsider.scope.denied_accounts.insert(account.id);
    let ws_out = engine.scope(&outsider);
    let nf = ScopedFiles::open(&ws_out, account.id).await;
    assert!(matches!(nf, Err(CorvusError::NotFound { .. })));

    // 7. Read-only principal denied FILES_WRITE + denied audit entry recorded!
    let ro_principal = make_principal("ro", PolicyLayer::from_preset(PermissionPreset::ReadOnly));
    let ws_ro = engine.scope(&ro_principal);
    let scoped_ro = ScopedFiles::open(&ws_ro, account.id).await.unwrap();
    let write_denied = scoped_ro
        .delete_safe(
            MailAttachmentDrive::space_id(account.id),
            "/by-date/2026/11/x",
            None,
            None,
        )
        .await
        .expect_err("read-only principal cannot delete");
    assert!(matches!(write_denied, CorvusError::PolicyDenied { .. }));

    let audits = mem.state.lock().unwrap().audits.clone();
    assert!(
        audits
            .iter()
            .any(|(e, _)| e.operation == "files.delete" && !e.allowed),
        "denied files.delete must be recorded in audit log"
    );
}

#[tokio::test]
async fn scoped_files_enforces_lock_lifecycle_and_path_traversal_at_service_boundary() {
    use std::sync::Arc;

    use engine::FilesDriver;
    use files_engine::{ExtendedFilesDriver, LockRequest, WebDavConfig, WebDavFilesDriver};

    use common::{MockWebDavServer, MockWebDavState, make_loopback_files_transport};

    let mut state = MockWebDavState::default();
    state.seed_file("/dav/alice/contract.md", "text/markdown", b"# Contract v1");
    let server = MockWebDavServer::start(state).await;
    let driver = Arc::new(
        WebDavFilesDriver::with_transport(
            WebDavConfig::bearer(server.base_url(), "tok"),
            make_loopback_files_transport(),
        )
        .unwrap(),
    );

    let (engine, _mem, account, principal) =
        build_test_engine(Some(Arc::clone(&driver) as Arc<dyn FilesDriver>)).await;
    let ws = engine.scope(&principal);
    let scoped = ScopedFiles::open(&ws, account.id)
        .await
        .unwrap()
        .with_extended_driver(driver as Arc<dyn ExtendedFilesDriver>);
    let dav_space = scoped
        .list_spaces()
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.kind == FileSpaceKind::WebDav)
        .unwrap();

    // Path traversal rejected at ScopedFiles boundary
    let trav = scoped
        .list_children(dav_space.id, "/../../etc")
        .await
        .expect_err("traversal must fail");
    assert!(matches!(trav, CorvusError::Validation { .. }));

    // Lock -> conditional upload with lock token -> unlock via ScopedFiles
    let grant = scoped
        .lock_node(
            dav_space.id,
            "/contract.md",
            &LockRequest {
                owner: "alice@example.com".to_owned(),
                timeout_secs: 300,
                exclusive: true,
            },
        )
        .await
        .expect("ScopedFiles lock_node");

    let uploaded = scoped
        .upload_safe(
            dav_space.id,
            "/contract.md",
            Bytes::from_static(b"# Contract v2 signed"),
            &ConditionalUpload {
                content_type: Some("text/markdown".to_owned()),
                lock_token: Some(grant.lock_token.clone()),
                ..ConditionalUpload::default()
            },
        )
        .await
        .expect("locked ScopedFiles upload");
    assert!(matches!(
        uploaded,
        files_engine::SafeOpOutcome::Completed { .. }
    ));

    scoped
        .unlock_node(dav_space.id, "/contract.md", &grant.lock_token)
        .await
        .expect("ScopedFiles unlock_node");
}

#[tokio::test]
async fn attachment_drive_and_scoped_files_block_cross_account_sender_traversal_and_virtual_share()
{
    use engine::ShareLinkRequest;

    let (engine, mem, account, mut principal) = build_test_engine(None).await;
    let inbox_id = seed_container(
        &engine,
        account.id,
        "INBOX",
        ContainerKind::Folder,
        Some(StandardContainerRole::Inbox),
    )
    .await;
    let dt = Utc.with_ymd_and_hms(2026, 12, 1, 9, 0, 0).unwrap();

    // Seed message from malicious domain `attacker@..` with percent-encoded filename!
    let (msg_id, _thread_id, att_id) = seed_message_with_attachment(
        &engine,
        account.id,
        vec![inbox_id],
        "attacker@..",
        "Weird Sender",
        dt,
        "report%2e%2e.txt",
        "text/plain",
        b"safe payload",
    )
    .await;

    // Seed a cross-account AttachmentMeta pointing at the same message_id (must never leak!)
    let foreign_account = AccountId::new_v7();
    let foreign_att_id = AttachmentId::new_v7();
    engine
        .storage()
        .mail
        .upsert_attachment_meta(&AttachmentMeta {
            id: foreign_att_id,
            message_id: Some(msg_id),
            draft_id: None,
            account_id: foreign_account,
            blob_sha256: None,
            filename: Some("foreign-secret.txt".to_owned()),
            mime_type: "text/plain".to_owned(),
            size_bytes: 12,
            disposition: "attachment".to_owned(),
            content_id: None,
            location: AttachmentLocation::StandaloneAttachment,
            is_likely_decorative: false,
            availability: AttachmentAvailability::Stored,
        })
        .await
        .unwrap();

    let ws = engine.scope(&principal);
    let scoped = ScopedFiles::open(&ws, account.id).await.unwrap();
    let vspace_id = MailAttachmentDrive::space_id(account.id);

    // 1. Malicious sender domain `..` collapses to `unknown`, never `/by-sender/..`!
    let senders = scoped.list_children(vspace_id, "/by-sender").await.unwrap();
    let sender_names: Vec<&str> = senders.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(sender_names, vec!["unknown"]);

    // 2. Cross-account attachment is filtered out; `%` in filename is sanitized so open works!
    let files = scoped
        .list_children(vspace_id, "/by-sender/unknown")
        .await
        .unwrap();
    assert_eq!(files.len(), 1);
    assert!(!files[0].name.contains("foreign-secret"));
    assert!(!files[0].name.contains('%'));

    let virtual_path = format!("/by-sender/unknown/{}", files[0].name);
    let stat = scoped
        .stat_node(vspace_id, &virtual_path)
        .await
        .expect("stat virtual path")
        .expect("stat present");
    assert_eq!(stat.size_bytes, 12);

    let (meta, mut reader) = scoped
        .open_attachment(&virtual_path)
        .await
        .expect("open sanitized virtual attachment");
    assert_eq!(meta.id, att_id);
    let mut data = Vec::new();
    reader.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"safe payload");

    let audits = mem.state.lock().unwrap().audits.clone();
    assert!(
        audits
            .iter()
            .any(|(e, _)| e.operation == "files.attachments.read" && e.allowed),
        "open_attachment must emit files.attachments.read audit entry"
    );

    // 3. create_share_link MUST reject VirtualAttachments space!
    let share_err = scoped
        .create_share_link(ShareLinkRequest {
            space_id: vspace_id,
            node_id: files[0].id,
            filename: "report.txt".to_owned(),
            expires_at: None,
            password: None,
        })
        .await
        .expect_err("virtual space must not allow external share links");
    assert!(matches!(share_err, CorvusError::Validation { .. }));

    // 4. Revoked principal is rejected even when calling MailAttachmentDrive directly!
    principal.revoked = true;
    let drive = MailAttachmentDrive::new(engine.storage().clone());
    let revoked_err = drive.list_children(&principal, account.id, "/").await;
    assert!(matches!(revoked_err, Err(CorvusError::PolicyDenied { .. })));
}
