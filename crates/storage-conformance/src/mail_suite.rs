use chrono::Duration;
use core_model::{
    AccountId, AttachmentAvailability, AttachmentId, AttachmentLocation, AttachmentMeta, Container,
    ContainerId, ContainerKind, ContentSegment, ContentSegmentKind, Draft, DraftId, EmailAddress,
    EmailTemplate, IdentityVerificationState, Keyword, Label, LabelId, Message, MessageBody,
    MessageId, MessageSignals, PrincipalId, ReceiptStatus, ReturnedReceipt, SenderIdentity,
    Signature, StandardContainerRole, Thread, ThreadId, TransferId, TransferJob, TransferStage,
    TransferState,
};
use storage_core::{
    ContainerCounts, LocatorKind, LocatorRecord, MessageListFilter, StorageBundle, ThreadListFilter,
};

use crate::{must, must_some, seed_account, ts};

/// Exercises all [`storage_core::MailStore`] contracts.
pub async fn run_mail_suite(bundle: &StorageBundle) {
    let account = seed_account(bundle, "mail-suite@example.com", Vec::new()).await;
    let (inbox_id, virtual_all_id) = test_containers_labels_and_aux(bundle, account.id).await;
    let msg_id =
        test_threads_messages_and_bodies(bundle, account.id, inbox_id, virtual_all_id).await;
    let draft_id = test_drafts_and_cas_handoff(bundle, account.id).await;
    test_attachments_transfers_receipts_and_locators(bundle, account.id, msg_id, draft_id).await;
}

async fn test_containers_labels_and_aux(
    bundle: &StorageBundle,
    account_id: AccountId,
) -> (ContainerId, ContainerId) {
    let now = ts(1_735_002_000);
    let inbox = Container {
        id: ContainerId::new_v7(),
        account_id,
        parent_id: None,
        name: "INBOX".to_owned(),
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
        total_messages: 5,
        unread_messages: 2,
    };
    let all_mail = Container {
        id: ContainerId::new_v7(),
        account_id,
        parent_id: None,
        name: "All Mail".to_owned(),
        full_path: "[Gmail]/All Mail".to_owned(),
        kind: ContainerKind::Virtual,
        role: Some(StandardContainerRole::All),
        role_override: None,
        is_exclusive: false,
        is_selectable: true,
        sync_enabled: true,
        visible: true,
        oldest_first: false,
        color: None,
        total_messages: 10,
        unread_messages: 2,
    };
    let temp_box = Container {
        id: ContainerId::new_v7(),
        name: "Temp".to_owned(),
        full_path: "Temp".to_owned(),
        role: None,
        ..inbox.clone()
    };
    for c in [&inbox, &all_mail, &temp_box] {
        must(bundle.mail.upsert_container(c).await, "upsert_container");
    }
    assert_eq!(
        must(bundle.mail.get_container(inbox.id).await, "get_container"),
        Some(inbox.clone())
    );
    let containers = must(
        bundle.mail.list_containers(account_id).await,
        "list_containers",
    );
    assert_eq!(containers.len(), 3);
    assert!(must(
        bundle.mail.delete_container(temp_box.id).await,
        "delete_container"
    ));

    // Labels
    let label = Label {
        id: LabelId::new_v7(),
        account_id,
        name: "Finance".to_owned(),
        color: Some("#16a34a".to_owned()),
        container_id: None,
    };
    must(bundle.mail.upsert_label(&label).await, "upsert_label");
    assert_eq!(
        must(bundle.mail.list_labels(account_id).await, "list_labels"),
        vec![label.clone()]
    );
    assert!(must(
        bundle.mail.delete_label(label.id).await,
        "delete_label"
    ));

    // Sender identities, signatures, templates, blocked senders
    let identity = SenderIdentity {
        id: format!("sid_{}", uuid::Uuid::now_v7()),
        account_id,
        email: "alias@example.com".to_owned(),
        display_name: Some("Alice Alias".to_owned()),
        reply_to: Some("reply@example.com".to_owned()),
        auto_cc: vec!["cc@example.com".to_owned()],
        auto_bcc: Vec::new(),
        is_wildcard: false,
        is_default: true,
        verification_state: IdentityVerificationState::Verified,
        delivery_enabled: true,
        signature_id: None,
    };
    must(
        bundle.mail.upsert_sender_identity(&identity).await,
        "upsert_sender_identity",
    );
    assert_eq!(
        must(
            bundle.mail.list_sender_identities(account_id).await,
            "list_sender_identities"
        ),
        vec![identity.clone()]
    );
    assert!(must(
        bundle.mail.delete_sender_identity(&identity.id).await,
        "delete_sender_identity"
    ));

    let signature = Signature {
        id: format!("sig_{}", uuid::Uuid::now_v7()),
        account_id,
        name: "Default".to_owned(),
        text_body: "-- \nAlice".to_owned(),
        html_body: Some("<p>Alice</p>".to_owned()),
        is_default_new: true,
        is_default_reply: false,
        updated_at: now,
    };
    must(
        bundle.mail.upsert_signature(&signature).await,
        "upsert_signature",
    );
    assert_eq!(
        must(
            bundle.mail.list_signatures(account_id).await,
            "list_signatures"
        ),
        vec![signature.clone()]
    );
    assert!(must(
        bundle.mail.delete_signature(&signature.id).await,
        "delete_signature"
    ));

    let template = EmailTemplate {
        id: format!("tpl_{}", uuid::Uuid::now_v7()),
        account_id: Some(account_id),
        name: "Intro".to_owned(),
        subject_template: "Hello {{name}}".to_owned(),
        body_markdown: "Hi {{name}}, welcome!".to_owned(),
        body_html: None,
        placeholders: vec!["name".to_owned()],
        created_at: now,
        updated_at: now,
    };
    must(
        bundle.mail.upsert_template(&template).await,
        "upsert_template",
    );
    assert!(
        must(
            bundle.mail.list_templates(Some(account_id)).await,
            "list_templates account"
        )
        .iter()
        .any(|t| t.id == template.id)
    );
    assert!(
        must(bundle.mail.list_templates(None).await, "list_templates all")
            .iter()
            .any(|t| t.id == template.id)
    );
    assert!(must(
        bundle.mail.delete_template(&template.id).await,
        "delete_template"
    ));

    must(
        bundle
            .mail
            .add_blocked_sender(account_id, "Spammer@Evil.Example")
            .await,
        "add_blocked_sender",
    );
    must(
        bundle
            .mail
            .add_blocked_sender(account_id, "spammer@evil.example")
            .await,
        "add_blocked_sender idempotent",
    );
    assert_eq!(
        must(
            bundle.mail.list_blocked_senders(account_id).await,
            "list_blocked_senders"
        ),
        vec!["spammer@evil.example".to_owned()]
    );
    assert!(must(
        bundle
            .mail
            .remove_blocked_sender(account_id, "SPAMMER@evil.example")
            .await,
        "remove_blocked_sender"
    ));
    assert!(
        must(
            bundle.mail.list_blocked_senders(account_id).await,
            "list_blocked_senders empty"
        )
        .is_empty()
    );

    (inbox.id, all_mail.id)
}

async fn test_threads_messages_and_bodies(
    bundle: &StorageBundle,
    account_id: AccountId,
    inbox_id: ContainerId,
    virtual_all_id: ContainerId,
) -> MessageId {
    let base = ts(1_735_003_000);
    let thread1_id = ThreadId::new_v7();
    let thread2_id = ThreadId::new_v7();
    let msg1_id = MessageId::new_v7();
    let msg2_id = MessageId::new_v7();
    let virtual_only_id = MessageId::new_v7();

    let thread1 = Thread {
        id: thread1_id,
        account_id,
        subject: Some("Budget Review".to_owned()),
        normalized_subject: "budget review".to_owned(),
        message_ids: vec![msg1_id, msg2_id],
        draft_ids: Vec::new(),
        participants: vec![EmailAddress::with_name("Bob", "bob@example.com")],
        container_ids: vec![inbox_id],
        keywords: vec![Keyword::Flagged],
        snippet: Some("Please review Q4 numbers".to_owned()),
        message_count: 2,
        unread_count: 1,
        has_attachments: true,
        first_message_at: base,
        last_message_at: base + Duration::seconds(60),
    };
    let thread2 = Thread {
        id: thread2_id,
        account_id,
        subject: Some("Archived note".to_owned()),
        normalized_subject: "archived note".to_owned(),
        message_ids: vec![virtual_only_id],
        draft_ids: Vec::new(),
        participants: vec![EmailAddress::new("carol@example.com")],
        container_ids: vec![virtual_all_id],
        keywords: vec![Keyword::Seen],
        snippet: None,
        message_count: 1,
        unread_count: 0,
        has_attachments: false,
        first_message_at: base - Duration::seconds(60),
        last_message_at: base - Duration::seconds(60),
    };
    must(bundle.mail.upsert_thread(&thread1).await, "upsert thread1");
    must(bundle.mail.upsert_thread(&thread2).await, "upsert thread2");
    assert_eq!(
        must(bundle.mail.get_thread(thread1_id).await, "get_thread"),
        Some(thread1.clone())
    );

    let unread_threads = must(
        bundle
            .mail
            .list_threads(&ThreadListFilter {
                account_ids: vec![account_id],
                // Any listed container is enough, so one without mail changes nothing.
                container_ids: vec![inbox_id, ContainerId::new_v7()],
                unread_only: true,
                limit: 10,
                cursor: None,
            })
            .await,
        "list_threads unread",
    );
    assert_eq!(unread_threads.items.len(), 1);
    assert_eq!(unread_threads.items[0].id, thread1_id);

    let msg1 = Message {
        id: msg1_id,
        account_id,
        thread_id: thread1_id,
        version: 1,
        container_ids: vec![inbox_id, virtual_all_id],
        keywords: vec![Keyword::Flagged],
        rfc_message_id: Some("<m1@example.com>".to_owned()),
        in_reply_to: Vec::new(),
        references: Vec::new(),
        subject: Some("Budget Review".to_owned()),
        normalized_subject: "budget review".to_owned(),
        from: vec![EmailAddress::with_name("Bob", "bob@example.com")],
        sender: None,
        to: vec![EmailAddress::new("mail-suite@example.com")],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        sent_at: Some(base),
        received_at: base,
        size_bytes: 2048,
        snippet: Some("Please review".to_owned()),
        has_attachments: true,
        signals: MessageSignals::default(),
    };
    let msg2 = Message {
        id: msg2_id,
        keywords: vec![Keyword::Seen, Keyword::Flagged],
        rfc_message_id: Some("<m2@example.com>".to_owned()),
        received_at: base + Duration::seconds(60),
        sent_at: Some(base + Duration::seconds(60)),
        has_attachments: false,
        ..msg1.clone()
    };
    let virtual_only = Message {
        id: virtual_only_id,
        thread_id: thread2_id,
        container_ids: vec![virtual_all_id],
        keywords: vec![Keyword::Seen],
        rfc_message_id: Some("<m3@example.com>".to_owned()),
        received_at: base - Duration::seconds(60),
        sent_at: Some(base - Duration::seconds(60)),
        has_attachments: false,
        ..msg1.clone()
    };
    for m in [&msg1, &msg2, &virtual_only] {
        must(bundle.mail.upsert_message(m).await, "upsert_message");
    }
    assert_eq!(
        must(bundle.mail.get_message(msg1_id).await, "get_message"),
        Some(msg1.clone())
    );

    assert_eq!(
        must(
            bundle.mail.count_messages(account_id).await,
            "count_messages"
        ),
        3
    );
    let mut counts = must(
        bundle.mail.count_container_messages(account_id).await,
        "count_container_messages",
    );
    counts.sort_by_key(|c| c.total);
    assert_eq!(
        counts,
        vec![
            ContainerCounts {
                container_id: inbox_id,
                total: 2,
                unread: 1,
            },
            ContainerCounts {
                container_id: virtual_all_id,
                total: 3,
                unread: 1,
            },
        ]
    );

    // Filter by required + excluded keywords (Flagged AND NOT Seen -> only msg1)
    let flagged_unread = must(
        bundle
            .mail
            .list_messages(&MessageListFilter {
                account_ids: vec![account_id],
                container_ids: vec![inbox_id],
                required_keywords: vec![Keyword::Flagged],
                excluded_keywords: vec![Keyword::Seen],
                ..MessageListFilter::default()
            })
            .await,
        "list_messages keyword filter",
    );
    assert_eq!(flagged_unread.items.len(), 1);
    assert_eq!(flagged_unread.items[0].id, msg1_id);

    // Virtual-only message excluded when include_virtual == false, included when true
    let non_virtual = must(
        bundle
            .mail
            .list_messages(&MessageListFilter {
                account_ids: vec![account_id],
                include_virtual: false,
                ..MessageListFilter::default()
            })
            .await,
        "list_messages non_virtual",
    );
    assert!(!non_virtual.items.iter().any(|m| m.id == virtual_only_id));
    assert_eq!(non_virtual.items.len(), 2);

    let with_virtual = must(
        bundle
            .mail
            .list_messages(&MessageListFilter {
                account_ids: vec![account_id],
                include_virtual: true,
                limit: 2,
                ..MessageListFilter::default()
            })
            .await,
        "list_messages with_virtual page1",
    );
    assert_eq!(with_virtual.items.len(), 2);
    assert!(with_virtual.has_more);
    let page2 = must(
        bundle
            .mail
            .list_messages(&MessageListFilter {
                account_ids: vec![account_id],
                include_virtual: true,
                limit: 2,
                cursor: with_virtual.next_cursor,
                ..MessageListFilter::default()
            })
            .await,
        "list_messages with_virtual page2",
    );
    assert_eq!(page2.items.len(), 1);

    // Vertically partitioned MessageBody
    let body = MessageBody {
        message_id: msg1_id,
        latest_markdown: "Please review **Q4** numbers.".to_owned(),
        latest_text: "Please review Q4 numbers.".to_owned(),
        segments: vec![ContentSegment {
            kind: ContentSegmentKind::Reply,
            markdown: "Please review **Q4** numbers.".to_owned(),
        }],
        sanitized_html: Some("<p>Please review <strong>Q4</strong> numbers.</p>".to_owned()),
        raw_text: Some("Please review Q4 numbers.".to_owned()),
        clean_fallback_used: false,
        projection_version: 1,
    };
    must(
        bundle.mail.upsert_message_body(&body).await,
        "upsert_message_body",
    );
    assert_eq!(
        must(
            bundle.mail.get_message_body(msg1_id).await,
            "get_message_body"
        ),
        Some(body)
    );

    assert!(must(
        bundle.mail.delete_message(virtual_only_id).await,
        "delete_message"
    ));
    assert_eq!(
        must(
            bundle.mail.get_message(virtual_only_id).await,
            "get deleted message"
        ),
        None
    );

    // delete_thread removes empty/orphaned thread summaries cleanly.
    let ephemeral_ts = ts(1_735_003_500);
    let ephemeral_thread = Thread {
        id: ThreadId::new_v7(),
        account_id,
        subject: Some("Ephemeral".to_owned()),
        normalized_subject: "ephemeral".to_owned(),
        message_ids: Vec::new(),
        draft_ids: Vec::new(),
        participants: Vec::new(),
        container_ids: vec![inbox_id],
        keywords: Vec::new(),
        snippet: None,
        message_count: 0,
        unread_count: 0,
        has_attachments: false,
        first_message_at: ephemeral_ts,
        last_message_at: ephemeral_ts,
    };
    must(
        bundle.mail.upsert_thread(&ephemeral_thread).await,
        "upsert ephemeral thread",
    );
    assert!(must(
        bundle.mail.delete_thread(ephemeral_thread.id).await,
        "delete_thread"
    ));
    assert!(!must(
        bundle.mail.delete_thread(ephemeral_thread.id).await,
        "delete_thread idempotent"
    ));
    assert_eq!(
        must(
            bundle.mail.get_thread(ephemeral_thread.id).await,
            "get deleted thread"
        ),
        None
    );

    msg1_id
}

async fn test_drafts_and_cas_handoff(bundle: &StorageBundle, account_id: AccountId) -> DraftId {
    let now = ts(1_735_004_000);
    let p1 = PrincipalId::new_v7();
    let p2 = PrincipalId::new_v7();
    let draft = Draft {
        id: DraftId::new_v7(),
        account_id,
        thread_id: None,
        in_reply_to_message_id: None,
        owner_principal: None,
        version: 1,
        from: Some(EmailAddress::new("mail-suite@example.com")),
        to: vec![EmailAddress::new("bob@example.com")],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: "Draft reply".to_owned(),
        body_markdown: "Working draft".to_owned(),
        body_html: None,
        created_at: now,
        updated_at: now,
    };
    must(bundle.mail.upsert_draft(&draft).await, "upsert_draft");
    assert_eq!(
        must(bundle.mail.get_draft(draft.id).await, "get_draft"),
        Some(draft.clone())
    );
    assert_eq!(
        must(bundle.mail.list_drafts(account_id).await, "list_drafts").len(),
        1
    );

    assert!(must(
        bundle
            .mail
            .compare_and_swap_draft_owner(draft.id, None, Some(p1))
            .await,
        "cas None -> p1"
    ));
    assert!(!must(
        bundle
            .mail
            .compare_and_swap_draft_owner(draft.id, None, Some(p2))
            .await,
        "cas stale None -> p2"
    ));
    assert!(must(
        bundle
            .mail
            .compare_and_swap_draft_owner(draft.id, Some(p1), Some(p2))
            .await,
        "cas p1 -> p2"
    ));
    let owned = must_some(
        must(bundle.mail.get_draft(draft.id).await, "get_draft owned"),
        "draft exists",
    );
    assert_eq!(owned.owner_principal, Some(p2));

    assert!(must(
        bundle
            .mail
            .compare_and_swap_draft_owner(draft.id, Some(p2), None)
            .await,
        "cas p2 -> None"
    ));

    let temp = Draft {
        id: DraftId::new_v7(),
        ..draft
    };
    must(bundle.mail.upsert_draft(&temp).await, "upsert temp draft");
    assert!(must(
        bundle.mail.delete_draft(temp.id).await,
        "delete temp draft"
    ));

    owned.id
}

async fn test_attachment_deletion(bundle: &StorageBundle, existing: &AttachmentMeta) {
    let draft = Draft {
        id: DraftId::new_v7(),
        account_id: existing.account_id,
        thread_id: None,
        in_reply_to_message_id: None,
        owner_principal: None,
        version: 1,
        from: None,
        to: Vec::new(),
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: "Two files".to_owned(),
        body_markdown: String::new(),
        body_html: None,
        created_at: ts(1_735_005_000),
        updated_at: ts(1_735_005_000),
    };
    must(bundle.mail.upsert_draft(&draft).await, "upsert draft");
    let [removed, kept] = [(); 2].map(|()| AttachmentMeta {
        id: AttachmentId::new_v7(),
        draft_id: Some(draft.id),
        ..existing.clone()
    });
    for att in [&removed, &kept] {
        must(bundle.mail.upsert_attachment_meta(att).await, "upsert att");
    }

    let delete = |id| bundle.mail.delete_attachment_meta(id);
    assert!(must(delete(removed.id).await, "delete attachment"));
    assert!(!must(delete(removed.id).await, "delete attachment again"));
    let listed = bundle.mail.list_attachments_for_draft(draft.id).await;
    assert_eq!(must(listed, "list after delete"), vec![kept.clone()]);

    must(bundle.mail.delete_draft(draft.id).await, "delete draft");
    for (id, expected) in [(kept.id, None), (existing.id, Some(existing.clone()))] {
        let found = bundle.mail.get_attachment_meta(id).await;
        assert_eq!(must(found, "attachment after draft deletion"), expected);
    }
}

async fn test_attachments_transfers_receipts_and_locators(
    bundle: &StorageBundle,
    account_id: AccountId,
    msg_id: MessageId,
    draft_id: DraftId,
) {
    let now = ts(1_735_005_000);
    let msg_att = AttachmentMeta {
        id: AttachmentId::new_v7(),
        message_id: Some(msg_id),
        draft_id: None,
        account_id,
        blob_sha256: Some("a".repeat(64)),
        filename: Some("budget.pdf".to_owned()),
        mime_type: "application/pdf".to_owned(),
        size_bytes: 12_345,
        disposition: "attachment".to_owned(),
        content_id: None,
        location: AttachmentLocation::StandaloneAttachment,
        is_likely_decorative: false,
        availability: AttachmentAvailability::Stored,
    };
    let draft_att = AttachmentMeta {
        id: AttachmentId::new_v7(),
        message_id: None,
        draft_id: Some(draft_id),
        filename: Some("notes.txt".to_owned()),
        mime_type: "text/plain".to_owned(),
        ..msg_att.clone()
    };
    must(
        bundle.mail.upsert_attachment_meta(&msg_att).await,
        "upsert msg_att",
    );
    must(
        bundle.mail.upsert_attachment_meta(&draft_att).await,
        "upsert draft_att",
    );
    assert_eq!(
        must(
            bundle.mail.get_attachment_meta(msg_att.id).await,
            "get_attachment_meta"
        ),
        Some(msg_att.clone())
    );
    assert_eq!(
        must(
            bundle.mail.list_attachments_for_message(msg_id).await,
            "list_attachments_for_message"
        ),
        vec![msg_att]
    );
    assert_eq!(
        must(
            bundle.mail.list_attachments_for_draft(draft_id).await,
            "list_attachments_for_draft"
        ),
        vec![draft_att.clone()]
    );
    test_attachment_deletion(bundle, &draft_att).await;

    // 3-stage TransferJob: Fetch -> Upload -> Remove
    let mut job = TransferJob {
        id: TransferId::new_v7(),
        source_account_id: account_id,
        source_message_id: msg_id,
        target_account_id: AccountId::new_v7(),
        target_container_id: ContainerId::new_v7(),
        delete_source: true,
        stage: TransferStage::Fetch,
        state: TransferState::Queued,
        blob_sha256: None,
        target_message_id: None,
        last_error: None,
        created_at: now,
        updated_at: now,
    };
    must(
        bundle.mail.upsert_transfer_job(&job).await,
        "transfer fetch",
    );
    job.stage = TransferStage::Upload;
    job.state = TransferState::Running;
    job.blob_sha256 = Some("b".repeat(64));
    job.updated_at = now + Duration::seconds(5);
    must(
        bundle.mail.upsert_transfer_job(&job).await,
        "transfer upload",
    );
    job.stage = TransferStage::Remove;
    job.state = TransferState::Completed;
    job.target_message_id = Some(MessageId::new_v7());
    job.updated_at = now + Duration::seconds(10);
    must(
        bundle.mail.upsert_transfer_job(&job).await,
        "transfer remove",
    );
    assert_eq!(
        must(
            bundle.mail.get_transfer_job(job.id).await,
            "get_transfer_job"
        ),
        Some(job)
    );

    // ReturnedReceipt
    let mut receipt = ReturnedReceipt {
        message_id: msg_id,
        account_id,
        disposition_notification_to: "bob@example.com".to_owned(),
        status: ReceiptStatus::Pending,
        acted_at: None,
    };
    must(
        bundle.mail.upsert_returned_receipt(&receipt).await,
        "upsert receipt pending",
    );
    receipt.status = ReceiptStatus::Sent;
    receipt.acted_at = Some(now + Duration::seconds(3));
    must(
        bundle.mail.upsert_returned_receipt(&receipt).await,
        "upsert receipt sent",
    );
    assert_eq!(
        must(
            bundle.mail.get_returned_receipt(msg_id).await,
            "get_returned_receipt"
        ),
        Some(receipt)
    );

    // Locators with secondary_key IMAP UID disambiguation
    let loc_inbox = LocatorRecord {
        account_id,
        kind: LocatorKind::Message,
        entity_id: msg_id.to_string(),
        remote_id: "uid:42".to_owned(),
        secondary_key: Some("INBOX:uidvalidity=100".to_owned()),
        etag_or_modseq: Some("modseq:77".to_owned()),
        updated_at: now,
    };
    let other_msg = MessageId::new_v7();
    let loc_archive = LocatorRecord {
        account_id,
        kind: LocatorKind::Message,
        entity_id: other_msg.to_string(),
        remote_id: "uid:42".to_owned(),
        secondary_key: Some("Archive:uidvalidity=200".to_owned()),
        etag_or_modseq: Some("modseq:88".to_owned()),
        updated_at: now,
    };
    must(
        bundle.mail.upsert_locator(&loc_inbox).await,
        "upsert loc_inbox",
    );
    must(
        bundle.mail.upsert_locator(&loc_archive).await,
        "upsert loc_archive",
    );

    assert_eq!(
        must(
            bundle
                .mail
                .get_locator_by_entity(account_id, LocatorKind::Message, &msg_id.to_string())
                .await,
            "get_locator_by_entity"
        ),
        Some(loc_inbox.clone())
    );
    assert_eq!(
        must(
            bundle
                .mail
                .resolve_entity_by_remote_locator(
                    account_id,
                    LocatorKind::Message,
                    "uid:42",
                    Some("INBOX:uidvalidity=100"),
                )
                .await,
            "resolve locator inbox"
        ),
        Some(loc_inbox.clone())
    );
    assert_eq!(
        must(
            bundle
                .mail
                .resolve_entity_by_remote_locator(
                    account_id,
                    LocatorKind::Message,
                    "uid:42",
                    Some("Archive:uidvalidity=200"),
                )
                .await,
            "resolve locator archive"
        ),
        Some(loc_archive)
    );
    assert!(must(
        bundle
            .mail
            .delete_locator(account_id, LocatorKind::Message, &other_msg.to_string())
            .await,
        "delete_locator"
    ));
    let any_key = bundle
        .mail
        .resolve_entity_by_remote_locator(account_id, LocatorKind::Message, "uid:42", None)
        .await;
    assert_eq!(
        must(any_key, "resolve locator without a key"),
        Some(loc_inbox)
    );
}
