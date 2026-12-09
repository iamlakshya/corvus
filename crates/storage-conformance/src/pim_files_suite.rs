use chrono::Duration;
use core_model::{
    AccountId, AddressBook, AddressBookId, AnswerRoute, Attendee, Calendar, CalendarEvent,
    CalendarId, CloudShareLink, CloudShareProvider, ContactConflict, ContactId, ContactValueKind,
    ContactValueLine, EditedFields, EmailAddress, EventId, EventOccurrenceOverride, EventReminder,
    EventStatus, EventTransparency, FileNode, FileNodeId, FileNodeKind, FileOpKind, FileOpRecord,
    FileOpState, FileSpace, FileSpaceId, FileSpaceKind, Invitation, InvitationId, InvitationMethod,
    MessageId, PartStat, ReminderState, SavedContact,
};
use storage_core::StorageBundle;

use crate::{must, must_some, seed_account, ts};

/// Exercises [`storage_core::CalendarStore`], [`storage_core::ContactsStore`],
/// and [`storage_core::FilesStore`] contracts.
pub async fn run_pim_files_suite(bundle: &StorageBundle) {
    let account = seed_account(bundle, "pim-files@example.com", Vec::new()).await;
    test_calendar_store(bundle, account.id).await;
    test_contacts_store(bundle, account.id).await;
    test_files_store(bundle, account.id).await;
}

async fn test_calendar_store(bundle: &StorageBundle, account_id: AccountId) {
    let base = ts(1_735_010_000);
    let cal = Calendar {
        id: CalendarId::new_v7(),
        account_id,
        name: "Primary".to_owned(),
        description: Some("Work calendar".to_owned()),
        color: Some("#0ea5e9".to_owned()),
        timezone: Some("UTC".to_owned()),
        read_only: false,
        is_primary: true,
        sync_enabled: true,
        created_at: base,
        updated_at: base,
    };
    let temp_cal = Calendar {
        id: CalendarId::new_v7(),
        name: "Temp".to_owned(),
        is_primary: false,
        ..cal.clone()
    };
    must(bundle.calendar.upsert_calendar(&cal).await, "upsert cal");
    must(
        bundle.calendar.upsert_calendar(&temp_cal).await,
        "upsert temp_cal",
    );
    assert_eq!(
        must(bundle.calendar.get_calendar(cal.id).await, "get_calendar"),
        Some(cal.clone())
    );
    assert_eq!(
        must(
            bundle.calendar.list_calendars(account_id).await,
            "list_calendars"
        )
        .len(),
        2
    );
    assert!(must(
        bundle.calendar.delete_calendar(temp_cal.id).await,
        "delete_calendar"
    ));

    // Range overlap boundary tests: window [base + 1h, base + 3h)
    let win_start = base + Duration::hours(1);
    let win_end = base + Duration::hours(3);

    let make_event = |summary: &str, start_h: i64, end_h: i64| CalendarEvent {
        id: EventId::new_v7(),
        calendar_id: cal.id,
        account_id,
        series_uid: format!("uid-{summary}"),
        recurrence_id: None,
        rrule: None,
        summary: summary.to_owned(),
        description: None,
        location: Some("Room A".to_owned()),
        join_url: None,
        starts_at: base + Duration::hours(start_h),
        ends_at: base + Duration::hours(end_h),
        all_day: false,
        timezone: Some("UTC".to_owned()),
        status: EventStatus::Confirmed,
        transparency: EventTransparency::Opaque,
        organizer: Some(EmailAddress::new("pim-files@example.com")),
        attendees: vec![Attendee {
            email: "bob@example.com".to_owned(),
            name: Some("Bob".to_owned()),
            part_stat: PartStat::Accepted,
            is_organizer: false,
            optional: false,
        }],
        edited_fields: EditedFields::SUMMARY,
        sequence: 1,
        created_at: base,
        updated_at: base,
    };

    let ev_touch_before = make_event("touch-before", 0, 1); // ends_at == win_start -> EXCLUDED
    let ev_straddle_start = make_event("straddle-start", 0, 2); // INCLUDED
    let ev_inside = make_event("inside", 1, 2); // INCLUDED
    let ev_span_all = make_event("span-all", 0, 5); // INCLUDED
    let ev_touch_after = make_event("touch-after", 3, 4); // starts_at == win_end -> EXCLUDED

    for ev in [
        &ev_touch_before,
        &ev_straddle_start,
        &ev_inside,
        &ev_span_all,
        &ev_touch_after,
    ] {
        must(bundle.calendar.upsert_event(ev).await, "upsert_event");
    }
    assert_eq!(
        must(bundle.calendar.get_event(ev_inside.id).await, "get_event"),
        Some(ev_inside.clone())
    );

    let in_range = must(
        bundle
            .calendar
            .list_events_in_range(cal.id, win_start, win_end)
            .await,
        "list_events_in_range",
    );
    let ids: Vec<EventId> = in_range.iter().map(|e| e.id).collect();
    assert_eq!(ids.len(), 3);
    assert!(ids.contains(&ev_straddle_start.id));
    assert!(ids.contains(&ev_inside.id));
    assert!(ids.contains(&ev_span_all.id));
    assert!(!ids.contains(&ev_touch_before.id));
    assert!(!ids.contains(&ev_touch_after.id));

    // Occurrence override
    let ov = EventOccurrenceOverride {
        series_event_id: ev_inside.id,
        recurrence_id: "20250101T100000Z".to_owned(),
        cancelled: false,
        summary: Some("Rescheduled".to_owned()),
        description: None,
        location: None,
        starts_at: Some(base + Duration::hours(2)),
        ends_at: Some(base + Duration::hours(3)),
        join_url: None,
        edited_fields: EditedFields::SUMMARY | EditedFields::TIMES,
    };
    must(
        bundle.calendar.upsert_occurrence_override(&ov).await,
        "upsert_occurrence_override",
    );
    assert_eq!(
        must(
            bundle
                .calendar
                .list_occurrence_overrides(ev_inside.id)
                .await,
            "list_occurrence_overrides"
        ),
        vec![ov]
    );

    // Invitation
    let msg_id = MessageId::new_v7();
    let inv = Invitation {
        id: InvitationId::new_v7(),
        account_id,
        message_id: msg_id,
        calendar_event_id: Some(ev_inside.id),
        series_uid: ev_inside.series_uid.clone(),
        recurrence_id: None,
        method: InvitationMethod::Request,
        organizer: EmailAddress::new("org@example.com"),
        summary: "Sync".to_owned(),
        starts_at: win_start,
        ends_at: win_end,
        part_stat: PartStat::NeedsAction,
        answer_route: AnswerRoute::ServerAndMail,
        sequence: 1,
        responded_at: None,
    };
    must(
        bundle.calendar.upsert_invitation(&inv).await,
        "upsert_invitation",
    );
    assert_eq!(
        must(
            bundle.calendar.get_invitation(inv.id).await,
            "get_invitation"
        ),
        Some(inv.clone())
    );
    assert_eq!(
        must(
            bundle.calendar.get_invitation_by_message(msg_id).await,
            "get_invitation_by_message"
        ),
        Some(inv.clone())
    );
    assert_eq!(
        must(
            bundle.calendar.list_invitations(account_id).await,
            "list_invitations"
        ),
        vec![inv]
    );

    // Reminders: pending due, snoozed due, future not due
    let rem_due = EventReminder {
        id: format!("rem_{}", uuid::Uuid::now_v7()),
        event_id: ev_inside.id,
        account_id,
        trigger_at: base + Duration::minutes(10),
        snoozed_until: None,
        state: ReminderState::Pending,
        updated_at: base,
    };
    let rem_future = EventReminder {
        id: format!("rem_{}", uuid::Uuid::now_v7()),
        trigger_at: base + Duration::hours(5),
        ..rem_due.clone()
    };
    must(
        bundle.calendar.upsert_reminder(&rem_due).await,
        "upsert rem_due",
    );
    must(
        bundle.calendar.upsert_reminder(&rem_future).await,
        "upsert rem_future",
    );
    let due = must(
        bundle
            .calendar
            .list_due_reminders(base + Duration::minutes(15), 10)
            .await,
        "list_due_reminders",
    );
    assert!(due.iter().any(|r| r.id == rem_due.id));
    assert!(!due.iter().any(|r| r.id == rem_future.id));

    assert!(must(
        bundle
            .calendar
            .update_reminder_state(
                &rem_due.id,
                ReminderState::Dismissed,
                None,
                base + Duration::minutes(16),
            )
            .await,
        "update_reminder_state"
    ));
    let due_after = must(
        bundle
            .calendar
            .list_due_reminders(base + Duration::minutes(20), 10)
            .await,
        "list_due_reminders after dismiss",
    );
    assert!(!due_after.iter().any(|r| r.id == rem_due.id));

    assert!(must(
        bundle.calendar.delete_event(ev_touch_after.id).await,
        "delete_event"
    ));
}

async fn test_contacts_store(bundle: &StorageBundle, account_id: AccountId) {
    let base = ts(1_735_020_000);
    let book = AddressBook {
        id: AddressBookId::new_v7(),
        account_id,
        name: "Directory".to_owned(),
        description: None,
        read_only: false,
        is_primary: true,
        sync_enabled: true,
        created_at: base,
        updated_at: base,
    };
    must(
        bundle.contacts.upsert_address_book(&book).await,
        "upsert_address_book",
    );
    assert_eq!(
        must(
            bundle.contacts.get_address_book(book.id).await,
            "get_address_book"
        ),
        Some(book.clone())
    );
    assert_eq!(
        must(
            bundle.contacts.list_address_books(account_id).await,
            "list_address_books"
        )
        .len(),
        1
    );

    let c1 = SavedContact {
        id: ContactId::new_v7(),
        address_book_id: book.id,
        account_id,
        uid: "vcard-1".to_owned(),
        full_name: "Alice Lovelace".to_owned(),
        given_name: Some("Alice".to_owned()),
        family_name: Some("Lovelace".to_owned()),
        nickname: None,
        organization: Some("Analytical Engine Corp".to_owned()),
        title: Some("CTO".to_owned()),
        notes: None,
        values: vec![ContactValueLine {
            kind: ContactValueKind::Email,
            label: Some("work".to_owned()),
            value: "alice@engine.example".to_owned(),
            is_primary: true,
        }],
        groups: vec!["vip".to_owned()],
        photo_blob_sha256: None,
        etag: Some("etag-1".to_owned()),
        has_conflict: false,
        created_at: base,
        updated_at: base,
    };
    let c2 = SavedContact {
        id: ContactId::new_v7(),
        uid: "vcard-2".to_owned(),
        full_name: "Bob Hopper".to_owned(),
        given_name: Some("Bob".to_owned()),
        family_name: Some("Hopper".to_owned()),
        organization: Some("Compiler Labs".to_owned()),
        values: vec![ContactValueLine {
            kind: ContactValueKind::Email,
            label: Some("work".to_owned()),
            value: "bob@compiler.example".to_owned(),
            is_primary: true,
        }],
        ..c1.clone()
    };
    must(bundle.contacts.upsert_contact(&c1).await, "upsert c1");
    must(bundle.contacts.upsert_contact(&c2).await, "upsert c2");
    assert_eq!(
        must(bundle.contacts.get_contact(c1.id).await, "get_contact"),
        Some(c1.clone())
    );

    let page1 = must(
        bundle.contacts.list_contacts(book.id, 1, None).await,
        "list_contacts page1",
    );
    assert_eq!(page1.items.len(), 1);
    assert!(page1.has_more);
    let page2 = must(
        bundle
            .contacts
            .list_contacts(book.id, 1, page1.next_cursor.as_ref())
            .await,
        "list_contacts page2",
    );
    assert_eq!(page2.items.len(), 1);

    let found = must(
        bundle
            .contacts
            .search_contacts(&[account_id], "lovelace", 10)
            .await,
        "search_contacts",
    );
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, c1.id);

    // ContactConflict
    let mut remote_snap = c1.clone();
    remote_snap.etag = Some("etag-2".to_owned());
    let conflict = ContactConflict {
        contact_id: c1.id,
        account_id,
        local_etag: Some("etag-1".to_owned()),
        remote_etag: Some("etag-2".to_owned()),
        local_snapshot: c1.clone(),
        remote_snapshot: remote_snap,
        detected_at: base + Duration::seconds(5),
    };
    must(
        bundle.contacts.record_contact_conflict(&conflict).await,
        "record_contact_conflict",
    );
    assert_eq!(
        must(
            bundle.contacts.get_contact_conflict(c1.id).await,
            "get_contact_conflict"
        ),
        Some(conflict)
    );
    assert!(must(
        bundle.contacts.resolve_contact_conflict(c1.id).await,
        "resolve_contact_conflict"
    ));
    assert_eq!(
        must(
            bundle.contacts.get_contact_conflict(c1.id).await,
            "get_contact_conflict resolved"
        ),
        None
    );

    // LearnedContacts affinity scoring (send * 3 + recv)
    let _ = must(
        bundle
            .contacts
            .record_learned_interaction(
                account_id,
                "Friend@Example.COM",
                Some("Best Friend"),
                true,
                base,
            )
            .await,
        "record_learned_interaction send 1",
    );
    let friend = must(
        bundle
            .contacts
            .record_learned_interaction(
                account_id,
                "friend@example.com",
                None,
                false,
                base + Duration::seconds(10),
            )
            .await,
        "record_learned_interaction recv 1",
    );
    assert_eq!(friend.send_count, 1);
    assert_eq!(friend.recv_count, 1);
    assert_eq!(friend.score(), 4);
    assert_eq!(friend.display_name.as_deref(), Some("Best Friend"));

    let _ = must(
        bundle
            .contacts
            .record_learned_interaction(
                account_id,
                "newsletter@example.com",
                Some("News"),
                false,
                base + Duration::seconds(20),
            )
            .await,
        "record_learned_interaction news",
    );
    let loaded_friend = must_some(
        must(
            bundle
                .contacts
                .get_learned_contact_by_email(account_id, "FRIEND@example.com")
                .await,
            "get_learned_contact_by_email",
        ),
        "friend learned contact exists",
    );
    assert_eq!(loaded_friend.id, friend.id);

    let ranked = must(
        bundle
            .contacts
            .search_learned_contacts(&[account_id], "example.com", 10)
            .await,
        "search_learned_contacts",
    );
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked[0].email, "friend@example.com");

    assert!(must(
        bundle.contacts.delete_contact(c2.id).await,
        "delete_contact"
    ));
    assert!(must(
        bundle.contacts.delete_address_book(book.id).await,
        "delete_address_book"
    ));
}

async fn test_files_store(bundle: &StorageBundle, account_id: AccountId) {
    let base = ts(1_735_030_000);
    let space = FileSpace {
        id: FileSpaceId::new_v7(),
        account_id,
        name: "Nextcloud".to_owned(),
        kind: FileSpaceKind::WebDav,
        root_path: "/".to_owned(),
        quota_used_bytes: Some(1024),
        quota_total_bytes: Some(1_000_000),
        read_only: false,
        created_at: base,
        updated_at: base,
    };
    must(
        bundle.files.upsert_file_space(&space).await,
        "upsert_file_space",
    );
    assert_eq!(
        must(
            bundle.files.get_file_space(space.id).await,
            "get_file_space"
        ),
        Some(space.clone())
    );
    assert_eq!(
        must(
            bundle.files.list_file_spaces(account_id).await,
            "list_file_spaces"
        )
        .len(),
        1
    );

    let dir = FileNode {
        id: FileNodeId::new_v7(),
        space_id: space.id,
        account_id,
        parent_id: None,
        name: "docs".to_owned(),
        full_path: "/docs".to_owned(),
        kind: FileNodeKind::Directory,
        mime_type: None,
        size_bytes: 0,
        blob_sha256: None,
        etag: Some("d1".to_owned()),
        locked_by: None,
        lock_expires_at: None,
        modified_at: base,
        created_at: base,
    };
    let file_a = FileNode {
        id: FileNodeId::new_v7(),
        space_id: space.id,
        account_id,
        parent_id: Some(dir.id),
        name: "alpha-report.pdf".to_owned(),
        full_path: "/docs/alpha-report.pdf".to_owned(),
        kind: FileNodeKind::File,
        mime_type: Some("application/pdf".to_owned()),
        size_bytes: 4096,
        blob_sha256: Some("c".repeat(64)),
        etag: Some("f1".to_owned()),
        locked_by: None,
        lock_expires_at: None,
        modified_at: base,
        created_at: base,
    };
    let file_b = FileNode {
        id: FileNodeId::new_v7(),
        name: "beta-notes.md".to_owned(),
        full_path: "/docs/beta-notes.md".to_owned(),
        ..file_a.clone()
    };
    for node in [&dir, &file_a, &file_b] {
        must(
            bundle.files.upsert_file_node(node).await,
            "upsert_file_node",
        );
    }
    assert_eq!(
        must(bundle.files.get_file_node(file_a.id).await, "get_file_node"),
        Some(file_a.clone())
    );

    let roots = must(
        bundle
            .files
            .list_child_nodes(space.id, None, 10, None)
            .await,
        "list root child nodes",
    );
    assert_eq!(roots.items.len(), 1);
    assert_eq!(roots.items[0].id, dir.id);

    let children_p1 = must(
        bundle
            .files
            .list_child_nodes(space.id, Some(dir.id), 1, None)
            .await,
        "list dir children page1",
    );
    assert_eq!(children_p1.items.len(), 1);
    assert!(children_p1.has_more);
    let children_p2 = must(
        bundle
            .files
            .list_child_nodes(space.id, Some(dir.id), 1, children_p1.next_cursor.as_ref())
            .await,
        "list dir children page2",
    );
    assert_eq!(children_p2.items.len(), 1);

    let matched = must(
        bundle
            .files
            .search_file_nodes(&[account_id], "alpha-report", 10)
            .await,
        "search_file_nodes",
    );
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].id, file_a.id);

    // FileOpRecord lifecycle including Uncertain state
    let mut op = FileOpRecord {
        id: format!("fop_{}", uuid::Uuid::now_v7()),
        account_id,
        space_id: space.id,
        node_id: Some(file_a.id),
        kind: FileOpKind::Upload,
        state: FileOpState::Running,
        bytes_transferred: 2048,
        total_bytes: Some(4096),
        error_message: None,
        created_at: base,
        updated_at: base,
    };
    must(bundle.files.upsert_file_op(&op).await, "upsert file op");
    op.state = FileOpState::Uncertain;
    op.error_message = Some("worker restarted mid-upload".to_owned());
    op.updated_at = base + Duration::seconds(5);
    must(
        bundle.files.upsert_file_op(&op).await,
        "update file op uncertain",
    );
    assert_eq!(
        must(bundle.files.get_file_op(&op.id).await, "get_file_op"),
        Some(op.clone())
    );
    assert!(
        must(
            bundle.files.list_file_ops(account_id, 10).await,
            "list_file_ops"
        )
        .iter()
        .any(|o| o.id == op.id)
    );

    // CloudShareLink
    let link = CloudShareLink {
        id: format!("shr_{}", uuid::Uuid::now_v7()),
        account_id,
        provider: CloudShareProvider::Nextcloud,
        file_node_id: Some(file_a.id),
        filename: "alpha-report.pdf".to_owned(),
        size_bytes: 4096,
        url: "https://cloud.example/s/abc123".to_owned(),
        password_protected: true,
        expires_at: Some(base + Duration::days(7)),
        revoked: false,
        created_at: base,
    };
    must(
        bundle.files.upsert_cloud_share_link(&link).await,
        "upsert_cloud_share_link",
    );
    assert_eq!(
        must(
            bundle.files.get_cloud_share_link(&link.id).await,
            "get_cloud_share_link"
        ),
        Some(link.clone())
    );
    assert_eq!(
        must(
            bundle.files.list_cloud_share_links(account_id).await,
            "list_cloud_share_links"
        )
        .len(),
        1
    );
    assert!(must(
        bundle.files.revoke_cloud_share_link(&link.id).await,
        "revoke_cloud_share_link first"
    ));
    assert!(!must(
        bundle.files.revoke_cloud_share_link(&link.id).await,
        "revoke_cloud_share_link second"
    ));

    assert!(must(
        bundle.files.delete_file_node(file_b.id).await,
        "delete_file_node"
    ));
    assert!(must(
        bundle.files.delete_file_space(space.id).await,
        "delete_file_space"
    ));
}
