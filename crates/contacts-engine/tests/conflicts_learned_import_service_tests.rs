#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{Duration, Utc};
use contacts_engine::{
    AutocompleteSource, ConflictResolutionStrategy, CreateAddressBookInput, ImportMergeStrategy,
    ScopedContacts, ThreeWayMergeOutcome, VcardParseLimits, VcardVersion, VcfImportRequest,
    apply_resolution, compute_decayed_affinity, import_vcf_stream, ingest_mail_interactions,
    is_ignored_automated_address, rank_autocomplete_candidates, three_way_merge,
};
use core_model::{
    AccountId, AddressBookId, ContactId, ContactValueKind, ContactValueLine, CorvusError,
    EmailAddress, PermissionPreset, ResourceScope, SavedContact,
};
use engine::{CorvusEngine, DriverRegistry};
use mime_context::photo_shrink::jpeg_contains_app_metadata;
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use storage_core::{AccountAndPrincipalStore, ContactsStore};

use common::{InMemoryStore, make_test_account, make_test_jpeg, make_test_principal};

fn base_contact(account_id: AccountId, book_id: AddressBookId) -> SavedContact {
    let now = Utc::now();
    SavedContact {
        id: ContactId::new_v7(),
        address_book_id: book_id,
        account_id,
        uid: "uid-conflict-1".to_owned(),
        full_name: "Ada Lovelace".to_owned(),
        given_name: Some("Ada".to_owned()),
        family_name: Some("Lovelace".to_owned()),
        nickname: None,
        organization: Some("Babbage Labs".to_owned()),
        title: Some("Mathematician".to_owned()),
        notes: Some("Original note".to_owned()),
        values: vec![ContactValueLine {
            kind: ContactValueKind::Email,
            label: Some("work".to_owned()),
            value: "ada@engine.org".to_owned(),
            is_primary: true,
        }],
        groups: vec!["Founders".to_owned()],
        photo_blob_sha256: None,
        etag: Some("\"v1\"".to_owned()),
        has_conflict: false,
        created_at: now,
        updated_at: now,
    }
}

#[test]
fn three_way_etag_merge_auto_merges_disjoint_edits_and_flags_true_conflicts() {
    let acc = AccountId::new_v7();
    let book = AddressBookId::new_v7();
    let now = Utc::now();
    let base = base_contact(acc, book);

    // 1. Disjoint edits: local updates `title` + adds phone; remote updates `organization` + adds email & group.
    let mut local = base.clone();
    local.title = Some("Chief Scientist".to_owned());
    local.values.push(ContactValueLine {
        kind: ContactValueKind::Phone,
        label: Some("cell".to_owned()),
        value: "+44 20 7946 0958".to_owned(),
        is_primary: true,
    });

    let mut remote = base.clone();
    remote.etag = Some("\"v2\"".to_owned());
    remote.organization = Some("Analytical Engine Corp".to_owned());
    remote.groups.push("VIP".to_owned());
    remote.values.push(ContactValueLine {
        kind: ContactValueKind::Email,
        label: Some("home".to_owned()),
        value: "ada@home.uk".to_owned(),
        is_primary: false,
    });

    match three_way_merge(Some(&base), &local, &remote, now) {
        ThreeWayMergeOutcome::CleanMerge {
            merged,
            auto_merged_fields,
        } => {
            assert!(!merged.has_conflict);
            assert_eq!(merged.etag.as_deref(), Some("\"v2\""));
            assert_eq!(merged.title.as_deref(), Some("Chief Scientist"));
            assert_eq!(
                merged.organization.as_deref(),
                Some("Analytical Engine Corp")
            );
            assert_eq!(merged.values.len(), 3);
            assert!(merged.groups.contains(&"VIP".to_owned()));
            assert!(auto_merged_fields.contains(&"title".to_owned()));
            assert!(auto_merged_fields.contains(&"organization".to_owned()));
        }
        other => panic!("expected CleanMerge for disjoint edits, got {other:?}"),
    }

    // 2. Conflicting edits on the SAME field (`title` + `notes`) -> MUST flag Conflict!
    let mut local_c = base.clone();
    local_c.title = Some("Local Title".to_owned());
    local_c.notes = Some("Local Note".to_owned());

    let mut remote_c = base.clone();
    remote_c.etag = Some("\"v3\"".to_owned());
    remote_c.title = Some("Remote Title".to_owned());
    remote_c.notes = Some("Remote Note".to_owned());

    match three_way_merge(Some(&base), &local_c, &remote_c, now) {
        ThreeWayMergeOutcome::Conflict {
            conflict,
            field_conflicts,
            merged_non_conflicting,
        } => {
            assert!(merged_non_conflicting.has_conflict);
            assert_eq!(field_conflicts.len(), 2);
            assert!(field_conflicts.iter().any(|f| f.field == "title"));
            assert!(field_conflicts.iter().any(|f| f.field == "notes"));

            // Verify all three resolution strategies clear `has_conflict` and adopt remote ETag.
            let r_local = apply_resolution(&conflict, ConflictResolutionStrategy::LocalWins, now);
            assert!(!r_local.has_conflict);
            assert_eq!(r_local.title.as_deref(), Some("Local Title"));
            assert_eq!(r_local.etag.as_deref(), Some("\"v3\""));

            let r_remote = apply_resolution(&conflict, ConflictResolutionStrategy::RemoteWins, now);
            assert!(!r_remote.has_conflict);
            assert_eq!(r_remote.title.as_deref(), Some("Remote Title"));
            assert_eq!(r_remote.etag.as_deref(), Some("\"v3\""));

            let mut manual = merged_non_conflicting;
            manual.title = Some("Merged Title".to_owned());
            let r_manual = apply_resolution(
                &conflict,
                ConflictResolutionStrategy::ManualMerge(manual),
                now,
            );
            assert!(!r_manual.has_conflict);
            assert_eq!(r_manual.title.as_deref(), Some("Merged Title"));
            assert_eq!(r_manual.etag.as_deref(), Some("\"v3\""));
        }
        other => panic!("expected Conflict on divergent same-field edits, got {other:?}"),
    }
}

#[tokio::test]
async fn learned_contacts_filter_automated_rank_with_decay_and_prioritize_saved() {
    assert!(is_ignored_automated_address("noreply@github.com"));
    assert!(is_ignored_automated_address("no-reply@accounts.google.com"));
    assert!(is_ignored_automated_address("MAILER-DAEMON@mx.example.org"));
    assert!(is_ignored_automated_address(
        "bounces+12345@lists.example.org"
    ));
    assert!(is_ignored_automated_address(
        "srs0=abcd=ef=example.com=user@forwarder.net"
    ));
    assert!(is_ignored_automated_address("postmaster@example.com"));
    assert!(is_ignored_automated_address("notifications@service.io"));
    assert!(!is_ignored_automated_address("alice.smith@example.com"));

    let store = InMemoryStore::default();
    let acc = AccountId::new_v7();
    let book = AddressBookId::new_v7();
    let now = Utc::now();

    let recorded = ingest_mail_interactions(
        &store,
        acc,
        &[
            EmailAddress::with_name("No Reply", "noreply@example.com"),
            EmailAddress::with_name("Mailer Daemon", "mailer-daemon@example.com"),
            EmailAddress::with_name("Alice Recent", "alice.recent@example.com"),
            EmailAddress::with_name("Alice Old", "alice.old@example.com"),
        ],
        true,
        now,
    )
    .await
    .unwrap();
    assert_eq!(recorded.len(), 2);

    // Record extra outbound sends for Alice Recent and age Alice Old by 90 days.
    let recent = store
        .record_learned_interaction(
            acc,
            "alice.recent@example.com",
            Some("Alice Recent"),
            true,
            now,
        )
        .await
        .unwrap();
    let mut old = store
        .get_learned_contact_by_email(acc, "alice.old@example.com")
        .await
        .unwrap()
        .unwrap();
    old.last_seen_at = now - Duration::days(90);

    assert!(
        compute_decayed_affinity(&recent, now, 30.0) > compute_decayed_affinity(&old, now, 30.0)
    );

    // Saved contact shares "alice" prefix -> must outrank learned-only contacts!
    let mut saved_alice = base_contact(acc, book);
    saved_alice.full_name = "Alice Saved".to_owned();
    saved_alice.values = vec![ContactValueLine {
        kind: ContactValueKind::Email,
        label: Some("work".to_owned()),
        value: "alice.saved@example.com".to_owned(),
        is_primary: true,
    }];

    let ranked = rank_autocomplete_candidates("alice", &[saved_alice], &[old, recent], now, 10);
    assert_eq!(ranked.len(), 3);
    assert_eq!(ranked[0].source, AutocompleteSource::Saved);
    assert_eq!(ranked[0].email, "alice.saved@example.com");
    assert_eq!(ranked[1].source, AutocompleteSource::Learned);
    assert_eq!(ranked[1].email, "alice.recent@example.com");
    assert_eq!(ranked[2].email, "alice.old@example.com");
}

#[tokio::test]
async fn bulk_vcf_multi_version_import_dedup_merge_and_photo_normalization() {
    let store = InMemoryStore::default();
    let acc = AccountId::new_v7();
    let book = AddressBookId::new_v7();
    let now = Utc::now();

    // Seed one existing contact to test deduplication by email & phone.
    let existing = base_contact(acc, book);
    store.upsert_contact(&existing).await.unwrap();

    let huge_jpeg = make_test_jpeg(1720, 48, true);
    assert!(jpeg_contains_app_metadata(&huge_jpeg));
    let b64_photo = BASE64_STANDARD.encode(&huge_jpeg);

    let multi_vcf = format!(
        // Card 0: vCard 2.1 matching existing contact by email (`ada@engine.org`) + new phone & group.
        "BEGIN:VCARD\r\n\
         VERSION:2.1\r\n\
         FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Ada Lovelace\r\n\
         EMAIL;WORK:ADA@ENGINE.ORG\r\n\
         TEL;CELL:+44 20 7946 0958\r\n\
         CATEGORIES:Pioneers\r\n\
         END:VCARD\r\n\
         BEGIN:VCARD\r\n\
         VERSION:3.0\r\n\
         UID:brand-new-30\r\n\
         FN:Charles Babbage\r\n\
         ITEM1.EMAIL;TYPE=INTERNET:charles@engine.org\r\n\
         ITEM1.X-ABLabel:Workshop\r\n\
         PHOTO;ENCODING=b;TYPE=JPEG:{b64_photo}\r\n\
         END:VCARD\r\n\
         BEGIN:VCARD\r\n\
         VERSION:4.0\r\n\
         UID:brand-new-40\r\n\
         FN:Grace Hopper\r\n\
         EMAIL;PREF=1:grace@navy.mil\r\n\
         END:VCARD\r\n"
    );

    // 1. Preview mode must not mutate the store.
    let limits = VcardParseLimits::default();
    let preview = import_vcf_stream(VcfImportRequest {
        contacts_store: &store,
        blob_store: Some(&store),
        account_id: acc,
        address_book_id: book,
        vcf_input: &multi_vcf,
        strategy: ImportMergeStrategy::Preview,
        limits: &limits,
        now,
    })
    .await
    .unwrap();
    assert_eq!(preview.total_cards, 3);
    assert_eq!(preview.created, 0);
    assert_eq!(preview.photos_normalized, 1);
    assert_eq!(
        store
            .list_contacts(book, 100, None)
            .await
            .unwrap()
            .items
            .len(),
        1
    );

    // 2. MergeValues merges Card 0 into existing Ada and creates Babbage (with normalized photo in CAS) + Hopper.
    let merged = import_vcf_stream(VcfImportRequest {
        contacts_store: &store,
        blob_store: Some(&store),
        account_id: acc,
        address_book_id: book,
        vcf_input: &multi_vcf,
        strategy: ImportMergeStrategy::MergeValues,
        limits: &limits,
        now,
    })
    .await
    .unwrap();
    assert_eq!(merged.total_cards, 3);
    assert_eq!(merged.merged, 1);
    assert_eq!(merged.created, 2);
    assert_eq!(merged.photos_normalized, 1);

    let updated_ada = store.get_contact(existing.id).await.unwrap().unwrap();
    assert_eq!(updated_ada.values.len(), 2);
    assert!(updated_ada.groups.iter().any(|g| g == "Pioneers"));

    // Verify Babbage's embedded oversized EXIF JPEG was shrunk & EXIF-stripped in CAS.
    let babbage = merged
        .imported_contacts
        .iter()
        .find(|c| c.full_name == "Charles Babbage")
        .unwrap();
    let sha = babbage.photo_blob_sha256.as_deref().unwrap();
    let cas_bytes = storage_core::BlobCasStore::get_bytes(&store, sha)
        .await
        .unwrap()
        .unwrap();
    assert!(!jpeg_contains_app_metadata(&cas_bytes));

    // 3. Skip mode skips all 3 already-imported contacts.
    let skipped = import_vcf_stream(VcfImportRequest {
        contacts_store: &store,
        blob_store: Some(&store),
        account_id: acc,
        address_book_id: book,
        vcf_input: &multi_vcf,
        strategy: ImportMergeStrategy::Skip,
        limits: &limits,
        now,
    })
    .await
    .unwrap();
    assert_eq!(skipped.skipped, 3);
    assert_eq!(skipped.created, 0);

    // 4. Overwrite mode matches existing contact by canonical phone number and overwrites fields.
    let phone_dup_vcf = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:different-uid-999\r\nFN:Ada Overwritten\r\nTEL:+44-20-7946-0958\r\nEND:VCARD\r\n";
    let overwritten = import_vcf_stream(VcfImportRequest {
        contacts_store: &store,
        blob_store: None,
        account_id: acc,
        address_book_id: book,
        vcf_input: phone_dup_vcf,
        strategy: ImportMergeStrategy::Overwrite,
        limits: &limits,
        now,
    })
    .await
    .unwrap();
    assert_eq!(overwritten.overwritten, 1);
    assert_eq!(
        store
            .get_contact(existing.id)
            .await
            .unwrap()
            .unwrap()
            .full_name,
        "Ada Overwritten"
    );

    // 5. Duplicate mode always creates a brand-new contact even on duplicate match.
    let duped = import_vcf_stream(VcfImportRequest {
        contacts_store: &store,
        blob_store: None,
        account_id: acc,
        address_book_id: book,
        vcf_input: phone_dup_vcf,
        strategy: ImportMergeStrategy::Duplicate,
        limits: &limits,
        now,
    })
    .await
    .unwrap();
    assert_eq!(duped.created, 1);
    assert_ne!(duped.imported_contacts[0].id, existing.id);
}

#[tokio::test]
async fn scoped_contacts_enforces_permissions_resource_scope_audit_and_full_lifecycle() {
    let mem = InMemoryStore::default();
    let state_ref = Arc::clone(&mem.state);
    let acc1 = AccountId::new_v7();
    let acc2 = AccountId::new_v7();
    mem.upsert_account(&make_test_account(acc1, PermissionPreset::Standard))
        .await
        .unwrap();
    mem.upsert_account(&make_test_account(acc2, PermissionPreset::Standard))
        .await
        .unwrap();

    let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
    let engine = CorvusEngine::new(mem.build_bundle(), Arc::new(DriverRegistry::new()), runtime);

    // 1. Principal scoped ONLY to `acc1` must receive `NotFound` for `acc2`.
    let scoped_principal = make_test_principal(
        PermissionPreset::Standard,
        ResourceScope {
            allowed_accounts: Some(BTreeSet::from([acc1])),
            ..ResourceScope::default()
        },
    );
    let ws = engine.scope(&scoped_principal);
    assert!(matches!(
        ScopedContacts::open(&ws, acc2).await,
        Err(CorvusError::NotFound {
            resource: "account",
            ..
        })
    ));

    // 2. ReadOnly principal can read but is denied writes with `PolicyDenied` + denied AuditEntry.
    let ro_principal = make_test_principal(PermissionPreset::ReadOnly, ResourceScope::default());
    let ro_ws = engine.scope(&ro_principal);
    let ro_contacts = ScopedContacts::open(&ro_ws, acc1).await.unwrap();
    assert!(ro_contacts.list_address_books().await.unwrap().is_empty());
    let denied = ro_contacts
        .create_address_book(CreateAddressBookInput {
            name: "Blocked".to_owned(),
            description: None,
            read_only: false,
            is_primary: true,
        })
        .await
        .unwrap_err();
    assert!(matches!(denied, CorvusError::PolicyDenied { .. }));
    assert!(state_ref.lock().unwrap().audits.iter().any(|a| !a.allowed));

    // 3. Full Standard principal CRUD + Photo CAS + Learned Promote + Conflict Resolution + Export.
    let contacts = ScopedContacts::open(&ws, acc1).await.unwrap();
    let book = contacts
        .create_address_book(CreateAddressBookInput {
            name: "Personal".to_owned(),
            description: Some("Primary book".to_owned()),
            read_only: false,
            is_primary: true,
        })
        .await
        .unwrap();

    let created = contacts
        .create_contact(base_contact(acc1, book.id), None)
        .await
        .unwrap();
    let with_photo = contacts
        .set_contact_photo(created.id, &make_test_jpeg(1680, 48, true))
        .await
        .unwrap();
    assert!(with_photo.photo_blob_sha256.is_some());
    let fetched_photo = contacts
        .get_contact_photo(created.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!jpeg_contains_app_metadata(&fetched_photo));

    // Ingest learned contact & promote to saved.
    let _ = contacts
        .ingest_mail_interactions(
            &[EmailAddress::with_name("Bob Learned", "bob@example.com")],
            true,
            Utc::now(),
        )
        .await
        .unwrap();
    let ac = contacts.autocomplete("bob", true, 5).await.unwrap();
    assert_eq!(ac.len(), 1);
    assert_eq!(ac[0].source, AutocompleteSource::Learned);
    let promoted = contacts
        .promote_learned_contact("bob@example.com", book.id)
        .await
        .unwrap();
    assert_eq!(promoted.full_name, "Bob Learned");

    // Trigger conflict & resolve with LocalWins.
    let mut local_edit = with_photo.clone();
    local_edit.title = Some("Local Winner".to_owned());
    let mut remote_edit = with_photo.clone();
    remote_edit.etag = Some("\"v9\"".to_owned());
    remote_edit.title = Some("Remote Loser".to_owned());
    let outcome = contacts
        .handle_etag_conflict(Some(&with_photo), &local_edit, &remote_edit)
        .await
        .unwrap();
    assert!(matches!(outcome, ThreeWayMergeOutcome::Conflict { .. }));
    assert!(contacts.get_conflict(created.id).await.unwrap().is_some());

    let resolved = contacts
        .resolve_conflict(created.id, ConflictResolutionStrategy::LocalWins, None)
        .await
        .unwrap();
    assert!(!resolved.has_conflict);
    assert_eq!(resolved.title.as_deref(), Some("Local Winner"));
    assert!(contacts.get_conflict(created.id).await.unwrap().is_none());

    // Export vCard 4.0 stream contains both contacts.
    let exported = contacts
        .export_vcf(book.id, VcardVersion::V4_0)
        .await
        .unwrap();
    assert!(exported.contains("FN:Ada Lovelace"));
    assert!(exported.contains("FN:Bob Learned"));
    assert!(state_ref.lock().unwrap().outbox.len() >= 3);
}

#[tokio::test]
async fn scoped_contacts_blocks_read_only_book_writes_and_cross_account_idor() {
    let mem = InMemoryStore::default();
    let acc1 = AccountId::new_v7();
    let acc2 = AccountId::new_v7();
    mem.upsert_account(&make_test_account(acc1, PermissionPreset::Standard))
        .await
        .unwrap();
    mem.upsert_account(&make_test_account(acc2, PermissionPreset::Standard))
        .await
        .unwrap();

    let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
    let engine = CorvusEngine::new(mem.build_bundle(), Arc::new(DriverRegistry::new()), runtime);

    let p1 = make_test_principal(
        PermissionPreset::Standard,
        ResourceScope {
            allowed_accounts: Some(BTreeSet::from([acc1])),
            ..ResourceScope::default()
        },
    );
    let p2 = make_test_principal(
        PermissionPreset::Standard,
        ResourceScope {
            allowed_accounts: Some(BTreeSet::from([acc2])),
            ..ResourceScope::default()
        },
    );
    let ws1 = engine.scope(&p1);
    let ws2 = engine.scope(&p2);
    let c1 = ScopedContacts::open(&ws1, acc1).await.unwrap();
    let c2 = ScopedContacts::open(&ws2, acc2).await.unwrap();

    // Seed writable & read-only address books in acc1, and a private book+contact in acc2.
    let rw_book = c1
        .create_address_book(CreateAddressBookInput {
            name: "Writable".to_owned(),
            description: None,
            read_only: false,
            is_primary: true,
        })
        .await
        .unwrap();
    let ro_book = c1
        .create_address_book(CreateAddressBookInput {
            name: "Shared RO".to_owned(),
            description: None,
            read_only: true,
            is_primary: false,
        })
        .await
        .unwrap();
    let acc2_book = c2
        .create_address_book(CreateAddressBookInput {
            name: "Acc2 Private".to_owned(),
            description: None,
            read_only: false,
            is_primary: true,
        })
        .await
        .unwrap();
    let acc2_contact = c2
        .create_contact(base_contact(acc2, acc2_book.id), None)
        .await
        .unwrap();

    // Seed a synced contact directly into acc1's read-only book.
    let ro_contact = base_contact(acc1, ro_book.id);
    engine
        .storage()
        .contacts
        .upsert_contact(&ro_contact)
        .await
        .unwrap();

    // Cross-account IDOR checks: acc1 handle MUST get NotFound for every acc2 resource!
    assert!(matches!(
        c1.get_contact(acc2_contact.id).await,
        Err(CorvusError::NotFound {
            resource: "contact",
            ..
        })
    ));
    assert!(matches!(
        c1.list_contacts(acc2_book.id, 10, None).await,
        Err(CorvusError::NotFound {
            resource: "address_book",
            ..
        })
    ));
    assert!(matches!(
        c1.delete_address_book(acc2_book.id).await,
        Err(CorvusError::NotFound {
            resource: "address_book",
            ..
        })
    ));
    assert!(matches!(
        c1.export_vcf(acc2_book.id, VcardVersion::V3_0).await,
        Err(CorvusError::NotFound {
            resource: "address_book",
            ..
        })
    ));

    // Read-only address book write guards across ALL mutation endpoints!
    fn is_ro_err<T>(res: &Result<T, CorvusError>) -> bool {
        matches!(
            res,
            Err(CorvusError::Conflict { code, .. }) if code == "contacts.address_book_read_only"
        )
    }

    assert!(is_ro_err(
        &c1.create_contact(base_contact(acc1, ro_book.id), None)
            .await
    ));
    // Moving a contact OUT of a read-only book into a writable book must be rejected!
    let mut moved_out = ro_contact.clone();
    moved_out.address_book_id = rw_book.id;
    assert!(is_ro_err(&c1.update_contact(moved_out, None).await));
    assert!(is_ro_err(
        &c1.delete_contact(ro_contact.id, None, None).await
    ));
    assert!(is_ro_err(
        &c1.set_contact_photo(ro_contact.id, &make_test_jpeg(64, 64, false))
            .await
    ));
    assert!(is_ro_err(
        &c1.handle_etag_conflict(Some(&ro_contact), &ro_contact, &ro_contact)
            .await
    ));

    // Ingest learned contact and verify read-only book rejects promotion, while writable book accepts case-insensitive lookup.
    let _ = c1
        .ingest_mail_interactions(
            &[EmailAddress::with_name("Carol", "carol@example.com")],
            true,
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(is_ro_err(
        &c1.promote_learned_contact("CAROL@EXAMPLE.COM", ro_book.id)
            .await
    ));
    let promoted = c1
        .promote_learned_contact("  CAROL@Example.COM ", rw_book.id)
        .await
        .unwrap();
    assert_eq!(promoted.full_name, "Carol");

    // Forged ManualMerge address_book_id & account_id must be pinned back to the contact's real ownership!
    let rw_contact = c1
        .create_contact(base_contact(acc1, rw_book.id), None)
        .await
        .unwrap();
    let mut local_edit = rw_contact.clone();
    local_edit.account_id = acc2; // Forged account_id
    local_edit.address_book_id = ro_book.id; // Forged address_book_id
    local_edit.title = Some("Local Title".to_owned());
    let mut remote_edit = rw_contact.clone();
    remote_edit.etag = Some("\"v5\"".to_owned());
    remote_edit.title = Some("Remote Title".to_owned());
    let outcome = c1
        .handle_etag_conflict(Some(&rw_contact), &local_edit, &remote_edit)
        .await
        .unwrap();
    assert!(matches!(outcome, ThreeWayMergeOutcome::Conflict { .. }));

    let mut forged_manual = rw_contact.clone();
    forged_manual.account_id = acc2;
    forged_manual.address_book_id = ro_book.id;
    forged_manual.title = Some("Manual Title".to_owned());
    let resolved = c1
        .resolve_conflict(
            rw_contact.id,
            ConflictResolutionStrategy::ManualMerge(Box::new(forged_manual)),
            None,
        )
        .await
        .unwrap();
    assert_eq!(resolved.account_id, acc1);
    assert_eq!(resolved.address_book_id, rw_book.id);
    assert_eq!(resolved.title.as_deref(), Some("Manual Title"));
}

#[test]
fn merge_contact_values_preserves_distinct_nonstandard_emails() {
    let acc = AccountId::new_v7();
    let book = AddressBookId::new_v7();
    let now = Utc::now();
    let mut existing = base_contact(acc, book);
    existing.values = vec![ContactValueLine {
        kind: ContactValueKind::Email,
        label: Some("local".to_owned()),
        value: "alice@localhost".to_owned(),
        is_primary: true,
    }];
    let mut incoming = base_contact(acc, book);
    incoming.values = vec![ContactValueLine {
        kind: ContactValueKind::Email,
        label: Some("local".to_owned()),
        value: "bob@localhost".to_owned(),
        is_primary: false,
    }];

    let merged = contacts_engine::merge_contact_values(&existing, &incoming, now);
    assert_eq!(merged.values.len(), 2);
    assert!(merged.values.iter().any(|v| v.value == "alice@localhost"));
    assert!(merged.values.iter().any(|v| v.value == "bob@localhost"));
}
