#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use contacts_engine::drivers::jmap_contacts::{
    jscontact_to_saved_contact, saved_contact_to_jscontact,
};
use contacts_engine::{
    CardDavConfig, CardDavDriver, CardDavPutOutcome, DirectReqwestContactsTransport,
    GooglePeopleConfig, GooglePeopleDriver, GraphContactsConfig, GraphContactsDriver,
    JmapContactsConfig, JmapContactsDriver,
};
use core_model::{
    AccountId, AddressBookId, ContactId, ContactValueKind, ContactValueLine, SavedContact,
};
use engine::{ContactsDriver, DriverCtx, DriverError};
use mime_context::photo_shrink::jpeg_contains_app_metadata;
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use serde_json::json;

use common::{CapturedRequest, MockHttpServer, MockResponse};

fn make_ctx() -> DriverCtx {
    let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
    DriverCtx::new(AccountId::new_v7(), runtime)
}

fn direct_transport() -> Arc<DirectReqwestContactsTransport> {
    Arc::new(DirectReqwestContactsTransport::new(reqwest::Client::new()))
}

fn sample_contact(uid: &str, name: &str, email: &str, etag: Option<&str>) -> SavedContact {
    let now = Utc::now();
    SavedContact {
        id: ContactId::new_v7(),
        address_book_id: AddressBookId::new_v7(),
        account_id: AccountId::new_v7(),
        uid: uid.to_owned(),
        full_name: name.to_owned(),
        given_name: Some("Ada".to_owned()),
        family_name: Some("Lovelace".to_owned()),
        nickname: Some("Countess".to_owned()),
        organization: Some("Babbage Labs".to_owned()),
        title: Some("Lead Programmer".to_owned()),
        notes: Some("Wrote Note G".to_owned()),
        values: vec![
            ContactValueLine {
                kind: ContactValueKind::Email,
                label: Some("work".to_owned()),
                value: email.to_owned(),
                is_primary: true,
            },
            ContactValueLine {
                kind: ContactValueKind::Phone,
                label: Some("cell".to_owned()),
                value: "+44 20 7946 0958".to_owned(),
                is_primary: true,
            },
        ],
        groups: vec!["Founders".to_owned()],
        photo_blob_sha256: None,
        etag: etag.map(ToOwned::to_owned),
        has_conflict: false,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn carddav_discovery_sync_multiget_put_412_conflict_and_delete() {
    let server = MockHttpServer::start(|req: &CapturedRequest| {
        let body_str = String::from_utf8_lossy(&req.body);
        match (req.method.as_str(), req.path.as_str()) {
            ("PROPFIND", "/") => MockResponse::status_text(
                207,
                "application/xml",
                r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/</d:href>
    <d:propstat><d:prop>
      <d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>
    </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>
</d:multistatus>"#,
            ),
            ("PROPFIND", "/principals/alice/") => MockResponse::status_text(
                207,
                "application/xml",
                r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">
  <d:response>
    <d:href>/principals/alice/</d:href>
    <d:propstat><d:prop>
      <c:addressbook-home-set><d:href>/addressbooks/alice/</d:href></c:addressbook-home-set>
    </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>
</d:multistatus>"#,
            ),
            ("PROPFIND", "/addressbooks/alice/") => MockResponse::status_text(
                207,
                "application/xml",
                r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">
  <d:response>
    <d:href>/addressbooks/alice/</d:href>
    <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/addressbooks/alice/personal/</d:href>
    <d:propstat><d:prop>
      <d:resourcetype><d:collection/><c:addressbook/></d:resourcetype>
      <d:displayname>Personal</d:displayname>
      <c:addressbook-description>Main contacts</c:addressbook-description>
      <d:sync-token>http://example.org/sync/1</d:sync-token>
    </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>
</d:multistatus>"#,
            ),
            ("REPORT", "/addressbooks/alice/personal/")
                if body_str.contains("sync-collection") =>
            {
                MockResponse::status_text(
                    207,
                    "application/xml",
                    r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/addressbooks/alice/personal/ada.vcf</d:href>
    <d:propstat><d:prop><d:getetag>"etag-ada-1"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>
  <d:response>
    <d:href>/addressbooks/alice/personal/deleted.vcf</d:href>
    <d:status>HTTP/1.1 404 Not Found</d:status>
  </d:response>
  <d:sync-token>http://example.org/sync/2</d:sync-token>
</d:multistatus>"#,
                )
            }
            ("REPORT", "/addressbooks/alice/personal/")
                if body_str.contains("addressbook-multiget") =>
            {
                MockResponse::status_text(
                    207,
                    "application/xml",
                    r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">
  <d:response>
    <d:href>/addressbooks/alice/personal/ada.vcf</d:href>
    <d:propstat><d:prop>
      <d:getetag>"etag-ada-1"</d:getetag>
      <c:address-data>BEGIN:VCARD
VERSION:3.0
UID:ada-1
FN:Ada Lovelace
EMAIL;TYPE=WORK:ada@engine.org
X-CUSTOM-DAV:preserve-me
END:VCARD</c:address-data>
    </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>
</d:multistatus>"#,
                )
            }
            ("PUT", "/addressbooks/alice/personal/ada.vcf") => {
                if req.headers.get("if-match").map(String::as_str) == Some("\"etag-stale\"") {
                    MockResponse::status_text(412, "text/plain", "ETag mismatch")
                } else {
                    MockResponse::status_text(204, "text/plain", "")
                        .with_header("ETag", "\"etag-ada-2\"")
                }
            }
            ("GET", "/addressbooks/alice/personal/ada.vcf") => MockResponse::status_text(
                200,
                "text/vcard",
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:ada-1\r\nFN:Ada Lovelace Remote\r\nEND:VCARD\r\n",
            )
            .with_header("ETag", "\"etag-ada-remote\""),
            ("DELETE", "/addressbooks/alice/personal/ada.vcf") => {
                MockResponse::status_text(204, "text/plain", "")
            }
            _ => MockResponse::status_text(404, "text/plain", "not found"),
        }
    })
    .await;

    let driver = CardDavDriver::with_transport(
        CardDavConfig::basic(server.base_url(), "alice", "secret"),
        direct_transport(),
    )
    .unwrap();
    let ctx = make_ctx();

    let books = driver.discover_address_books(&ctx).await.unwrap();
    assert_eq!(books.len(), 1);
    assert_eq!(books[0].display_name, "Personal");
    assert_eq!(books[0].href, "/addressbooks/alice/personal/");

    let synced = driver
        .sync_collection_detailed(&ctx, "/addressbooks/alice/personal/", None)
        .await
        .unwrap();
    assert_eq!(
        synced.batch.next_checkpoint.as_deref(),
        Some("http://example.org/sync/2")
    );
    assert_eq!(synced.upserted.len(), 1);
    assert_eq!(synced.upserted[0].contact.full_name, "Ada Lovelace");
    assert_eq!(
        synced.deleted_hrefs,
        vec!["/addressbooks/alice/personal/deleted.vcf"]
    );

    // Stale ETag -> 412 Precondition Failed returns structured Conflict with latest remote vCard!
    let conflict = driver
        .put_vcard_with_etag(
            &ctx,
            "/addressbooks/alice/personal/ada.vcf",
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Local\r\nEND:VCARD\r\n",
            Some("\"etag-stale\""),
        )
        .await
        .unwrap();
    match conflict {
        CardDavPutOutcome::Conflict {
            remote_etag,
            remote_vcard,
            ..
        } => {
            assert_eq!(remote_etag.as_deref(), Some("\"etag-ada-remote\""));
            assert!(remote_vcard.unwrap().contains("Ada Lovelace Remote"));
        }
        other => panic!("expected Conflict on 412, got {other:?}"),
    }

    // Matching ETag -> 204 Updated with new ETag.
    let updated = driver
        .put_vcard_with_etag(
            &ctx,
            "/addressbooks/alice/personal/ada.vcf",
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada Merged\r\nEND:VCARD\r\n",
            Some("\"etag-ada-remote\""),
        )
        .await
        .unwrap();
    assert_eq!(
        updated,
        CardDavPutOutcome::Updated {
            href: "/addressbooks/alice/personal/ada.vcf".to_owned(),
            etag: Some("\"etag-ada-2\"".to_owned()),
        }
    );

    driver
        .delete_contact(
            &ctx,
            "/addressbooks/alice/personal/",
            "/addressbooks/alice/personal/ada.vcf",
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn google_people_sync_410_recovery_groups_other_contacts_and_crud() {
    let server = MockHttpServer::start(|req: &CapturedRequest| {
        if req.method == "GET" && req.path.starts_with("/v1/contactGroups") {
            return MockResponse::ok_json(&json!({
                "contactGroups": [
                    {
                        "resourceName": "contactGroups/friends",
                        "name": "friends",
                        "formattedName": "Friends",
                        "groupType": "USER_CONTACT_GROUP",
                        "memberCount": 5
                    }
                ]
            }));
        }
        if req.method == "GET" && req.path.starts_with("/v1/otherContacts") {
            return MockResponse::ok_json(&json!({
                "otherContacts": [
                    {
                        "resourceName": "otherContacts/c99",
                        "names": [{ "displayName": "Other Person" }],
                        "emailAddresses": [{ "value": "other@example.com" }]
                    }
                ]
            }));
        }
        if req.method == "GET" && req.path.starts_with("/v1/people/me/connections") {
            if req.path.contains("syncToken=expired-tok") {
                return MockResponse::status_text(410, "application/json", r#"{"error":{"code":410}}"#);
            }
            return MockResponse::ok_json(&json!({
                "connections": [
                    {
                        "resourceName": "people/c1",
                        "etag": "%EgUBAgM=",
                        "names": [{ "displayName": "Ada Lovelace", "givenName": "Ada", "familyName": "Lovelace" }],
                        "emailAddresses": [{ "value": "ada@example.com", "type": "work", "metadata": { "primary": true } }]
                    },
                    {
                        "resourceName": "people/c2",
                        "metadata": { "deleted": true }
                    }
                ],
                "nextSyncToken": "fresh-sync-tok-2"
            }));
        }
        if req.method == "POST" && req.path.starts_with("/v1/people:createContact") {
            return MockResponse::ok_json(&json!({
                "resourceName": "people/c3",
                "etag": "%NewEtag="
            }));
        }
        if req.method == "PATCH" && req.path.starts_with("/v1/people/c3:updateContact") {
            assert!(req.path.contains("updatePersonFields="));
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            if body.get("etag").and_then(|v| v.as_str()) == Some("stale-etag") {
                return MockResponse::status_text(
                    400,
                    "application/json",
                    r#"{"error":{"status":"FAILED_PRECONDITION","message":"etag mismatch"}}"#,
                );
            }
            return MockResponse::ok_json(&json!({
                "resourceName": "people/c3",
                "etag": "%UpdatedEtag="
            }));
        }
        if req.method == "DELETE" && req.path.starts_with("/v1/people/c3:deleteContact") {
            return MockResponse::status_text(204, "application/json", "");
        }
        MockResponse::status_text(404, "application/json", "{}")
    })
    .await;

    let driver = GooglePeopleDriver::with_transport(
        GooglePeopleConfig::bearer("google-tok").with_base_url(server.base_url()),
        direct_transport(),
    )
    .unwrap();
    let ctx = make_ctx();

    let books = driver.sync_address_books(&ctx).await.unwrap();
    assert_eq!(books.len(), 2);
    assert_eq!(books[1].name, "Friends");

    let other = driver.list_other_contacts(&ctx).await.unwrap();
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].full_name, "Other Person");

    // 410 Gone expired syncToken recovers cleanly via full resync!
    let synced = driver
        .sync_connections_detailed(&ctx, Some("expired-tok"))
        .await
        .unwrap();
    assert!(synced.recovered_from_410);
    assert_eq!(
        synced.batch.next_checkpoint.as_deref(),
        Some("fresh-sync-tok-2")
    );
    assert_eq!(synced.upserted.len(), 1);
    assert_eq!(synced.deleted_resource_names, vec!["people/c2"]);

    let mut contact = sample_contact("people/c3", "Ada Lovelace", "ada@example.com", None);
    let (res_name, etag) = driver.create_contact(&ctx, &contact).await.unwrap();
    assert_eq!(res_name, "people/c3");
    assert_eq!(etag.as_deref(), Some("%NewEtag="));

    // ETag mismatch returns PreconditionFailed.
    contact.etag = Some("stale-etag".to_owned());
    let err = driver
        .update_contact(&ctx, "people/c3", &contact, &["names", "emailAddresses"])
        .await
        .unwrap_err();
    assert!(matches!(err, DriverError::PreconditionFailed { .. }));

    // Matching ETag succeeds.
    contact.etag = etag;
    let (_, new_etag) = driver
        .update_contact(&ctx, "people/c3", &contact, &["names"])
        .await
        .unwrap();
    assert_eq!(new_etag.as_deref(), Some("%UpdatedEtag="));

    driver
        .delete_contact(&ctx, "people/me", "people/c3")
        .await
        .unwrap();
}

#[tokio::test]
async fn graph_contacts_folders_delta_410_crud_and_photo_shrink_upload() {
    let uploaded_photo_len = Arc::new(AtomicUsize::new(0));
    let uploaded_ref = Arc::clone(&uploaded_photo_len);

    let server_url_slot: Arc<std::sync::Mutex<String>> =
        Arc::new(std::sync::Mutex::new(String::new()));
    let url_ref = Arc::clone(&server_url_slot);

    let server = MockHttpServer::start(move |req: &CapturedRequest| {
        let base = url_ref.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1.0/me/contactFolders") => MockResponse::ok_json(&json!({
                "value": [{ "id": "fld_work", "displayName": "Work Directory" }]
            })),
            ("GET", "/v1.0/me/contacts/delta?expired=1") => MockResponse::status_text(
                410,
                "application/json",
                r#"{"error":{"code":"syncStateNotFound"}}"#,
            ),
            ("GET", "/v1.0/me/contacts/delta") => MockResponse::ok_json(&json!({
                "value": [
                    {
                        "id": "g_1",
                        "@odata.etag": "W/\"etag-1\"",
                        "displayName": "Grace Hopper",
                        "givenName": "Grace",
                        "surname": "Hopper",
                        "emailAddresses": [{ "address": "grace@navy.mil" }],
                        "mobilePhone": "+1-555-0100"
                    }
                ],
                "@odata.nextLink": format!("{base}/v1.0/me/contacts/delta?page=2")
            })),
            ("GET", "/v1.0/me/contacts/delta?page=2") => MockResponse::ok_json(&json!({
                "value": [
                    { "id": "g_removed", "@removed": { "reason": "deleted" } }
                ],
                "@odata.deltaLink": format!("{base}/v1.0/me/contacts/delta?token=delta-2")
            })),
            ("POST", "/v1.0/me/contacts") => MockResponse::ok_json(&json!({
                "id": "g_new",
                "@odata.etag": "W/\"etag-new\""
            })),
            ("PATCH", "/v1.0/me/contacts/g_new") => MockResponse::ok_json(&json!({
                "id": "g_new",
                "@odata.etag": "W/\"etag-patched\""
            })),
            ("PUT", "/v1.0/me/contacts/g_new/photo/$value") => {
                assert!(!jpeg_contains_app_metadata(&req.body));
                uploaded_ref.store(req.body.len(), Ordering::SeqCst);
                MockResponse::status_text(200, "image/jpeg", "")
            }
            ("GET", "/v1.0/me/contacts/g_new/photo/$value") => {
                MockResponse::status_text(200, "image/jpeg", vec![0xFF, 0xD8, 0xFF, 0xD9])
            }
            ("DELETE", "/v1.0/me/contacts/g_new") => {
                MockResponse::status_text(204, "application/json", "")
            }
            _ => MockResponse::status_text(404, "application/json", "{}"),
        }
    })
    .await;

    *server_url_slot.lock().unwrap() = server.base_url();

    let driver = GraphContactsDriver::with_transport(
        GraphContactsConfig::bearer("graph-tok")
            .with_base_url(format!("{}/v1.0", server.base_url())),
        direct_transport(),
    )
    .unwrap();
    let ctx = make_ctx();

    let books = driver.sync_address_books(&ctx).await.unwrap();
    assert_eq!(books.len(), 2);
    assert_eq!(books[1].name, "Work Directory");

    // 410 Gone deltaLink automatically resets to fresh /me/contacts/delta & follows @odata.nextLink!
    let expired_link = format!("{}/v1.0/me/contacts/delta?expired=1", server.base_url());
    let synced = driver
        .sync_contacts_delta(&ctx, None, Some(&expired_link))
        .await
        .unwrap();
    assert!(synced.recovered_from_410);
    assert_eq!(synced.upserted.len(), 1);
    assert_eq!(synced.upserted[0].full_name, "Grace Hopper");
    assert_eq!(synced.deleted_ids, vec!["g_removed"]);
    assert!(
        synced
            .batch
            .next_checkpoint
            .as_deref()
            .unwrap()
            .contains("token=delta-2")
    );

    let mut c = sample_contact("g_new", "Alan Turing", "alan@bletchley.uk", None);
    let (id, etag) = driver.upsert_contact(&ctx, "default", &c).await.unwrap();
    assert_eq!(id, "g_new");
    c.etag = etag;

    let (_, etag2) = driver.upsert_contact(&ctx, "default", &c).await.unwrap();
    assert_eq!(etag2.as_deref(), Some("W/\"etag-patched\""));

    // Upload oversized EXIF-tagged photo -> auto-shrunk & EXIF-stripped before PUT!
    let huge = common::make_test_jpeg(1760, 48, true);
    driver
        .upload_contact_photo(&ctx, "g_new", &huge)
        .await
        .unwrap();
    assert!(uploaded_photo_len.load(Ordering::SeqCst) > 0);

    let downloaded = driver.get_contact_photo(&ctx, "g_new").await.unwrap();
    assert_eq!(downloaded.unwrap().as_ref(), &[0xFF, 0xD8, 0xFF, 0xD9]);

    driver
        .delete_contact(&ctx, "default", "g_new")
        .await
        .unwrap();
}

#[tokio::test]
async fn jmap_contacts_rfc9610_session_changes_set_and_jscontact_roundtrip() {
    let base_slot: Arc<std::sync::Mutex<String>> = Arc::new(std::sync::Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);

    let server = MockHttpServer::start(move |req: &CapturedRequest| {
        let base = base_ref.lock().unwrap().clone();
        if req.method == "GET" && req.path == "/.well-known/jmap" {
            return MockResponse::ok_json(&json!({
                "apiUrl": format!("{base}/jmap/api"),
                "primaryAccounts": {
                    "urn:ietf:params:jmap:contacts": "u123"
                },
                "capabilities": {
                    "urn:ietf:params:jmap:core": {},
                    "urn:ietf:params:jmap:contacts": {}
                }
            }));
        }
        if req.method == "POST" && req.path == "/jmap/api" {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let call = &body["methodCalls"][0];
            let method = call[0].as_str().unwrap();
            let args = &call[1];
            let cid = call[2].as_str().unwrap();

            let resp_entry = match method {
                "AddressBook/get" => json!([
                    "AddressBook/get",
                    {
                        "accountId": "u123",
                        "state": "ab-s1",
                        "list": [{
                            "id": "ab1",
                            "name": "Primary JMAP Book",
                            "isDefault": true,
                            "isSubscribed": true
                        }]
                    },
                    cid
                ]),
                "ContactCard/changes" => json!([
                    "ContactCard/changes",
                    {
                        "accountId": "u123",
                        "oldState": "st-1",
                        "newState": "st-2",
                        "hasMoreChanges": false,
                        "created": ["card-1"],
                        "updated": [],
                        "destroyed": ["card-old"]
                    },
                    cid
                ]),
                "ContactCard/get" => json!([
                    "ContactCard/get",
                    {
                        "accountId": "u123",
                        "state": "st-2",
                        "list": [{
                            "@type": "Card",
                            "id": "card-1",
                            "uid": "uid-jmap-1",
                            "kind": "individual",
                            "name": {
                                "full": "Margaret Hamilton",
                                "components": [
                                    { "kind": "given", "value": "Margaret" },
                                    { "kind": "surname", "value": "Hamilton" }
                                ]
                            },
                            "emails": {
                                "e1": { "address": "margaret@apollo.nasa.gov", "contexts": { "work": true }, "pref": 1 }
                            },
                            "categories": { "Apollo": true }
                        }]
                    },
                    cid
                ]),
                "ContactCard/set" => {
                    if args.get("ifInState").and_then(|v| v.as_str()) == Some("stale-state") {
                        json!(["error", { "type": "stateMismatch" }, cid])
                    } else if args.get("create").is_some() {
                        json!([
                            "ContactCard/set",
                            {
                                "accountId": "u123",
                                "newState": "st-3",
                                "created": { "c0": { "id": "card-created" } }
                            },
                            cid
                        ])
                    } else {
                        json!([
                            "ContactCard/set",
                            {
                                "accountId": "u123",
                                "newState": "st-4",
                                "destroyed": ["card-created"]
                            },
                            cid
                        ])
                    }
                }
                _ => json!(["error", { "type": "unknownMethod" }, cid]),
            };
            return MockResponse::ok_json(&json!({ "methodResponses": [resp_entry] }));
        }
        MockResponse::status_text(404, "application/json", "{}")
    })
    .await;

    *base_slot.lock().unwrap() = server.base_url();

    let driver = JmapContactsDriver::with_transport(
        JmapContactsConfig::bearer(server.base_url(), "jmap-tok"),
        direct_transport(),
    )
    .unwrap();
    let ctx = make_ctx();

    let books = driver.sync_address_books(&ctx).await.unwrap();
    assert_eq!(books.len(), 1);
    assert_eq!(books[0].name, "Primary JMAP Book");

    let synced = driver.sync_contact_cards(&ctx, Some("st-1")).await.unwrap();
    assert_eq!(synced.state, "st-2");
    assert_eq!(synced.upserted.len(), 1);
    assert_eq!(synced.upserted[0].full_name, "Margaret Hamilton");
    assert_eq!(synced.destroyed_ids, vec!["card-old"]);

    // Verify `stateMismatch` maps to `PreconditionFailed`.
    let c = sample_contact("uid-jmap-2", "Ada Lovelace", "ada@engine.org", None);
    let err = driver
        .set_contact_card(&ctx, "ab1", &c, Some("card-1"), Some("stale-state"))
        .await
        .unwrap_err();
    assert!(matches!(err, DriverError::PreconditionFailed { .. }));

    // Create + destroy roundtrip.
    let (created_id, new_state) = driver.upsert_contact(&ctx, "ab1", &c).await.unwrap();
    assert_eq!(created_id, "card-created");
    assert_eq!(new_state.as_deref(), Some("st-3"));

    driver
        .delete_contact(&ctx, "ab1", "card-created")
        .await
        .unwrap();

    // Direct bidirectional RFC 9553 JSContact <-> SavedContact roundtrip check.
    let jscard = saved_contact_to_jscontact(&c, Some("ab1"));
    assert_eq!(jscard.card_type, "Card");
    let back = jscontact_to_saved_contact(
        &jscard,
        c.account_id,
        c.address_book_id,
        Some("st-4".to_owned()),
        Utc::now(),
    );
    assert_eq!(back.full_name, c.full_name);
    assert_eq!(back.given_name, c.given_name);
    assert_eq!(back.family_name, c.family_name);
    assert_eq!(back.organization, c.organization);
    assert_eq!(back.title, c.title);
    assert_eq!(back.groups, c.groups);
    assert_eq!(back.values.len(), 2);
}
