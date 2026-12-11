#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use contacts_engine::{
    CardDavConfig, CardDavDriver, DirectReqwestContactsTransport, GooglePeopleConfig,
    GooglePeopleDriver, GraphContactsConfig, GraphContactsDriver, JmapContactsConfig,
    JmapContactsDriver,
};
use core_model::{AccountId, AddressBookId, ContactId, SavedContact};
use engine::{ContactsDriver, DriverCtx, DriverError};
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

fn dummy_contact(uid: &str) -> SavedContact {
    let now = Utc::now();
    SavedContact {
        id: ContactId::new_v7(),
        address_book_id: AddressBookId::new_v7(),
        account_id: AccountId::new_v7(),
        uid: uid.to_owned(),
        full_name: "Test User".to_owned(),
        given_name: None,
        family_name: None,
        nickname: None,
        organization: None,
        title: None,
        notes: None,
        values: Vec::new(),
        groups: Vec::new(),
        photo_blob_sha256: None,
        etag: None,
        has_conflict: false,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn carddav_xml_unescapes_entities_and_blocks_doctype_and_traversal() {
    let server = MockHttpServer::start(|req: &CapturedRequest| {
        let body = String::from_utf8_lossy(&req.body);
        match (req.method.as_str(), req.path.as_str()) {
            ("PROPFIND", "/cross-origin/") => MockResponse::status_text(
                207,
                "application/xml",
                r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">
  <d:response>
    <d:href>/cross-origin/</d:href>
    <d:propstat><d:prop>
      <c:addressbook-home-set><d:href>https://evil.attacker.example/dav/</d:href></c:addressbook-home-set>
    </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>
</d:multistatus>"#,
            ),
            ("PROPFIND", "/doctype/") => MockResponse::status_text(
                207,
                "application/xml",
                r#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<d:multistatus xmlns:d="DAV:"><d:response><d:href>/</d:href></d:response></d:multistatus>"#,
            ),
            ("REPORT", "/books/main/") if body.contains("sync-collection") => {
                MockResponse::status_text(
                    207,
                    "application/xml",
                    r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/books/main/entity.vcf</d:href>
    <d:propstat><d:prop><d:getetag>"e1"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>
  <d:sync-token>tok&amp;1</d:sync-token>
</d:multistatus>"#,
                )
            }
            ("REPORT", "/books/main/") if body.contains("addressbook-multiget") => {
                MockResponse::status_text(
                    207,
                    "application/xml",
                    r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">
  <d:response>
    <d:href>/books/main/entity.vcf</d:href>
    <d:propstat><d:prop>
      <d:getetag>"e1"</d:getetag>
      <c:address-data>BEGIN:VCARD&#13;
VERSION:3.0&#13;
UID:entity-1&#13;
FN:R&amp;D &lt;Core&gt; &quot;Alpha&quot; &apos;Team&apos;&#13;
END:VCARD</c:address-data>
    </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>
</d:multistatus>"#,
                )
            }
            _ => MockResponse::status_text(404, "text/plain", "not found"),
        }
    })
    .await;

    let ctx = make_ctx();

    // 1. XML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&#13;`) must unescape cleanly.
    let driver = CardDavDriver::with_transport(
        CardDavConfig::basic(server.base_url(), "u", "p"),
        direct_transport(),
    )
    .unwrap();
    let synced = driver
        .sync_collection_detailed(&ctx, "/books/main/", None)
        .await
        .unwrap();
    assert_eq!(synced.batch.next_checkpoint.as_deref(), Some("tok&1"));
    assert_eq!(synced.upserted.len(), 1);
    assert_eq!(
        synced.upserted[0].contact.full_name,
        "R&D <Core> \"Alpha\" 'Team'"
    );

    // 2. Cross-origin `addressbook-home-set` MUST be rejected!
    let cross_driver = CardDavDriver::with_transport(
        CardDavConfig::basic(format!("{}/cross-origin/", server.base_url()), "u", "p"),
        direct_transport(),
    )
    .unwrap();
    let cross_err = cross_driver.discover_address_books(&ctx).await.unwrap_err();
    assert!(matches!(cross_err, DriverError::InvalidInput { .. }));

    // 3. XML DOCTYPE (XXE / entity expansion) MUST be rejected!
    let doctype_driver = CardDavDriver::with_transport(
        CardDavConfig::basic(format!("{}/doctype/", server.base_url()), "u", "p"),
        direct_transport(),
    )
    .unwrap();
    let dt_err = doctype_driver
        .discover_address_books(&ctx)
        .await
        .unwrap_err();
    assert!(matches!(dt_err, DriverError::InvalidInput { .. }));

    // 4. Path traversal / dot-segments / percent-encoded traversal MUST be rejected!
    for bad_uid in ["..", ".", "../evil", "a/b", ".hidden", "foo%2e%2ebar"] {
        let err = driver
            .upsert_contact(&ctx, "/books/main/", &dummy_contact(bad_uid))
            .await
            .unwrap_err();
        assert!(
            matches!(err, DriverError::InvalidInput { .. }),
            "expected InvalidInput for uid '{bad_uid}', got {err:?}"
        );
    }
    for bad_href in [
        "/books/../../admin/",
        "/books/%2e%2e/admin/",
        "../../victim.vcf",
    ] {
        let err = driver
            .delete_contact(&ctx, "/books/main/", bad_href)
            .await
            .unwrap_err();
        assert!(
            matches!(err, DriverError::InvalidInput { .. }),
            "expected InvalidInput for delete href '{bad_href}', got {err:?}"
        );
    }
}

#[tokio::test]
async fn google_people_rejects_traversal_loop_and_max_pages_truncation() {
    let page_hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&page_hits);

    let server = MockHttpServer::start(move |req: &CapturedRequest| {
        if req.path.contains("pageToken=loop-tok") {
            return MockResponse::ok_json(&json!({
                "connections": [],
                "nextPageToken": "loop-tok"
            }));
        }
        let n = hits_ref.fetch_add(1, Ordering::SeqCst);
        MockResponse::ok_json(&json!({
            "connections": [],
            "nextPageToken": format!("page-{}", n + 2)
        }))
    })
    .await;

    let mut cfg = GooglePeopleConfig::bearer("tok").with_base_url(server.base_url());
    cfg.max_pages = 2;
    let driver = GooglePeopleDriver::with_transport(cfg, direct_transport()).unwrap();
    let ctx = make_ctx();

    // 1. Unsafe resource names (dot-segments, verb smuggling, encoded traversal) rejected.
    for bad in [
        "people/.",
        "people/..",
        "people/c1:deleteContact",
        "people/c1%2f..%2fadmin",
        "other/c1",
    ] {
        let err = driver.delete_google_contact(&ctx, bad).await.unwrap_err();
        assert!(
            matches!(err, DriverError::InvalidInput { .. }),
            "expected InvalidInput for '{bad}', got {err:?}"
        );
    }

    // 2. Exceeding `max_pages` while `nextPageToken` remains MUST fail instead of silently truncating!
    let trunc_err = driver
        .sync_connections_detailed(&ctx, None)
        .await
        .unwrap_err();
    assert!(matches!(trunc_err, DriverError::InvalidInput { .. }));
    assert_eq!(page_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn graph_contacts_blocks_cross_origin_userinfo_self_loop_and_oversized_photo() {
    let base_slot: Arc<std::sync::Mutex<String>> = Arc::new(std::sync::Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);
    let self_loop_hits = Arc::new(AtomicUsize::new(0));
    let loop_ref = Arc::clone(&self_loop_hits);

    let server = MockHttpServer::start(move |req: &CapturedRequest| {
        let base = base_ref.lock().unwrap().clone();
        match req.path.as_str() {
            "/v1.0/me/contactFolders/cross/contacts/delta" => MockResponse::ok_json(&json!({
                "value": [],
                "@odata.nextLink": "https://attacker.example/v1.0/me/contacts/delta"
            })),
            "/v1.0/me/contactFolders/userinfo/contacts/delta" => {
                let with_userinfo = base.replacen("http://", "http://user:pass@", 1);
                MockResponse::ok_json(&json!({
                    "value": [],
                    "@odata.nextLink": format!("{with_userinfo}/v1.0/me/contacts/delta?p=2")
                }))
            }
            "/v1.0/me/contactFolders/selfloop/contacts/delta" => {
                loop_ref.fetch_add(1, Ordering::SeqCst);
                MockResponse::ok_json(&json!({
                    "value": [],
                    "@odata.nextLink": format!("{base}/v1.0/me/contactFolders/selfloop/contacts/delta")
                }))
            }
            "/v1.0/me/contacts/giant/photo/$value" => MockResponse::status_text(
                200,
                "image/jpeg",
                vec![0u8; 16 * 1024 * 1024 + 1],
            ),
            _ => MockResponse::status_text(404, "application/json", "{}"),
        }
    })
    .await;

    *base_slot.lock().unwrap() = server.base_url();
    let driver = GraphContactsDriver::with_transport(
        GraphContactsConfig::bearer("tok").with_base_url(format!("{}/v1.0", server.base_url())),
        direct_transport(),
    )
    .unwrap();
    let ctx = make_ctx();

    // 1. Cross-origin @odata.nextLink rejected.
    assert!(matches!(
        driver.sync_contacts_delta(&ctx, Some("cross"), None).await,
        Err(DriverError::InvalidInput { .. })
    ));
    // 2. Embedded userinfo in @odata.nextLink rejected.
    assert!(matches!(
        driver
            .sync_contacts_delta(&ctx, Some("userinfo"), None)
            .await,
        Err(DriverError::InvalidInput { .. })
    ));
    // 3. Immediate self-loop caught on page 1 without fetching twice!
    assert!(matches!(
        driver
            .sync_contacts_delta(&ctx, Some("selfloop"), None)
            .await,
        Err(DriverError::InvalidInput { .. })
    ));
    assert_eq!(self_loop_hits.load(Ordering::SeqCst), 1);

    // 4. Oversized photo/$value response rejected immediately via bounded reader!
    assert!(matches!(
        driver.get_contact_photo(&ctx, "giant").await,
        Err(DriverError::InvalidInput { .. })
    ));

    // 5. Dot-segment & encoded traversal contact IDs rejected.
    for bad in [".", "..", "a/b", "%2e%2e", "id?x=1"] {
        assert!(matches!(
            driver.delete_graph_contact(&ctx, bad).await,
            Err(DriverError::InvalidInput { .. })
        ));
    }
}

#[tokio::test]
async fn jmap_contacts_rejects_cross_origin_api_url_and_recovers_cannot_calculate_changes() {
    let base_slot: Arc<std::sync::Mutex<String>> = Arc::new(std::sync::Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);

    let server = MockHttpServer::start(move |req: &CapturedRequest| {
        let base = base_ref.lock().unwrap().clone();
        if req.method == "GET" && req.path == "/bad-session" {
            return MockResponse::ok_json(&json!({
                "apiUrl": "https://evil.attacker.example/jmap/api",
                "primaryAccounts": { "urn:ietf:params:jmap:contacts": "u1" },
                "capabilities": {}
            }));
        }
        if req.method == "GET" && req.path == "/.well-known/jmap" {
            return MockResponse::ok_json(&json!({
                "apiUrl": format!("{base}/jmap/api"),
                "primaryAccounts": { "urn:ietf:params:jmap:contacts": "u1" },
                "capabilities": {}
            }));
        }
        if req.method == "POST" && req.path == "/jmap/api" {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let call = &body["methodCalls"][0];
            let method = call[0].as_str().unwrap();
            let cid = call[2].as_str().unwrap();
            let resp = match method {
                "ContactCard/changes" => {
                    json!(["error", { "type": "cannotCalculateChanges" }, cid])
                }
                "ContactCard/get" => json!([
                    "ContactCard/get",
                    {
                        "accountId": "u1",
                        "state": "recovered-state",
                        "list": [{
                            "@type": "Card",
                            "id": "c1",
                            "uid": "uid-1",
                            "name": { "full": "Recovered User" }
                        }]
                    },
                    cid
                ]),
                _ => json!(["error", { "type": "unknownMethod" }, cid]),
            };
            return MockResponse::ok_json(&json!({ "methodResponses": [resp] }));
        }
        MockResponse::status_text(404, "application/json", "{}")
    })
    .await;

    *base_slot.lock().unwrap() = server.base_url();
    let ctx = make_ctx();

    // 1. Cross-origin JMAP apiUrl MUST be rejected!
    let bad_driver = JmapContactsDriver::with_transport(
        JmapContactsConfig::bearer(format!("{}/bad-session", server.base_url()), "tok"),
        direct_transport(),
    )
    .unwrap();
    assert!(matches!(
        bad_driver.discover_session(&ctx).await,
        Err(DriverError::InvalidInput { .. })
    ));

    // 2. `cannotCalculateChanges` transparently recovers via full `ContactCard/get`!
    let driver = JmapContactsDriver::with_transport(
        JmapContactsConfig::bearer(server.base_url(), "tok"),
        direct_transport(),
    )
    .unwrap();
    let synced = driver
        .sync_contact_cards(&ctx, Some("expired-state"))
        .await
        .unwrap();
    assert_eq!(synced.state, "recovered-state");
    assert_eq!(synced.upserted.len(), 1);
    assert_eq!(synced.upserted[0].full_name, "Recovered User");
}

#[tokio::test]
async fn contacts_drivers_preserve_status_and_truncate_oversized_error_bodies() {
    let huge_prefix = "CONTACTS_UPSTREAM_ERR:";
    let huge_body = format!("{huge_prefix}{}", "X".repeat(128 * 1024));
    let huge_clone = huge_body.clone();

    let server = MockHttpServer::start(move |req: &CapturedRequest| {
        if req.path.starts_with("/v1/people/me/connections") {
            if req.path.contains("syncToken=old") {
                MockResponse::status_text(410, "text/plain", huge_clone.clone())
            } else {
                MockResponse::ok_json(&json!({
                    "connections": [],
                    "nextSyncToken": "fresh-sync"
                }))
            }
        } else if req.path == "/jmap-session" {
            MockResponse::status_text(500, "text/plain", huge_clone.clone())
        } else {
            MockResponse::status_text(404, "text/plain", "not found")
        }
    })
    .await;

    let ctx = make_ctx();

    // 1. Google People 410 Gone with oversized body recovers without reading full body into memory.
    let google = GooglePeopleDriver::with_transport(
        GooglePeopleConfig::bearer("tok").with_base_url(server.base_url()),
        direct_transport(),
    )
    .unwrap();
    let res = google
        .sync_connections_detailed(&ctx, Some("old"))
        .await
        .unwrap();
    assert!(res.recovered_from_410);
    assert_eq!(res.batch.next_checkpoint.as_deref(), Some("fresh-sync"));

    // 2. JMAP Contacts 500 with oversized error body maps to Transient with truncated snippet.
    let jmap = JmapContactsDriver::with_transport(
        JmapContactsConfig::bearer(format!("{}/jmap-session", server.base_url()), "tok"),
        direct_transport(),
    )
    .unwrap();
    let err = jmap.discover_session(&ctx).await.unwrap_err();
    match err {
        DriverError::Transient { detail } => {
            assert!(
                detail.contains(huge_prefix),
                "expected truncated error prefix, got: {detail}"
            );
        }
        other => panic!("expected DriverError::Transient, got {other:?}"),
    }
}
