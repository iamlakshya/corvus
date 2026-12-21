#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use core_model::Keyword;
use driver_conformance::{MailConformanceConfig, run_mail_driver_conformance};
use drivers_jmap::{DirectReqwestTransport, JmapDriverConfig, JmapMailDriver};
use engine::MessageMutation;
use serde_json::{Value, json};

use common::{MockHttpResponse, MockHttpServer, make_ctx, make_http_client, open_test_storage};

struct JmapConformanceState {
    mailboxes: BTreeMap<String, Value>,
    emails: BTreeMap<String, Value>,
    blobs: BTreeMap<String, Vec<u8>>,
    next_id: u32,
    sent_count: usize,
}

#[tokio::test]
async fn jmap_mail_driver_passes_protocol_neutral_mail_conformance() {
    let raw_mime = b"From: sender@example.com\r\nTo: alice@example.com\r\nSubject: Conformance JMAP Seed\r\nMessage-ID: <jmap-seed@example.com>\r\n\r\nHello JMAP Conformance!\r\n".to_vec();

    let state = Arc::new(Mutex::new(JmapConformanceState {
        mailboxes: BTreeMap::from([
            (
                "mbx-inbox".to_owned(),
                json!({ "id": "mbx-inbox", "name": "Inbox", "role": "inbox", "totalEmails": 1, "unreadEmails": 1 }),
            ),
            (
                "mbx-sent".to_owned(),
                json!({ "id": "mbx-sent", "name": "Sent", "role": "sent", "totalEmails": 0, "unreadEmails": 0 }),
            ),
            (
                "mbx-drafts".to_owned(),
                json!({ "id": "mbx-drafts", "name": "Drafts", "role": "drafts", "totalEmails": 0, "unreadEmails": 0 }),
            ),
            (
                "mbx-archive".to_owned(),
                json!({ "id": "mbx-archive", "name": "Archive", "role": "archive", "totalEmails": 0, "unreadEmails": 0 }),
            ),
        ]),
        emails: BTreeMap::from([(
            "eml-seed-1".to_owned(),
            json!({
                "id": "eml-seed-1",
                "blobId": "blob-seed-1",
                "threadId": "thd-1",
                "mailboxIds": { "mbx-inbox": true },
                "keywords": { "$custom_keep": true },
                "size": raw_mime.len(),
                "receivedAt": "2026-12-20T10:00:00Z",
                "subject": "Conformance JMAP Seed"
            }),
        )]),
        blobs: BTreeMap::from([("blob-seed-1".to_owned(), raw_mime)]),
        next_id: 1,
        sent_count: 0,
    }));

    let base_holder = Arc::new(Mutex::new(String::new()));
    let base_bg = Arc::clone(&base_holder);
    let st_bg = Arc::clone(&state);

    let server = MockHttpServer::start(move |req| {
        let base = base_bg.lock().unwrap().clone();
        let mut st = st_bg.lock().unwrap();

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/jmap") => MockHttpResponse::json(
                200,
                json!({
                    "capabilities": {
                        "urn:ietf:params:jmap:core": {
                            "maxSizeUpload": 50_000_000,
                            "maxConcurrentUpload": 4,
                            "maxSizeRequest": 10_000_000,
                            "maxConcurrentRequests": 4,
                            "maxCallsInRequest": 16,
                            "maxObjectsInGet": 500,
                            "maxObjectsInSet": 500,
                            "collationAlgorithms": []
                        },
                        "urn:ietf:params:jmap:mail": {},
                        "urn:ietf:params:jmap:submission": { "maxDelayedSend": 300 }
                    },
                    "accounts": {
                        "acc-u1": {
                            "name": "alice@example.com",
                            "isPersonal": true,
                            "isReadOnly": false,
                            "accountCapabilities": {
                                "urn:ietf:params:jmap:mail": {},
                                "urn:ietf:params:jmap:submission": { "maxDelayedSend": 300 }
                            }
                        }
                    },
                    "primaryAccounts": {
                        "urn:ietf:params:jmap:mail": "acc-u1",
                        "urn:ietf:params:jmap:submission": "acc-u1"
                    },
                    "username": "alice@example.com",
                    "apiUrl": format!("{base}/jmap"),
                    "downloadUrl": format!("{base}/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
                    "uploadUrl": format!("{base}/upload/{{accountId}}"),
                    "eventSourceUrl": format!("{base}/events?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
                    "state": "sess-1"
                }),
            ),
            ("POST", "/upload/acc-u1") => {
                let blob_id = format!("blob-up-{}", st.next_id);
                st.next_id += 1;
                let size = req.body.len() as u64;
                st.blobs.insert(blob_id.clone(), req.body);
                MockHttpResponse::json(
                    200,
                    json!({
                        "accountId": "acc-u1",
                        "blobId": blob_id,
                        "type": "message/rfc822",
                        "size": size
                    }),
                )
            }
            ("GET", path) if path.starts_with("/download/acc-u1/") => {
                let rest = path.trim_start_matches("/download/acc-u1/");
                let blob_id = rest.split('/').next().unwrap_or("");
                if let Some(bytes) = st.blobs.get(blob_id) {
                    MockHttpResponse::bytes(200, "message/rfc822", bytes.clone())
                } else {
                    MockHttpResponse::empty(404)
                }
            }
            ("POST", "/jmap") => {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let calls = body["methodCalls"].as_array().unwrap();
                let mut responses = Vec::new();
                let mut created_ids = serde_json::Map::new();

                for call in calls {
                    let method = call[0].as_str().unwrap();
                    let args = &call[1];
                    let call_id = call[2].as_str().unwrap();
                    let resp = handle_jmap_call(&mut st, &mut created_ids, method, args, call_id);
                    responses.push(resp);
                }

                MockHttpResponse::json(
                    200,
                    json!({
                        "methodResponses": responses,
                        "createdIds": Value::Object(created_ids),
                        "sessionState": "sess-1"
                    }),
                )
            }
            _ => MockHttpResponse::empty(404),
        }
    })
    .await;
    *base_holder.lock().unwrap() = server.base_url();

    let cfg_driver = JmapDriverConfig::bearer(server.base_url(), "jmap-conf-tok");
    let driver = JmapMailDriver::with_transport(
        cfg_driver,
        Arc::new(DirectReqwestTransport::new(make_http_client())),
    )
    .unwrap();
    let ctx = make_ctx();
    let storage = open_test_storage().await;

    let cfg = MailConformanceConfig {
        seeded_message_id: "eml-seed-1".to_owned(),
        seeded_message_expected_snippet: "Hello JMAP Conformance!".to_owned(),
        mutation: MessageMutation {
            add_remote_containers: vec!["mbx-archive".to_owned()],
            remove_remote_containers: Vec::new(),
            add_keywords: vec![Keyword::Seen, Keyword::Flagged],
            remove_keywords: Vec::new(),
        },
        supports_container_crud: true,
        crud_parent_remote_id: None,
        crud_created_remote_id: Some("mbx_conf".to_owned()),
        crud_delete_remote_id: None,
        supports_server_search: true,
        search_query: None,
        expected_search_hit: Some("eml-seed-1".to_owned()),
        supports_send: true,
        guardrail_storage: Some(storage),
        sender_email: "alice@example.com".to_owned(),
        recipient_email: "bob@example.com".to_owned(),
        rejected_recipient_email: Some("reject@blocked.test".to_owned()),
        supports_cursor_expired_test: false,
        expired_checkpoint: None,
    };

    let report = run_mail_driver_conformance(&driver, &ctx, &cfg).await;
    assert!(report.container_crud_verified);
    assert!(report.draft_roundtrip_verified);
    assert!(report.send_verified);
    assert!(report.rejection_verified);
    assert_eq!(report.search_hits, 1);

    // Verify incremental JSON Pointer Email/set preserved unrelated `$custom_keep` and `mbx-inbox`!
    let st = state.lock().unwrap();
    let eml = &st.emails["eml-seed-1"];
    assert_eq!(eml["mailboxIds"]["mbx-inbox"], json!(true));
    assert_eq!(eml["mailboxIds"]["mbx-archive"], json!(true));
    assert_eq!(eml["keywords"]["$custom_keep"], json!(true));
    assert_eq!(eml["keywords"]["$seen"], json!(true));
    assert_eq!(eml["keywords"]["$flagged"], json!(true));
    assert_eq!(st.sent_count, 1);
}

fn handle_jmap_call(
    st: &mut JmapConformanceState,
    created_ids: &mut serde_json::Map<String, Value>,
    method: &str,
    args: &Value,
    call_id: &str,
) -> Value {
    match method {
        "Mailbox/get" => {
            let list: Vec<Value> = match args.get("ids").and_then(Value::as_array) {
                Some(ids) => ids
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(|id| st.mailboxes.get(id).cloned())
                    .collect(),
                None => st.mailboxes.values().cloned().collect(),
            };
            json!(["Mailbox/get", {
                "accountId": "acc-u1",
                "state": "mbx-s1",
                "list": list,
                "notFound": []
            }, call_id])
        }
        "Mailbox/changes" => json!(["Mailbox/changes", {
            "accountId": "acc-u1",
            "oldState": "mbx-s1",
            "newState": "mbx-s1",
            "hasMoreChanges": false,
            "created": [],
            "updated": [],
            "destroyed": []
        }, call_id]),
        "Mailbox/set" => {
            let mut created = serde_json::Map::new();
            if let Some(map) = args.get("create").and_then(Value::as_object) {
                for (cid, obj) in map {
                    let name = obj["name"].as_str().unwrap_or("Folder").to_owned();
                    let id = "mbx_conf".to_owned();
                    st.mailboxes.insert(
                        id.clone(),
                        json!({ "id": id, "name": name, "role": Value::Null, "totalEmails": 0, "unreadEmails": 0 }),
                    );
                    created.insert(cid.clone(), json!({ "id": id }));
                }
            }
            let mut updated = serde_json::Map::new();
            if let Some(map) = args.get("update").and_then(Value::as_object) {
                for (id, patch) in map {
                    if let Some(mbx) = st.mailboxes.get_mut(id) {
                        if let Some(name) = patch.get("name").and_then(Value::as_str) {
                            mbx["name"] = json!(name);
                        }
                        updated.insert(id.clone(), Value::Null);
                    }
                }
            }
            let mut destroyed = Vec::new();
            if let Some(ids) = args.get("destroy").and_then(Value::as_array) {
                for id in ids.iter().filter_map(Value::as_str) {
                    if st.mailboxes.remove(id).is_some() {
                        destroyed.push(json!(id));
                    }
                }
            }
            json!(["Mailbox/set", {
                "accountId": "acc-u1",
                "newState": "mbx-s2",
                "created": created,
                "updated": updated,
                "destroyed": destroyed
            }, call_id])
        }
        "Email/query" => {
            let filter_text = args
                .get("filter")
                .and_then(|f| f.get("text"))
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let ids: Vec<String> = st
                .emails
                .iter()
                .filter(|(_, eml)| match &filter_text {
                    Some(needle) => eml
                        .get("subject")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.to_ascii_lowercase().contains(needle)),
                    None => true,
                })
                .map(|(id, _)| id.clone())
                .collect();
            let total = ids.len();
            json!(["Email/query", {
                "accountId": "acc-u1",
                "queryState": "q-s1",
                "canCalculateChanges": true,
                "position": 0,
                "total": total,
                "ids": ids
            }, call_id])
        }
        "Email/changes" => json!(["Email/changes", {
            "accountId": "acc-u1",
            "oldState": "eml-s1",
            "newState": "eml-s2",
            "hasMoreChanges": false,
            "created": [],
            "updated": [],
            "destroyed": []
        }, call_id]),
        "Email/get" => {
            let ids: Vec<String> = args
                .get("ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let mut list = Vec::new();
            let mut not_found = Vec::new();
            for id in ids {
                if let Some(eml) = st.emails.get(&id) {
                    list.push(eml.clone());
                } else {
                    not_found.push(id);
                }
            }
            json!(["Email/get", {
                "accountId": "acc-u1",
                "state": "eml-s1",
                "list": list,
                "notFound": not_found
            }, call_id])
        }
        "Email/import" => {
            let mut created = serde_json::Map::new();
            if let Some(emails) = args.get("emails").and_then(Value::as_object) {
                for (cid, spec) in emails {
                    let id = format!("eml-imp-{}", st.next_id);
                    st.next_id += 1;
                    let mut obj = spec.clone();
                    obj["id"] = json!(id);
                    obj["threadId"] = json!(format!("thd-{id}"));
                    st.emails.insert(id.clone(), obj);
                    created.insert(cid.clone(), json!({ "id": id }));
                    created_ids.insert(cid.clone(), json!(id));
                }
            }
            json!(["Email/import", {
                "accountId": "acc-u1",
                "newState": "eml-s3",
                "created": created
            }, call_id])
        }
        "Email/set" => {
            let mut updated = serde_json::Map::new();
            if let Some(map) = args.get("update").and_then(Value::as_object) {
                for (id, patch) in map {
                    if let Some(eml) = st.emails.get_mut(id) {
                        if let Some(patch_obj) = patch.as_object() {
                            for (ptr, val) in patch_obj {
                                if let Some(mbx) = ptr.strip_prefix("mailboxIds/") {
                                    let mbx_map = eml["mailboxIds"].as_object_mut().unwrap();
                                    if val.is_null() {
                                        mbx_map.remove(mbx);
                                    } else {
                                        mbx_map.insert(mbx.to_owned(), val.clone());
                                    }
                                } else if let Some(kw) = ptr.strip_prefix("keywords/") {
                                    let kw_map = eml["keywords"].as_object_mut().unwrap();
                                    if val.is_null() {
                                        kw_map.remove(kw);
                                    } else {
                                        kw_map.insert(kw.to_owned(), val.clone());
                                    }
                                }
                            }
                        }
                        updated.insert(id.clone(), Value::Null);
                    }
                }
            }
            let mut destroyed = Vec::new();
            if let Some(ids) = args.get("destroy").and_then(Value::as_array) {
                for id in ids.iter().filter_map(Value::as_str) {
                    if st.emails.remove(id).is_some() {
                        destroyed.push(json!(id));
                    }
                }
            }
            json!(["Email/set", {
                "accountId": "acc-u1",
                "newState": "eml-s4",
                "updated": updated,
                "destroyed": destroyed
            }, call_id])
        }
        "Identity/get" => json!(["Identity/get", {
            "accountId": "acc-u1",
            "state": "id-s1",
            "list": [{
                "id": "id-alice",
                "name": "Alice",
                "email": "alice@example.com",
                "mayDelete": false
            }]
        }, call_id]),
        "EmailSubmission/set" => {
            let mut created = serde_json::Map::new();
            let mut not_created = serde_json::Map::new();
            if let Some(map) = args.get("create").and_then(Value::as_object) {
                for (cid, spec) in map {
                    let rcpts = spec["envelope"]["rcptTo"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    let blocked = rcpts.iter().any(|r| {
                        r.get("email")
                            .and_then(Value::as_str)
                            .is_some_and(|e| e.contains("reject@blocked.test"))
                    });
                    if blocked {
                        not_created.insert(
                            cid.clone(),
                            json!({
                                "type": "forbiddenToSend",
                                "description": "recipient blocked by server policy"
                            }),
                        );
                    } else {
                        st.sent_count += 1;
                        let sub_id = format!("sub-{}", st.next_id);
                        st.next_id += 1;
                        created.insert(cid.clone(), json!({ "id": sub_id, "undoStatus": "final" }));
                    }
                }
            }
            json!(["EmailSubmission/set", {
                "accountId": "acc-u1",
                "newState": "sub-s1",
                "created": created,
                "notCreated": not_created
            }, call_id])
        }
        _ => json!(["error", { "type": "unknownMethod" }, call_id]),
    }
}
