#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use core_model::Keyword;
use driver_conformance::{MailConformanceConfig, run_mail_driver_conformance};
use drivers_cloud_mail::{GmailConfig, GmailRestDriver, GraphConfig, GraphMailDriver};
use engine::MessageMutation;
use serde_json::json;

use common::{
    MockHttpResponse, MockHttpServer, make_ctx, make_http_client, make_token_broker,
    open_test_storage,
};

struct GmailConformanceState {
    labels: BTreeMap<String, (String, String)>, // id -> (name, type)
    message_labels: BTreeSet<String>,
    drafts: BTreeMap<String, String>,
    next_draft: u32,
    sent_count: usize,
}

#[tokio::test]
async fn gmail_rest_driver_passes_protocol_neutral_mail_conformance() {
    let raw_mime = b"From: sender@example.com\r\nTo: alice@gmail.com\r\nSubject: Conformance Gmail Seed\r\nMessage-ID: <gmail-seed@example.com>\r\n\r\nHello Gmail Conformance!\r\n";
    let raw_b64 = URL_SAFE_NO_PAD.encode(raw_mime);

    let state = Arc::new(Mutex::new(GmailConformanceState {
        labels: BTreeMap::from([
            (
                "INBOX".to_owned(),
                ("INBOX".to_owned(), "system".to_owned()),
            ),
            ("SENT".to_owned(), ("SENT".to_owned(), "system".to_owned())),
            (
                "DRAFT".to_owned(),
                ("DRAFT".to_owned(), "system".to_owned()),
            ),
            (
                "Label_Keep".to_owned(),
                ("Keep".to_owned(), "user".to_owned()),
            ),
            (
                "Label_Work".to_owned(),
                ("Work".to_owned(), "user".to_owned()),
            ),
        ]),
        message_labels: BTreeSet::from([
            "INBOX".to_owned(),
            "UNREAD".to_owned(),
            "Label_Keep".to_owned(),
        ]),
        drafts: BTreeMap::new(),
        next_draft: 1,
        sent_count: 0,
    }));

    let st_bg = Arc::clone(&state);
    let server = MockHttpServer::start(move |req| {
        let mut st = st_bg.lock().unwrap();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/users/me/labels") => {
                let labels: Vec<_> = st
                    .labels
                    .iter()
                    .map(|(id, (name, kind))| {
                        json!({
                            "id": id,
                            "name": name,
                            "type": kind,
                            "messagesTotal": 1,
                            "messagesUnread": 1
                        })
                    })
                    .collect();
                MockHttpResponse::json(200, json!({ "labels": labels }))
            }
            ("POST", "/users/me/labels") => {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let name = body["name"].as_str().unwrap().to_owned();
                st.labels
                    .insert("lbl_conf".to_owned(), (name.clone(), "user".to_owned()));
                MockHttpResponse::json(
                    200,
                    json!({ "id": "lbl_conf", "name": name, "type": "user" }),
                )
            }
            ("PATCH", "/users/me/labels/lbl_conf") => {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let name = body["name"].as_str().unwrap().to_owned();
                st.labels
                    .insert("lbl_conf".to_owned(), (name.clone(), "user".to_owned()));
                MockHttpResponse::json(
                    200,
                    json!({ "id": "lbl_conf", "name": name, "type": "user" }),
                )
            }
            ("DELETE", "/users/me/labels/lbl_conf") => {
                st.labels.remove("lbl_conf");
                MockHttpResponse::empty(204)
            }
            ("GET", "/users/me/profile") => MockHttpResponse::json(
                200,
                json!({ "emailAddress": "alice@gmail.com", "historyId": "500" }),
            ),
            ("GET", "/users/me/messages") => MockHttpResponse::json(
                200,
                json!({ "messages": [{ "id": "gm_seed_1", "threadId": "gt_1" }] }),
            ),
            ("GET", "/users/me/history") => {
                if req.query.contains("startHistoryId=expired-1") {
                    MockHttpResponse::json(
                        404,
                        json!({ "error": { "code": 404, "message": "startHistoryId expired" } }),
                    )
                } else {
                    MockHttpResponse::json(200, json!({ "historyId": "501", "history": [] }))
                }
            }
            ("GET", "/users/me/messages/gm_seed_1") => {
                if req.query.contains("format=raw") {
                    MockHttpResponse::json(
                        200,
                        json!({ "id": "gm_seed_1", "threadId": "gt_1", "raw": raw_b64 }),
                    )
                } else {
                    MockHttpResponse::json(
                        200,
                        json!({
                            "id": "gm_seed_1",
                            "threadId": "gt_1",
                            "labelIds": st.message_labels.iter().cloned().collect::<Vec<_>>()
                        }),
                    )
                }
            }
            ("POST", "/users/me/messages/gm_seed_1/modify") => {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                if let Some(adds) = body["addLabelIds"].as_array() {
                    for l in adds.iter().filter_map(serde_json::Value::as_str) {
                        st.message_labels.insert(l.to_owned());
                    }
                }
                if let Some(rems) = body["removeLabelIds"].as_array() {
                    for l in rems.iter().filter_map(serde_json::Value::as_str) {
                        st.message_labels.remove(l);
                    }
                }
                MockHttpResponse::json(200, json!({ "id": "gm_seed_1" }))
            }
            ("POST", "/users/me/drafts") => {
                let id = format!("drf_{}", st.next_draft);
                st.next_draft += 1;
                st.drafts.insert(id.clone(), "created".to_owned());
                MockHttpResponse::json(200, json!({ "id": id, "message": { "id": "m_drf" } }))
            }
            ("PUT", path) if path.starts_with("/users/me/drafts/") => {
                let id = path.trim_start_matches("/users/me/drafts/").to_owned();
                st.drafts.insert(id.clone(), "updated".to_owned());
                MockHttpResponse::json(200, json!({ "id": id, "message": { "id": "m_drf_2" } }))
            }
            ("DELETE", path) if path.starts_with("/users/me/drafts/") => {
                let id = path.trim_start_matches("/users/me/drafts/");
                st.drafts.remove(id);
                MockHttpResponse::empty(204)
            }
            ("POST", "/users/me/messages/send") => {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let raw_sent = body["raw"].as_str().unwrap_or_default();
                let decoded = URL_SAFE_NO_PAD.decode(raw_sent).unwrap_or_default();
                let text = String::from_utf8_lossy(&decoded);
                if text.contains("reject@blocked.test") {
                    MockHttpResponse::json(
                        403,
                        json!({
                            "error": {
                                "code": 403,
                                "status": "FAILED_PRECONDITION",
                                "message": "Sending permanently rejected by policy",
                                "errors": [{ "reason": "sendingBlocked" }]
                            }
                        }),
                    )
                } else {
                    st.sent_count += 1;
                    MockHttpResponse::json(200, json!({ "id": "gm_sent_1" }))
                }
            }
            _ => MockHttpResponse::json(404, json!({ "error": { "message": "unhandled" } })),
        }
    })
    .await;

    let broker = make_token_broker("ya29.conformance-gmail");
    let config = GmailConfig::new("acc-conf-gmail")
        .with_base_url(server.base_url())
        .with_propagate_cursor_expired(true);
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_ctx();
    let storage = open_test_storage().await;

    let cfg = MailConformanceConfig {
        seeded_message_id: "gm_seed_1".to_owned(),
        seeded_message_expected_snippet: "Hello Gmail Conformance!".to_owned(),
        mutation: MessageMutation {
            add_remote_containers: vec!["Label_Work".to_owned()],
            remove_remote_containers: Vec::new(),
            add_keywords: vec![Keyword::Seen, Keyword::Flagged],
            remove_keywords: Vec::new(),
        },
        supports_container_crud: true,
        crud_parent_remote_id: None,
        crud_created_remote_id: Some("lbl_conf".to_owned()),
        crud_delete_remote_id: None,
        supports_server_search: true,
        search_query: None,
        expected_search_hit: Some("gm_seed_1".to_owned()),
        supports_send: true,
        guardrail_storage: Some(storage),
        sender_email: "alice@gmail.com".to_owned(),
        recipient_email: "bob@example.com".to_owned(),
        rejected_recipient_email: Some("reject@blocked.test".to_owned()),
        supports_cursor_expired_test: true,
        expired_checkpoint: Some("expired-1".to_owned()),
    };

    let report = run_mail_driver_conformance(&driver, &ctx, &cfg).await;
    assert!(report.container_crud_verified);
    assert!(report.draft_roundtrip_verified);
    assert!(report.send_verified);
    assert!(report.rejection_verified);
    assert!(report.cursor_expired_verified);
    assert_eq!(report.search_hits, 1);

    // Verify incremental mutation preserved unrelated `INBOX` and `Label_Keep` labels!
    let st = state.lock().unwrap();
    assert!(st.message_labels.contains("INBOX"));
    assert!(st.message_labels.contains("Label_Keep"));
    assert!(st.message_labels.contains("Label_Work"));
    assert!(st.message_labels.contains("STARRED"));
    assert!(!st.message_labels.contains("UNREAD"));
    assert!(st.drafts.is_empty());
    assert_eq!(st.sent_count, 1);
}

struct GraphConformanceState {
    folders: BTreeMap<String, (String, Option<String>)>,
    is_read: bool,
    flag_status: String,
    preserved_subject: String,
    drafts: BTreeSet<String>,
    next_draft: u32,
    sent_count: usize,
    all_requests_had_immutable_id: bool,
}

#[tokio::test]
async fn graph_mail_driver_passes_protocol_neutral_mail_conformance() {
    let raw_mime = b"From: sender@contoso.com\r\nTo: alice@contoso.com\r\nSubject: Conformance Graph Seed\r\nMessage-ID: <graph-seed@contoso.com>\r\n\r\nHello Graph Conformance!\r\n".to_vec();

    let state = Arc::new(Mutex::new(GraphConformanceState {
        folders: BTreeMap::from([
            (
                "fld_inbox".to_owned(),
                ("Inbox".to_owned(), Some("inbox".to_owned())),
            ),
            (
                "fld_sent".to_owned(),
                ("Sent Items".to_owned(), Some("sentitems".to_owned())),
            ),
            (
                "fld_archive".to_owned(),
                ("Archive".to_owned(), Some("archive".to_owned())),
            ),
        ]),
        is_read: false,
        flag_status: "notFlagged".to_owned(),
        preserved_subject: "Conformance Graph Seed".to_owned(),
        drafts: BTreeSet::new(),
        next_draft: 1,
        sent_count: 0,
        all_requests_had_immutable_id: true,
    }));

    let base_holder = Arc::new(Mutex::new(String::new()));
    let base_bg = Arc::clone(&base_holder);
    let st_bg = Arc::clone(&state);

    let server = MockHttpServer::start(move |req| {
        let base = base_bg.lock().unwrap().clone();
        let mut st = st_bg.lock().unwrap();
        if !req
            .header("prefer")
            .is_some_and(|p| p.contains("IdType=\"ImmutableId\""))
        {
            st.all_requests_had_immutable_id = false;
        }

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/me/mailFolders") => {
                let value: Vec<_> = st
                    .folders
                    .iter()
                    .map(|(id, (display_name, wk))| {
                        json!({
                            "id": id,
                            "displayName": display_name,
                            "wellKnownName": wk,
                            "childFolderCount": 0,
                            "totalItemCount": 1,
                            "unreadItemCount": 1
                        })
                    })
                    .collect();
                MockHttpResponse::json(200, json!({ "value": value }))
            }
            ("POST", "/me/mailFolders") => {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let name = body["displayName"].as_str().unwrap().to_owned();
                st.folders
                    .insert("fld_conf".to_owned(), (name.clone(), None));
                MockHttpResponse::json(
                    201,
                    json!({ "id": "fld_conf", "displayName": name, "childFolderCount": 0 }),
                )
            }
            ("PATCH", "/me/mailFolders/fld_conf") => {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let name = body["displayName"].as_str().unwrap().to_owned();
                st.folders
                    .insert("fld_conf".to_owned(), (name.clone(), None));
                MockHttpResponse::json(
                    200,
                    json!({ "id": "fld_conf", "displayName": name, "childFolderCount": 0 }),
                )
            }
            ("DELETE", "/me/mailFolders/fld_conf") => {
                st.folders.remove("fld_conf");
                MockHttpResponse::empty(204)
            }
            ("GET", path) if path.ends_with("/messages/delta") => {
                if req.query.contains("token=expired") {
                    MockHttpResponse::json(
                        410,
                        json!({ "error": { "code": "syncStateNotFound", "message": "Delta token expired" } }),
                    )
                } else if req.query.contains("token=delta_v1") {
                    MockHttpResponse::json(
                        200,
                        json!({
                            "value": [],
                            "@odata.deltaLink": format!("{base}{path}?token=delta_v2")
                        }),
                    )
                } else {
                    let items = if path.contains("fld_inbox") {
                        json!([{ "id": "imm_seed_1" }])
                    } else {
                        json!([])
                    };
                    MockHttpResponse::json(
                        200,
                        json!({
                            "value": items,
                            "@odata.deltaLink": format!("{base}{path}?token=delta_v1")
                        }),
                    )
                }
            }
            ("GET", "/me/messages/imm_seed_1/$value") => {
                MockHttpResponse::bytes(200, "message/rfc822", raw_mime.clone())
            }
            ("PATCH", "/me/messages/imm_seed_1") => {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                if let Some(is_read) = body.get("isRead").and_then(serde_json::Value::as_bool) {
                    st.is_read = is_read;
                }
                if let Some(flag_st) = body
                    .get("flag")
                    .and_then(|f| f.get("flagStatus"))
                    .and_then(serde_json::Value::as_str)
                {
                    st.flag_status = flag_st.to_owned();
                }
                MockHttpResponse::empty(200)
            }
            ("POST", "/me/messages") => {
                let id = format!("drf_g_{}", st.next_draft);
                st.next_draft += 1;
                st.drafts.insert(id.clone());
                MockHttpResponse::json(201, json!({ "id": id, "changeKey": "ck_1" }))
            }
            ("DELETE", path) if path.starts_with("/me/messages/drf_g_") => {
                let id = path.trim_start_matches("/me/messages/");
                st.drafts.remove(id);
                MockHttpResponse::empty(204)
            }
            ("POST", "/me/sendMail") => {
                let decoded = BASE64_STANDARD.decode(&req.body).unwrap_or_default();
                let text = String::from_utf8_lossy(&decoded);
                if text.contains("reject@blocked.test") {
                    MockHttpResponse::json(
                        403,
                        json!({
                            "error": {
                                "code": "ErrorSendAsDenied",
                                "message": "Sender not authorized"
                            }
                        }),
                    )
                } else {
                    st.sent_count += 1;
                    MockHttpResponse::empty(202)
                }
            }
            ("GET", "/me/messages") => MockHttpResponse::json(
                200,
                json!({ "value": [{ "id": "imm_seed_1" }] }),
            ),
            _ => MockHttpResponse::json(
                404,
                json!({ "error": { "code": "ErrorItemNotFound", "message": "unhandled" } }),
            ),
        }
    })
    .await;
    *base_holder.lock().unwrap() = server.base_url();

    let broker = make_token_broker("eyJ.conformance-graph");
    let config = GraphConfig::new("acc-conf-graph")
        .with_base_url(server.base_url())
        .with_propagate_cursor_expired(true);
    let driver = GraphMailDriver::with_http_client(config, broker, make_http_client()).unwrap();
    let ctx = make_ctx();
    let storage = open_test_storage().await;

    let expired_cp = serde_json::json!({
        "folders": {
            "fld_inbox": {
                "delta_link": format!("{}/me/mailFolders/fld_inbox/messages/delta?token=expired", server.base_url())
            }
        }
    })
    .to_string();

    let cfg = MailConformanceConfig {
        seeded_message_id: "imm_seed_1".to_owned(),
        seeded_message_expected_snippet: "Hello Graph Conformance!".to_owned(),
        mutation: MessageMutation {
            add_remote_containers: Vec::new(),
            remove_remote_containers: Vec::new(),
            add_keywords: vec![Keyword::Seen, Keyword::Flagged],
            remove_keywords: Vec::new(),
        },
        supports_container_crud: true,
        crud_parent_remote_id: None,
        crud_created_remote_id: Some("fld_conf".to_owned()),
        crud_delete_remote_id: None,
        supports_server_search: true,
        search_query: None,
        expected_search_hit: Some("imm_seed_1".to_owned()),
        supports_send: true,
        guardrail_storage: Some(storage),
        sender_email: "alice@contoso.com".to_owned(),
        recipient_email: "bob@contoso.com".to_owned(),
        rejected_recipient_email: Some("reject@blocked.test".to_owned()),
        supports_cursor_expired_test: true,
        expired_checkpoint: Some(expired_cp),
    };

    let report = run_mail_driver_conformance(&driver, &ctx, &cfg).await;
    assert!(report.container_crud_verified);
    assert!(report.draft_roundtrip_verified);
    assert!(report.send_verified);
    assert!(report.rejection_verified);
    assert!(report.cursor_expired_verified);
    assert_eq!(report.search_hits, 1);

    let st = state.lock().unwrap();
    assert!(st.all_requests_had_immutable_id);
    assert!(st.is_read);
    assert_eq!(st.flag_status, "flagged");
    assert_eq!(st.preserved_subject, "Conformance Graph Seed");
    assert!(st.drafts.is_empty());
    assert_eq!(st.sent_count, 1);
}
