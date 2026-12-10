#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{Duration, Utc};
use core_model::{
    AccountId, ActorKind, CloudShareProvider, CorvusError, EmailAddress, FileNodeId, FileSpaceId,
    MessageCategory, PermissionPreset,
};
use engine::{
    DriverCtx, GuardrailGate, OutboundSubmission, SendResult, ShareLinkRequest, VerifiedOutbound,
};
use rules_engine::{
    CloudLinkProvider, GmailFiltersConfig, GmailFiltersDriver, GoogleDriveConfig,
    GoogleDriveLinkProvider, GraphRulesConfig, GraphRulesDriver, HttpAuth, JmapSieveConfig,
    JmapSieveDriver, LocalOooDispatcher, LocalOooInboundRequest, LocalOooOutcome, ManageSieveAuth,
    ManageSieveConfig, ManageSieveDriver, ManageSieveTlsMode, ManageSieveTransport,
    NextcloudConfig, NextcloudLinkProvider, OneDriveConfig, OneDriveLinkProvider, OooBackend,
    OooBackendKind, OooService, RulesHttpTransport, VacationResponderConfig,
    evaluate_rfc3834_safety,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use common::{
    MemStore, MockHttpServer, MockResponse, full_effective_permissions, loopback_transport,
    make_message, make_principal, test_ctx,
};

#[derive(Default)]
struct RecordingOooDispatcher {
    sent_mimes: Mutex<Vec<String>>,
}

#[async_trait]
impl LocalOooDispatcher for RecordingOooDispatcher {
    async fn dispatch_verified(
        &self,
        _ctx: &DriverCtx,
        outbound: VerifiedOutbound<OutboundSubmission>,
    ) -> Result<SendResult, CorvusError> {
        let sub = outbound.into_payload();
        let mime = String::from_utf8_lossy(&sub.raw_mime.raw_mime).into_owned();
        self.sent_mimes.lock().unwrap().push(mime);
        Ok(SendResult {
            remote_message_id: Some("ooo-sent-1".to_owned()),
            remote_submission_id: sub.raw_mime.submission_id,
            held_until: None,
            sent_copy_filed: false,
        })
    }
}

#[tokio::test]
async fn ooo_service_all_four_server_backends_round_trip() {
    let account_id = AccountId::new_v7();
    let ctx = test_ctx(account_id);
    let now = Utc::now();
    let cfg = VacationResponderConfig {
        account_id,
        enabled: true,
        subject: "Out of Office".to_owned(),
        body_text: "Back Monday!".to_owned(),
        body_html: None,
        starts_at: Some(now - Duration::hours(1)),
        ends_at: Some(now + Duration::days(3)),
        contacts_only: true,
        internal_only: false,
        min_interval_days: 4,
        saved_at: now,
        own_addresses: vec!["alice@example.com".to_owned()],
        internal_domains: vec!["example.com".to_owned()],
    };

    // 1. JMAP VacationResponse
    let jmap_state: Arc<Mutex<Value>> = Arc::new(Mutex::new(json!({ "isEnabled": false })));
    let js = Arc::clone(&jmap_state);
    let jmap_srv = MockHttpServer::start(move |req| {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let method = body["methodCalls"][0][0].as_str().unwrap();
        let args = &body["methodCalls"][0][1];
        let cid = body["methodCalls"][0][2].as_str().unwrap();
        match method {
            "VacationResponse/set" => {
                *js.lock().unwrap() = args["update"]["singleton"].clone();
                MockResponse::json(
                    200,
                    &json!({ "methodResponses": [["VacationResponse/set", { "updated": { "singleton": null } }, cid]] }),
                )
            }
            "VacationResponse/get" => {
                let cur = js.lock().unwrap().clone();
                MockResponse::json(
                    200,
                    &json!({ "methodResponses": [["VacationResponse/get", { "list": [cur] }, cid]] }),
                )
            }
            _ => MockResponse::empty(404),
        }
    })
    .await;
    let mut jcfg = JmapSieveConfig::new(
        jmap_srv.base_url.join("/jmap").unwrap(),
        "acc1",
        HttpAuth::Bearer("t".to_owned()),
    );
    jcfg.transport = loopback_transport();
    let jmap_ooo = OooService::new(OooBackend::JmapVacation(Arc::new(JmapSieveDriver::new(
        jcfg,
    ))));
    assert_eq!(jmap_ooo.backend_kind(), OooBackendKind::JmapVacation);
    let store1 = MemStore::new().into_bundle();
    assert!(
        jmap_ooo
            .set_config(&store1, &ctx, &cfg, None)
            .await
            .unwrap()
    );
    let got_jmap = jmap_ooo.get_config(&store1, &ctx).await.unwrap().unwrap();
    assert!(got_jmap.enabled);
    assert_eq!(got_jmap.subject, "Out of Office");

    // 2. Gmail Vacation Settings
    let gmail_vac: Arc<Mutex<Value>> = Arc::new(Mutex::new(json!({})));
    let gv = Arc::clone(&gmail_vac);
    let gmail_srv = MockHttpServer::start(move |req| match req.method.as_str() {
        "PUT" => {
            *gv.lock().unwrap() = serde_json::from_slice(&req.body).unwrap();
            MockResponse::json(200, &gv.lock().unwrap())
        }
        "GET" => MockResponse::json(200, &gv.lock().unwrap()),
        _ => MockResponse::empty(404),
    })
    .await;
    let mut gcfg =
        GmailFiltersConfig::new(gmail_srv.base_url.clone(), HttpAuth::Bearer("g".to_owned()));
    gcfg.transport = loopback_transport();
    let gmail_ooo = OooService::new(OooBackend::GmailVacation(Arc::new(
        GmailFiltersDriver::new(gcfg),
    )));
    let store2 = MemStore::new().into_bundle();
    assert!(
        gmail_ooo
            .set_config(&store2, &ctx, &cfg, None)
            .await
            .unwrap()
    );
    let got_gmail = gmail_ooo.get_config(&store2, &ctx).await.unwrap().unwrap();
    assert!(got_gmail.enabled);
    assert!(got_gmail.contacts_only);
    assert_eq!(got_gmail.body_text, "Back Monday!");

    // 3. MS Graph Automatic Replies
    let graph_vac: Arc<Mutex<Value>> = Arc::new(Mutex::new(json!({ "status": "disabled" })));
    let grv = Arc::clone(&graph_vac);
    let graph_srv = MockHttpServer::start(move |req| match req.method.as_str() {
        "PATCH" => {
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            *grv.lock().unwrap() = v["automaticRepliesSetting"].clone();
            MockResponse::json(200, &v)
        }
        "GET" => MockResponse::json(200, &grv.lock().unwrap()),
        _ => MockResponse::empty(404),
    })
    .await;
    let mut mcfg =
        GraphRulesConfig::new(graph_srv.base_url.clone(), HttpAuth::Bearer("m".to_owned()));
    mcfg.transport = loopback_transport();
    let graph_ooo = OooService::new(OooBackend::GraphAutomaticReplies(Arc::new(
        GraphRulesDriver::new(mcfg),
    )));
    let store3 = MemStore::new().into_bundle();
    assert!(
        graph_ooo
            .set_config(&store3, &ctx, &cfg, None)
            .await
            .unwrap()
    );
    let got_graph = graph_ooo.get_config(&store3, &ctx).await.unwrap().unwrap();
    assert!(got_graph.enabled);
    assert!(got_graph.contacts_only);
    assert_eq!(got_graph.body_text, "Back Monday!");

    // 4. ManageSieve RFC 5230 vacation script synthesis
    let scripts: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let active: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let ms_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ms_port = ms_listener.local_addr().unwrap().port();
    let sc = Arc::clone(&scripts);
    let ac = Arc::clone(&active);
    let ms_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = ms_listener.accept().await {
            let sc = Arc::clone(&sc);
            let ac = Arc::clone(&ac);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let _ = reader
                    .get_mut()
                    .write_all(b"\"SIEVE\" \"vacation date relational\"\r\nOK\r\n")
                    .await;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    let resp = if cmd.starts_with("AUTHENTICATE") {
                        "OK\r\n".to_owned()
                    } else if cmd.starts_with("PUTSCRIPT") {
                        let start = cmd.rfind('{').unwrap() + 1;
                        let end = cmd.rfind('}').unwrap();
                        let len: usize = cmd[start..end].trim_end_matches('+').parse().unwrap();
                        let mut buf = vec![0u8; len];
                        let _ = reader.read_exact(&mut buf).await;
                        let mut crlf = String::new();
                        let _ = reader.read_line(&mut crlf).await;
                        sc.lock().unwrap().insert(
                            "corvus-vacation".to_owned(),
                            String::from_utf8_lossy(&buf).into_owned(),
                        );
                        "OK\r\n".to_owned()
                    } else if cmd.starts_with("SETACTIVE") {
                        *ac.lock().unwrap() = Some("corvus-vacation".to_owned());
                        "OK\r\n".to_owned()
                    } else if cmd == "LISTSCRIPTS" {
                        if sc.lock().unwrap().contains_key("corvus-vacation") {
                            "\"corvus-vacation\" ACTIVE\r\nOK\r\n".to_owned()
                        } else {
                            "OK\r\n".to_owned()
                        }
                    } else if cmd.starts_with("GETSCRIPT") {
                        let b = sc.lock().unwrap().get("corvus-vacation").cloned().unwrap();
                        format!("{{{}}}\r\n{b}\r\nOK\r\n", b.len())
                    } else {
                        let _ = reader.get_mut().write_all(b"OK\r\n").await;
                        break;
                    };
                    let _ = reader.get_mut().write_all(resp.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });

    let mut mscfg = ManageSieveConfig::new(
        "127.0.0.1",
        ms_port,
        ManageSieveAuth::Plain {
            username: "alice".to_owned(),
            password: "pw".to_owned(),
        },
    );
    mscfg.tls_mode = ManageSieveTlsMode::Plaintext;
    mscfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: None,
    };
    let ms_ooo = OooService::new(OooBackend::ManageSieveVacation(Arc::new(
        ManageSieveDriver::new(mscfg),
    )));
    let store4 = MemStore::new().into_bundle();
    assert!(ms_ooo.set_config(&store4, &ctx, &cfg, None).await.unwrap());
    let got_ms = ms_ooo.get_config(&store4, &ctx).await.unwrap().unwrap();
    assert!(got_ms.enabled);
    assert_eq!(got_ms.subject, "Out of Office");
    assert_eq!(got_ms.body_text, "Back Monday!");
    ms_srv.abort();
}

#[tokio::test]
async fn ooo_local_fallback_rfc3834_safety_dedup_cas_and_guardrail_gate() {
    let mem = MemStore::new();
    let storage = mem.into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = test_ctx(account_id);
    let now = Utc::now();

    let ooo = OooService::new(OooBackend::LocalFallback);
    let cfg = VacationResponderConfig {
        account_id,
        enabled: true,
        subject: "Away this week".to_owned(),
        body_text: "I am away until Monday.".to_owned(),
        body_html: None,
        starts_at: Some(now - Duration::hours(2)),
        ends_at: Some(now + Duration::days(5)),
        contacts_only: false,
        internal_only: false,
        min_interval_days: 3,
        saved_at: now,
        own_addresses: vec!["alice@example.com".to_owned()],
        internal_domains: vec!["example.com".to_owned()],
    };
    assert!(ooo.set_config(&storage, &ctx, &cfg, None).await.unwrap());
    // Stale CAS expected_saved_at MUST fail safely.
    assert!(!ooo.set_config(&storage, &ctx, &cfg, None).await.unwrap());

    let principal = make_principal(ActorKind::Automation, PermissionPreset::Full);
    let effective = full_effective_permissions();
    let dispatcher = RecordingOooDispatcher::default();

    // Verify RFC 3834 blocks list/bulk/auto-submitted/own-address/noreply/null-return-path!
    type UnsafeCase<'a> = (&'a str, Vec<(&'a str, &'a str)>, MessageCategory);
    let unsafe_cases: Vec<UnsafeCase<'_>> = vec![
        (
            "bob@partner.org",
            vec![("Auto-Submitted", "auto-replied")],
            MessageCategory::PersonalOrDirect,
        ),
        (
            "bob@partner.org",
            vec![("Precedence", "bulk")],
            MessageCategory::PersonalOrDirect,
        ),
        (
            "bob@partner.org",
            vec![("List-Id", "<dev.lists.org>")],
            MessageCategory::PersonalOrDirect,
        ),
        (
            "bob@partner.org",
            vec![("X-Auto-Response-Suppress", "OOF")],
            MessageCategory::PersonalOrDirect,
        ),
        (
            "bob@partner.org",
            vec![("Return-Path", "<>")],
            MessageCategory::PersonalOrDirect,
        ),
        (
            "alice@example.com",
            vec![],
            MessageCategory::PersonalOrDirect,
        ),
        (
            "noreply@service.org",
            vec![],
            MessageCategory::PersonalOrDirect,
        ),
        ("bob@partner.org", vec![], MessageCategory::MailingList),
    ];

    for (from_addr, hdrs, cat) in unsafe_cases {
        let mut msg = make_message(account_id, vec![], from_addr, "alice@example.com", "Hello");
        msg.signals.category = cat;
        let mut map = BTreeMap::new();
        for (k, v) in hdrs {
            map.insert(k.to_owned(), vec![v.to_owned()]);
        }
        let safety = evaluate_rfc3834_safety(&msg, &map, &["alice@example.com".to_owned()]);
        assert!(
            !safety.allowed,
            "expected RFC 3834 block for {from_addr} / {cat:?}"
        );

        let outcome = ooo
            .handle_inbound_local_fallback(
                &storage,
                &ctx,
                &principal,
                &effective,
                &LocalOooInboundRequest {
                    inbound_message: &msg,
                    headers: &map,
                    from_identity: EmailAddress::new("alice@example.com"),
                    own_addresses: &["alice@example.com".to_owned()],
                    internal_domains: &["example.com".to_owned()],
                    now,
                },
                Some(&dispatcher),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, LocalOooOutcome::SkippedUnsafe { .. }));
    }
    assert!(dispatcher.sent_mimes.lock().unwrap().is_empty());

    // Safe human sender -> passes GuardrailGate::verify_mail_outbound and stamps Auto-Submitted: auto-replied!
    let msg1 = make_message(
        account_id,
        vec![],
        "bob@partner.org",
        "alice@example.com",
        "Quick question",
    );
    let empty_hdrs = BTreeMap::new();
    let res1 = ooo
        .handle_inbound_local_fallback(
            &storage,
            &ctx,
            &principal,
            &effective,
            &LocalOooInboundRequest {
                inbound_message: &msg1,
                headers: &empty_hdrs,
                from_identity: EmailAddress::new("alice@example.com"),
                own_addresses: &["alice@example.com".to_owned()],
                internal_domains: &["example.com".to_owned()],
                now,
            },
            Some(&dispatcher),
        )
        .await
        .unwrap();
    assert!(matches!(res1, LocalOooOutcome::Dispatched(_)));
    {
        let mimes = dispatcher.sent_mimes.lock().unwrap();
        assert_eq!(mimes.len(), 1);
        assert!(mimes[0].contains("Auto-Submitted: auto-replied\r\n"));
    }

    // Second message from same sender within 3-day window -> deduplicated!
    let msg2 = make_message(
        account_id,
        vec![],
        "bob@partner.org",
        "alice@example.com",
        "Follow up",
    );
    let res2 = ooo
        .handle_inbound_local_fallback(
            &storage,
            &ctx,
            &principal,
            &effective,
            &LocalOooInboundRequest {
                inbound_message: &msg2,
                headers: &empty_hdrs,
                from_identity: EmailAddress::new("alice@example.com"),
                own_addresses: &["alice@example.com".to_owned()],
                internal_domains: &["example.com".to_owned()],
                now: now + Duration::days(1),
            },
            Some(&dispatcher),
        )
        .await
        .unwrap();
    assert!(matches!(res2, LocalOooOutcome::SkippedDeduplicated { .. }));

    // After 3-day window expires -> sends again!
    let msg3 = make_message(
        account_id,
        vec![],
        "bob@partner.org",
        "alice@example.com",
        "Checking in",
    );
    let res3 = ooo
        .handle_inbound_local_fallback(
            &storage,
            &ctx,
            &principal,
            &effective,
            &LocalOooInboundRequest {
                inbound_message: &msg3,
                headers: &empty_hdrs,
                from_identity: EmailAddress::new("alice@example.com"),
                own_addresses: &["alice@example.com".to_owned()],
                internal_domains: &["example.com".to_owned()],
                now: now + Duration::days(4),
            },
            Some(&dispatcher),
        )
        .await
        .unwrap();
    assert!(matches!(res3, LocalOooOutcome::Dispatched(_)));
    assert_eq!(dispatcher.sent_mimes.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn cloud_share_links_gdrive_onedrive_nextcloud_and_ssrf_guard() {
    let mem = MemStore::new();
    let storage = mem.into_bundle();
    let account_id = AccountId::new_v7();
    let ctx = test_ctx(account_id);
    let principal = make_principal(ActorKind::Human, PermissionPreset::Full);
    let effective = full_effective_permissions();

    // Helper to mint an authentic VerifiedOutbound<ShareLinkRequest> through GuardrailGate!
    let mint_witness = |filename: &str, password: Option<&str>| {
        let storage = storage.clone();
        let principal = principal.clone();
        let filename = filename.to_owned();
        let password = password.map(ToOwned::to_owned);
        async move {
            GuardrailGate::verify_share_link_outbound(
                &storage,
                &principal,
                account_id,
                &effective,
                ShareLinkRequest {
                    space_id: FileSpaceId::new_v7(),
                    node_id: FileNodeId::new_v7(),
                    filename,
                    expires_at: Some(Utc::now() + Duration::days(7)),
                    password,
                },
            )
            .await
            .unwrap()
        }
    };

    // 1. Google Drive (multi-chunk resumable upload + permissions create + revoke)
    let gdrive_chunks: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let gc = Arc::clone(&gdrive_chunks);
    let gdrive_srv = MockHttpServer::start(move |req| {
        if req.method == "POST" && req.path == "/upload/drive/v3/files" {
            let loc = format!("http://{}/session/up1", req.header("host").unwrap());
            return MockResponse::empty(200).with_header("Location", loc);
        }
        if req.method == "PUT" && req.path == "/session/up1" {
            let range = req.header("content-range").unwrap_or("").to_owned();
            let mut list = gc.lock().unwrap();
            list.push(range);
            if list.len() == 1 {
                return MockResponse::empty(308);
            }
            return MockResponse::json(
                200,
                &json!({ "id": "gd-file-9", "webViewLink": "https://drive.google.com/file/d/gd-file-9/view" }),
            );
        }
        if req.method == "POST" && req.path == "/drive/v3/files/gd-file-9/permissions" {
            return MockResponse::json(200, &json!({ "id": "perm-anyone" }));
        }
        if req.method == "DELETE" && req.path == "/drive/v3/files/gd-file-9/permissions/perm-anyone" {
            return MockResponse::empty(204);
        }
        MockResponse::empty(404)
    })
    .await;

    let mut gd_cfg = GoogleDriveConfig::new(
        gdrive_srv.base_url.clone(),
        HttpAuth::Bearer("gd-tok".to_owned()),
    );
    gd_cfg.chunk_size_bytes = 5;
    gd_cfg.transport = loopback_transport();
    let gdrive = GoogleDriveLinkProvider::new(gd_cfg);
    let gd_link = gdrive
        .upload_and_create_share_link(
            &ctx,
            mint_witness("deck.pdf", None).await,
            "application/pdf",
            Bytes::from_static(b"0123456789"),
        )
        .await
        .unwrap();
    assert_eq!(gd_link.provider, CloudShareProvider::GoogleDrive);
    assert_eq!(gd_link.id, "gd-file-9:perm-anyone");
    assert_eq!(gdrive_chunks.lock().unwrap().len(), 2);
    gdrive.revoke_share_link(&ctx, &gd_link.id).await.unwrap();

    // 2. OneDrive / SharePoint (createUploadSession + chunk PUT + createLink + revoke)
    let od_srv = MockHttpServer::start(move |req| {
        if req.method == "POST" && req.path.ends_with(":/createUploadSession") {
            let up = format!("http://{}/od-upload/sess1", req.header("host").unwrap());
            return MockResponse::json(200, &json!({ "uploadUrl": up }));
        }
        if req.method == "PUT" && req.path == "/od-upload/sess1" {
            return MockResponse::json(201, &json!({ "id": "od-item-7" }));
        }
        if req.method == "POST" && req.path == "/v1.0/me/drive/items/od-item-7/createLink" {
            return MockResponse::json(
                201,
                &json!({ "id": "od-perm-3", "link": { "webUrl": "https://1drv.ms/u/s!abc" } }),
            );
        }
        if req.method == "DELETE"
            && req.path == "/v1.0/me/drive/items/od-item-7/permissions/od-perm-3"
        {
            return MockResponse::empty(204);
        }
        MockResponse::empty(404)
    })
    .await;
    let mut od_cfg = OneDriveConfig::new(
        od_srv.base_url.clone(),
        HttpAuth::Bearer("od-tok".to_owned()),
    );
    od_cfg.transport = loopback_transport();
    let onedrive = OneDriveLinkProvider::new(od_cfg);
    let od_link = onedrive
        .upload_and_create_share_link(
            &ctx,
            mint_witness("archive.zip", Some("s3cr3t")).await,
            "application/zip",
            Bytes::from_static(b"zipbytes"),
        )
        .await
        .unwrap();
    assert_eq!(od_link.provider, CloudShareProvider::OneDrive);
    assert!(od_link.password_protected);
    assert_eq!(od_link.url, "https://1drv.ms/u/s!abc");
    onedrive.revoke_share_link(&ctx, &od_link.id).await.unwrap();

    // 3. Nextcloud / OwnCloud (WebDAV PUT + OCS Share API verifying OCS-APIRequest: true)
    let ocs_header_ok = Arc::new(Mutex::new(false));
    let ocs_flag = Arc::clone(&ocs_header_ok);
    let nc_srv = MockHttpServer::start(move |req| {
        if req.method == "PUT" && req.path == "/remote.php/dav/files/alice/Shares/report.pdf" {
            return MockResponse::empty(201);
        }
        if req.method == "POST" && req.path == "/ocs/v2.php/apps/files_sharing/api/v1/shares" {
            if req.header("ocs-apirequest") == Some("true") {
                *ocs_flag.lock().unwrap() = true;
            } else {
                return MockResponse::empty(400);
            }
            return MockResponse::json(
                200,
                &json!({
                    "ocs": {
                        "meta": { "statuscode": 200, "message": "OK" },
                        "data": { "id": 77, "url": "https://cloud.example/s/xyz77" }
                    }
                }),
            );
        }
        if req.method == "DELETE" && req.path == "/ocs/v2.php/apps/files_sharing/api/v1/shares/77" {
            return MockResponse::empty(200);
        }
        MockResponse::empty(404)
    })
    .await;

    let mut nc_cfg = NextcloudConfig::new(
        nc_srv.base_url.clone(),
        "alice",
        HttpAuth::Basic {
            username: "alice".to_owned(),
            password: "app-password".to_owned(),
        },
    );
    nc_cfg.target_folder = Some("Shares".to_owned());
    nc_cfg.transport = loopback_transport();
    let nextcloud = NextcloudLinkProvider::new(nc_cfg);
    let nc_link = nextcloud
        .upload_and_create_share_link(
            &ctx,
            mint_witness("report.pdf", Some("pass123")).await,
            "application/pdf",
            Bytes::from_static(b"%PDF-1.7"),
        )
        .await
        .unwrap();
    assert!(
        *ocs_header_ok.lock().unwrap(),
        "OCS-APIRequest: true must be sent"
    );
    assert_eq!(nc_link.provider, CloudShareProvider::Nextcloud);
    assert_eq!(nc_link.id, "77");
    assert_eq!(nc_link.url, "https://cloud.example/s/xyz77");
    nextcloud
        .revoke_share_link(&ctx, &nc_link.id)
        .await
        .unwrap();

    // 4. Default RuntimeSsrf MUST block loopback SSRF targets!
    let mut ssrf_cfg = NextcloudConfig::new(
        nc_srv.base_url.clone(),
        "alice",
        HttpAuth::Bearer("t".to_owned()),
    );
    ssrf_cfg.transport = RulesHttpTransport::RuntimeSsrf;
    let ssrf_err = NextcloudLinkProvider::new(ssrf_cfg)
        .upload_and_create_share_link(
            &ctx,
            mint_witness("blocked.txt", None).await,
            "text/plain",
            Bytes::from_static(b"hi"),
        )
        .await
        .unwrap_err();
    assert!(
        ssrf_err.to_string().contains("SSRF"),
        "expected SSRF block on loopback URL, got: {ssrf_err}"
    );
}
