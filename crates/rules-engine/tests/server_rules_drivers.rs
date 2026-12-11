#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use core_model::{AccountId, RuleAction, RuleCondition, RuleField, RuleOp};
use engine::ServerRulesDriver;
use rules_engine::{
    GmailFiltersConfig, GmailFiltersDriver, GraphRulesConfig, GraphRulesDriver, HttpAuth,
    JmapSieveConfig, JmapSieveDriver, ManageSieveAuth, ManageSieveConfig, ManageSieveDriver,
    ManageSieveTlsMode, ManageSieveTransport,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use common::{MockHttpServer, MockResponse, loopback_transport, make_rule, test_ctx};

#[derive(Default)]
struct MockManageSieveState {
    scripts: HashMap<String, String>,
    active: Option<String>,
    auth_seen: Vec<String>,
}

async fn run_ms_session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    state: Arc<Mutex<MockManageSieveState>>,
    advertise_starttls: bool,
) {
    let mut reader = BufReader::new(stream);
    let banner = if advertise_starttls {
        "\"IMPLEMENTATION\" \"CorvusMock\"\r\n\"SASL\" \"PLAIN XOAUTH2\"\r\n\"SIEVE\" \"fileinto imap4flags copy vacation\"\r\n\"STARTTLS\"\r\nOK \"Ready\"\r\n"
    } else {
        "\"IMPLEMENTATION\" \"CorvusMock\"\r\n\"SASL\" \"PLAIN XOAUTH2\"\r\n\"SIEVE\" \"fileinto imap4flags copy vacation\"\r\nOK \"Ready\"\r\n"
    };
    if reader.get_mut().write_all(banner.as_bytes()).await.is_err() {
        return;
    }
    let _ = reader.get_mut().flush().await;

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let cmd = line.trim();
        let upper = cmd.to_ascii_uppercase();

        let reply = if upper.starts_with("AUTHENTICATE ") {
            state.lock().unwrap().auth_seen.push(cmd.to_owned());
            "OK \"Authenticated\"\r\n".to_owned()
        } else if upper == "LISTSCRIPTS" {
            let s = state.lock().unwrap();
            let mut out = String::new();
            for name in s.scripts.keys() {
                if s.active.as_deref() == Some(name.as_str()) {
                    out.push_str(&format!("\"{name}\" ACTIVE\r\n"));
                } else {
                    out.push_str(&format!("\"{name}\"\r\n"));
                }
            }
            out.push_str("OK\r\n");
            out
        } else if upper.starts_with("HAVESPACE ") {
            "OK\r\n".to_owned()
        } else if upper.starts_with("CHECKSCRIPT ") {
            let lit_len = extract_literal_len(cmd).unwrap_or(0);
            let mut buf = vec![0u8; lit_len];
            let _ = reader.read_exact(&mut buf).await;
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf).await;
            let script = String::from_utf8_lossy(&buf);
            if script.contains("SYNTAX_ERROR") {
                "NO \"line 1: invalid sieve token\"\r\n".to_owned()
            } else {
                "OK\r\n".to_owned()
            }
        } else if upper.starts_with("PUTSCRIPT ") {
            let name = extract_first_quoted(cmd).unwrap_or_default();
            let lit_len = extract_literal_len(cmd).unwrap_or(0);
            let mut buf = vec![0u8; lit_len];
            let _ = reader.read_exact(&mut buf).await;
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf).await;
            state
                .lock()
                .unwrap()
                .scripts
                .insert(name, String::from_utf8_lossy(&buf).into_owned());
            "OK\r\n".to_owned()
        } else if upper.starts_with("GETSCRIPT ") {
            let name = extract_first_quoted(cmd).unwrap_or_default();
            let body = state.lock().unwrap().scripts.get(&name).cloned();
            match body {
                Some(b) => format!("{{{}}}\r\n{b}\r\nOK\r\n", b.len()),
                None => "NO (NONEXISTENT) \"No such script\"\r\n".to_owned(),
            }
        } else if upper.starts_with("SETACTIVE ") {
            let name = extract_first_quoted(cmd).unwrap_or_default();
            state.lock().unwrap().active = (!name.is_empty()).then_some(name);
            "OK\r\n".to_owned()
        } else if upper.starts_with("DELETESCRIPT ") {
            let name = extract_first_quoted(cmd).unwrap_or_default();
            let removed = state.lock().unwrap().scripts.remove(&name).is_some();
            if removed {
                "OK\r\n".to_owned()
            } else {
                "NO (NONEXISTENT) \"No such script\"\r\n".to_owned()
            }
        } else if upper == "LOGOUT" {
            let _ = reader.get_mut().write_all(b"OK \"Bye\"\r\n").await;
            let _ = reader.get_mut().flush().await;
            break;
        } else {
            "NO \"Unknown command\"\r\n".to_owned()
        };

        if reader.get_mut().write_all(reply.as_bytes()).await.is_err() {
            break;
        }
        let _ = reader.get_mut().flush().await;
    }
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let start = s.find('"')? + 1;
    let end = start + s[start..].find('"')?;
    Some(s[start..end].to_owned())
}

fn extract_literal_len(s: &str) -> Option<usize> {
    let start = s.rfind('{')? + 1;
    let end = start + s[start..].find('}')?;
    s[start..end].trim_end_matches('+').parse().ok()
}

#[tokio::test]
async fn managesieve_rfc5804_raw_api_and_rule_offload() {
    let state = Arc::new(Mutex::new(MockManageSieveState::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let st = Arc::clone(&state);
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(run_ms_session(stream, Arc::clone(&st), false));
        }
    });

    let account_id = AccountId::new_v7();
    let ctx = test_ctx(account_id);
    let mut cfg = ManageSieveConfig::new(
        "127.0.0.1",
        port,
        ManageSieveAuth::XOAuth2 {
            username: "alice@example.com".to_owned(),
            access_token: "ya29.test-token".to_owned(),
        },
    );
    cfg.tls_mode = ManageSieveTlsMode::Plaintext;
    cfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: None,
    };
    let driver = ManageSieveDriver::new(cfg);

    // Raw Sieve CRUD + CHECKSCRIPT + HAVESPACE
    assert!(driver.have_space(&ctx, "user", 512).await.unwrap());
    assert!(driver.check_script(&ctx, "keep;").await.unwrap().valid);
    assert!(
        !driver
            .check_script(&ctx, "SYNTAX_ERROR")
            .await
            .unwrap()
            .valid
    );

    driver.put_script(&ctx, "user", "keep;").await.unwrap();
    driver.set_active(&ctx, Some("user")).await.unwrap();
    assert_eq!(driver.get_script(&ctx, "user").await.unwrap(), "keep;");

    let scripts = driver.list_scripts(&ctx).await.unwrap();
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].active);

    // ServerRulesDriver::sync_server_rules + list_server_rules
    let rule = make_rule(
        account_id,
        "Archive receipts",
        1,
        vec![RuleCondition {
            field: RuleField::Subject,
            op: RuleOp::Contains,
            value: "Receipt".to_owned(),
            case_sensitive: false,
        }],
        vec![RuleAction::MarkRead, RuleAction::Archive],
        true,
    );
    let mirrors = driver
        .sync_server_rules(&ctx, std::slice::from_ref(&rule))
        .await
        .unwrap();
    assert_eq!(mirrors.len(), 1);
    assert_eq!(mirrors[0].rule_id, rule.id);

    let listed = driver.list_server_rules(&ctx).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].rule_id, rule.id);

    driver.delete_script(&ctx, "user").await.unwrap();
    assert!(
        state
            .lock()
            .unwrap()
            .auth_seen
            .iter()
            .any(|a| a.contains("XOAUTH2"))
    );

    server.abort();
}

#[tokio::test]
async fn managesieve_starttls_upgrade_and_cve_2021_3618_injection_guard() {
    // 1. Verify CVE-2021-3618 pre-STARTTLS buffer injection fails closed immediately.
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_port = bad_listener.local_addr().unwrap().port();
    let bad_server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = bad_listener.accept().await {
            let _ = stream
                .write_all(b"\"IMPLEMENTATION\" \"MitmMock\"\r\n\"STARTTLS\"\r\nOK\r\n")
                .await;
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf).await;
            // Inject trailing plaintext bytes in the exact same segment as STARTTLS OK!
            let _ = stream
                .write_all(b"OK \"Begin TLS\"\r\nNO \"INJECTED_BY_MITM\"\r\n")
                .await;
            let _ = stream.flush().await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    });

    let account_id = AccountId::new_v7();
    let ctx = test_ctx(account_id);
    let mut bad_cfg = ManageSieveConfig::new(
        "127.0.0.1",
        bad_port,
        ManageSieveAuth::Plain {
            username: "u".to_owned(),
            password: "p".to_owned(),
        },
    );
    bad_cfg.tls_mode = ManageSieveTlsMode::StartTls;
    bad_cfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: None,
    };
    let err = ManageSieveDriver::new(bad_cfg)
        .list_scripts(&ctx)
        .await
        .unwrap_err();
    let err_str = err.to_string();
    assert!(
        err_str.contains("pre-STARTTLS command injection") || err_str.contains("CVE-2021-3618"),
        "expected CVE-2021-3618 pre-STARTTLS injection guard error, got: {err_str}"
    );
    bad_server.abort();

    // 2. Verify clean STARTTLS upgrade succeeds over real ephemeral rustls cert.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_pem = cert.cert.pem();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls_pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_tls_cfg));

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(MockManageSieveState::default()));
    let st = Arc::clone(&state);
    let tls_server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = tls_listener.accept().await {
            let _ = stream
                .write_all(b"\"IMPLEMENTATION\" \"TlsMock\"\r\n\"STARTTLS\"\r\nOK\r\n")
                .await;
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(b"OK \"Begin TLS\"\r\n").await;
            let _ = stream.flush().await;
            if let Ok(tls_stream) = acceptor.accept(stream).await {
                run_ms_session(tls_stream, st, false).await;
            }
        }
    });

    let tls_opts = runtime_net::TlsOptions::new().with_custom_ca_pem(cert_pem.into_bytes());
    let connector = runtime_net::build_tls_connector(&tls_opts).unwrap();
    let mut ok_cfg = ManageSieveConfig::new(
        "localhost",
        tls_port,
        ManageSieveAuth::Plain {
            username: "alice".to_owned(),
            password: "secret".to_owned(),
        },
    );
    ok_cfg.tls_mode = ManageSieveTlsMode::StartTls;
    ok_cfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: Some(connector),
    };
    let caps = ManageSieveDriver::new(ok_cfg)
        .server_capabilities(&ctx)
        .await
        .unwrap();
    assert_eq!(caps.implementation.as_deref(), Some("CorvusMock"));
    assert!(caps.sieve_extensions.contains(&"fileinto".to_owned()));
    tls_server.abort();
}

#[tokio::test]
async fn jmap_sieve_rfc9661_validate_set_and_activate() {
    let blobs: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let activated: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let blobs_srv = Arc::clone(&blobs);
    let act_srv = Arc::clone(&activated);

    let server = MockHttpServer::start(move |req| {
        if req.method == "POST" && req.path.starts_with("/upload/") {
            let id = format!("blob-{}", blobs_srv.lock().unwrap().len() + 1);
            blobs_srv
                .lock()
                .unwrap()
                .insert(id.clone(), req.body_str());
            return MockResponse::json(200, &json!({ "blobId": id }));
        }
        if req.method == "GET" && req.path.starts_with("/download/") {
            let blob_id = req.path.split('/').nth(3).unwrap_or("");
            let content = blobs_srv
                .lock()
                .unwrap()
                .get(blob_id)
                .cloned()
                .unwrap_or_default();
            return MockResponse::text(200, content);
        }
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let call = &body["methodCalls"][0];
        let method = call[0].as_str().unwrap();
        let args = &call[1];
        let call_id = call[2].as_str().unwrap();

        match method {
            "SieveScript/validate" => MockResponse::json(
                200,
                &json!({
                    "methodResponses": [[
                        "SieveScript/validate",
                        { "accountId": args["accountId"], "error": null },
                        call_id
                    ]]
                }),
            ),
            "SieveScript/get" => {
                let is_active = act_srv.lock().unwrap().is_some();
                let list = if is_active {
                    json!([{ "id": "scr-1", "name": "corvus-managed", "blobId": "blob-1", "isActive": true }])
                } else {
                    json!([])
                };
                MockResponse::json(
                    200,
                    &json!({
                        "methodResponses": [[
                            "SieveScript/get",
                            { "accountId": args["accountId"], "list": list },
                            call_id
                        ]]
                    }),
                )
            }
            "SieveScript/set" => {
                if let Some(act) = args.get("onSuccessActivateScript").and_then(Value::as_str) {
                    *act_srv.lock().unwrap() = Some(act.to_owned());
                }
                MockResponse::json(
                    200,
                    &json!({
                        "methodResponses": [[
                            "SieveScript/set",
                            {
                                "accountId": args["accountId"],
                                "created": { "corvus_new": { "id": "scr-1" } }
                            },
                            call_id
                        ]]
                    }),
                )
            }
            _ => MockResponse::empty(404),
        }
    })
    .await;

    let account_id = AccountId::new_v7();
    let ctx = test_ctx(account_id);
    let mut cfg = JmapSieveConfig::new(
        server.base_url.join("/jmap/api").unwrap(),
        "u123",
        HttpAuth::Bearer("jmap-token".to_owned()),
    );
    cfg.upload_url = Some(format!("{}upload/{{accountId}}/", server.base_url));
    cfg.download_url = Some(format!(
        "{}download/{{accountId}}/{{blobId}}",
        server.base_url
    ));
    cfg.transport = loopback_transport();

    let driver = JmapSieveDriver::new(cfg);
    let rule = make_rule(
        account_id,
        "Star VIP",
        5,
        vec![RuleCondition {
            field: RuleField::From,
            op: RuleOp::Contains,
            value: "ceo@example.com".to_owned(),
            case_sensitive: false,
        }],
        vec![RuleAction::Star],
        false,
    );

    let mirrors = driver
        .sync_server_rules(&ctx, std::slice::from_ref(&rule))
        .await
        .unwrap();
    assert_eq!(mirrors.len(), 1);
    assert_eq!(mirrors[0].rule_id, rule.id);
    assert_eq!(activated.lock().unwrap().as_deref(), Some("#corvus_new"));

    let listed = driver.list_server_rules(&ctx).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].rule_id, rule.id);
}

#[tokio::test]
async fn gmail_filters_and_graph_rules_mock_servers() {
    // 1. Gmail Filters Mock Server
    let gmail_store: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let gs = Arc::clone(&gmail_store);
    let gmail_srv =
        MockHttpServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/gmail/v1/users/me/settings/filters") => {
                MockResponse::json(200, &json!({ "filter": *gs.lock().unwrap() }))
            }
            ("POST", "/gmail/v1/users/me/settings/filters") => {
                let mut v: Value = serde_json::from_slice(&req.body).unwrap();
                let mut list = gs.lock().unwrap();
                let id = format!("gf-{}", list.len() + 1);
                v["id"] = json!(id);
                list.push(v.clone());
                MockResponse::json(200, &v)
            }
            ("DELETE", p) if p.starts_with("/gmail/v1/users/me/settings/filters/") => {
                let id = p.rsplit('/').next().unwrap();
                gs.lock().unwrap().retain(|item| item["id"] != id);
                MockResponse::empty(204)
            }
            _ => MockResponse::empty(404),
        })
        .await;

    let account_id = AccountId::new_v7();
    let ctx = test_ctx(account_id);
    let mut gcfg = GmailFiltersConfig::new(
        gmail_srv.base_url.clone(),
        HttpAuth::Bearer("g-tok".to_owned()),
    );
    gcfg.transport = loopback_transport();
    let gmail_driver = GmailFiltersDriver::new(gcfg);

    let r = make_rule(
        account_id,
        "Auto archive newsletters",
        10,
        vec![RuleCondition {
            field: RuleField::From,
            op: RuleOp::Contains,
            value: "news@example.com".to_owned(),
            case_sensitive: false,
        }],
        vec![RuleAction::Archive, RuleAction::MarkRead],
        false,
    );
    let mirrors = gmail_driver
        .sync_server_rules(&ctx, std::slice::from_ref(&r))
        .await
        .unwrap();
    assert_eq!(mirrors.len(), 1);
    assert_eq!(mirrors[0].remote_rule_id, "gf-1");
    // Second sync is idempotent (reuses gf-1).
    let mirrors2 = gmail_driver
        .sync_server_rules(&ctx, std::slice::from_ref(&r))
        .await
        .unwrap();
    assert_eq!(mirrors2[0].remote_rule_id, "gf-1");
    gmail_driver.delete_filter(&ctx, "gf-1").await.unwrap();
    assert!(
        gmail_driver
            .list_server_rules(&ctx)
            .await
            .unwrap()
            .is_empty()
    );

    // 2. Microsoft Graph Message Rules Mock Server
    let graph_store: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let gr = Arc::clone(&graph_store);
    let graph_srv =
        MockHttpServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1.0/me/mailFolders/inbox/messageRules") => {
                MockResponse::json(200, &json!({ "value": *gr.lock().unwrap() }))
            }
            ("POST", "/v1.0/me/mailFolders/inbox/messageRules") => {
                let mut v: Value = serde_json::from_slice(&req.body).unwrap();
                let mut list = gr.lock().unwrap();
                let id = format!("gr-{}", list.len() + 1);
                v["id"] = json!(id);
                list.push(v.clone());
                MockResponse::json(201, &v)
            }
            ("PATCH", p) if p.starts_with("/v1.0/me/mailFolders/inbox/messageRules/") => {
                let id = p.rsplit('/').next().unwrap();
                let patch: Value = serde_json::from_slice(&req.body).unwrap();
                let mut list = gr.lock().unwrap();
                if let Some(entry) = list.iter_mut().find(|e| e["id"] == id) {
                    *entry = patch;
                    entry["id"] = json!(id);
                }
                MockResponse::json(200, &json!({ "id": id }))
            }
            ("DELETE", p) if p.starts_with("/v1.0/me/mailFolders/inbox/messageRules/") => {
                let id = p.rsplit('/').next().unwrap();
                gr.lock().unwrap().retain(|item| item["id"] != id);
                MockResponse::empty(204)
            }
            _ => MockResponse::empty(404),
        })
        .await;

    let mut mcfg = GraphRulesConfig::new(
        graph_srv.base_url.clone(),
        HttpAuth::Bearer("ms-tok".to_owned()),
    );
    mcfg.transport = loopback_transport();
    let graph_driver = GraphRulesDriver::new(mcfg);

    let g_mirrors = graph_driver
        .sync_server_rules(&ctx, std::slice::from_ref(&r))
        .await
        .unwrap();
    assert_eq!(g_mirrors.len(), 1);
    assert_eq!(g_mirrors[0].remote_rule_id, "gr-1");
    // Second sync PATCHes existing rule by displayName instead of duplicating.
    let g_mirrors2 = graph_driver.sync_server_rules(&ctx, &[r]).await.unwrap();
    assert_eq!(g_mirrors2[0].remote_rule_id, "gr-1");
    assert_eq!(graph_store.lock().unwrap().len(), 1);
    graph_driver.delete_rule(&ctx, "gr-1").await.unwrap();
    assert!(
        graph_driver
            .list_server_rules(&ctx)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn managesieve_rejects_oversized_literal_without_allocating() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream
                .write_all(b"\"IMPLEMENTATION\" \"Huge\"\r\nOK\r\n")
                .await;
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(b"OK\r\n").await;
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(b"{99999999}\r\n").await;
            let _ = stream.flush().await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    });

    let ctx = test_ctx(AccountId::new_v7());
    let mut cfg = ManageSieveConfig::new(
        "127.0.0.1",
        port,
        ManageSieveAuth::Plain {
            username: "u".to_owned(),
            password: "p".to_owned(),
        },
    );
    cfg.tls_mode = ManageSieveTlsMode::Plaintext;
    cfg.transport = ManageSieveTransport::DirectTcp {
        tls_connector: None,
    };
    let err = ManageSieveDriver::new(cfg)
        .get_script(&ctx, "huge")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("byte limit"),
        "expected bounded literal rejection, got: {err}"
    );
    srv.abort();
}
