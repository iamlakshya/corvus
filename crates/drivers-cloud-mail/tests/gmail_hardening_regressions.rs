#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Regression tests for Gmail OAuth grant_ceiling fail-closed/sync, endpoint
//! policy enforcement, profile verification isolation, ingest signal preservation,
//! batched thread rebuilds, empty thread deletion, and multi-page rebuild pagination.

mod common;

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration as ChronoDuration, Utc};
use core_model::{
    AccountId, AccountStatus, BindingId, ConnectedAccount, EndpointBinding, MessageId,
    MessageSignals, PermissionPreset, PermissionSet, PolicyLayer, ProtocolKind, ResourceDomain,
    VerificationCode,
};
use drivers_cloud_mail::{
    GMAIL_SCOPE_MODIFY, GMAIL_SCOPE_READONLY, GmailConfig, GmailOAuthCredentials, GmailRestDriver,
    GmailSyncCursor, HttpTransport, VaultBackedGoogleTokenBackend, gmail_scopes_to_grant_ceiling,
    prepare_google_oauth_start_with_policy, seal_gmail_credentials,
    verify_gmail_credentials_and_profile,
};
use engine::{CorvusEngine, DriverCtx, DriverRegistry, MailDriver};
use runtime_net::{OAuthEndpointPolicy, OAuthTokenGrant, TokenRefreshBackend};
use storage_core::{LocatorKind, ThreadListFilter};

use common::{
    MinimalInMemoryStorage, MockHttpServer, MockResponse, make_http_client, make_runtime,
    make_token_broker,
};

#[test]
fn gmail_scopes_to_grant_ceiling_fails_closed_on_empty_or_blank_scopes() {
    assert_eq!(gmail_scopes_to_grant_ceiling(&[]), PermissionSet::empty());
    assert_eq!(
        gmail_scopes_to_grant_ceiling(&["   ".to_owned(), String::new()]),
        PermissionSet::empty()
    );

    let ro = gmail_scopes_to_grant_ceiling(&[GMAIL_SCOPE_READONLY.to_owned()]);
    assert!(ro.contains(PermissionSet::MAIL_READ));
    assert!(!ro.contains(PermissionSet::MAIL_SEND));
    assert!(!ro.contains(PermissionSet::MAIL_PURGE));

    let modify = gmail_scopes_to_grant_ceiling(&[GMAIL_SCOPE_MODIFY.to_owned()]);
    assert!(modify.contains(PermissionSet::MAIL_READ | PermissionSet::MAIL_SEND));
    assert!(!modify.contains(PermissionSet::MAIL_PURGE));
}

#[test]
fn prepare_google_oauth_start_with_policy_enforces_https_or_loopback() {
    let err = prepare_google_oauth_start_with_policy(
        "cid",
        "http://127.0.0.1:8080/cb",
        &[],
        None,
        Some("http://127.0.0.1:9000/auth"),
        OAuthEndpointPolicy::HttpsOnly,
    )
    .expect_err("HttpsOnly must reject http:// loopback authorization endpoint");
    assert!(err.to_string().contains("https"));

    let loopback_ok = prepare_google_oauth_start_with_policy(
        "cid",
        "http://127.0.0.1:8080/cb",
        &[],
        Some("alice@gmail.com"),
        Some("http://127.0.0.1:9000/auth"),
        OAuthEndpointPolicy::AllowLoopbackHttp,
    )
    .expect("AllowLoopbackHttp must accept loopback http:// authorization endpoint");
    assert!(
        loopback_ok
            .authorization_url
            .starts_with("http://127.0.0.1:9000/auth?")
    );

    let non_loopback_err = prepare_google_oauth_start_with_policy(
        "cid",
        "http://127.0.0.1:8080/cb",
        &[],
        None,
        Some("http://evil.example.com/auth"),
        OAuthEndpointPolicy::AllowLoopbackHttp,
    )
    .expect_err("AllowLoopbackHttp must still reject non-loopback http:// endpoints");
    assert!(non_loopback_err.to_string().contains("loopback"));
}

#[tokio::test]
async fn verify_gmail_credentials_and_profile_does_not_persist_or_register_driver() {
    let server = MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/users/me/profile") => MockResponse::json(
            200,
            serde_json::json!({
                "emailAddress": "alice@gmail.com",
                "historyId": "9001"
            }),
        ),
        _ => MockResponse::empty(404),
    })
    .await;

    let store = MinimalInMemoryStorage::new();
    let drivers = Arc::new(DriverRegistry::new());
    let engine = CorvusEngine::new(store.into_bundle(), Arc::clone(&drivers), make_runtime());
    let account_id = AccountId::new_v7();
    let grant = OAuthTokenGrant::from_raw(
        "ya29.ephemeral-verify",
        Utc::now() + ChronoDuration::hours(1),
        Some(GMAIL_SCOPE_MODIFY),
        None,
    );

    let profile = verify_gmail_credentials_and_profile(
        &engine,
        account_id,
        &server.base_url(),
        "me",
        Some(grant),
        HttpTransport::Custom(make_http_client()),
    )
    .await
    .unwrap();
    assert_eq!(profile.email_address, "alice@gmail.com");
    assert_eq!(profile.history_id, "9001");

    assert!(
        engine
            .storage()
            .accounts
            .list_bindings_for_account(account_id)
            .await
            .unwrap()
            .is_empty(),
        "verification must not persist endpoint bindings"
    );
    assert!(
        drivers.account_drivers(account_id).is_none(),
        "verification must not register a live driver"
    );
}

#[tokio::test]
async fn refresh_token_updates_account_grant_ceiling_on_scope_rotation() {
    let oauth_server =
        MockHttpServer::start(|req| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/token") => MockResponse::json(
                200,
                serde_json::json!({
                    "access_token": "ya29.downgraded",
                    "expires_in": 3600,
                    "scope": GMAIL_SCOPE_READONLY,
                    "token_type": "Bearer"
                }),
            ),
            _ => MockResponse::empty(404),
        })
        .await;

    let store = MinimalInMemoryStorage::new();
    let bundle = store.into_bundle();
    let account_id = AccountId::new_v7();
    let now = Utc::now();
    let account = ConnectedAccount {
        id: account_id,
        display_name: "Gmail User".to_owned(),
        primary_email: "alice@gmail.com".to_owned(),
        provider_hint: Some("gmail".to_owned()),
        status: AccountStatus::Active,
        policy: PolicyLayer::from_preset(PermissionPreset::Standard),
        grant_ceiling: gmail_scopes_to_grant_ceiling(&[GMAIL_SCOPE_MODIFY.to_owned()]),
        profile_ids: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    bundle.accounts.upsert_account(&account).await.unwrap();

    let creds = GmailOAuthCredentials {
        client_id: "cid".to_owned(),
        client_secret: Some("csec".to_owned()),
        refresh_token: "rt-1".to_owned(),
        token_endpoint: format!("{}/token", oauth_server.base_url()),
        user_id: "me".to_owned(),
        granted_scopes: vec![GMAIL_SCOPE_MODIFY.to_owned()],
    };
    let cred_ref = seal_gmail_credentials(bundle.vault.as_ref(), account_id, &creds)
        .await
        .unwrap();
    bundle
        .accounts
        .upsert_binding(&EndpointBinding {
            id: BindingId::new_v7(),
            account_id,
            domain: ResourceDomain::Mail,
            protocol: ProtocolKind::GmailRest,
            endpoint_url: "https://gmail.googleapis.com/gmail/v1".to_owned(),
            port: None,
            use_tls: true,
            credential_ref: Some(cred_ref),
            proxy_id: None,
            quirk_profile: Some("gmail".to_owned()),
            enabled: true,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let backend = VaultBackedGoogleTokenBackend::new(
        account_id,
        bundle.clone(),
        make_runtime(),
        HttpTransport::Custom(make_http_client()),
    );
    let grant = backend
        .refresh_token(&account_id.to_string(), "gmail.googleapis.com")
        .await
        .unwrap();
    assert_eq!(grant.access_token, "ya29.downgraded");

    let updated_acc = bundle
        .accounts
        .get_account(account_id)
        .await
        .unwrap()
        .unwrap();
    assert!(updated_acc.grant_ceiling.contains(PermissionSet::MAIL_READ));
    assert!(!updated_acc.grant_ceiling.contains(PermissionSet::MAIL_SEND));
}

#[tokio::test]
async fn gmail_ingest_preserves_signals_batches_thread_rebuilds_deletes_empty_threads_and_paginates()
 {
    let raw_msg1 = URL_SAFE_NO_PAD.encode(
        b"From: sender@example.com\r\nTo: alice@example.com\r\nSubject: OTP\r\nMessage-ID: <g1@example.com>\r\n\r\nCode 123456",
    );
    let raw_msg2 = URL_SAFE_NO_PAD.encode(
        b"From: sender@example.com\r\nTo: alice@example.com\r\nSubject: Re: OTP\r\nMessage-ID: <g2@example.com>\r\nIn-Reply-To: <g1@example.com>\r\n\r\nFollowup",
    );
    let raw_msg3 = URL_SAFE_NO_PAD.encode(
        b"From: sender@example.com\r\nTo: alice@example.com\r\nSubject: Re: OTP\r\nMessage-ID: <g3@example.com>\r\nIn-Reply-To: <g1@example.com>\r\n\r\nThird",
    );

    let phase = Arc::new(Mutex::new(0usize));
    let phase_srv = Arc::clone(&phase);
    let server = MockHttpServer::start(move |req| {
        let cur_phase = *phase_srv.lock().unwrap();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/users/me/profile") => MockResponse::json(
                200,
                serde_json::json!({
                    "emailAddress": "alice@example.com",
                    "historyId": match cur_phase {
                        0 => "100",
                        1 => "101",
                        _ => "102",
                    }
                }),
            ),
            ("GET", "/users/me/labels") => MockResponse::json(
                200,
                serde_json::json!({
                    "labels": [{"id": "INBOX", "name": "INBOX", "type": "system"}]
                }),
            ),
            ("GET", "/users/me/messages") => MockResponse::json(
                200,
                serde_json::json!({
                    "messages": [
                        {"id": "gm1", "threadId": "gt1"},
                        {"id": "gm2", "threadId": "gt1"},
                        {"id": "gm3", "threadId": "gt1"}
                    ]
                }),
            ),
            ("GET", "/users/me/messages/gm1") => MockResponse::json(
                200,
                serde_json::json!({
                    "id": "gm1",
                    "threadId": "gt1",
                    "labelIds": if cur_phase == 0 { vec!["INBOX", "UNREAD"] } else { vec!["INBOX"] },
                    "snippet": "Code 123456",
                    "internalDate": "1735080000000",
                    "raw": raw_msg1,
                }),
            ),
            ("GET", "/users/me/messages/gm2") => MockResponse::json(
                200,
                serde_json::json!({
                    "id": "gm2",
                    "threadId": "gt1",
                    "labelIds": ["INBOX"],
                    "snippet": "Followup",
                    "internalDate": "1735080060000",
                    "raw": raw_msg2,
                }),
            ),
            ("GET", "/users/me/messages/gm3") => MockResponse::json(
                200,
                serde_json::json!({
                    "id": "gm3",
                    "threadId": "gt1",
                    "labelIds": ["INBOX"],
                    "snippet": "Third",
                    "internalDate": "1735080120000",
                    "raw": raw_msg3,
                }),
            ),
            ("GET", "/users/me/history") if cur_phase == 1 => MockResponse::json(
                200,
                serde_json::json!({
                    "historyId": "101",
                    "history": [{
                        "id": "101",
                        "labelsRemoved": [{
                            "message": {"id": "gm1", "threadId": "gt1"},
                            "labelIds": ["UNREAD"]
                        }]
                    }]
                }),
            ),
            ("GET", "/users/me/history") => MockResponse::json(
                200,
                serde_json::json!({
                    "historyId": "102",
                    "history": [{
                        "id": "102",
                        "messagesDeleted": [
                            {"message": {"id": "gm1", "threadId": "gt1"}},
                            {"message": {"id": "gm2", "threadId": "gt1"}},
                            {"message": {"id": "gm3", "threadId": "gt1"}}
                        ]
                    }]
                }),
            ),
            _ => MockResponse::empty(404),
        }
    })
    .await;

    // Force list_messages page size = 2 so a 3-message thread exercises multi-page pagination.
    let store = MinimalInMemoryStorage::new_with_page_size(Some(2));
    let bundle = store.into_bundle();
    let (_oauth, broker) = make_token_broker("gmail");
    let config = GmailConfig::new("acc-ingest").with_base_url(server.base_url());
    let driver = GmailRestDriver::with_http_client(config, broker, make_http_client())
        .unwrap()
        .with_storage(bundle.clone());
    let account_id = AccountId::new_v7();
    let ctx = DriverCtx::new(account_id, make_runtime());

    // Phase 0: initial full sync ingests all 3 messages into one thread and rebuilds it ONCE.
    let batch0 = driver.sync_delta(&ctx, None).await.unwrap();
    let cursor0 = GmailSyncCursor::parse(batch0.next_checkpoint.as_deref().unwrap()).unwrap();
    assert_eq!(cursor0.history_id, "100");
    let threads = bundle
        .mail
        .list_threads(&ThreadListFilter {
            account_ids: vec![account_id],
            ..ThreadListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(threads.items.len(), 1);
    let thread_id = threads.items[0].id;
    assert_eq!(threads.items[0].message_count, 3);
    assert_eq!(
        store.mail_store().upsert_thread_calls(),
        1,
        "batch sync must rebuild each dirty thread once, not once per message"
    );
    assert_eq!(
        store.mail_store().list_messages_page_calls(),
        2,
        "single thread rebuild over 3 messages with page size 2 must take exactly 2 page calls"
    );

    // Attach computed MessageSignals onto gm1 before phase 1 re-ingest.
    let gm1_loc = bundle
        .mail
        .resolve_entity_by_remote_locator(account_id, LocatorKind::Message, "gm1", None)
        .await
        .unwrap()
        .unwrap();
    let gm1_id: MessageId = gm1_loc.entity_id.parse().unwrap();
    let mut gm1 = bundle.mail.get_message(gm1_id).await.unwrap().unwrap();
    gm1.signals = MessageSignals {
        verification_code: Some(VerificationCode {
            code: "123456".to_owned(),
            issuer: Some("TestAuth".to_owned()),
            confidence: 0.99,
        }),
        ..MessageSignals::default()
    };
    bundle.mail.upsert_message(&gm1).await.unwrap();

    // Phase 1: incremental sync re-ingests gm1 after UNREAD label removed -> signals MUST survive.
    *phase.lock().unwrap() = 1;
    let batch1 = driver
        .sync_delta(&ctx, batch0.next_checkpoint.as_deref())
        .await
        .unwrap();
    let cursor1 = GmailSyncCursor::parse(batch1.next_checkpoint.as_deref().unwrap()).unwrap();
    assert_eq!(cursor1.history_id, "101");
    let gm1_after = bundle.mail.get_message(gm1_id).await.unwrap().unwrap();
    assert_eq!(
        gm1_after
            .signals
            .verification_code
            .as_ref()
            .map(|v| v.code.as_str()),
        Some("123456")
    );

    // Phase 2: incremental sync deletes all 3 messages -> empty thread deleted ONCE (not orphaned).
    store.mail_store().reset_counters();
    *phase.lock().unwrap() = 2;
    let batch2 = driver
        .sync_delta(&ctx, batch1.next_checkpoint.as_deref())
        .await
        .unwrap();
    let cursor2 = GmailSyncCursor::parse(batch2.next_checkpoint.as_deref().unwrap()).unwrap();
    assert_eq!(cursor2.history_id, "102");
    assert_eq!(bundle.mail.get_thread(thread_id).await.unwrap(), None);
    assert_eq!(
        store.mail_store().delete_thread_calls(),
        1,
        "batch deletion of 3 messages from 1 thread must delete the empty thread once"
    );
}
