//! End-to-end access rules for webhooks, and what is left of agent mail, which Corvus had until
//! version 0.2.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use api_http::{EventBroadcaster, WebhookDispatcher, WebhookDispatcherConfig};
use axum::http::{Method, StatusCode};
use chrono::Utc;
use core_model::{ActorKind, PermissionPreset, PermissionSet, PolicyLayer, ResourceScope};
use drivers_cloud_mail::HttpTransport;
use serde_json::json;
use storage_core::{WebhookDelivery, WebhookDeliveryState};

use common::{InProcessHarness, LiveTestServer, next_sse_json, seed_outbox_event};

#[tokio::test]
async fn webhooks_need_a_read_capability() {
    let h = InProcessHarness::new(HttpTransport::RuntimeSsrf, false).await;
    for (name, allow_extra) in [
        ("blind", PermissionSet::WEBHOOKS_MANAGE),
        (
            "reader",
            PermissionSet::WEBHOOKS_MANAGE | PermissionSet::MAIL_READ,
        ),
    ] {
        let policy = PolicyLayer {
            preset: PermissionPreset::Custom,
            allow_extra,
            forbid: PermissionSet::empty(),
        };
        h.add_principal(
            name,
            ActorKind::AiAgent,
            policy,
            ResourceScope::default(),
            name,
        )
        .await;
    }
    let webhook = json!({
        "url": "https://hooks.example.com/mail",
        "event_types": ["message.*"],
        "account_ids": []
    });

    let create = |token| {
        h.call(
            Method::POST,
            "/v1/webhooks",
            Some(token),
            Some(webhook.clone()),
            &[],
        )
    };
    assert_eq!(create("blind").await.0, StatusCode::FORBIDDEN);
    let (status, _, created) = create("reader").await;
    assert_eq!(status, StatusCode::CREATED);

    let list = |token| h.call(Method::GET, "/v1/webhooks", Some(token), None, &[]);
    assert_eq!(list("blind").await.2, json!([]));
    assert_eq!(list("reader").await.2.as_array().unwrap().len(), 1);

    let path = format!(
        "/v1/webhooks/{}",
        created["webhook"]["id"].as_str().unwrap()
    );
    let delete = |token| h.call(Method::DELETE, &path, Some(token), None, &[]);
    assert_eq!(delete("blind").await.0, StatusCode::NOT_FOUND);
    assert_eq!(delete("reader").await.0, StatusCode::OK);
}

#[tokio::test]
async fn nobody_sees_the_events_that_agent_mail_left_behind() {
    const ADMIN_TOKEN: &str = "cvk_retired_events_admin";
    let server = LiveTestServer::spawn_disk(ADMIN_TOKEN).await;
    for event_type in ["agent_mail.message.sent", "policy.changed"] {
        seed_outbox_event(
            &server.engine,
            &server.broadcaster,
            event_type,
            None,
            "test",
            "1",
            json!({}),
        )
        .await;
    }
    let response = reqwest::Client::new()
        .get(format!("{}/v1/events/stream?after_seq=0", server.base_url))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.bytes_stream();
    let mut buffer = String::new();
    let first = tokio::time::timeout(
        Duration::from_secs(5),
        next_sse_json(&mut stream, &mut buffer),
    );
    assert_eq!(
        first.await.unwrap().unwrap()["event_type"],
        "policy.changed"
    );
}

/// Deliveries that an earlier version queued are dropped instead of sent.
#[tokio::test]
async fn queued_agent_mail_webhooks_are_not_sent_after_an_upgrade() {
    let h = InProcessHarness::new(HttpTransport::RuntimeSsrf, false).await;
    let outbox = &h.engine.storage().outbox;
    let webhook = json!({
        "url": "https://hooks.example.com/agents",
        "event_types": ["agent_mail.*"],
        "account_ids": []
    });
    let token = Some(h.admin_token.as_str());
    let (status, _, created) = h
        .call(Method::POST, "/v1/webhooks", token, Some(webhook), &[])
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let webhook_id = created["webhook"]["id"].as_str().unwrap().parse().unwrap();
    let broadcaster = EventBroadcaster::default();
    let event_type = "agent_mail.message.sent";
    let event = seed_outbox_event(
        &h.engine,
        &broadcaster,
        event_type,
        None,
        "test",
        "1",
        json!({}),
    )
    .await;
    let now = Utc::now();
    let queued = WebhookDelivery {
        id: "queued-by-0.1.5".to_owned(),
        webhook_id,
        event_seq: event.seq,
        attempt: 1,
        state: WebhookDeliveryState::Pending,
        claim_token: None,
        claim_expires_at: None,
        http_status: None,
        error_message: None,
        next_attempt_at: Some(now),
        created_at: now,
        updated_at: now,
    };
    outbox.enqueue_webhook_delivery(&queued).await.unwrap();

    let dispatcher = WebhookDispatcher::new(h.engine.clone(), WebhookDispatcherConfig::default());
    let report = dispatcher
        .process_due_deliveries("worker", 10)
        .await
        .unwrap();
    assert_eq!((report.claimed, report.dead_lettered), (1, 1));
    let deliveries = outbox
        .list_webhook_deliveries(webhook_id, 10)
        .await
        .unwrap();
    let error = deliveries[0].error_message.as_deref();
    assert_eq!(error, Some("event type no longer exists"));
}
