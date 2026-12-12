//! Unit tests for Standard Webhooks v1 HMAC signing, dual-secret rotation,
//! subscription filter matching, and RFC 9457 ProblemDetails error mapping.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use api_http::{
    ApiError, DEFAULT_WEBHOOK_TOLERANCE_SECS, build_signature_header, generate_bearer_token,
    generate_webhook_secret, hash_bearer_token, sign_standard_webhook, subscription_matches_event,
    verify_standard_webhook, verify_standard_webhook_with_tolerance,
};
use chrono::Utc;
use core_model::{AccountId, CorvusError, EventSeqId, PolicyLayerKind, WebhookId};
use storage_core::{OutboxEvent, StorageError, WebhookPayloadMode, WebhookSubscription};

#[test]
fn standard_webhooks_v1_single_and_dual_secret_rotation() {
    let primary = generate_webhook_secret();
    let previous = generate_webhook_secret();
    let wrong = generate_webhook_secret();
    assert!(primary.starts_with("whsec_"));
    assert_ne!(primary, previous);

    let msg_id = "msg_whd_0193";
    let timestamp = Utc::now().timestamp();
    let body = br#"{"type":"message.sent","seq":7}"#;

    let single = sign_standard_webhook(&primary, msg_id, timestamp, body).unwrap();
    assert!(single.starts_with("v1,"));
    assert!(verify_standard_webhook(
        &primary, msg_id, timestamp, body, &single
    ));
    assert!(!verify_standard_webhook(
        &previous, msg_id, timestamp, body, &single
    ));
    assert!(!verify_standard_webhook(
        &primary,
        msg_id,
        timestamp + 1,
        body,
        &single
    ));
    assert!(!verify_standard_webhook(
        &primary,
        msg_id,
        timestamp,
        b"tampered",
        &single
    ));

    // Replay-window tolerance: within ±300s accepted, outside ±300s rejected (overflow-safe).
    let fixed_ts = 1_760_000_000i64;
    let fixed_sig = sign_standard_webhook(&primary, msg_id, fixed_ts, body).unwrap();
    assert!(verify_standard_webhook_with_tolerance(
        &primary,
        msg_id,
        fixed_ts,
        body,
        &fixed_sig,
        fixed_ts + DEFAULT_WEBHOOK_TOLERANCE_SECS,
        DEFAULT_WEBHOOK_TOLERANCE_SECS,
    ));
    assert!(!verify_standard_webhook_with_tolerance(
        &primary,
        msg_id,
        fixed_ts,
        body,
        &fixed_sig,
        fixed_ts + DEFAULT_WEBHOOK_TOLERANCE_SECS + 1,
        DEFAULT_WEBHOOK_TOLERANCE_SECS,
    ));
    assert!(!verify_standard_webhook_with_tolerance(
        &primary,
        msg_id,
        fixed_ts,
        body,
        &fixed_sig,
        fixed_ts - DEFAULT_WEBHOOK_TOLERANCE_SECS - 1,
        DEFAULT_WEBHOOK_TOLERANCE_SECS,
    ));
    assert!(!verify_standard_webhook_with_tolerance(
        &primary,
        msg_id,
        i64::MIN,
        body,
        &fixed_sig,
        i64::MAX,
        DEFAULT_WEBHOOK_TOLERANCE_SECS,
    ));

    // Dual-secret rotation emits space-delimited signatures valid for BOTH primary and previous.
    let dual = build_signature_header(&primary, Some(&previous), msg_id, timestamp, body).unwrap();
    assert_eq!(dual.split_ascii_whitespace().count(), 2);
    assert!(verify_standard_webhook(
        &primary, msg_id, timestamp, body, &dual
    ));
    assert!(verify_standard_webhook(
        &previous, msg_id, timestamp, body, &dual
    ));
    assert!(!verify_standard_webhook(
        &wrong, msg_id, timestamp, body, &dual
    ));
}

#[test]
fn webhook_subscription_filter_matching_handles_wildcards_accounts_and_expr() {
    let acc1 = AccountId::new_v7();
    let acc2 = AccountId::new_v7();
    let now = Utc::now();

    let sub = WebhookSubscription {
        id: WebhookId::new_v7(),
        url: "https://example.com/hook".to_owned(),
        secret_ref: "k1:sealed".to_owned(),
        previous_secret_ref: None,
        event_types: vec!["message.*".to_owned()],
        account_ids: vec![acc1],
        payload_mode: WebhookPayloadMode::Thin,
        filter_expr: Some(
            "event_type == 'message.updated' && payload.operation contains 'mark'".to_owned(),
        ),
        enabled: true,
        consecutive_failures: 0,
        created_at: now,
        updated_at: now,
    };

    let matching = OutboxEvent {
        seq: 1,
        id: EventSeqId::new_v7(),
        event_type: "message.updated".to_owned(),
        schema_version: "v1".to_owned(),
        account_id: Some(acc1),
        resource_kind: "message".to_owned(),
        resource_id: "msg_1".to_owned(),
        payload_json: serde_json::json!({ "operation": "mail.triage.mark_read" }),
        occurred_at: now,
    };
    assert!(subscription_matches_event(&sub, &matching));

    let wrong_acc = OutboxEvent {
        account_id: Some(acc2),
        ..matching.clone()
    };
    assert!(!subscription_matches_event(&sub, &wrong_acc));

    let wrong_op = OutboxEvent {
        payload_json: serde_json::json!({ "operation": "mail.triage.archive" }),
        ..matching.clone()
    };
    assert!(!subscription_matches_event(&sub, &wrong_op));

    let wrong_type = OutboxEvent {
        event_type: "approval.requested".to_owned(),
        ..matching
    };
    assert!(!subscription_matches_event(&sub, &wrong_type));
}

#[test]
fn webhook_wildcard_does_not_match_agent_mail_events_without_explicit_opt_in() {
    let now = Utc::now();
    let agent_event = OutboxEvent {
        seq: 10,
        id: EventSeqId::new_v7(),
        event_type: "agent_mail.message.sent".to_owned(),
        schema_version: "v1".to_owned(),
        account_id: None,
        resource_kind: "agent_message".to_owned(),
        resource_id: "ams_1".to_owned(),
        payload_json: serde_json::json!({}),
        occurred_at: now,
    };
    let human_event = OutboxEvent {
        seq: 11,
        id: EventSeqId::new_v7(),
        event_type: "message.sent".to_owned(),
        schema_version: "v1".to_owned(),
        account_id: Some(AccountId::new_v7()),
        resource_kind: "message".to_owned(),
        resource_id: "msg_1".to_owned(),
        payload_json: serde_json::json!({}),
        occurred_at: now,
    };

    let make_sub = |event_types: Vec<&str>| WebhookSubscription {
        id: WebhookId::new_v7(),
        url: "https://example.com/hook".to_owned(),
        secret_ref: "k1:sealed".to_owned(),
        previous_secret_ref: None,
        event_types: event_types.into_iter().map(ToOwned::to_owned).collect(),
        account_ids: Vec::new(),
        payload_mode: WebhookPayloadMode::Thin,
        filter_expr: None,
        enabled: true,
        consecutive_failures: 0,
        created_at: now,
        updated_at: now,
    };

    let bare_wildcard = make_sub(vec!["*"]);
    assert!(!subscription_matches_event(&bare_wildcard, &agent_event));
    assert!(subscription_matches_event(&bare_wildcard, &human_event));

    let empty_types = make_sub(vec![]);
    assert!(!subscription_matches_event(&empty_types, &agent_event));
    assert!(subscription_matches_event(&empty_types, &human_event));

    let agent_wildcard = make_sub(vec!["agent_mail.*"]);
    assert!(subscription_matches_event(&agent_wildcard, &agent_event));
    assert!(!subscription_matches_event(&agent_wildcard, &human_event));

    let agent_sub_wildcard = make_sub(vec!["agent_mail.message.*"]);
    assert!(subscription_matches_event(
        &agent_sub_wildcard,
        &agent_event
    ));

    let agent_exact = make_sub(vec!["agent_mail.message.sent"]);
    assert!(subscription_matches_event(&agent_exact, &agent_event));
}

#[test]
fn bearer_token_hashing_and_rfc9457_problem_mapping() {
    let (raw, hash) = generate_bearer_token();
    assert!(raw.starts_with("cvk_"));
    assert!(hash.starts_with("sha256:"));
    assert_eq!(hash_bearer_token(&raw), hash);

    let err = ApiError::from(CorvusError::PolicyDenied {
        layer: PolicyLayerKind::Instance,
        code: "policy.denied".to_owned(),
        required_capability: Some("mail:purge".to_owned()),
        detail: "purge disabled".to_owned(),
        remediation: Some("Enable mail:purge".to_owned()),
    });
    assert_eq!(err.problem.status, 403);
    assert_eq!(err.problem.error_code, "policy.denied");
    assert_eq!(err.problem.violated_layer.as_deref(), Some("instance"));
    assert_eq!(
        err.problem.required_capability.as_deref(),
        Some("mail:purge")
    );
    assert!(!err.problem.retryable);

    let rate = ApiError::from(CorvusError::RateLimited {
        detail: "slow down".to_owned(),
        retry_after_secs: Some(42),
    });
    assert_eq!(rate.problem.status, 429);
    assert!(rate.problem.retryable);
    assert_eq!(rate.problem.retry_after_secs, Some(42));

    let unavail = ApiError::from(StorageError::Unavailable {
        detail: "db busy".to_owned(),
    });
    assert_eq!(unavail.problem.status, 503);
    assert!(unavail.problem.retryable);
}
