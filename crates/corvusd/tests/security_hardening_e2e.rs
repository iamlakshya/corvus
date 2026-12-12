//! End-to-end A2A and Webhooks security hardening regression tests:
//! - P0-1: Human blob exfil blocked over A2A, cumulative 4 MiB inline budget, auth before blob CAS writes
//! - P0-3: Send-only / cancel-only A2A callers get no history/artifacts; non-participant hijack blocked
//! - P0-4: Non-admin webhooks cannot subscribe to or view `agent_mail.*`; agent-mail-admin isolated from human events

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Arc;

use api_http::dto::A2A_MAILBOX_EXTENSION_URI;
use api_http::{ApiConfig, AppState, EventBroadcaster, build_router};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use blob_cas::{KeyringVault, LocalPosixCas};
use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AccountId, AccountStatus, ActorKind, AgentDelivery, AgentDeliveryId, AgentDeliveryState,
    AgentMailboxId, AgentMessage, AgentMessageId, AgentMessageKind, AgentMessagePart,
    AgentMessagePriority, AgentTaskId, AgentThreadId, ConnectedAccount, ContentFraming, E2eePolicy,
    GuardrailConfig, PermissionPreset, PermissionSet, PolicyLayer, Principal, PrincipalId,
    ResourceScope, SendMode, SenderContextSnapshot,
};
use drivers_cloud_mail::HttpTransport;
use engine::{CorvusEngine, DriverRegistry, hash_bearer_token};
use runtime_net::{EndpointRuntime, EndpointRuntimeConfig};
use serde_json::{Value, json};
use storage_sqlite::SqliteStorage;
use tempfile::TempDir;
use tower::ServiceExt as _;

struct Harness {
    _tmp: TempDir,
    engine: CorvusEngine,
    router: Router,
    admin_token: String,
}

impl Harness {
    async fn new(gmail_transport: HttpTransport) -> Self {
        let tmp = TempDir::new().unwrap();
        let sqlite = SqliteStorage::open_handle("sqlite::memory:").await.unwrap();
        let cas = Arc::new(LocalPosixCas::open(tmp.path().join("blobs")).await.unwrap());
        let vault =
            Arc::new(KeyringVault::from_raw_keys("k1", [0x42u8; 32], HashMap::new()).unwrap());
        let bundle = sqlite.into_bundle(vault, cas);

        let runtime = Arc::new(EndpointRuntime::new(EndpointRuntimeConfig::default()).unwrap());
        let engine = CorvusEngine::with_instance_policy(
            bundle.clone(),
            Arc::new(DriverRegistry::new()),
            runtime,
            PolicyLayer::from_preset(PermissionPreset::Full),
        );

        let now = Utc::now();
        let human_account_id = AccountId::new_v7();
        bundle
            .accounts
            .upsert_account(&ConnectedAccount {
                id: human_account_id,
                display_name: "Alice Gmail".to_owned(),
                primary_email: "alice@gmail.com".to_owned(),
                provider_hint: Some("gmail".to_owned()),
                status: AccountStatus::Active,
                policy: PolicyLayer::from_preset(PermissionPreset::Full),
                grant_ceiling: PermissionSet::all(),
                profile_ids: Vec::new(),
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();

        let admin_token = "cvk_hardening_admin_tok".to_owned();
        let admin = make_principal(
            "admin",
            ActorKind::Human,
            PolicyLayer::from_preset(PermissionPreset::Full),
            ResourceScope::default(),
            &admin_token,
        );
        bundle.accounts.upsert_principal(&admin).await.unwrap();

        let state = AppState::with_config(
            engine.clone(),
            Arc::new(EventBroadcaster::default()),
            ApiConfig::default(),
        )
        .with_gmail_http_transport(gmail_transport);
        let router = build_router(state);

        Self {
            _tmp: tmp,
            engine,
            router,
            admin_token,
        }
    }

    async fn add_principal(
        &self,
        name: &str,
        actor_kind: ActorKind,
        policy: PolicyLayer,
        scope: ResourceScope,
        token: &str,
    ) -> Principal {
        let p = make_principal(name, actor_kind, policy, scope, token);
        self.engine
            .storage()
            .accounts
            .upsert_principal(&p)
            .await
            .unwrap();
        p
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
        extra_headers: &[(&str, &str)],
    ) -> (StatusCode, String, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(tok) = token {
            builder = builder.header("authorization", format!("Bearer {tok}"));
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let req_body = match body {
            Some(val) => {
                builder = builder.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&val).unwrap())
            }
            None => Body::empty(),
        };
        let resp = self
            .router
            .clone()
            .oneshot(builder.body(req_body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        let parsed = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, content_type, parsed)
    }
}

fn make_principal(
    name: &str,
    actor_kind: ActorKind,
    policy: PolicyLayer,
    scope: ResourceScope,
    raw_token: &str,
) -> Principal {
    let now = Utc::now();
    Principal {
        id: PrincipalId::new_v7(),
        name: name.to_owned(),
        actor_kind,
        policy,
        scope,
        send_mode: SendMode::Autonomous,
        e2ee_policy: E2eePolicy::default(),
        content_framing: ContentFraming::UntrustedSpotlighting,
        guardrails: GuardrailConfig::default(),
        token_hash: hash_bearer_token(raw_token),
        revoked: false,
        expires_at: None,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn p0_1_human_blob_exfil_blocked_cumulative_budget_and_auth_before_blob_write() {
    let h = Harness::new(HttpTransport::RuntimeSsrf).await;

    let agent_tok = "cvk_p0_1_agent";
    let agent_p = h
        .add_principal(
            "agent-1",
            ActorKind::AiAgent,
            PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
            ResourceScope::default(),
            agent_tok,
        )
        .await;
    let other_tok = "cvk_p0_1_other";
    let _other_p = h
        .add_principal(
            "agent-2",
            ActorKind::AiAgent,
            PolicyLayer::from_preset(PermissionPreset::AgentMailOnly),
            ResourceScope::default(),
            other_tok,
        )
        .await;

    // Enable sender + target mailboxes.
    let (st, _, sender_mbx) = h
        .call(
            Method::POST,
            "/v1/agent-mail/mailboxes",
            Some(agent_tok),
            Some(json!({ "handle": "alice-agent", "runtime": "codex", "session_id": "s1" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let sender_id: AgentMailboxId = sender_mbx["id"].as_str().unwrap().parse().unwrap();

    let (st, _, target_mbx) = h
        .call(
            Method::POST,
            "/v1/agent-mail/mailboxes",
            Some(agent_tok),
            Some(json!({ "handle": "bob-agent", "runtime": "claude", "session_id": "s2" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let target_id: AgentMailboxId = target_mbx["id"].as_str().unwrap().parse().unwrap();

    // 1. Seed a confidential human email attachment directly into shared CAS (NOT in agent_blobs!).
    let human_secret = b"TOP SECRET HUMAN TAX RETURN 2026";
    let human_meta = h
        .engine
        .storage()
        .blobs
        .put_bytes(Bytes::from_static(human_secret))
        .await
        .unwrap();

    // Attempting to send a message referencing the human blob digest is rejected with 403!
    let (st, _, err) = h
        .call(
            Method::POST,
            "/v1/agent-mail/messages",
            Some(agent_tok),
            Some(json!({
                "sender_mailbox_id": sender_id.to_string(),
                "to": ["@bob-agent"],
                "parts": [{
                    "type": "blob_ref",
                    "blob_sha256": human_meta.sha256,
                    "filename": "taxes.pdf",
                    "media_type": "application/pdf",
                    "size_bytes": 0
                }]
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["error_code"], "policy.agent_blob_not_owned");

    // Even if a persisted message somehow holds a non-agent_blobs digest with forged size_bytes=0,
    // A2A task projection MUST NOT read shared CAS or inline `raw`!
    let task_id = AgentTaskId::new_v7();
    let thread_id = AgentThreadId::new_v7();
    let msg_id = AgentMessageId::new_v7();
    let now = Utc::now();
    let sender_domain = h
        .engine
        .storage()
        .agent_mail
        .get_mailbox(sender_id)
        .await
        .unwrap()
        .unwrap();
    let forged_msg = AgentMessage {
        id: msg_id,
        thread_id,
        sender_mailbox_id: sender_id,
        sender_handle: sender_domain.handle.clone(),
        sender_context: SenderContextSnapshot::from_mailbox(&sender_domain),
        channel_id: None,
        to_mailbox_ids: vec![target_id],
        cc_mailbox_ids: Vec::new(),
        kind: AgentMessageKind::A2aTask,
        priority: AgentMessagePriority::Normal,
        subject: None,
        parts: vec![AgentMessagePart::BlobRef {
            blob_sha256: human_meta.sha256.clone(),
            filename: Some("taxes.pdf".to_owned()),
            media_type: "application/pdf".to_owned(),
            size_bytes: 0,
        }],
        in_reply_to: None,
        task_id: Some(task_id),
        correlation_id: None,
        idempotency_key: None,
        requires_ack: true,
        ack_deadline_at: None,
        expires_at: None,
        metadata: json!({}),
        created_at: now,
    };
    let delivery = AgentDelivery {
        id: AgentDeliveryId::new_v7(),
        message_id: msg_id,
        thread_id,
        recipient_mailbox_id: target_id,
        state: AgentDeliveryState::Queued,
        delivered_at: None,
        read_at: None,
        acked_at: None,
        nack_reason: None,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    h.engine
        .storage()
        .agent_mail
        .insert_message_with_deliveries(&forged_msg, &[delivery])
        .await
        .unwrap();

    let (st, _, projected) = h
        .call(
            Method::GET,
            &format!("/a2a/agents/bob-agent/tasks/{task_id}"),
            Some(agent_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let part0 = &projected["history"][0]["parts"][0];
    assert!(
        part0.get("raw").is_none(),
        "human blob must NEVER be inlined in A2A raw part: {part0:?}"
    );
    assert_eq!(part0["data"]["blob_sha256"], human_meta.sha256);

    // 2. Cumulative 4 MiB inline budget: upload a 900 KiB agent blob and reference it 6 times (5.4 MiB).
    let chunk_900k = vec![0x5Au8; 900 * 1024];
    let agent_blob = h
        .engine
        .scope(&agent_p)
        .agent_mail()
        .put_agent_blob(&chunk_900k, "application/octet-stream")
        .await
        .unwrap();
    let budget_task = AgentTaskId::new_v7();
    let parts_6: Vec<Value> = (0..6)
        .map(|i| {
            json!({
                "type": "blob_ref",
                "blob_sha256": agent_blob.blob_sha256,
                "filename": format!("chunk-{i}.bin"),
                "media_type": "application/octet-stream",
                "size_bytes": 0
            })
        })
        .collect();
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/agent-mail/messages",
            Some(agent_tok),
            Some(json!({
                "sender_mailbox_id": sender_id.to_string(),
                "to": ["@bob-agent"],
                "kind": "a2a_task",
                "task_id": budget_task.to_string(),
                "parts": parts_6
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _, budget_proj) = h
        .call(
            Method::GET,
            &format!("/a2a/agents/bob-agent/tasks/{budget_task}"),
            Some(agent_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let projected_parts = budget_proj["history"][0]["parts"].as_array().unwrap();
    assert_eq!(projected_parts.len(), 6);
    let inlined_count = projected_parts
        .iter()
        .filter(|p| p.get("raw").is_some())
        .count();
    let metadata_only_count = projected_parts
        .iter()
        .filter(|p| p.get("raw").is_none() && p.get("data").is_some())
        .count();
    // 4 * 900 KiB = 3.6 MiB <= 4 MiB; 5th would be 4.5 MiB > 4 MiB -> exactly 4 inlined, 2 metadata-only.
    assert_eq!(inlined_count, 4);
    assert_eq!(metadata_only_count, 2);
    assert_eq!(
        projected_parts[4]["data"]["size_bytes"].as_u64(),
        Some(chunk_900k.len() as u64)
    );

    // 3. Authorization-before-blob-write: unowned sender_mailbox_id MUST NOT write A2A raw bytes to CAS!
    let unique_orphan = "MUST_NOT_PERSIST_BEFORE_AUTH_CHECK_987654321";
    let orphan_sha = hash_bearer_token(unique_orphan)
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    let (st, _, _) = h
        .call(
            Method::POST,
            "/a2a/agents/bob-agent/message:send",
            Some(other_tok),
            Some(json!({
                "message": {
                    "role": "ROLE_USER",
                    "parts": [{
                        "raw": BASE64_STANDARD.encode(unique_orphan.as_bytes()),
                        "filename": "orphan.bin",
                        "mediaType": "application/octet-stream"
                    }]
                },
                "metadata": {
                    A2A_MAILBOX_EXTENSION_URI: {
                        "sender_mailbox_id": sender_id.to_string()
                    }
                }
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        h.engine
            .storage()
            .blobs
            .get_bytes(&orphan_sha)
            .await
            .unwrap()
            .is_none(),
        "unauthorized A2A send must not write orphaned blobs to CAS"
    );
    assert!(
        h.engine
            .storage()
            .agent_mail
            .get_agent_blob(&orphan_sha, None)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn p0_3_send_only_and_cancel_only_a2a_callers_receive_no_history_or_artifacts() {
    let h = Harness::new(HttpTransport::RuntimeSsrf).await;

    let send_only_tok = "cvk_p0_3_send_only";
    let send_only_p = h
        .add_principal(
            "send-only-agent",
            ActorKind::AiAgent,
            PolicyLayer {
                preset: PermissionPreset::Custom,
                allow_extra: PermissionSet::AGENT_MAIL_SEND,
                forbid: PermissionSet::empty(),
            },
            ResourceScope::default(),
            send_only_tok,
        )
        .await;

    // Admin enables sender (owned by send_only_p) and target mailboxes.
    let (st, _, target_mbx) = h
        .call(
            Method::POST,
            "/v1/agent-mail/mailboxes",
            Some(&h.admin_token),
            Some(json!({ "handle": "worker-x", "runtime": "claude", "session_id": "s-worker-x" })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let target_id: AgentMailboxId = target_mbx["id"].as_str().unwrap().parse().unwrap();

    // Create a mailbox owned by send_only_p directly in storage.
    let now = Utc::now();
    let sender_id = AgentMailboxId::new_v7();
    h.engine
        .storage()
        .agent_mail
        .upsert_mailbox(&core_model::AgentMailbox {
            id: sender_id,
            handle: "send-only-mbx".to_owned(),
            display_name: "Send Only".to_owned(),
            owner_principal_id: send_only_p.id,
            runtime: core_model::AgentRuntimeKind::Custom,
            session_id: "s-send-only".to_owned(),
            machine_id: None,
            workspace_root: None,
            git_repo: None,
            git_branch: None,
            swarm_id: None,
            parent_mailbox_id: None,
            role: None,
            capabilities: Vec::new(),
            tags: Vec::new(),
            status: core_model::AgentMailboxStatus::Active,
            lease_generation: 1,
            last_heartbeat_at: now,
            heartbeat_ttl_secs: 300,
            transcript_path: None,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            archived_at: None,
        })
        .await
        .unwrap();

    // Send-only caller submits A2A task -> 200 OK, but history & artifacts MUST be empty!
    let (st, _, sent_task) = h
        .call(
            Method::POST,
            "/a2a/agents/worker-x/message:send",
            Some(send_only_tok),
            Some(json!({
                "message": {
                    "role": "ROLE_USER",
                    "parts": [{ "text": "do work" }]
                },
                "metadata": {
                    A2A_MAILBOX_EXTENSION_URI: { "sender_mailbox_id": sender_id.to_string() }
                }
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let task_id = sent_task["id"].as_str().unwrap().to_owned();
    assert_eq!(sent_task["status"]["state"], "TASK_STATE_SUBMITTED");
    assert!(sent_task["history"].as_array().unwrap().is_empty());
    assert!(sent_task.get("artifacts").is_none());

    // Worker replies with a secret Response artifact on that task.
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/agent-mail/messages",
            Some(&h.admin_token),
            Some(json!({
                "sender_mailbox_id": target_id.to_string(),
                "to": ["@send-only-mbx"],
                "kind": "response",
                "task_id": task_id,
                "parts": [{ "type": "text", "text": "SECRET WORKER RESPONSE" }]
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Send-only caller cancels the task -> 200 OK TASK_STATE_CANCELED, still ZERO history/artifacts!
    let (st, _, canceled) = h
        .call(
            Method::POST,
            &format!("/a2a/agents/worker-x/tasks/{task_id}:cancel"),
            Some(send_only_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(canceled["status"]["state"], "TASK_STATE_CANCELED");
    assert!(canceled["history"].as_array().unwrap().is_empty());
    assert!(canceled.get("artifacts").is_none());

    // Admin (with AGENT_MAIL_READ) sees full history and artifacts.
    let (st, _, full_task) = h
        .call(
            Method::GET,
            &format!("/a2a/agents/worker-x/tasks/{task_id}"),
            Some(&h.admin_token),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(full_task["history"].as_array().unwrap().len(), 3);
    assert_eq!(full_task["artifacts"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn p0_4_webhooks_enforce_agent_mail_admin_and_human_plane_isolation() {
    let h = Harness::new(HttpTransport::RuntimeSsrf).await;

    let std_tok = "cvk_p0_4_standard";
    let _std_p = h
        .add_principal(
            "human-standard",
            ActorKind::Human,
            PolicyLayer::from_preset(PermissionPreset::Standard),
            ResourceScope::default(),
            std_tok,
        )
        .await;

    let agent_admin_tok = "cvk_p0_4_agent_admin";
    let _agent_admin_p = h
        .add_principal(
            "agent-webhook-admin",
            ActorKind::AiAgent,
            PolicyLayer {
                preset: PermissionPreset::Custom,
                allow_extra: PermissionSet::AGENT_MAIL_ADMIN | PermissionSet::WEBHOOKS_MANAGE,
                forbid: PermissionSet::empty(),
            },
            ResourceScope {
                allowed_accounts: Some(Default::default()),
                ..ResourceScope::default()
            },
            agent_admin_tok,
        )
        .await;

    // 1. Standard human principal (has webhooks:manage, NO agent_mail:admin) CANNOT create agent_mail.* webhook!
    let (st, _, _) = h
        .call(
            Method::POST,
            "/v1/webhooks",
            Some(std_tok),
            Some(json!({
                "url": "https://hooks.example.com/agent",
                "event_types": ["agent_mail.*"],
                "account_ids": []
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Standard human principal CAN create human-plane webhook, but CANNOT patch it to agent_mail.*!
    let (st, _, human_wh) = h
        .call(
            Method::POST,
            "/v1/webhooks",
            Some(std_tok),
            Some(json!({
                "url": "https://hooks.example.com/human",
                "event_types": ["message.*"],
                "account_ids": []
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let human_wh_id = human_wh["webhook"]["id"].as_str().unwrap().to_owned();

    let (st, _, _) = h
        .call(
            Method::PATCH,
            &format!("/v1/webhooks/{human_wh_id}"),
            Some(std_tok),
            Some(json!({ "event_types": ["agent_mail.message.sent"] })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Agent-mail-admin principal CAN create pure agent_mail.* webhook, CANNOT subscribe to human events!
    for bad_events in [json!([]), json!(["*"]), json!(["message.*"])] {
        let (st, _, _) = h
            .call(
                Method::POST,
                "/v1/webhooks",
                Some(agent_admin_tok),
                Some(json!({
                    "url": "https://hooks.example.com/denied",
                    "event_types": bad_events,
                    "account_ids": []
                })),
                &[],
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    let (st, _, agent_wh) = h
        .call(
            Method::POST,
            "/v1/webhooks",
            Some(agent_admin_tok),
            Some(json!({
                "url": "https://hooks.example.com/agent-only",
                "event_types": ["agent_mail.*"],
                "account_ids": []
            })),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let agent_wh_id = agent_wh["webhook"]["id"].as_str().unwrap().to_owned();

    // 3. Cross-plane visibility isolation: standard human cannot see agent_wh; agent_admin cannot see human_wh!
    let (st, _, std_list) = h
        .call(Method::GET, "/v1/webhooks", Some(std_tok), None, &[])
        .await;
    assert_eq!(st, StatusCode::OK);
    let std_ids: Vec<&str> = std_list
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert!(std_ids.contains(&human_wh_id.as_str()));
    assert!(!std_ids.contains(&agent_wh_id.as_str()));

    let (st, _, _) = h
        .call(
            Method::DELETE,
            &format!("/v1/webhooks/{agent_wh_id}"),
            Some(std_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, agent_list) = h
        .call(
            Method::GET,
            "/v1/webhooks",
            Some(agent_admin_tok),
            None,
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let agent_ids: Vec<&str> = agent_list
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert!(agent_ids.contains(&agent_wh_id.as_str()));
    assert!(!agent_ids.contains(&human_wh_id.as_str()));
}
