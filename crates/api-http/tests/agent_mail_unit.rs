//! Unit tests for native Agent Mail DTOs/parsers and Google A2A v1.0 Hub discovery card.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use api_http::dto::{
    A2A_MAILBOX_EXTENSION_URI, A2aAgentCardDto, A2aDiscoverRequest, A2aListTasksResponse,
    A2aOutboundSendRequest, A2aSendMessageRequest, A2aStreamResponseDto, A2aTaskStatusDto,
    A2aTaskStatusUpdateEventDto, AgentMessagePartDto, parse_agent_mailbox_status,
    parse_agent_message_kind, parse_agent_message_priority, parse_agent_runtime,
};
use core_model::{
    AgentMailboxStatus, AgentMessageKind, AgentMessagePart, AgentMessagePriority, AgentRuntimeKind,
};

#[tokio::test]
async fn hub_agent_card_handler_returns_valid_a2a_v1_discovery_card() {
    let axum::Json(card) = api_http::routes::a2a::hub_agent_card().await;
    assert_eq!(card.name, "Corvus Agent Mail Hub");
    assert_eq!(card.version, "0.1.0");
    assert!(card.capabilities.streaming);
    assert!(card.capabilities.push_notifications);
    assert!(card.capabilities.state_transition_history);
    assert!(
        card.capabilities
            .extensions
            .iter()
            .any(|e| e.uri == A2A_MAILBOX_EXTENSION_URI && !e.required)
    );
    assert_eq!(
        card.default_input_modes,
        vec!["text/plain".to_owned(), "application/json".to_owned()]
    );
    assert_eq!(
        card.default_output_modes,
        vec!["text/plain".to_owned(), "application/json".to_owned()]
    );
    assert!(card.security_schemes.contains_key("bearer_auth"));
    assert!(!card.supported_interfaces.is_empty());
    assert!(!card.skills.is_empty());

    let serialized = serde_json::to_value(&card).unwrap();
    assert!(serialized["supportedInterfaces"].is_array());
    assert!(serialized["defaultInputModes"].is_array());
    assert!(serialized["defaultOutputModes"].is_array());
    assert!(serialized["securitySchemes"].is_object());
    assert_eq!(serialized["capabilities"]["pushNotifications"], true);
    assert_eq!(serialized["capabilities"]["stateTransitionHistory"], true);

    let roundtrip: A2aAgentCardDto = serde_json::from_value(serialized).unwrap();
    assert_eq!(roundtrip, card);
}

#[test]
fn a2a_send_message_request_deserializes_camelcase_a2a_v1_payload() {
    let raw = serde_json::json!({
        "message": {
            "messageId": "ext-msg-1",
            "role": "ROLE_USER",
            "parts": [
                { "text": "Review PR #42", "mediaType": "text/plain" },
                { "data": { "pr": 42 }, "mediaType": "application/json" },
                { "raw": "aGVsbG8=", "mediaType": "text/plain", "filename": "note.txt" },
                { "url": "https://example.com/pr/42" }
            ],
            "contextId": "ath_01930000-0000-7000-8000-000000000001"
        },
        "configuration": {
            "returnImmediately": true
        },
        "metadata": {
            "https://corvus.dev/a2a/extensions/agent-mailbox/v1": {
                "sender_handle": "remote-coordinator"
            }
        }
    });

    let req: A2aSendMessageRequest = serde_json::from_value(raw).unwrap();
    assert_eq!(req.message.message_id.as_deref(), Some("ext-msg-1"));
    assert_eq!(req.message.role, "ROLE_USER");
    assert_eq!(req.message.parts.len(), 4);
    assert_eq!(req.message.parts[0].text.as_deref(), Some("Review PR #42"));
    assert_eq!(req.message.parts[2].raw.as_deref(), Some("aGVsbG8="));
    assert_eq!(req.message.parts[2].filename.as_deref(), Some("note.txt"));
    assert_eq!(
        req.configuration
            .as_ref()
            .and_then(|c| c.return_immediately),
        Some(true)
    );
}

#[test]
fn agent_mail_enum_parsers_and_part_conversions_roundtrip() {
    assert_eq!(
        parse_agent_runtime("codex").unwrap(),
        AgentRuntimeKind::Codex
    );
    assert_eq!(
        parse_agent_runtime("CLAUDE").unwrap(),
        AgentRuntimeKind::Claude
    );
    assert_eq!(parse_agent_runtime("agy").unwrap(), AgentRuntimeKind::Agy);
    assert_eq!(
        parse_agent_runtime("a2a_remote").unwrap(),
        AgentRuntimeKind::A2aRemote
    );
    assert_eq!(
        parse_agent_runtime("custom").unwrap(),
        AgentRuntimeKind::Custom
    );
    assert!(parse_agent_runtime("bogus").is_err());

    assert_eq!(
        parse_agent_mailbox_status("active").unwrap(),
        AgentMailboxStatus::Active
    );
    assert_eq!(
        parse_agent_mailbox_status("dormant").unwrap(),
        AgentMailboxStatus::Dormant
    );
    assert_eq!(
        parse_agent_mailbox_status("archived").unwrap(),
        AgentMailboxStatus::Archived
    );
    assert!(parse_agent_mailbox_status("deleted").is_err());

    assert_eq!(
        parse_agent_message_kind("a2a_task").unwrap(),
        AgentMessageKind::A2aTask
    );
    assert_eq!(
        parse_agent_message_kind("handoff").unwrap(),
        AgentMessageKind::Handoff
    );
    assert!(parse_agent_message_kind("unknown").is_err());

    assert_eq!(
        parse_agent_message_priority("interrupt").unwrap(),
        AgentMessagePriority::Interrupt
    );
    assert_eq!(
        parse_agent_message_priority("low").unwrap(),
        AgentMessagePriority::Low
    );
    assert!(parse_agent_message_priority("urgent").is_err());

    let native = AgentMessagePart::CodeRef {
        repo: Some("corvus".to_owned()),
        branch: Some("main".to_owned()),
        commit: None,
        path: "crates/api-http/src/routes/a2a.rs".to_owned(),
        start_line: Some(1),
        end_line: Some(50),
    };
    let dto = AgentMessagePartDto::from(native.clone());
    assert_eq!(AgentMessagePart::from(dto), native);
}

#[test]
fn outbound_a2a_requests_redact_bearer_token_and_stream_dtos_use_camelcase() {
    let discover = A2aDiscoverRequest {
        agent_url: "https://peer.example/a2a/agents/worker".to_owned(),
        bearer_token: Some("cvk_super_secret_discover_token".to_owned()),
    };
    let discover_dbg = format!("{discover:?}");
    assert!(discover_dbg.contains("[REDACTED]"));
    assert!(!discover_dbg.contains("cvk_super_secret_discover_token"));

    let send = A2aOutboundSendRequest {
        agent_url: "https://peer.example/a2a/agents/worker".to_owned(),
        sender_mailbox_id: Some("amx_01930000-0000-7000-8000-000000000001".to_owned()),
        text: Some("hello".to_owned()),
        data: None,
        context_id: None,
        task_id: None,
        bearer_token: Some("cvk_super_secret_send_token".to_owned()),
        return_immediately: Some(true),
    };
    let send_dbg = format!("{send:?}");
    assert!(send_dbg.contains("[REDACTED]"));
    assert!(!send_dbg.contains("cvk_super_secret_send_token"));

    let stream_frame = A2aStreamResponseDto {
        task: None,
        status_update: Some(A2aTaskStatusUpdateEventDto {
            task_id: "atk_1".to_owned(),
            context_id: "ath_1".to_owned(),
            status: A2aTaskStatusDto {
                state: "TASK_STATE_COMPLETED".to_owned(),
                message: None,
                timestamp: None,
            },
            is_final: true,
            metadata: None,
        }),
    };
    let encoded = serde_json::to_value(&stream_frame).unwrap();
    assert_eq!(encoded["statusUpdate"]["taskId"], "atk_1");
    assert_eq!(encoded["statusUpdate"]["contextId"], "ath_1");
    assert_eq!(encoded["statusUpdate"]["final"], true);
    assert!(encoded.get("task").is_none());

    let list = A2aListTasksResponse {
        tasks: Vec::new(),
        total_size: 7,
    };
    let list_json = serde_json::to_value(&list).unwrap();
    assert_eq!(list_json["totalSize"], 7);
    assert!(list_json["tasks"].is_array());
}
