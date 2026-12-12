//! Google A2A v1.0 Agent Card discovery endpoints and projection helpers.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::Path;
use chrono::Utc;
use core_model::AgentMailbox;
use serde_json::json;

use crate::auth::AuthContext;
use crate::dto::{
    A2A_MAILBOX_EXTENSION_URI, A2aAgentCapabilitiesDto, A2aAgentCardDto, A2aAgentExtensionDto,
    A2aAgentInterfaceDto, A2aAgentSkillDto, A2aSecuritySchemeDto, agent_liveness_to_str,
};
use crate::problem::ApiError;

const A2A_PROTOCOL_BINDING: &str = "HTTP+JSON";
const A2A_PROTOCOL_VERSION: &str = "1.0";
const A2A_HUB_VERSION: &str = "0.1.0";

fn default_modes() -> Vec<String> {
    vec!["text/plain".to_owned(), "application/json".to_owned()]
}

fn default_security_schemes() -> BTreeMap<String, A2aSecuritySchemeDto> {
    let mut schemes = BTreeMap::new();
    schemes.insert(
        "bearer_auth".to_owned(),
        A2aSecuritySchemeDto {
            scheme_type: "http".to_owned(),
            scheme: Some("bearer".to_owned()),
            bearer_format: Some("cvk_<hex>".to_owned()),
            description: Some(
                "Scoped Corvus Principal Bearer token (Authorization: Bearer cvk_...)".to_owned(),
            ),
        },
    );
    schemes
}

/// Unauthenticated A2A v1.0 discovery card for the Corvus Agent Mail Hub (`GET /.well-known/agent-card.json`).
#[utoipa::path(
    get,
    path = "/.well-known/agent-card.json",
    tag = "A2A",
    responses(
        (status = 200, description = "Corvus Agent Mail Hub A2A v1.0 discovery card", body = A2aAgentCardDto)
    )
)]
pub async fn hub_agent_card() -> Json<A2aAgentCardDto> {
    Json(A2aAgentCardDto {
        name: "Corvus Agent Mail Hub".to_owned(),
        description: "Self-hosted Corvus Agent Mail Hub exposing durable agent mailboxes over Google A2A v1.0 HTTP+JSON.".to_owned(),
        version: A2A_HUB_VERSION.to_owned(),
        supported_interfaces: vec![A2aAgentInterfaceDto {
            url: "/a2a".to_owned(),
            protocol_binding: A2A_PROTOCOL_BINDING.to_owned(),
            protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
        }],
        capabilities: A2aAgentCapabilitiesDto {
            streaming: true,
            push_notifications: true,
            state_transition_history: true,
            extensions: vec![A2aAgentExtensionDto {
                uri: A2A_MAILBOX_EXTENSION_URI.to_owned(),
                description: Some(
                    "Corvus Agent Mail durable mailbox addressing, session resumption, and ack semantics"
                        .to_owned(),
                ),
                required: false,
                params: None,
            }],
        },
        default_input_modes: default_modes(),
        default_output_modes: default_modes(),
        security_schemes: default_security_schemes(),
        skills: vec![A2aAgentSkillDto {
            id: "corvus-agent-mail-hub".to_owned(),
            name: "Corvus Agent Mail Routing".to_owned(),
            description: "Discover per-agent A2A cards at /a2a/agents/{handle}/.well-known/agent-card.json and exchange durable async tasks.".to_owned(),
            tags: vec!["agent-mail".to_owned(), "a2a".to_owned(), "corvus".to_owned()],
            input_modes: default_modes(),
            output_modes: default_modes(),
        }],
    })
}

/// Authenticated per-mailbox A2A v1.0 Agent Card (`GET /a2a/agents/{handle}/.well-known/agent-card.json`).
#[utoipa::path(
    get,
    path = "/a2a/agents/{handle}/.well-known/agent-card.json",
    tag = "A2A",
    params(("handle" = String, Path, description = "Target agent mailbox handle")),
    responses(
        (status = 200, description = "Per-agent A2A v1.0 Agent Card", body = A2aAgentCardDto),
        (status = 401, description = "Unauthorized", body = crate::problem::ProblemDetails),
        (status = 403, description = "Missing agent_mail:discover or agent_mail:read capability", body = crate::problem::ProblemDetails),
        (status = 404, description = "Agent mailbox handle not found", body = crate::problem::ProblemDetails)
    ),
    security(("bearer_auth" = []))
)]
pub async fn agent_card(
    auth: AuthContext,
    Path(handle): Path<String>,
) -> Result<Json<A2aAgentCardDto>, ApiError> {
    let mailbox = auth
        .workspace
        .agent_mail()
        .get_mailbox_by_handle(&handle)
        .await?;
    Ok(Json(project_mailbox_agent_card(&mailbox)))
}

fn project_mailbox_agent_card(mailbox: &AgentMailbox) -> A2aAgentCardDto {
    let liveness = agent_liveness_to_str(mailbox.liveness_at(Utc::now()));
    let mut base_tags = mailbox.tags.clone();
    base_tags.push(mailbox.runtime.as_str().to_owned());
    if let Some(ref role) = mailbox.role {
        base_tags.push(role.clone());
    }

    let skills = if mailbox.capabilities.is_empty() {
        vec![A2aAgentSkillDto {
            id: mailbox.handle.clone(),
            name: mailbox.display_name.clone(),
            description: mailbox.role.as_deref().map_or_else(
                || format!("Corvus agent mailbox '@{}'", mailbox.handle),
                |r| format!("Corvus agent mailbox '@{}' (role: {r})", mailbox.handle),
            ),
            tags: base_tags,
            input_modes: default_modes(),
            output_modes: default_modes(),
        }]
    } else {
        mailbox
            .capabilities
            .iter()
            .map(|cap| {
                let mut tags = base_tags.clone();
                tags.push(cap.clone());
                A2aAgentSkillDto {
                    id: cap.clone(),
                    name: cap.clone(),
                    description: format!("Capability '{cap}' provided by @{}", mailbox.handle),
                    tags,
                    input_modes: default_modes(),
                    output_modes: default_modes(),
                }
            })
            .collect()
    };

    let description = match mailbox.role.as_deref() {
        Some(role) => format!(
            "Corvus agent mailbox '@{}' (role: {role}, runtime: {}, status: {})",
            mailbox.handle,
            mailbox.runtime.as_str(),
            mailbox.status.as_str()
        ),
        None => format!(
            "Corvus agent mailbox '@{}' (runtime: {}, status: {})",
            mailbox.handle,
            mailbox.runtime.as_str(),
            mailbox.status.as_str()
        ),
    };

    A2aAgentCardDto {
        name: mailbox.display_name.clone(),
        description,
        version: A2A_HUB_VERSION.to_owned(),
        supported_interfaces: vec![A2aAgentInterfaceDto {
            url: format!("/a2a/agents/{}", mailbox.handle),
            protocol_binding: A2A_PROTOCOL_BINDING.to_owned(),
            protocol_version: A2A_PROTOCOL_VERSION.to_owned(),
        }],
        capabilities: A2aAgentCapabilitiesDto {
            streaming: true,
            push_notifications: true,
            state_transition_history: true,
            extensions: vec![A2aAgentExtensionDto {
                uri: A2A_MAILBOX_EXTENSION_URI.to_owned(),
                description: Some(
                    "Corvus Agent Mail mailbox metadata, status, and runtime attributes".to_owned(),
                ),
                required: false,
                params: Some(json!({
                    "mailbox_id": mailbox.id.to_string(),
                    "handle": mailbox.handle,
                    "status": mailbox.status.as_str(),
                    "liveness": liveness,
                    "runtime": mailbox.runtime.as_str(),
                    "role": mailbox.role,
                    "swarm_id": mailbox.swarm_id,
                })),
            }],
        },
        default_input_modes: default_modes(),
        default_output_modes: default_modes(),
        security_schemes: default_security_schemes(),
        skills,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use core_model::{AgentMailboxId, AgentMailboxStatus, AgentRuntimeKind, PrincipalId};

    use super::*;

    #[test]
    fn mailbox_card_projects_handle_skills_and_extension_metadata() {
        let now = Utc::now();
        let mbx = AgentMailbox {
            id: AgentMailboxId::new_v7(),
            handle: "reviewer-1".to_owned(),
            display_name: "Reviewer Bot".to_owned(),
            owner_principal_id: PrincipalId::new_v7(),
            runtime: AgentRuntimeKind::Claude,
            session_id: "sess-rev".to_owned(),
            machine_id: None,
            workspace_root: None,
            git_repo: None,
            git_branch: None,
            swarm_id: Some("swarm-1".to_owned()),
            parent_mailbox_id: None,
            role: Some("reviewer".to_owned()),
            capabilities: vec!["rust-review".to_owned(), "security-audit".to_owned()],
            tags: vec!["review".to_owned()],
            status: AgentMailboxStatus::Active,
            lease_generation: 1,
            last_heartbeat_at: now,
            heartbeat_ttl_secs: 300,
            transcript_path: None,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            archived_at: None,
        };

        let card = project_mailbox_agent_card(&mbx);
        assert_eq!(card.name, "Reviewer Bot");
        assert_eq!(card.supported_interfaces.len(), 1);
        assert_eq!(card.supported_interfaces[0].url, "/a2a/agents/reviewer-1");
        assert_eq!(card.supported_interfaces[0].protocol_binding, "HTTP+JSON");
        assert_eq!(card.supported_interfaces[0].protocol_version, "1.0");
        assert_eq!(card.skills.len(), 2);
        assert_eq!(card.skills[0].id, "rust-review");
        assert_eq!(card.skills[1].id, "security-audit");
        assert_eq!(card.capabilities.extensions.len(), 1);
        assert_eq!(
            card.capabilities.extensions[0].uri,
            A2A_MAILBOX_EXTENSION_URI
        );
        let params = card.capabilities.extensions[0].params.as_ref().unwrap();
        assert_eq!(params["handle"], "reviewer-1");
        assert_eq!(params["runtime"], "claude");
        assert_eq!(params["status"], "active");
    }
}
