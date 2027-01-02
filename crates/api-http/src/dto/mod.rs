//! Wire-level OpenAPI 3.1 Data Transfer Objects (`utoipa::ToSchema`) for all v1 REST,
//! SSE, WebSocket, and Standard Webhooks v1 payloads.

pub mod a2a;
pub mod admin;
pub mod agent_mail;
pub mod bulk;
pub mod compose;
pub mod content;
pub mod gmail;
pub mod mail;
pub mod providers;
pub mod status;
pub mod workflows;

pub use a2a::*;
pub use admin::*;
pub use agent_mail::*;
pub use bulk::*;
pub use compose::*;
pub use content::*;
pub use gmail::*;
pub use mail::*;
pub use providers::*;
pub use status::*;
pub use workflows::*;

use core_model::{PermissionPreset, PermissionSet, PolicyLayer};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::problem::ApiError;

/// Policy layer payload configuring `(preset | allow_extra) & !forbid` by capability names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PolicyLayerDto {
    /// Named preset (`full`, `standard`, `triage_and_draft`, `triage_only`, `read_only`, `agent_mail_only`, `custom`).
    pub preset: String,
    /// Additional capability names to enable beyond `preset` (e.g. `["mail:purge"]`).
    #[serde(default)]
    pub allow_extra: Vec<String>,
    /// Capability names explicitly forbidden (always wins over `preset` and `allow_extra`).
    #[serde(default)]
    pub forbid: Vec<String>,
    /// Resolved effective capability names for this single policy layer (output-only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_capabilities: Vec<String>,
}

impl From<&PolicyLayer> for PolicyLayerDto {
    fn from(layer: &PolicyLayer) -> Self {
        Self {
            preset: preset_to_str(layer.preset).to_owned(),
            allow_extra: capability_names_vec(layer.allow_extra),
            forbid: capability_names_vec(layer.forbid),
            resolved_capabilities: capability_names_vec(layer.resolve()),
        }
    }
}

pub(crate) fn capability_names_vec(set: PermissionSet) -> Vec<String> {
    set.capability_names()
        .into_iter()
        .map(ToOwned::to_owned)
        .collect()
}

impl PolicyLayerDto {
    /// Parses and validates this DTO into a domain [`PolicyLayer`].
    pub fn into_domain(&self) -> Result<PolicyLayer, ApiError> {
        let preset = parse_preset(&self.preset)?;
        let allow_extra = parse_capability_list(&self.allow_extra)?;
        let forbid = parse_capability_list(&self.forbid)?;
        Ok(PolicyLayer {
            preset,
            allow_extra,
            forbid,
        })
    }
}

/// Converts a [`PermissionPreset`] to its canonical snake_case wire name.
#[must_use]
pub const fn preset_to_str(preset: PermissionPreset) -> &'static str {
    match preset {
        PermissionPreset::Full => "full",
        PermissionPreset::Standard => "standard",
        PermissionPreset::TriageAndDraft => "triage_and_draft",
        PermissionPreset::TriageOnly => "triage_only",
        PermissionPreset::ReadOnly => "read_only",
        PermissionPreset::AgentMailOnly => "agent_mail_only",
        PermissionPreset::Custom => "custom",
    }
}

/// Parses a canonical snake_case wire name into a [`PermissionPreset`].
pub fn parse_preset(raw: &str) -> Result<PermissionPreset, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "full" => Ok(PermissionPreset::Full),
        "standard" => Ok(PermissionPreset::Standard),
        "triage_and_draft" => Ok(PermissionPreset::TriageAndDraft),
        "triage_only" => Ok(PermissionPreset::TriageOnly),
        "read_only" => Ok(PermissionPreset::ReadOnly),
        "agent_mail_only" => Ok(PermissionPreset::AgentMailOnly),
        "custom" => Ok(PermissionPreset::Custom),
        other => Err(ApiError::bad_request(
            "policy.invalid_preset",
            format!(
                "unknown permission preset '{other}'; expected one of full, standard, triage_and_draft, triage_only, read_only, agent_mail_only, custom"
            ),
        )),
    }
}

/// Parses a list of canonical capability names (e.g. `["mail:read", "mail:send"]`) into a bitmask.
pub fn parse_capability_list(names: &[String]) -> Result<PermissionSet, ApiError> {
    let mut set = PermissionSet::empty();
    for raw in names {
        let trimmed = raw.trim();
        let bit = PermissionSet::from_capability_name(trimmed).ok_or_else(|| {
            ApiError::bad_request(
                "policy.invalid_capability",
                format!("unknown capability name '{trimmed}'"),
            )
        })?;
        set |= bit;
    }
    Ok(set)
}

/// Generic delete confirmation envelope.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteResponse {
    /// `false` if there was nothing left to delete.
    pub deleted: bool,
    pub id: String,
}
