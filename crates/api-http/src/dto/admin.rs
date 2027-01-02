//! System, Capabilities, Policy, Accounts, Profiles, and Principals DTOs.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AccountStatus, ActorKind, ConnectedAccount, ContainerId, GuardrailConfig, Principal,
    Profile, ResourceScope, SendMode,
};
use engine::AccountCapabilitySummary;
use serde::{Deserialize, Serialize};
use storage_core::{BackendCapabilities, StorageHealth};
use utoipa::ToSchema;

use crate::dto::{PolicyLayerDto, capability_names_vec};
use crate::problem::{ApiError, parse_id};

/// Liveness probe response (`GET /healthz`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HealthzResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub uptime_secs: i64,
}

/// Readiness probe response (`GET /readyz`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReadyzResponse {
    pub status: String,
    pub backend_name: String,
    pub schema_version: u32,
    pub capabilities: BackendCapabilitiesDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl From<StorageHealth> for ReadyzResponse {
    fn from(h: StorageHealth) -> Self {
        Self {
            status: if h.healthy { "ready" } else { "unhealthy" }.to_owned(),
            backend_name: h.backend_name,
            schema_version: h.schema_version,
            capabilities: BackendCapabilitiesDto::from(h.capabilities),
            detail: h.detail,
        }
    }
}

/// Storage backend capability flags advertised by the active persistence adapter.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
pub struct BackendCapabilitiesDto {
    pub native_vector_index: bool,
    pub cross_process_notify: bool,
    pub multi_writer_leases: bool,
}

impl From<BackendCapabilities> for BackendCapabilitiesDto {
    fn from(c: BackendCapabilities) -> Self {
        Self {
            native_vector_index: c.native_vector_index,
            cross_process_notify: c.cross_process_notify,
            multi_writer_leases: c.multi_writer_leases,
        }
    }
}

/// Per-account effective capability summary returned inside `GET /v1/capabilities`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AccountCapabilityDto {
    pub account_id: String,
    /// What this token may do with the account. Hide the buttons for anything missing here.
    pub capabilities: Vec<String>,
    pub send_mode: String,
    pub has_mail_driver: bool,
    pub has_calendar_driver: bool,
    pub has_contacts_driver: bool,
    pub has_files_driver: bool,
    pub has_server_rules_driver: bool,
}

impl From<AccountCapabilitySummary> for AccountCapabilityDto {
    fn from(s: AccountCapabilitySummary) -> Self {
        Self {
            account_id: s.account_id.to_string(),
            capabilities: s.capabilities,
            send_mode: send_mode_to_str(s.send_mode).to_owned(),
            has_mail_driver: s.mail_driver.is_some(),
            has_calendar_driver: s.calendar_driver.is_some(),
            has_contacts_driver: s.contacts_driver.is_some(),
            has_files_driver: s.files_driver.is_some(),
            has_server_rules_driver: s.server_rules_driver.is_some(),
        }
    }
}

/// Caller's effective permissions, active instance policy, and backend capabilities.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CapabilitiesResponse {
    pub principal_id: String,
    pub principal_name: String,
    pub actor_kind: String,
    pub send_mode: String,
    pub instance_policy: PolicyLayerDto,
    pub principal_capabilities: Vec<String>,
    pub backend: BackendCapabilitiesDto,
    pub accounts: Vec<AccountCapabilityDto>,
}

/// Request payload for `PUT /v1/policy` to live-reconfigure the L1 instance policy.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdatePolicyRequest {
    pub preset: String,
    #[serde(default)]
    pub allow_extra: Vec<String>,
    #[serde(default)]
    pub forbid: Vec<String>,
}

/// Connected account wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AccountDto {
    pub id: String,
    /// Also the sender name of its mail.
    pub display_name: String,
    pub primary_email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_hint: Option<String>,
    /// `active` or `disabled`. For an expired login, see `GET /v1/accounts/{acc}/sync`.
    pub status: String,
    pub policy: PolicyLayerDto,
    /// What the login at the mail provider allows at most.
    pub grant_ceiling: Vec<String>,
    pub profile_ids: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<ConnectedAccount> for AccountDto {
    fn from(a: ConnectedAccount) -> Self {
        Self {
            id: a.id.to_string(),
            display_name: a.display_name,
            primary_email: a.primary_email,
            provider_hint: a.provider_hint,
            status: account_status_to_str(a.status).to_owned(),
            policy: PolicyLayerDto::from(&a.policy),
            grant_ceiling: capability_names_vec(a.grant_ceiling),
            profile_ids: a.profile_ids.into_iter().map(|p| p.to_string()).collect(),
            created_at: a.created_at,
            updated_at: a.updated_at,
        }
    }
}

/// Request payload for `POST /v1/accounts`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateAccountRequest {
    pub display_name: String,
    pub primary_email: String,
    #[serde(default)]
    pub provider_hint: Option<String>,
    /// Optional L2 account policy (defaults to `PermissionPreset::Standard`).
    #[serde(default)]
    pub policy: Option<PolicyLayerDto>,
    /// Optional L3 verified provider grant capabilities (defaults to all capabilities).
    #[serde(default)]
    pub grant_ceiling: Option<Vec<String>>,
    #[serde(default)]
    pub profile_ids: Vec<String>,
}

/// Profile grouping wire representation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProfileDto {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    pub account_ids: Vec<String>,
    pub is_default: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Profile> for ProfileDto {
    fn from(p: Profile) -> Self {
        Self {
            id: p.id.to_string(),
            name: p.name,
            color: p.color,
            account_ids: p.account_ids.into_iter().map(|a| a.to_string()).collect(),
            is_default: p.is_default,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

/// Request payload for `POST /v1/profiles`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateProfileRequest {
    pub name: String,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub account_ids: Vec<String>,
    #[serde(default)]
    pub is_default: bool,
}

/// Account/container visibility scope attached to a [`Principal`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ResourceScopeDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_accounts: Option<Vec<String>>,
    #[serde(default)]
    pub denied_accounts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_containers: Option<Vec<String>>,
    #[serde(default)]
    pub denied_containers: Vec<String>,
}

impl From<&ResourceScope> for ResourceScopeDto {
    fn from(s: &ResourceScope) -> Self {
        Self {
            allowed_accounts: s
                .allowed_accounts
                .as_ref()
                .map(|set| set.iter().map(ToString::to_string).collect()),
            denied_accounts: s.denied_accounts.iter().map(ToString::to_string).collect(),
            allowed_containers: s
                .allowed_containers
                .as_ref()
                .map(|set| set.iter().map(ToString::to_string).collect()),
            denied_containers: s
                .denied_containers
                .iter()
                .map(ToString::to_string)
                .collect(),
        }
    }
}

impl ResourceScopeDto {
    pub fn into_domain(&self) -> Result<ResourceScope, ApiError> {
        Ok(ResourceScope {
            allowed_accounts: self
                .allowed_accounts
                .as_deref()
                .map(parse_id_set::<AccountId>)
                .transpose()?,
            denied_accounts: parse_id_set::<AccountId>(&self.denied_accounts)?,
            allowed_containers: self
                .allowed_containers
                .as_deref()
                .map(parse_id_set::<ContainerId>)
                .transpose()?,
            denied_containers: parse_id_set::<ContainerId>(&self.denied_containers)?,
        })
    }
}

fn parse_id_set<T>(raw: &[String]) -> Result<BTreeSet<T>, ApiError>
where
    T: Ord + std::str::FromStr<Err = core_model::IdParseError>,
{
    raw.iter().map(|s| parse_id::<T>(s)).collect()
}

/// Outbound guardrail configuration wire representation.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct GuardrailConfigDto {
    #[serde(default)]
    pub max_recipients: Option<usize>,
    #[serde(default)]
    pub max_sends_per_hour: Option<u32>,
    #[serde(default)]
    pub max_sends_per_day: Option<u32>,
    #[serde(default)]
    pub undo_send_secs: Option<u32>,
    #[serde(default)]
    pub require_idempotency_key: Option<bool>,
    #[serde(default)]
    pub recipient_domain_allowlist: Vec<String>,
    #[serde(default)]
    pub recipient_domain_blocklist: Vec<String>,
    #[serde(default)]
    pub allow_auto_reply_override: Option<bool>,
}

impl From<&GuardrailConfig> for GuardrailConfigDto {
    fn from(g: &GuardrailConfig) -> Self {
        Self {
            max_recipients: Some(g.max_recipients),
            max_sends_per_hour: Some(g.max_sends_per_hour),
            max_sends_per_day: Some(g.max_sends_per_day),
            undo_send_secs: Some(g.undo_send_secs),
            require_idempotency_key: Some(g.require_idempotency_key),
            recipient_domain_allowlist: g.recipient_domain_allowlist.clone(),
            recipient_domain_blocklist: g.recipient_domain_blocklist.clone(),
            allow_auto_reply_override: Some(g.allow_auto_reply_override),
        }
    }
}

impl From<GuardrailConfigDto> for GuardrailConfig {
    fn from(g: GuardrailConfigDto) -> Self {
        let defaults = Self::default();
        Self {
            max_recipients: g.max_recipients.unwrap_or(defaults.max_recipients),
            max_sends_per_hour: g.max_sends_per_hour.unwrap_or(defaults.max_sends_per_hour),
            max_sends_per_day: g.max_sends_per_day.unwrap_or(defaults.max_sends_per_day),
            undo_send_secs: g.undo_send_secs.unwrap_or(defaults.undo_send_secs),
            require_idempotency_key: g
                .require_idempotency_key
                .unwrap_or(defaults.require_idempotency_key),
            recipient_domain_allowlist: g.recipient_domain_allowlist,
            recipient_domain_blocklist: g.recipient_domain_blocklist,
            allow_auto_reply_override: g
                .allow_auto_reply_override
                .unwrap_or(defaults.allow_auto_reply_override),
        }
    }
}

/// Authenticated principal wire representation (never exposes raw token or hash).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PrincipalDto {
    pub id: String,
    pub name: String,
    pub actor_kind: String,
    pub policy: PolicyLayerDto,
    pub scope: ResourceScopeDto,
    pub send_mode: String,
    pub revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Principal> for PrincipalDto {
    fn from(p: Principal) -> Self {
        Self {
            id: p.id.to_string(),
            name: p.name,
            actor_kind: actor_kind_to_str(p.actor_kind).to_owned(),
            policy: PolicyLayerDto::from(&p.policy),
            scope: ResourceScopeDto::from(&p.scope),
            send_mode: send_mode_to_str(p.send_mode).to_owned(),
            revoked: p.revoked,
            expires_at: p.expires_at,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

/// Request payload for `POST /v1/principals`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreatePrincipalRequest {
    pub name: String,
    #[serde(default = "default_actor_kind")]
    pub actor_kind: String,
    #[serde(default)]
    pub policy: Option<PolicyLayerDto>,
    #[serde(default)]
    pub scope: ResourceScopeDto,
    #[serde(default = "default_send_mode")]
    pub send_mode: String,
    #[serde(default)]
    pub guardrails: Option<GuardrailConfigDto>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Response returned once when creating a principal, including its plaintext Bearer token.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct CreatePrincipalResponse {
    pub principal: PrincipalDto,
    /// Plaintext Bearer token (`cvk_...`), shown ONLY upon creation.
    pub bearer_token: String,
}

impl std::fmt::Debug for CreatePrincipalResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatePrincipalResponse")
            .field("principal", &self.principal)
            .field("bearer_token", &"[REDACTED]")
            .finish()
    }
}

/// Request payload for `PATCH /v1/accounts/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateAccountRequest {
    pub display_name: String,
}

fn default_actor_kind() -> String {
    "human".to_owned()
}

fn default_send_mode() -> String {
    "autonomous".to_owned()
}

#[must_use]
pub const fn account_status_to_str(s: AccountStatus) -> &'static str {
    match s {
        AccountStatus::Active => "active",
        AccountStatus::Syncing => "syncing",
        AccountStatus::ReauthorizationRequired => "reauthorization_required",
        AccountStatus::Disabled => "disabled",
        AccountStatus::Error => "error",
    }
}

#[must_use]
pub const fn actor_kind_to_str(k: ActorKind) -> &'static str {
    match k {
        ActorKind::Human => "human",
        ActorKind::Automation => "automation",
        ActorKind::AiAgent => "ai_agent",
    }
}

pub fn parse_actor_kind(raw: &str) -> Result<ActorKind, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "human" => Ok(ActorKind::Human),
        "automation" => Ok(ActorKind::Automation),
        "ai_agent" => Ok(ActorKind::AiAgent),
        other => Err(ApiError::bad_request(
            "principal.invalid_actor_kind",
            format!("unknown actor_kind '{other}'; expected human, automation, or ai_agent"),
        )),
    }
}

#[must_use]
pub const fn send_mode_to_str(m: SendMode) -> &'static str {
    match m {
        SendMode::Disabled => "disabled",
        SendMode::ApprovalQueue => "approval_queue",
        SendMode::Autonomous => "autonomous",
    }
}

pub fn parse_send_mode(raw: &str) -> Result<SendMode, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "disabled" => Ok(SendMode::Disabled),
        "approval_queue" => Ok(SendMode::ApprovalQueue),
        "autonomous" => Ok(SendMode::Autonomous),
        other => Err(ApiError::bad_request(
            "principal.invalid_send_mode",
            format!(
                "unknown send_mode '{other}'; expected disabled, approval_queue, or autonomous"
            ),
        )),
    }
}
