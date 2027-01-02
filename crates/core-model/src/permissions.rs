use std::collections::BTreeSet;

use bitflags::bitflags;
use chrono::{DateTime, Utc};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use crate::errors::PolicyLayerKind;
use crate::guardrails::GuardrailConfig;
use crate::ids::{AccountId, ApprovalId, AuditId, ContainerId, DraftId, PrincipalId};

bitflags! {
    /// 26-capability `u128` permission bitmask evaluated across all four policy layers.
    ///
    /// Stored as the names of its flags, such as `MAIL_READ | MAIL_SEND`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
    #[serde(transparent)]
    pub struct PermissionSet: u128 {
        // Mail (10)
        const MAIL_READ             = 1 << 0;
        const MAIL_MARK             = 1 << 1;
        const MAIL_MOVE             = 1 << 2;
        const MAIL_LABEL            = 1 << 3;
        const MAIL_TRASH            = 1 << 4;
        const MAIL_PURGE            = 1 << 5;
        const MAIL_DRAFT_OWN        = 1 << 6;
        const MAIL_DRAFT_ANY        = 1 << 7;
        const MAIL_SEND             = 1 << 8;
        const MAIL_CONTAINERS_WRITE = 1 << 9;

        // Calendar (2)
        const CALENDAR_READ         = 1 << 10;
        const CALENDAR_WRITE        = 1 << 11;

        // Contacts (2)
        const CONTACTS_READ         = 1 << 12;
        const CONTACTS_WRITE        = 1 << 13;

        // Files (3)
        const FILES_READ            = 1 << 14;
        const FILES_WRITE           = 1 << 15;
        const FILES_SHARE           = 1 << 16;

        // Rules & Workflows (4)
        const RULES_READ            = 1 << 17;
        const RULES_WRITE           = 1 << 18;
        const SIEVE_RAW             = 1 << 19;
        const WORKFLOWS_WRITE       = 1 << 20;

        // AI, Events, Webhooks, Admin (5)
        const AI_USE                = 1 << 21;
        const EVENTS_READ           = 1 << 22;
        const WEBHOOKS_MANAGE       = 1 << 23;
        const WEBHOOKS_CONTEXT      = 1 << 24;
        const ADMIN                 = 1 << 25;
    }
}

impl PermissionSet {
    /// All read-only capabilities.
    pub const ALL_READ: Self = Self::MAIL_READ
        .union(Self::CALENDAR_READ)
        .union(Self::CONTACTS_READ)
        .union(Self::FILES_READ)
        .union(Self::RULES_READ)
        .union(Self::EVENTS_READ);

    /// Any of these lets a caller see mail data. An admin can, because they may grant it to themselves.
    pub const READ_ACCESS: Self = Self::ALL_READ.union(Self::ADMIN);

    /// Standard non-destructive mail triage capabilities.
    pub const MAIL_TRIAGE: Self = Self::MAIL_MARK
        .union(Self::MAIL_MOVE)
        .union(Self::MAIL_LABEL)
        .union(Self::MAIL_TRASH);

    /// Canonical registry of all 26 capabilities and their scope names.
    pub const CAPABILITY_NAMES: &[(Self, &'static str)] = &[
        (Self::MAIL_READ, "mail:read"),
        (Self::MAIL_MARK, "mail:mark"),
        (Self::MAIL_MOVE, "mail:move"),
        (Self::MAIL_LABEL, "mail:label"),
        (Self::MAIL_TRASH, "mail:trash"),
        (Self::MAIL_PURGE, "mail:purge"),
        (Self::MAIL_DRAFT_OWN, "mail:draft:own"),
        (Self::MAIL_DRAFT_ANY, "mail:draft:any"),
        (Self::MAIL_SEND, "mail:send"),
        (Self::MAIL_CONTAINERS_WRITE, "mail:containers:write"),
        (Self::CALENDAR_READ, "calendar:read"),
        (Self::CALENDAR_WRITE, "calendar:write"),
        (Self::CONTACTS_READ, "contacts:read"),
        (Self::CONTACTS_WRITE, "contacts:write"),
        (Self::FILES_READ, "files:read"),
        (Self::FILES_WRITE, "files:write"),
        (Self::FILES_SHARE, "files:share"),
        (Self::RULES_READ, "rules:read"),
        (Self::RULES_WRITE, "rules:write"),
        (Self::SIEVE_RAW, "sieve:raw"),
        (Self::WORKFLOWS_WRITE, "workflows:write"),
        (Self::AI_USE, "ai:use"),
        (Self::EVENTS_READ, "events:read"),
        (Self::WEBHOOKS_MANAGE, "webhooks:manage"),
        (Self::WEBHOOKS_CONTEXT, "webhooks:write:context"),
        (Self::ADMIN, "admin"),
    ];

    /// Returns the canonical human-readable scope name for a single capability bit.
    #[must_use]
    pub const fn single_capability_name(self) -> Option<&'static str> {
        let mut idx = 0;
        while idx < Self::CAPABILITY_NAMES.len() {
            let (flag, name) = Self::CAPABILITY_NAMES[idx];
            if flag.bits() == self.bits() {
                return Some(name);
            }
            idx += 1;
        }
        None
    }

    /// Parses a canonical scope name (e.g. `"mail:send"`) into its single capability bit.
    #[must_use]
    pub fn from_capability_name(name: &str) -> Option<Self> {
        Self::CAPABILITY_NAMES
            .iter()
            .find_map(|&(flag, candidate)| (candidate == name).then_some(flag))
    }

    /// Returns the canonical names of every capability bit set in `self`.
    #[must_use]
    pub fn capability_names(self) -> Vec<&'static str> {
        Self::CAPABILITY_NAMES
            .iter()
            .filter_map(|&(flag, name)| self.contains(flag).then_some(name))
            .collect()
    }
}

/// Ignores the capabilities of agent mail, which Corvus had until version 0.2. Tokens and accounts
/// from then can still name them.
impl<'de> Deserialize<'de> for PermissionSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let names = String::deserialize(deserializer)?;
        let known: Vec<&str> = names
            .split('|')
            .filter(|name| !name.trim().starts_with("AGENT_MAIL_"))
            .collect();
        bitflags::parser::from_str(&known.join("|")).map_err(D::Error::custom)
    }
}

/// Named capability bundles selectable at Instance, Account, or Principal layers.
///
/// Defaults to [`PermissionPreset::Standard`] (zero hardcoded `read_only` lock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionPreset {
    Full,
    #[default]
    Standard,
    TriageAndDraft,
    TriageOnly,
    ReadOnly,
    /// Also read from `agent_mail_only`, a preset that Corvus had until version 0.2. Its tokens
    /// may do nothing any more.
    #[serde(alias = "agent_mail_only")]
    Custom,
}

impl PermissionPreset {
    /// Expands this preset into its baseline [`PermissionSet`].
    #[must_use]
    pub const fn permissions(self) -> PermissionSet {
        match self {
            Self::Full => PermissionSet::all(),
            Self::Standard => PermissionSet::all()
                .difference(PermissionSet::MAIL_PURGE)
                .difference(PermissionSet::SIEVE_RAW)
                .difference(PermissionSet::ADMIN),
            Self::TriageAndDraft => PermissionSet::ALL_READ
                .union(PermissionSet::MAIL_TRIAGE)
                .union(PermissionSet::MAIL_DRAFT_OWN)
                .union(PermissionSet::WORKFLOWS_WRITE),
            Self::TriageOnly => PermissionSet::ALL_READ
                .union(PermissionSet::MAIL_MARK)
                .union(PermissionSet::MAIL_MOVE)
                .union(PermissionSet::MAIL_LABEL),
            Self::ReadOnly => PermissionSet::ALL_READ,
            Self::Custom => PermissionSet::empty(),
        }
    }
}

/// Composable policy layer evaluated as `(preset | allow_extra) & !forbid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLayer {
    pub preset: PermissionPreset,
    pub allow_extra: PermissionSet,
    pub forbid: PermissionSet,
}

impl Default for PolicyLayer {
    fn default() -> Self {
        Self {
            preset: PermissionPreset::Standard,
            allow_extra: PermissionSet::empty(),
            forbid: PermissionSet::empty(),
        }
    }
}

impl PolicyLayer {
    /// Creates a policy layer initialized from a preset with no overrides.
    #[must_use]
    pub const fn from_preset(preset: PermissionPreset) -> Self {
        Self {
            preset,
            allow_extra: PermissionSet::empty(),
            forbid: PermissionSet::empty(),
        }
    }

    /// Resolves this layer's allowed capabilities. Explicit `forbid` ALWAYS wins
    /// and unknown/undefined bits are truncated.
    #[must_use]
    pub const fn resolve(&self) -> PermissionSet {
        self.preset
            .permissions()
            .union(self.allow_extra)
            .difference(self.forbid)
            .intersection(PermissionSet::all())
    }
}

/// Result of intersecting L1 (Instance), L2 (Account), L3 (Provider Grant), and L4 (Principal).
///
/// Retains each resolved layer mask so callers can both test [`Self::allows`] and
/// diagnose the outermost [`PolicyLayerKind`] via [`Self::blocking_layer`] or
/// [`Self::require`] without re-passing or re-resolving the four policy layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EffectivePermissions {
    instance: PermissionSet,
    account: PermissionSet,
    provider_grant: PermissionSet,
    principal: PermissionSet,
    effective: PermissionSet,
}

impl EffectivePermissions {
    /// Intersects all four policy layers into the caller's effective capability mask.
    #[must_use]
    pub const fn intersect(
        instance: &PolicyLayer,
        account: &PolicyLayer,
        provider_grant_ceiling: PermissionSet,
        principal: &PolicyLayer,
    ) -> Self {
        let l1 = instance.resolve();
        let l2 = account.resolve();
        let l3 = provider_grant_ceiling.intersection(PermissionSet::all());
        let l4 = principal.resolve();
        let effective = l1.intersection(l2).intersection(l3).intersection(l4);
        Self {
            instance: l1,
            account: l2,
            provider_grant: l3,
            principal: l4,
            effective,
        }
    }

    /// Returns the raw effective [`PermissionSet`].
    #[must_use]
    pub const fn bits(&self) -> PermissionSet {
        self.effective
    }

    /// Returns `true` iff every bit in `required` is granted.
    #[must_use]
    pub const fn allows(&self, required: PermissionSet) -> bool {
        self.effective.contains(required)
    }

    /// Identifies the outermost policy layer that blocked `required`, or `None` if permitted.
    #[must_use]
    pub const fn blocking_layer(&self, required: PermissionSet) -> Option<PolicyLayerKind> {
        if !self.instance.contains(required) {
            return Some(PolicyLayerKind::Instance);
        }
        if !self.account.contains(required) {
            return Some(PolicyLayerKind::Account);
        }
        if !self.provider_grant.contains(required) {
            return Some(PolicyLayerKind::ProviderGrant);
        }
        if !self.principal.contains(required) {
            return Some(PolicyLayerKind::Principal);
        }
        None
    }

    /// Checks `required` against all four layers, returning the outermost blocking layer on denial.
    pub const fn require(&self, required: PermissionSet) -> Result<(), PolicyLayerKind> {
        match self.blocking_layer(required) {
            Some(layer) => Err(layer),
            None => Ok(()),
        }
    }

    /// Convenience stateless helper equivalent to
    /// `EffectivePermissions::intersect(...).blocking_layer(required)`.
    #[must_use]
    pub const fn first_blocking_layer(
        required: PermissionSet,
        instance: &PolicyLayer,
        account: &PolicyLayer,
        provider_grant_ceiling: PermissionSet,
        principal: &PolicyLayer,
    ) -> Option<PolicyLayerKind> {
        Self::intersect(instance, account, provider_grant_ceiling, principal)
            .blocking_layer(required)
    }
}

/// Account and container visibility scope attached to a [`Principal`].
///
/// A scope that names no containers shows every message, including those in no container at all.
/// Otherwise it enforces **strict container intersection**: a message is visible iff it belongs
/// to at least one non-virtual container AND every non-virtual container it belongs
/// to is permitted by `allowed_containers` (and not present in `denied_containers`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceScope {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_accounts: Option<BTreeSet<AccountId>>,
    #[serde(default)]
    pub denied_accounts: BTreeSet<AccountId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_containers: Option<BTreeSet<ContainerId>>,
    #[serde(default)]
    pub denied_containers: BTreeSet<ContainerId>,
}

impl ResourceScope {
    /// Returns `true` if `account_id` is within this principal's scope.
    #[must_use]
    pub fn is_account_visible(&self, account_id: AccountId) -> bool {
        !self.denied_accounts.contains(&account_id)
            && self
                .allowed_accounts
                .as_ref()
                .is_none_or(|allowed| allowed.contains(&account_id))
    }

    /// Returns `true` if `container_id` is within this principal's container scope.
    ///
    /// Explicit `denied_containers` always overrides `allowed_containers`.
    #[must_use]
    pub fn is_container_visible(&self, container_id: ContainerId) -> bool {
        !self.denied_containers.contains(&container_id)
            && self
                .allowed_containers
                .as_ref()
                .is_none_or(|allowed| allowed.contains(&container_id))
    }

    /// Returns `true` if a message in `msg_containers` is within this principal's scope.
    ///
    /// Without container limits, every message is. Archived Gmail messages can have no label, so
    /// they are in no container.
    ///
    /// With limits, virtual containers (such as `[Gmail]/All Mail`) are ignored when computing
    /// membership. The message needs at least one non-virtual container, AND every non-virtual
    /// container must be permitted by [`Self::is_container_visible`].
    #[must_use]
    pub fn is_message_visible(
        &self,
        msg_containers: &[ContainerId],
        virtual_containers: &BTreeSet<ContainerId>,
    ) -> bool {
        if self.allowed_containers.is_none() && self.denied_containers.is_empty() {
            return true;
        }
        let mut saw_non_virtual = false;
        for &cid in msg_containers {
            if virtual_containers.contains(&cid) {
                continue;
            }
            saw_non_virtual = true;
            if !self.is_container_visible(cid) {
                return false;
            }
        }
        saw_non_virtual
    }
}

/// Classification of the authenticated caller operating through a [`Principal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    #[default]
    Human,
    Automation,
    AiAgent,
}

/// Configurable outbound mail disposition policy for a [`Principal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendMode {
    Disabled,
    ApprovalQueue,
    #[default]
    Autonomous,
}

/// End-to-end encrypted message exposure policy for a [`Principal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E2eePolicy {
    #[default]
    DecryptIfConfigured,
    ExposeCiphertext,
    WithholdEncrypted,
}

/// Untrusted content presentation framing for downstream API / MCP consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentFraming {
    #[default]
    StructuredJson,
    UntrustedSpotlighting,
}

/// Authenticated caller bearing a scoped token, policy layer, and outbound guardrails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: PrincipalId,
    pub name: String,
    pub actor_kind: ActorKind,
    pub policy: PolicyLayer,
    pub scope: ResourceScope,
    pub send_mode: SendMode,
    pub e2ee_policy: E2eePolicy,
    pub content_framing: ContentFraming,
    pub guardrails: GuardrailConfig,
    pub token_hash: String,
    pub revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Principal {
    /// Returns `true` iff this principal is neither revoked nor expired as of `now`.
    #[must_use]
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        !self.revoked && self.expires_at.is_none_or(|exp| exp > now)
    }
}

/// Review status of a queued outbound [`ApprovalRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
    Dispatched,
}

/// Durable headless approval request created when `SendMode::ApprovalQueue` intercepts a send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: ApprovalId,
    pub account_id: AccountId,
    pub requested_by: PrincipalId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_id: Option<DraftId>,
    pub recipients: Vec<String>,
    pub subject: String,
    pub payload_sha256: String,
    pub status: ApprovalStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_by: Option<PrincipalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_note: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reviewed_at: Option<DateTime<Utc>>,
}

/// Append-only audit log record capturing policy decisions and undoable mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: AuditId,
    pub principal_id: PrincipalId,
    pub actor_kind: ActorKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    pub operation: String,
    pub resource_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub violated_layer: Option<PolicyLayerKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_capability: Option<String>,
    pub undoable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undone_at: Option<DateTime<Utc>>,
    pub occurred_at: DateTime<Utc>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn permission_set_has_26_distinct_capabilities() {
        let all = PermissionSet::all();
        assert_eq!(all.bits().count_ones(), 26);

        let mut names = BTreeSet::new();
        for bit in 0..26u32 {
            let flag = PermissionSet::from_bits(1u128 << bit).unwrap();
            let name = flag.single_capability_name().unwrap();
            assert_eq!(PermissionSet::from_capability_name(name), Some(flag));
            assert!(names.insert(name), "duplicate capability name {name}");
        }
        assert_eq!(names.len(), 26);
        assert_eq!(PermissionSet::from_capability_name("unknown:cap"), None);
        assert_eq!(
            (PermissionSet::MAIL_READ | PermissionSet::MAIL_SEND).capability_names(),
            vec!["mail:read", "mail:send"]
        );
    }

    #[test]
    fn default_preset_is_standard_not_read_only() {
        assert_eq!(PermissionPreset::default(), PermissionPreset::Standard);
        let std = PermissionPreset::Standard.permissions();
        assert!(std.contains(PermissionSet::MAIL_READ));
        assert!(std.contains(PermissionSet::MAIL_SEND));
        assert!(std.contains(PermissionSet::CALENDAR_WRITE));
        assert!(std.contains(PermissionSet::AI_USE));
        assert!(!std.contains(PermissionSet::MAIL_PURGE));
        assert!(!std.contains(PermissionSet::SIEVE_RAW));
        assert!(!std.contains(PermissionSet::ADMIN));

        let full = PermissionPreset::Full.permissions();
        assert!(full.contains(PermissionSet::MAIL_PURGE));
        assert!(full.contains(PermissionSet::SIEVE_RAW));
        assert!(full.contains(PermissionSet::ADMIN));

        let ro = PermissionPreset::ReadOnly.permissions();
        assert!(ro.contains(PermissionSet::MAIL_READ));
        assert!(!ro.contains(PermissionSet::MAIL_MARK));
        assert!(!ro.contains(PermissionSet::MAIL_SEND));
    }

    #[test]
    fn policies_that_name_agent_mail_can_still_be_read() {
        let old = json!({
            "preset": "agent_mail_only",
            "allow_extra": "MAIL_READ | AGENT_MAIL_ADMIN | MAIL_SEND",
            "forbid": "AGENT_MAIL_SEND"
        });
        let layer: PolicyLayer = serde_json::from_value(old).unwrap();
        let expected = PermissionSet::MAIL_READ | PermissionSet::MAIL_SEND;
        assert_eq!(layer.resolve(), expected);
        assert_eq!(
            serde_json::to_value(&layer).unwrap(),
            json!({ "preset": "custom", "allow_extra": "MAIL_READ | MAIL_SEND", "forbid": "" })
        );
        assert!(serde_json::from_value::<PermissionSet>(json!("MAIL_READ | NONSENSE")).is_err());
    }

    #[test]
    fn policy_layer_forbid_always_wins_over_preset_and_allow_extra() {
        let layer = PolicyLayer {
            preset: PermissionPreset::Full,
            allow_extra: PermissionSet::MAIL_SEND | PermissionSet::MAIL_PURGE,
            forbid: PermissionSet::MAIL_SEND | PermissionSet::MAIL_PURGE,
        };
        let resolved = layer.resolve();
        assert!(!resolved.contains(PermissionSet::MAIL_SEND));
        assert!(!resolved.contains(PermissionSet::MAIL_PURGE));
        assert!(resolved.contains(PermissionSet::MAIL_READ));

        // Unknown high bits deserialized into allow_extra are truncated on resolve.
        let dirty = PolicyLayer {
            preset: PermissionPreset::Custom,
            allow_extra: PermissionSet::from_bits_retain(
                PermissionSet::MAIL_READ.bits() | (1 << 99),
            ),
            forbid: PermissionSet::empty(),
        };
        assert_eq!(dirty.resolve(), PermissionSet::MAIL_READ);
    }

    #[test]
    fn effective_permissions_intersects_all_four_layers_and_diagnoses_denial() {
        let l1 = PolicyLayer::from_preset(PermissionPreset::Standard);
        let l2 = PolicyLayer::from_preset(PermissionPreset::TriageAndDraft);
        let l3 = PermissionSet::ALL_READ | PermissionSet::MAIL_TRIAGE;
        let l4 = PolicyLayer::from_preset(PermissionPreset::Full);

        let eff = EffectivePermissions::intersect(&l1, &l2, l3, &l4);
        assert!(eff.allows(PermissionSet::MAIL_MOVE));
        assert!(!eff.allows(PermissionSet::MAIL_DRAFT_OWN));
        assert!(!eff.allows(PermissionSet::MAIL_SEND));
        assert!(!eff.allows(PermissionSet::MAIL_PURGE));

        assert_eq!(
            eff.blocking_layer(PermissionSet::MAIL_PURGE),
            Some(PolicyLayerKind::Instance)
        );
        assert_eq!(eff.require(PermissionSet::MAIL_MOVE), Ok(()));
        assert_eq!(
            eff.require(PermissionSet::MAIL_SEND),
            Err(PolicyLayerKind::Account)
        );
        assert_eq!(
            eff.blocking_layer(PermissionSet::MAIL_DRAFT_OWN),
            Some(PolicyLayerKind::ProviderGrant)
        );
        assert_eq!(
            EffectivePermissions::first_blocking_layer(
                PermissionSet::MAIL_PURGE,
                &l1,
                &l2,
                l3,
                &l4
            ),
            Some(PolicyLayerKind::Instance)
        );
        assert_eq!(
            EffectivePermissions::first_blocking_layer(PermissionSet::MAIL_SEND, &l1, &l2, l3, &l4),
            Some(PolicyLayerKind::Account)
        );
        assert_eq!(
            EffectivePermissions::first_blocking_layer(
                PermissionSet::MAIL_DRAFT_OWN,
                &l1,
                &l2,
                l3,
                &l4
            ),
            Some(PolicyLayerKind::ProviderGrant)
        );

        let ro_principal = PolicyLayer::from_preset(PermissionPreset::ReadOnly);
        assert_eq!(
            EffectivePermissions::first_blocking_layer(
                PermissionSet::MAIL_MOVE,
                &l1,
                &l2,
                l3,
                &ro_principal
            ),
            Some(PolicyLayerKind::Principal)
        );
    }

    #[test]
    fn resource_scope_strict_container_intersection() {
        let inbox = ContainerId::new_v7();
        let work = ContainerId::new_v7();
        let spam = ContainerId::new_v7();
        let all_mail = ContainerId::new_v7();

        let virtual_set = BTreeSet::from([all_mail]);
        let scope = ResourceScope {
            allowed_containers: Some(BTreeSet::from([inbox, work])),
            denied_containers: BTreeSet::from([spam]),
            ..ResourceScope::default()
        };

        assert!(scope.is_message_visible(&[all_mail, inbox, work], &virtual_set));
        assert!(!scope.is_message_visible(&[all_mail, inbox, spam], &virtual_set));
        assert!(!scope.is_message_visible(&[all_mail], &virtual_set));
        assert!(!scope.is_message_visible(&[], &virtual_set));

        let only_denied = ResourceScope {
            denied_containers: BTreeSet::from([spam]),
            ..ResourceScope::default()
        };
        assert!(only_denied.is_message_visible(&[inbox], &virtual_set));
        assert!(!only_denied.is_message_visible(&[], &virtual_set));

        let unlimited = ResourceScope::default();
        assert!(unlimited.is_message_visible(&[], &virtual_set));
        assert!(unlimited.is_message_visible(&[all_mail], &virtual_set));

        let conflicting_scope = ResourceScope {
            allowed_containers: Some(BTreeSet::from([inbox])),
            denied_containers: BTreeSet::from([inbox]),
            ..ResourceScope::default()
        };
        assert!(!conflicting_scope.is_message_visible(&[inbox], &virtual_set));
    }

    #[test]
    fn resource_scope_account_visibility() {
        let acc1 = AccountId::new_v7();
        let acc2 = AccountId::new_v7();
        let scope = ResourceScope {
            allowed_accounts: Some(BTreeSet::from([acc1, acc2])),
            denied_accounts: BTreeSet::from([acc2]),
            ..ResourceScope::default()
        };
        assert!(scope.is_account_visible(acc1));
        assert!(!scope.is_account_visible(acc2));
        assert!(!scope.is_account_visible(AccountId::new_v7()));
    }

    #[test]
    fn principal_is_active_checks_revocation_and_expiry() {
        let now = Utc::now();
        let mut principal = Principal {
            id: PrincipalId::new_v7(),
            name: "agent".to_owned(),
            actor_kind: ActorKind::AiAgent,
            policy: PolicyLayer::default(),
            scope: ResourceScope::default(),
            send_mode: SendMode::ApprovalQueue,
            e2ee_policy: E2eePolicy::default(),
            content_framing: ContentFraming::default(),
            guardrails: GuardrailConfig::default(),
            token_hash: "sha256:abc".to_owned(),
            revoked: false,
            expires_at: None,
            created_at: now,
            updated_at: now,
        };
        assert!(principal.is_active(now));

        principal.expires_at = Some(now + chrono::Duration::seconds(60));
        assert!(principal.is_active(now));

        principal.expires_at = Some(now);
        assert!(!principal.is_active(now));

        principal.expires_at = None;
        principal.revoked = true;
        assert!(!principal.is_active(now));
    }
}
