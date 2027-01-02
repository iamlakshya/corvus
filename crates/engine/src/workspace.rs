//! [`CorvusEngine`] and pre-resolved [`ScopedWorkspace`] enforcing the four-layer
//! permission intersection (`Instance ∩ Account ∩ ProviderGrant ∩ Principal`),
//! strict account visibility (`NotFound` on out-of-scope access), shared Bearer header
//! parsing, and generic visible-page cursor filtering.

use std::collections::BTreeSet;
use std::sync::{Arc, PoisonError, RwLock};

use core_model::{
    AccountId, ConnectedAccount, Container, ContainerId, CorvusError, EffectivePermissions, Page,
    PermissionSet, PolicyLayer, PolicyLayerKind, Principal, ProfileId, SendMode,
};
use runtime_net::EndpointRuntime;
use serde::{Deserialize, Serialize};
use storage_core::StorageBundle;

use crate::agent_mail::ScopedAgentMail;
use crate::audit::{ensure_active_principal, require_capability};
use crate::drivers::{
    CalendarCapabilities, ContactsCapabilities, DriverRegistry, FilesCapabilities,
    MailDriverCapabilities, ServerRulesCapabilities,
};
use crate::mail::ScopedMail;
use crate::search::{EmbeddingProvider, ScopedSearch};
use crate::workflows::{ScopedApprovals, ScopedWorkflows};

pub use crate::accounts_scope::ScopedAccounts;
pub use crate::audit_scope::ScopedAudit;

/// Maximum accepted length in bytes for a raw HTTP `Authorization: Bearer` token.
pub const MAX_BEARER_TOKEN_LEN: usize = 512;

/// Returns `true` if `candidate` is a non-empty ASCII-graphic bearer token within
/// [`MAX_BEARER_TOKEN_LEN`] bytes (rejecting whitespace and control characters).
#[must_use]
pub fn is_valid_bearer_token(candidate: &str) -> bool {
    !candidate.is_empty()
        && candidate.len() <= MAX_BEARER_TOKEN_LEN
        && candidate.bytes().all(|b| b.is_ascii_graphic())
}

/// Parses an HTTP `Authorization` header value using the case-insensitive `Bearer` scheme,
/// enforcing a [`MAX_BEARER_TOKEN_LEN`]-byte ceiling and rejecting whitespace or control
/// characters inside the token.
#[must_use]
pub fn parse_bearer_header_value(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_matches([' ', '\t']);
    let (scheme, rest) = trimmed.split_once([' ', '\t'])?;
    let creds = rest.trim_matches([' ', '\t']);
    if scheme.eq_ignore_ascii_case("bearer") && is_valid_bearer_token(creds) {
        Some(creds)
    } else {
        None
    }
}

/// Filters a storage [`Page`] down to caller-visible items while ensuring an opaque
/// `next_cursor` never leaks across an invisible tail entry.
pub(crate) fn filter_visible_page<T>(page: Page<T>, pred: impl Fn(&T) -> bool) -> Page<T> {
    let tail_visible = page.items.last().is_some_and(&pred);
    let visible: Vec<T> = page.items.into_iter().filter(|item| pred(item)).collect();
    let storage_had_more = page.next_cursor.is_some();
    let next_cursor = if !visible.is_empty() && tail_visible {
        page.next_cursor
    } else {
        None
    };
    let total = (!storage_had_more && next_cursor.is_none()).then_some(visible.len() as u64);
    Page::new(visible, next_cursor, total)
}

/// Pre-resolved summary of a caller's effective capabilities and driver features
/// on a specific [`ConnectedAccount`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCapabilitySummary {
    pub account_id: AccountId,
    pub effective_permissions: EffectivePermissions,
    pub capabilities: Vec<String>,
    pub send_mode: SendMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mail_driver: Option<MailDriverCapabilities>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calendar_driver: Option<CalendarCapabilities>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contacts_driver: Option<ContactsCapabilities>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_driver: Option<FilesCapabilities>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_rules_driver: Option<ServerRulesCapabilities>,
}

/// Core provider-agnostic, DB-agnostic domain engine holding storage traits,
/// the coarse driver registry, the shared `EndpointRuntime`, and live-reconfigurable
/// L1 instance policy (defaulting to [`core_model::PermissionPreset::Standard`]).
#[derive(Clone)]
pub struct CorvusEngine {
    storage: StorageBundle,
    drivers: Arc<DriverRegistry>,
    runtime: Arc<EndpointRuntime>,
    instance_policy: Arc<RwLock<PolicyLayer>>,
    embedding_provider: Arc<RwLock<Option<Arc<dyn EmbeddingProvider>>>>,
}

impl CorvusEngine {
    /// Creates a new [`CorvusEngine`] with L1 instance policy defaulting to
    /// [`core_model::PermissionPreset::Standard`] (zero hardcoded read-only lock).
    #[must_use]
    pub fn new(
        storage: StorageBundle,
        drivers: Arc<DriverRegistry>,
        runtime: Arc<EndpointRuntime>,
    ) -> Self {
        Self::with_instance_policy(storage, drivers, runtime, PolicyLayer::default())
    }

    /// Creates a new [`CorvusEngine`] with an explicit initial L1 [`PolicyLayer`].
    #[must_use]
    pub fn with_instance_policy(
        storage: StorageBundle,
        drivers: Arc<DriverRegistry>,
        runtime: Arc<EndpointRuntime>,
        instance_policy: PolicyLayer,
    ) -> Self {
        Self {
            storage,
            drivers,
            runtime,
            instance_policy: Arc::new(RwLock::new(instance_policy)),
            embedding_provider: Arc::new(RwLock::new(None)),
        }
    }

    /// Attaches an [`EmbeddingProvider`] to this engine in builder style.
    #[must_use]
    pub fn with_embedding_provider(self, provider: Arc<dyn EmbeddingProvider>) -> Self {
        self.set_embedding_provider(Some(provider));
        self
    }

    /// Live-reconfigures or clears the optional [`EmbeddingProvider`] used by
    /// semantic/hybrid search and message indexing.
    pub fn set_embedding_provider(&self, provider: Option<Arc<dyn EmbeddingProvider>>) {
        let mut guard = self
            .embedding_provider
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = provider;
    }

    /// Returns the currently configured [`EmbeddingProvider`], if any.
    #[must_use]
    pub fn embedding_provider(&self) -> Option<Arc<dyn EmbeddingProvider>> {
        self.embedding_provider
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns a snapshot of the current L1 instance [`PolicyLayer`].
    #[must_use]
    pub fn instance_policy(&self) -> PolicyLayer {
        self.instance_policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Live-reconfigures the L1 instance [`PolicyLayer`] without restarting the engine.
    pub fn set_instance_policy(&self, policy: PolicyLayer) {
        let mut guard = self
            .instance_policy
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = policy;
    }

    #[must_use]
    pub const fn storage(&self) -> &StorageBundle {
        &self.storage
    }

    #[must_use]
    pub const fn drivers(&self) -> &Arc<DriverRegistry> {
        &self.drivers
    }

    #[must_use]
    pub const fn runtime(&self) -> &Arc<EndpointRuntime> {
        &self.runtime
    }

    /// Binds a caller [`Principal`] into a policy-enforcing [`ScopedWorkspace`].
    #[must_use]
    pub fn scope(&self, principal: &Principal) -> ScopedWorkspace {
        ScopedWorkspace {
            engine: self.clone(),
            principal: principal.clone(),
        }
    }

    /// Enforces that `principal` is active and holds at least one capability in `gate`
    /// across both L1 (instance) and L4 (principal), returning the workspace intersection
    /// (`L1 ∩ L4`) or a layer-accurate `policy.human_plane_denied` error.
    pub fn require_human_plane(
        &self,
        principal: &Principal,
        gate: PermissionSet,
        context: &str,
    ) -> Result<PermissionSet, CorvusError> {
        self.require_human_plane_with_policy(principal, gate, context)
            .map(|(_, eff)| eff)
    }

    pub(crate) fn require_human_plane_with_policy(
        &self,
        principal: &Principal,
        gate: PermissionSet,
        context: &str,
    ) -> Result<(PolicyLayer, PermissionSet), CorvusError> {
        ensure_active_principal(principal)?;
        let instance_policy = self.instance_policy();
        let l1 = instance_policy.resolve();
        if !l1.intersects(gate) {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Instance,
                code: "policy.human_plane_denied".to_owned(),
                required_capability: Some("mail:read".to_owned()),
                detail: format!(
                    "human-plane capability to {context} is not enabled at the instance layer"
                ),
                remediation: Some(
                    "Enable a human-plane capability or admin on the instance policy.".to_owned(),
                ),
            });
        }
        let eff = l1 & principal.policy.resolve();
        if !eff.intersects(gate) {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.human_plane_denied".to_owned(),
                required_capability: Some("mail:read".to_owned()),
                detail: format!("caller principal lacks human-plane capability to {context}"),
                remediation: Some(
                    "Grant a human-plane capability (such as mail:read) or admin on the caller principal."
                        .to_owned(),
                ),
            });
        }
        Ok((instance_policy, eff))
    }

    pub(crate) async fn virtual_container_ids(
        &self,
        account_id: AccountId,
    ) -> Result<BTreeSet<ContainerId>, CorvusError> {
        let containers = self.storage.mail.list_containers(account_id).await?;
        Ok(containers
            .into_iter()
            .filter(Container::is_virtual)
            .map(|c| c.id)
            .collect())
    }
}

/// Caller-scoped entry point through which all HTTP routes, MCP tools, CLI commands,
/// and workflows access domain handles.
#[derive(Clone)]
pub struct ScopedWorkspace {
    engine: CorvusEngine,
    principal: Principal,
}

impl ScopedWorkspace {
    #[must_use]
    pub const fn storage(&self) -> &StorageBundle {
        self.engine.storage()
    }

    #[must_use]
    pub const fn drivers(&self) -> &Arc<DriverRegistry> {
        self.engine.drivers()
    }

    #[must_use]
    pub const fn runtime(&self) -> &Arc<EndpointRuntime> {
        self.engine.runtime()
    }

    #[must_use]
    pub const fn principal(&self) -> &Principal {
        &self.principal
    }

    #[must_use]
    pub const fn engine(&self) -> &CorvusEngine {
        &self.engine
    }

    /// Returns the workspace-plane capability intersection (`L1 Instance ∩ L4 Principal`).
    #[must_use]
    pub fn workspace_capabilities(&self) -> PermissionSet {
        self.engine.instance_policy().resolve() & self.principal.policy.resolve()
    }

    /// Validates that the caller principal is active and holds at least one human-plane
    /// capability (`HUMAN_PLANE_ALL | ADMIN`), checks account visibility (returning
    /// [`CorvusError::NotFound`] if out of scope), loads the account, and computes the
    /// four-layer [`EffectivePermissions`] intersection.
    pub async fn resolve_account_permissions(
        &self,
        account_id: AccountId,
    ) -> Result<(ConnectedAccount, EffectivePermissions), CorvusError> {
        let (instance_policy, _) = self.engine.require_human_plane_with_policy(
            &self.principal,
            PermissionSet::HUMAN_PLANE_ALL | PermissionSet::ADMIN,
            "access human accounts",
        )?;

        if !self.principal.scope.is_account_visible(account_id) {
            return Err(CorvusError::NotFound {
                resource: "account",
                id: account_id.to_string(),
            });
        }

        let account = self
            .engine
            .storage()
            .accounts
            .get_account(account_id)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "account",
                id: account_id.to_string(),
            })?;

        let effective = EffectivePermissions::intersect(
            &instance_policy,
            &account.policy,
            account.grant_ceiling,
            &self.principal.policy,
        );
        Ok((account, effective))
    }

    /// Computes a full [`AccountCapabilitySummary`] for `account_id`, returning
    /// [`CorvusError::NotFound`] when the account is outside `principal.scope`.
    pub async fn effective_capabilities(
        &self,
        account_id: AccountId,
    ) -> Result<AccountCapabilitySummary, CorvusError> {
        let (_, effective) = self.resolve_account_permissions(account_id).await?;
        Ok(self.build_account_capability_summary(account_id, effective))
    }

    /// Lists all caller-visible connected accounts paired with their four-layer
    /// [`AccountCapabilitySummary`] using the `HUMAN_PLANE_ALL | ADMIN` gate so
    /// write-only human principals discover their own accounts consistently while
    /// agent-mail-only principals receive an empty list without probing human storage.
    pub async fn list_visible_account_capabilities(
        &self,
    ) -> Result<Vec<(ConnectedAccount, AccountCapabilitySummary)>, CorvusError> {
        ensure_active_principal(&self.principal)?;
        let instance_policy = self.engine.instance_policy();
        let ws_caps = instance_policy.resolve() & self.principal.policy.resolve();
        if !ws_caps.intersects(PermissionSet::HUMAN_PLANE_ALL | PermissionSet::ADMIN) {
            return Ok(Vec::new());
        }

        let accounts = self.engine.storage().accounts.list_accounts(None).await?;
        let mut out = Vec::new();
        for acc in accounts {
            if !self.principal.scope.is_account_visible(acc.id) {
                continue;
            }
            let effective = EffectivePermissions::intersect(
                &instance_policy,
                &acc.policy,
                acc.grant_ceiling,
                &self.principal.policy,
            );
            let summary = self.build_account_capability_summary(acc.id, effective);
            out.push((acc, summary));
        }
        Ok(out)
    }

    /// Opens a pre-resolved [`ScopedMail`] handle for `account_id`.
    pub async fn mail(&self, account_id: AccountId) -> Result<ScopedMail, CorvusError> {
        let (account, effective) = self.resolve_account_permissions(account_id).await?;
        Ok(ScopedMail::new(
            self.engine.clone(),
            self.principal.clone(),
            account,
            effective,
        ))
    }

    /// Opens a pre-resolved [`ScopedWorkflows`] handle for `account_id`.
    pub async fn workflows(&self, account_id: AccountId) -> Result<ScopedWorkflows, CorvusError> {
        let (account, effective) = self.resolve_account_permissions(account_id).await?;
        Ok(ScopedWorkflows::new(
            self.engine.clone(),
            self.principal.clone(),
            account,
            effective,
        ))
    }

    /// Opens the headless outbound approval queue handle.
    #[must_use]
    pub fn approvals(&self) -> ScopedApprovals {
        ScopedApprovals::new(self.engine.clone(), self.principal.clone())
    }

    /// Opens the append-only audit log and 7-day reversible undo handle.
    #[must_use]
    pub fn audit(&self) -> ScopedAudit {
        ScopedAudit::new(self.engine.clone(), self.principal.clone())
    }

    /// Opens the account and profile administration handle.
    #[must_use]
    pub fn accounts(&self) -> ScopedAccounts {
        ScopedAccounts::new(self.engine.clone(), self.principal.clone())
    }

    /// Opens the hybrid search and saved-search handle bound to this workspace.
    #[must_use]
    pub fn search(&self) -> ScopedSearch<'_> {
        ScopedSearch::new(self)
    }

    /// Opens the Corvus Agent Mail coordination handle bound to this workspace.
    #[must_use]
    pub fn agent_mail(&self) -> ScopedAgentMail<'_> {
        ScopedAgentMail::new(self)
    }

    /// Resolves which accounts a request across accounts may read: the listed ones, or else every
    /// visible account in `profile_id`. A listed account the caller may not read is an error.
    pub async fn resolve_readable_accounts(
        &self,
        explicit_accounts: &[AccountId],
        profile_id: Option<ProfileId>,
        operation: &str,
    ) -> Result<Vec<AccountId>, CorvusError> {
        let explicit_mode = !explicit_accounts.is_empty();

        let requested: BTreeSet<AccountId> = if explicit_mode {
            explicit_accounts.iter().copied().collect()
        } else {
            self.accounts()
                .list_accounts(profile_id)
                .await?
                .into_iter()
                .map(|acc| acc.id)
                .collect()
        };

        let mut authorized = Vec::with_capacity(requested.len());
        let mut first_denial: Option<CorvusError> = None;

        for aid in requested {
            let (_, effective) = self.resolve_account_permissions(aid).await?;
            match require_capability(
                self.storage(),
                &self.principal,
                aid,
                &effective,
                PermissionSet::MAIL_READ,
                operation,
                "account",
                Some(&aid.to_string()),
            )
            .await
            {
                Ok(()) => authorized.push(aid),
                Err(err) => {
                    if explicit_mode {
                        return Err(err);
                    }
                    if first_denial.is_none() {
                        first_denial = Some(err);
                    }
                }
            }
        }

        if authorized.is_empty()
            && let Some(err) = first_denial
        {
            return Err(err);
        }

        // When BOTH explicit `account_ids` and `profile_id` are supplied, intersect them
        // so narrowing filters can never widen the target account set.
        if explicit_mode && let Some(pid) = profile_id {
            let profile_accounts: BTreeSet<AccountId> = self
                .accounts()
                .list_accounts(Some(pid))
                .await?
                .into_iter()
                .map(|acc| acc.id)
                .collect();
            authorized.retain(|aid| profile_accounts.contains(aid));
        }

        Ok(authorized)
    }

    fn build_account_capability_summary(
        &self,
        account_id: AccountId,
        effective: EffectivePermissions,
    ) -> AccountCapabilitySummary {
        let capabilities = effective
            .bits()
            .capability_names()
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        let acct_drivers = self.engine.drivers().account_drivers(account_id);

        AccountCapabilitySummary {
            account_id,
            effective_permissions: effective,
            capabilities,
            send_mode: self.principal.send_mode,
            mail_driver: acct_drivers
                .as_ref()
                .and_then(|d| d.mail.as_ref().map(|m| m.capabilities())),
            calendar_driver: acct_drivers
                .as_ref()
                .and_then(|d| d.calendar.as_ref().map(|c| c.capabilities())),
            contacts_driver: acct_drivers
                .as_ref()
                .and_then(|d| d.contacts.as_ref().map(|c| c.capabilities())),
            files_driver: acct_drivers
                .as_ref()
                .and_then(|d| d.files.as_ref().map(|f| f.capabilities())),
            server_rules_driver: acct_drivers
                .as_ref()
                .and_then(|d| d.server_rules.as_ref().map(|r| r.capabilities())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_BEARER_TOKEN_LEN, is_valid_bearer_token, parse_bearer_header_value};

    #[test]
    fn parse_bearer_header_value_accepts_valid_and_rejects_malformed() {
        assert_eq!(
            parse_bearer_header_value("Bearer cvk_abc123"),
            Some("cvk_abc123")
        );
        assert_eq!(
            parse_bearer_header_value("bearer   cvk_abc123  "),
            Some("cvk_abc123")
        );
        assert_eq!(
            parse_bearer_header_value("BEARER\tcvk_abc123"),
            Some("cvk_abc123")
        );
        assert_eq!(parse_bearer_header_value("Basic dXNlcjpwYXNz"), None);
        assert_eq!(parse_bearer_header_value("Bearer "), None);
        assert_eq!(parse_bearer_header_value("Bearer cvk_has space"), None);
        assert_eq!(parse_bearer_header_value("Bearer cvk_ctrl\n"), None);

        let exact_max = "a".repeat(MAX_BEARER_TOKEN_LEN);
        assert!(is_valid_bearer_token(&exact_max));
        assert_eq!(
            parse_bearer_header_value(&format!("Bearer {exact_max}")),
            Some(exact_max.as_str())
        );

        let too_long = "a".repeat(MAX_BEARER_TOKEN_LEN + 1);
        assert!(!is_valid_bearer_token(&too_long));
        assert_eq!(
            parse_bearer_header_value(&format!("Bearer {too_long}")),
            None
        );
    }
}
