//! [`CorvusEngine`] and pre-resolved [`ScopedWorkspace`] enforcing the four-layer
//! permission intersection (`Instance ∩ Account ∩ ProviderGrant ∩ Principal`),
//! strict account visibility (`NotFound` on out-of-scope access), account/profile
//! management (`ScopedAccounts`), and 7-day reversible audit undo (`ScopedAudit`).

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, PoisonError, RwLock};

use chrono::Utc;
use core_model::{
    AccountId, ActorKind, AuditEntry, AuditId, ConnectedAccount, Container, ContainerId,
    CorvusError, EffectivePermissions, Page, PageCursor, PermissionSet, PolicyLayer,
    PolicyLayerKind, Principal, PrincipalId, Profile, ProfileId, SendMode,
};
use runtime_net::EndpointRuntime;
use serde::{Deserialize, Serialize};
use storage_core::StorageBundle;

use crate::agent_mail::ScopedAgentMail;
use crate::audit::{emit_outbox_event, ensure_active_principal};
use crate::drivers::{
    CalendarCapabilities, ContactsCapabilities, DriverRegistry, FilesCapabilities,
    MailDriverCapabilities, ServerRulesCapabilities,
};
use crate::guardrails::policy_denied_error;
use crate::mail::ScopedMail;
use crate::mail::undo::{UndoPayload, execute_undo_payload};
use crate::search::{EmbeddingProvider, ScopedSearch};
use crate::workflows::{ScopedApprovals, ScopedWorkflows};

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

    pub(crate) fn is_effective_admin(&self, principal: &Principal) -> bool {
        self.instance_policy()
            .resolve()
            .contains(PermissionSet::ADMIN)
            && principal.policy.resolve().contains(PermissionSet::ADMIN)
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

    /// Validates that the caller principal is active and holds at least one human-plane
    /// capability (`HUMAN_PLANE_ALL | ADMIN`), checks account visibility (returning
    /// [`CorvusError::NotFound`] if out of scope), loads the account, and computes the
    /// four-layer [`EffectivePermissions`] intersection.
    pub async fn resolve_account_permissions(
        &self,
        account_id: AccountId,
    ) -> Result<(ConnectedAccount, EffectivePermissions), CorvusError> {
        ensure_active_principal(&self.principal)?;

        // P0-7: Gate on human-plane capability BEFORE scope checks or storage lookup
        // so agent_mail_only principals cannot probe human AccountIds or driver capabilities.
        let human_gate = PermissionSet::HUMAN_PLANE_ALL | PermissionSet::ADMIN;
        let instance_policy = self.engine.instance_policy();
        let l1 = instance_policy.resolve();
        if !l1.intersects(human_gate) {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Instance,
                code: "policy.human_plane_denied".to_owned(),
                required_capability: Some("mail:read".to_owned()),
                detail: "human-plane account access is not enabled at the instance layer"
                    .to_owned(),
                remediation: Some(
                    "Enable a human-plane capability or admin on the instance policy.".to_owned(),
                ),
            });
        }
        let l4 = self.principal.policy.resolve();
        if !(l1 & l4).intersects(human_gate) {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.human_plane_denied".to_owned(),
                required_capability: Some("mail:read".to_owned()),
                detail: "caller principal lacks human-plane capability to access human accounts"
                    .to_owned(),
                remediation: Some(
                    "Grant a human-plane capability (such as mail:read) or admin on the caller principal."
                        .to_owned(),
                ),
            });
        }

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
        let capabilities = effective
            .bits()
            .capability_names()
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        let acct_drivers = self.engine.drivers().account_drivers(account_id);

        Ok(AccountCapabilitySummary {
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
        })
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
        ScopedAudit {
            engine: self.engine.clone(),
            principal: self.principal.clone(),
        }
    }

    /// Opens the account and profile administration handle.
    #[must_use]
    pub fn accounts(&self) -> ScopedAccounts {
        ScopedAccounts {
            engine: self.engine.clone(),
            principal: self.principal.clone(),
        }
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
}

/// Workspace-scoped handle for listing and administering accounts and profiles.
#[derive(Clone)]
pub struct ScopedAccounts {
    engine: CorvusEngine,
    principal: Principal,
}

impl ScopedAccounts {
    pub async fn list_accounts(
        &self,
        profile_id: Option<ProfileId>,
    ) -> Result<Vec<ConnectedAccount>, CorvusError> {
        self.require_human_plane_read()?;
        let all = self
            .engine
            .storage()
            .accounts
            .list_accounts(profile_id)
            .await?;
        Ok(all
            .into_iter()
            .filter(|a| self.principal.scope.is_account_visible(a.id))
            .collect())
    }

    pub async fn get_account(
        &self,
        account_id: AccountId,
    ) -> Result<ConnectedAccount, CorvusError> {
        self.require_human_plane_read()?;
        if !self.principal.scope.is_account_visible(account_id) {
            return Err(CorvusError::NotFound {
                resource: "account",
                id: account_id.to_string(),
            });
        }
        self.engine
            .storage()
            .accounts
            .get_account(account_id)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "account",
                id: account_id.to_string(),
            })
    }

    pub async fn upsert_account(&self, account: &ConnectedAccount) -> Result<(), CorvusError> {
        self.require_admin()?;
        if !self.principal.scope.is_account_visible(account.id) {
            return Err(CorvusError::NotFound {
                resource: "account",
                id: account.id.to_string(),
            });
        }
        self.engine
            .storage()
            .accounts
            .upsert_account(account)
            .await?;
        Ok(())
    }

    pub async fn update_account_policy(
        &self,
        account_id: AccountId,
        policy: PolicyLayer,
    ) -> Result<ConnectedAccount, CorvusError> {
        self.require_admin()?;
        let mut account = self.get_account(account_id).await?;
        account.policy = policy;
        account.updated_at = Utc::now();
        self.engine
            .storage()
            .accounts
            .upsert_account(&account)
            .await?;
        Ok(account)
    }

    pub async fn list_profiles(&self) -> Result<Vec<Profile>, CorvusError> {
        self.require_human_plane_read()?;
        let all_profiles = self.engine.storage().accounts.list_profiles().await?;
        let is_account_restricted = self.principal.scope.allowed_accounts.is_some()
            || !self.principal.scope.denied_accounts.is_empty();
        if !is_account_restricted {
            return Ok(all_profiles);
        }
        let visible_accounts = self.list_accounts(None).await?;
        let visible_profile_ids: HashSet<ProfileId> = visible_accounts
            .into_iter()
            .flat_map(|a| a.profile_ids)
            .collect();
        Ok(all_profiles
            .into_iter()
            .filter_map(|mut p| {
                p.account_ids
                    .retain(|aid| self.principal.scope.is_account_visible(*aid));
                (visible_profile_ids.contains(&p.id) || !p.account_ids.is_empty()).then_some(p)
            })
            .collect())
    }

    pub async fn upsert_profile(&self, profile: &Profile) -> Result<(), CorvusError> {
        self.require_admin()?;
        self.engine
            .storage()
            .accounts
            .upsert_profile(profile)
            .await?;
        Ok(())
    }

    fn require_human_plane_read(&self) -> Result<(), CorvusError> {
        ensure_active_principal(&self.principal)?;
        let human_gate = PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN;
        let l1 = self.engine.instance_policy().resolve();
        if l1.intersection(human_gate).is_empty() {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Instance,
                code: "policy.human_plane_denied".to_owned(),
                required_capability: Some("mail:read".to_owned()),
                detail: "human-plane account access is not enabled at the instance layer"
                    .to_owned(),
                remediation: Some(
                    "Enable a human-plane read capability (such as mail:read) or admin on the instance policy."
                        .to_owned(),
                ),
            });
        }
        let l4 = self.principal.policy.resolve();
        if (l1 & l4).intersection(human_gate).is_empty() {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.human_plane_denied".to_owned(),
                required_capability: Some("mail:read".to_owned()),
                detail: "caller principal lacks human-plane read capability to access human accounts or profiles"
                    .to_owned(),
                remediation: Some(
                    "Grant a human-plane read capability (such as mail:read) or admin on the caller principal."
                        .to_owned(),
                ),
            });
        }
        Ok(())
    }

    fn require_admin(&self) -> Result<(), CorvusError> {
        ensure_active_principal(&self.principal)?;
        let l1 = self.engine.instance_policy().resolve();
        if !l1.contains(PermissionSet::ADMIN) {
            return Err(policy_denied_error(
                PolicyLayerKind::Instance,
                PermissionSet::ADMIN,
                "admin capability is not enabled at the instance layer",
            ));
        }
        let l4 = self.principal.policy.resolve();
        if !l4.contains(PermissionSet::ADMIN) {
            return Err(policy_denied_error(
                PolicyLayerKind::Principal,
                PermissionSet::ADMIN,
                "admin capability is required to manage accounts and policies",
            ));
        }
        Ok(())
    }
}

/// Workspace-scoped handle for querying the audit log and executing 7-day reversible undo.
#[derive(Clone)]
pub struct ScopedAudit {
    engine: CorvusEngine,
    principal: Principal,
}

impl ScopedAudit {
    pub async fn list_audit(
        &self,
        principal_id: Option<PrincipalId>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> Result<Page<AuditEntry>, CorvusError> {
        ensure_active_principal(&self.principal)?;

        let l1 = self.engine.instance_policy().resolve();
        let eff = l1 & self.principal.policy.resolve();
        let human_gate = PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN;
        let has_human_read = eff.intersects(human_gate);

        if let Some(acc_id) = account_id {
            if !has_human_read {
                let layer = if !l1.intersects(human_gate) {
                    PolicyLayerKind::Instance
                } else {
                    PolicyLayerKind::Principal
                };
                return Err(CorvusError::PolicyDenied {
                    layer,
                    code: "policy.human_plane_denied".to_owned(),
                    required_capability: Some("mail:read".to_owned()),
                    detail:
                        "caller principal lacks human-plane read capability to query account audit logs"
                            .to_owned(),
                    remediation: Some(
                        "Grant a human-plane read capability (such as mail:read) or admin."
                            .to_owned(),
                    ),
                });
            }
            if !self.principal.scope.is_account_visible(acc_id) {
                return Err(CorvusError::NotFound {
                    resource: "account",
                    id: acc_id.to_string(),
                });
            }
        }

        // If caller lacks both human-plane read and AGENT_MAIL_ADMIN, they can strictly only
        // view their own entries; push that constraint into storage to avoid scanning/leaking
        // human-plane audit cursors.
        let effective_principal_id =
            if !has_human_read && !eff.contains(PermissionSet::AGENT_MAIL_ADMIN) {
                if let Some(requested) = principal_id
                    && requested != self.principal.id
                {
                    return Ok(Page::new(Vec::new(), None, Some(0)));
                }
                Some(self.principal.id)
            } else {
                principal_id
            };

        let page = self
            .engine
            .storage()
            .accounts
            .list_audit(effective_principal_id, account_id, limit, cursor)
            .await?;

        let tail_visible = page
            .items
            .last()
            .is_some_and(|last| self.is_audit_visible(last));
        let visible: Vec<AuditEntry> = page
            .items
            .into_iter()
            .filter(|e| self.is_audit_visible(e))
            .collect();
        // Never leak an unfiltered next_cursor pointing to an invisible audit entry.
        let storage_had_more = page.next_cursor.is_some();
        let next_cursor = if !visible.is_empty() && tail_visible {
            page.next_cursor
        } else {
            None
        };
        let total = (!storage_had_more && next_cursor.is_none()).then_some(visible.len() as u64);
        Ok(Page::new(visible, next_cursor, total))
    }

    pub async fn get_audit(&self, id: AuditId) -> Result<AuditEntry, CorvusError> {
        ensure_active_principal(&self.principal)?;
        let (entry, _) = self
            .engine
            .storage()
            .accounts
            .get_audit_with_undo(id)
            .await?
            .filter(|(e, _)| self.is_audit_visible(e))
            .ok_or_else(|| CorvusError::NotFound {
                resource: "audit",
                id: id.to_string(),
            })?;
        Ok(entry)
    }

    /// Reverses a recorded undoable mutation within its 7-day [`storage_core::AuditUndoOp`]
    /// retention window, enforcing scope, permissions, and atomic single-undo CAS.
    pub async fn undo_audit(&self, id: AuditId) -> Result<AuditEntry, CorvusError> {
        ensure_active_principal(&self.principal)?;
        let (mut entry, undo_opt) = self
            .engine
            .storage()
            .accounts
            .get_audit_with_undo(id)
            .await?
            .filter(|(e, _)| self.is_audit_visible(e))
            .ok_or_else(|| CorvusError::NotFound {
                resource: "audit",
                id: id.to_string(),
            })?;

        let can_undo_actor = entry.principal_id == self.principal.id
            || self.principal.actor_kind == ActorKind::Human
            || self.engine.is_effective_admin(&self.principal);
        if !can_undo_actor {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.undo_not_permitted".to_owned(),
                required_capability: Some("admin".to_owned()),
                detail: "only the acting principal, a human, or an admin may undo this audit entry"
                    .to_owned(),
                remediation: None,
            });
        }

        if !entry.undoable {
            return Err(CorvusError::Conflict {
                code: "audit.not_undoable".to_owned(),
                detail: format!("audit entry '{id}' is not reversible"),
            });
        }
        if entry.undone_at.is_some() {
            return Err(CorvusError::Conflict {
                code: "audit.already_undone".to_owned(),
                detail: format!("audit entry '{id}' has already been undone"),
            });
        }

        let undo_op = undo_opt.ok_or_else(|| CorvusError::Conflict {
            code: "audit.missing_undo_op".to_owned(),
            detail: format!("audit entry '{id}' has no stored inverse operation"),
        })?;

        let now = Utc::now();
        if undo_op.expires_at <= now {
            return Err(CorvusError::Conflict {
                code: "audit.undo_expired".to_owned(),
                detail: format!("7-day undo window for audit '{id}' has expired"),
            });
        }

        let payload = UndoPayload::parse(&undo_op)?;
        self.authorize_undo_payload(&entry, &payload).await?;

        // Atomically claim the single-undo transition BEFORE applying side effects so
        // concurrent callers can never double-execute upstream driver mutations.
        let marked = self
            .engine
            .storage()
            .accounts
            .mark_audit_undone(id, now)
            .await?;
        if !marked {
            return Err(CorvusError::Conflict {
                code: "audit.already_undone".to_owned(),
                detail: format!("audit entry '{id}' was concurrently undone"),
            });
        }

        execute_undo_payload(
            self.engine.storage(),
            self.engine.drivers(),
            self.engine.runtime(),
            payload,
        )
        .await?;

        entry.undone_at = Some(now);
        emit_outbox_event(
            self.engine.storage(),
            entry.account_id,
            "audit.undone",
            "audit",
            &id.to_string(),
            serde_json::json!({
                "audit_id": id,
                "undone_by": self.principal.id,
                "operation": entry.operation,
            }),
            now,
        )
        .await?;

        Ok(entry)
    }

    fn is_audit_visible(&self, entry: &AuditEntry) -> bool {
        let eff = self.engine.instance_policy().resolve() & self.principal.policy.resolve();
        if entry.operation.starts_with("agent_mail.") {
            return entry.principal_id == self.principal.id
                || eff.contains(PermissionSet::AGENT_MAIL_ADMIN);
        }
        match entry.account_id {
            Some(acc_id) => {
                !eff.intersection(PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN)
                    .is_empty()
                    && self.principal.scope.is_account_visible(acc_id)
            }
            None => entry.principal_id == self.principal.id || eff.contains(PermissionSet::ADMIN),
        }
    }

    async fn authorize_undo_payload(
        &self,
        entry: &AuditEntry,
        payload: &UndoPayload,
    ) -> Result<(), CorvusError> {
        let account_id = payload.account_id();
        if let Some(entry_acc) = entry.account_id
            && entry_acc != account_id
        {
            return Err(CorvusError::Conflict {
                code: "audit.account_mismatch".to_owned(),
                detail: format!(
                    "undo payload account does not match audit entry '{}'",
                    entry.id
                ),
            });
        }

        let (_, effective) = self
            .engine
            .scope(&self.principal)
            .resolve_account_permissions(account_id)
            .await?;

        let required = required_permission_for_undo(entry, payload);
        if !effective.allows(PermissionSet::ADMIN)
            && let Err(layer) = effective.require(required)
        {
            return Err(policy_denied_error(
                layer,
                required,
                format!(
                    "undoing '{}' requires current account capability",
                    entry.operation
                ),
            ));
        }

        match payload {
            UndoPayload::RestoreMessageState {
                message_id,
                previous_container_ids,
                ..
            } => {
                let virtual_ids = self.engine.virtual_container_ids(account_id).await?;
                let msg = self
                    .engine
                    .storage()
                    .mail
                    .get_message(*message_id)
                    .await?
                    .filter(|m| m.account_id == account_id)
                    .ok_or_else(|| CorvusError::NotFound {
                        resource: "message",
                        id: message_id.to_string(),
                    })?;
                if !self
                    .principal
                    .scope
                    .is_message_visible(&msg.container_ids, &virtual_ids)
                    || !self
                        .principal
                        .scope
                        .is_message_visible(previous_container_ids, &virtual_ids)
                {
                    return Err(CorvusError::NotFound {
                        resource: "audit",
                        id: entry.id.to_string(),
                    });
                }
            }
            UndoPayload::RevertMarkAllRead { message_ids, .. } => {
                let virtual_ids = self.engine.virtual_container_ids(account_id).await?;
                for &message_id in message_ids {
                    if let Some(msg) = self
                        .engine
                        .storage()
                        .mail
                        .get_message(message_id)
                        .await?
                        .filter(|m| m.account_id == account_id)
                        && !self
                            .principal
                            .scope
                            .is_message_visible(&msg.container_ids, &virtual_ids)
                    {
                        return Err(CorvusError::NotFound {
                            resource: "audit",
                            id: entry.id.to_string(),
                        });
                    }
                }
            }
            UndoPayload::UnblockSender { .. } => {}
        }

        Ok(())
    }
}

fn required_permission_for_undo(entry: &AuditEntry, payload: &UndoPayload) -> PermissionSet {
    if let Some(cap) = entry
        .required_capability
        .as_deref()
        .and_then(PermissionSet::from_capability_name)
    {
        return cap;
    }
    match payload {
        UndoPayload::RestoreMessageState { .. } => PermissionSet::MAIL_MOVE,
        UndoPayload::RevertMarkAllRead { .. } => PermissionSet::MAIL_MARK,
        UndoPayload::UnblockSender { .. } => PermissionSet::WORKFLOWS_WRITE,
    }
}
