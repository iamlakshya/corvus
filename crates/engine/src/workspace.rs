//! [`CorvusEngine`] and pre-resolved [`ScopedWorkspace`] enforcing the four-layer
//! permission intersection (`Instance ∩ Account ∩ ProviderGrant ∩ Principal`),
//! strict account visibility (`NotFound` on out-of-scope access), account/profile
//! management (`ScopedAccounts`), and 7-day reversible audit undo (`ScopedAudit`).

use std::sync::{Arc, PoisonError, RwLock};

use chrono::Utc;
use core_model::{
    AccountId, ActorKind, AuditEntry, AuditId, ConnectedAccount, CorvusError, EffectivePermissions,
    EventSeqId, Page, PageCursor, PermissionSet, PolicyLayer, PolicyLayerKind, Principal,
    PrincipalId, Profile, ProfileId, SendMode,
};
use runtime_net::EndpointRuntime;
use serde::{Deserialize, Serialize};
use storage_core::{NewOutboxEvent, StorageBundle};

use crate::drivers::{
    CalendarCapabilities, ContactsCapabilities, DriverRegistry, FilesCapabilities,
    MailDriverCapabilities, ServerRulesCapabilities,
};
use crate::guardrails::policy_denied_error;
use crate::mail::ScopedMail;
use crate::mail::triage::execute_undo_op;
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

/// Core provider-agnostic, DB-agnostic domain engine holding segregated storage ports,
/// the coarse driver registry, the shared `EndpointRuntime`, and live-reconfigurable
/// L1 instance policy (defaulting to [`core_model::PermissionPreset::Standard`]).
#[derive(Clone)]
pub struct CorvusEngine {
    storage: StorageBundle,
    drivers: Arc<DriverRegistry>,
    runtime: Arc<EndpointRuntime>,
    instance_policy: Arc<RwLock<PolicyLayer>>,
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
        }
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

    /// Validates that the caller principal is active, checks account visibility
    /// (returning [`CorvusError::NotFound`] if out of scope), loads the account,
    /// and computes the four-layer [`EffectivePermissions`] intersection.
    pub async fn resolve_account_permissions(
        &self,
        account_id: AccountId,
    ) -> Result<(ConnectedAccount, EffectivePermissions), CorvusError> {
        self.ensure_active_principal()?;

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

        let instance_policy = self.engine.instance_policy();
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

    fn ensure_active_principal(&self) -> Result<(), CorvusError> {
        if !self.principal.is_active(Utc::now()) {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.principal_inactive".to_owned(),
                required_capability: None,
                detail: "caller principal is revoked or expired".to_owned(),
                remediation: Some("Authenticate with an active principal token.".to_owned()),
            });
        }
        Ok(())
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
        ensure_active(&self.principal)?;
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
        ensure_active(&self.principal)?;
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
        ensure_active(&self.principal)?;
        Ok(self.engine.storage().accounts.list_profiles().await?)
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

    fn require_admin(&self) -> Result<(), CorvusError> {
        ensure_active(&self.principal)?;
        let instance = self.engine.instance_policy();
        let l1 = instance.resolve();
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
        ensure_active(&self.principal)?;
        if let Some(acc_id) = account_id
            && !self.principal.scope.is_account_visible(acc_id)
        {
            return Err(CorvusError::NotFound {
                resource: "account",
                id: acc_id.to_string(),
            });
        }

        let page = self
            .engine
            .storage()
            .accounts
            .list_audit(principal_id, account_id, limit, cursor)
            .await?;

        let visible: Vec<AuditEntry> = page
            .items
            .into_iter()
            .filter(|e| {
                e.account_id
                    .is_none_or(|acc| self.principal.scope.is_account_visible(acc))
            })
            .collect();
        let total = Some(visible.len() as u64);
        Ok(Page::new(visible, page.next_cursor, total))
    }

    pub async fn get_audit(&self, id: AuditId) -> Result<AuditEntry, CorvusError> {
        ensure_active(&self.principal)?;
        let (entry, _) = self
            .engine
            .storage()
            .accounts
            .get_audit_with_undo(id)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "audit",
                id: id.to_string(),
            })?;
        if let Some(acc_id) = entry.account_id
            && !self.principal.scope.is_account_visible(acc_id)
        {
            return Err(CorvusError::NotFound {
                resource: "audit",
                id: id.to_string(),
            });
        }
        Ok(entry)
    }

    /// Reverses a recorded undoable mutation within its 7-day [`storage_core::AuditUndoOp`]
    /// retention window and marks the audit entry as undone.
    pub async fn undo_audit(&self, id: AuditId) -> Result<AuditEntry, CorvusError> {
        ensure_active(&self.principal)?;
        let (mut entry, undo_opt) = self
            .engine
            .storage()
            .accounts
            .get_audit_with_undo(id)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "audit",
                id: id.to_string(),
            })?;

        if let Some(acc_id) = entry.account_id
            && !self.principal.scope.is_account_visible(acc_id)
        {
            return Err(CorvusError::NotFound {
                resource: "audit",
                id: id.to_string(),
            });
        }

        let can_undo_actor = entry.principal_id == self.principal.id
            || self.principal.actor_kind == ActorKind::Human
            || self
                .principal
                .policy
                .resolve()
                .contains(PermissionSet::ADMIN);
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

        execute_undo_op(
            self.engine.storage(),
            self.engine.drivers(),
            self.engine.runtime(),
            &undo_op,
        )
        .await?;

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

        entry.undone_at = Some(now);
        let _ = self
            .engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "audit.undone".to_owned(),
                schema_version: "1".to_owned(),
                account_id: entry.account_id,
                resource_kind: "audit".to_owned(),
                resource_id: id.to_string(),
                payload_json: serde_json::json!({
                    "audit_id": id,
                    "undone_by": self.principal.id,
                    "operation": entry.operation,
                }),
                occurred_at: now,
            })
            .await?;

        Ok(entry)
    }
}

fn ensure_active(principal: &Principal) -> Result<(), CorvusError> {
    if !principal.is_active(Utc::now()) {
        return Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            code: "policy.principal_inactive".to_owned(),
            required_capability: None,
            detail: "caller principal is revoked or expired".to_owned(),
            remediation: Some("Authenticate with an active principal token.".to_owned()),
        });
    }
    Ok(())
}
