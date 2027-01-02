//! Workspace-scoped account and profile administration handle (`ScopedAccounts`).

use std::collections::HashSet;

use chrono::Utc;
use core_model::{
    AccountId, ConnectedAccount, CorvusError, PermissionSet, PolicyLayer, PolicyLayerKind,
    Principal, Profile, ProfileId,
};

use crate::audit::ensure_active_principal;
use crate::guardrails::policy_denied_error;
use crate::workspace::CorvusEngine;

/// Workspace-scoped handle for listing and administering accounts and profiles.
#[derive(Clone)]
pub struct ScopedAccounts {
    engine: CorvusEngine,
    principal: Principal,
}

impl ScopedAccounts {
    #[must_use]
    pub(crate) const fn new(engine: CorvusEngine, principal: Principal) -> Self {
        Self { engine, principal }
    }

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

    /// Changes the name shown for an account, which is also the sender name of its mail.
    pub async fn rename_account(
        &self,
        account_id: AccountId,
        display_name: &str,
    ) -> Result<ConnectedAccount, CorvusError> {
        self.require_admin()?;
        let display_name = display_name.trim();
        if display_name.is_empty() || display_name.contains(char::is_control) {
            return Err(CorvusError::Validation {
                code: "account.invalid_display_name".to_owned(),
                detail: "display_name must be one line of text".to_owned(),
            });
        }
        let mut account = self.get_account(account_id).await?;
        account.display_name = display_name.to_owned();
        account.updated_at = Utc::now();
        self.upsert_account(&account).await?;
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
        self.engine.require_human_plane(
            &self.principal,
            PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN,
            "access human accounts or profiles",
        )?;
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
