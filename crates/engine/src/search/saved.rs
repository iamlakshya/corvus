//! Saved Search CRUD and scoped execution with strict tenant/principal
//! visibility isolation, workspace & per-account `MAIL_READ` enforcement,
//! and audit logging.

use std::collections::BTreeSet;

use chrono::Utc;
use core_model::{
    AccountId, CorvusError, PageCursor, PermissionSet, PolicyLayerKind, ProfileId, SavedSearch,
};
use serde::{Deserialize, Serialize};
use storage_core::RrfConfig;
use uuid::Uuid;

use crate::audit::{
    AuditRecord, append_audit, emit_outbox_event, ensure_active_principal, require_capability,
};
use crate::guardrails::policy_denied_error;
use crate::search::embeddings::CorvusResult;
use crate::search::parser::parse_search_query;
use crate::search::{ScopedSearch, SearchMode, SearchRequest, SearchResponse};

/// Input payload for creating a persistent [`SavedSearch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSavedSearchInput {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<ProfileId>,
    #[serde(default)]
    pub account_ids: Vec<AccountId>,
    pub query: String,
    #[serde(default)]
    pub unread_badge_enabled: bool,
}

/// Optional execution overrides when running a saved search via
/// [`ScopedSearch::run_saved_search`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunSavedSearchOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<SearchMode>,
    #[serde(default)]
    pub include_spam_trash: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<PageCursor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rrf_config: Option<RrfConfig>,
}

impl ScopedSearch<'_> {
    /// Creates and persists a named [`SavedSearch`] scoped strictly to the caller's
    /// visible and `MAIL_READ`-authorized accounts, recording an audit entry.
    pub async fn create_saved_search(
        &self,
        input: CreateSavedSearchInput,
    ) -> CorvusResult<SavedSearch> {
        let principal = self.workspace.principal();
        self.require_workspace_mail_read("search.saved.create", None)
            .await?;

        let name = input.name.trim();
        if name.is_empty() || name.chars().count() > 120 {
            return Err(CorvusError::Validation {
                code: "saved_search.invalid_name".to_owned(),
                detail: "saved search name must be between 1 and 120 characters".to_owned(),
            });
        }
        let query = input.query.trim();
        if query.is_empty() {
            return Err(CorvusError::Validation {
                code: "saved_search.empty_query".to_owned(),
                detail: "saved search query must not be empty".to_owned(),
            });
        }

        let parsed = parse_search_query(query);
        if let Some(err_diag) = parsed.first_error() {
            return Err(CorvusError::Validation {
                code: err_diag.code.clone(),
                detail: err_diag.message.clone(),
            });
        }

        let scoped_account_ids = self
            .authorize_saved_search_accounts(
                &input.account_ids,
                input.profile_id,
                "search.saved.create",
            )
            .await?;

        let now = Utc::now();
        let saved = SavedSearch {
            id: format!("svr_{}", Uuid::now_v7()),
            name: name.to_owned(),
            profile_id: input.profile_id,
            account_ids: scoped_account_ids,
            query: query.to_owned(),
            unread_badge_enabled: input.unread_badge_enabled,
            created_at: now,
            updated_at: now,
        };

        self.workspace
            .storage()
            .search
            .upsert_saved_search(&saved)
            .await?;

        let audit_account = saved.account_ids.first().copied();
        let _ = append_audit(
            self.workspace.storage(),
            AuditRecord {
                principal,
                account_id: audit_account,
                operation: "search.saved.create",
                resource_kind: "saved_search",
                resource_id: Some(&saved.id),
                allowed: true,
                violated_layer: None,
                required_capability: Some("mail:read"),
                undo_op: None,
                occurred_at: now,
            },
        )
        .await?;

        emit_outbox_event(
            self.workspace.storage(),
            audit_account,
            "saved_search.created",
            "saved_search",
            &saved.id,
            serde_json::json!({
                "saved_search_id": saved.id,
                "name": saved.name,
                "profile_id": saved.profile_id,
                "account_ids": saved.account_ids,
            }),
            now,
        )
        .await?;

        Ok(saved)
    }

    /// Loads a single [`SavedSearch`] if it exists and is strictly within the caller's scope.
    pub async fn get_saved_search(&self, id: &str) -> CorvusResult<SavedSearch> {
        self.require_workspace_mail_read("search.saved.get", Some(id))
            .await?;
        let saved = self
            .workspace
            .storage()
            .search
            .get_saved_search(id)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "saved_search",
                id: id.to_owned(),
            })?;

        if !self.is_saved_search_visible(&saved).await? {
            return Err(CorvusError::NotFound {
                resource: "saved_search",
                id: id.to_owned(),
            });
        }
        Ok(saved)
    }

    /// Lists all [`SavedSearch`]es visible to the caller, optionally filtered by `profile_id`.
    pub async fn list_saved_searches(
        &self,
        profile_id: Option<ProfileId>,
    ) -> CorvusResult<Vec<SavedSearch>> {
        self.require_workspace_mail_read("search.saved.list", None)
            .await?;
        let raw = self
            .workspace
            .storage()
            .search
            .list_saved_searches(profile_id)
            .await?;
        let mut visible = Vec::with_capacity(raw.len());
        for saved in raw {
            if self.is_saved_search_visible(&saved).await? {
                visible.push(saved);
            }
        }
        Ok(visible)
    }

    /// Deletes a visible [`SavedSearch`] and records an audit trail entry.
    ///
    /// Returns [`CorvusError::NotFound`] when the saved search does not exist or belongs
    /// to another tenant/account scope.
    pub async fn delete_saved_search(&self, id: &str) -> CorvusResult<bool> {
        let principal = self.workspace.principal();
        self.require_workspace_mail_read("search.saved.delete", Some(id))
            .await?;
        let saved = self.get_saved_search(id).await?;

        if !saved.account_ids.is_empty() {
            for &aid in &saved.account_ids {
                let (_, effective) = self.workspace.resolve_account_permissions(aid).await?;
                require_capability(
                    self.workspace.storage(),
                    principal,
                    aid,
                    &effective,
                    PermissionSet::MAIL_READ,
                    "search.saved.delete",
                    "saved_search",
                    Some(id),
                )
                .await?;
            }
        } else {
            let scoped = self
                .workspace
                .accounts()
                .list_accounts(saved.profile_id)
                .await?;
            if saved.profile_id.is_some() {
                for acc in &scoped {
                    let (_, effective) = self.workspace.resolve_account_permissions(acc.id).await?;
                    require_capability(
                        self.workspace.storage(),
                        principal,
                        acc.id,
                        &effective,
                        PermissionSet::MAIL_READ,
                        "search.saved.delete",
                        "saved_search",
                        Some(id),
                    )
                    .await?;
                }
            } else if !scoped.is_empty() {
                let mut any_allowed = false;
                let mut first_denial = None;
                for acc in &scoped {
                    let (_, effective) = self.workspace.resolve_account_permissions(acc.id).await?;
                    match require_capability(
                        self.workspace.storage(),
                        principal,
                        acc.id,
                        &effective,
                        PermissionSet::MAIL_READ,
                        "search.saved.delete",
                        "saved_search",
                        Some(id),
                    )
                    .await
                    {
                        Ok(()) => {
                            any_allowed = true;
                            break;
                        }
                        Err(err) if first_denial.is_none() => first_denial = Some(err),
                        Err(_) => {}
                    }
                }
                if !any_allowed && let Some(err) = first_denial {
                    return Err(err);
                }
            }
        }

        let deleted = self
            .workspace
            .storage()
            .search
            .delete_saved_search(id)
            .await?;
        if deleted {
            let now = Utc::now();
            let audit_account = saved.account_ids.first().copied();
            let _ = append_audit(
                self.workspace.storage(),
                AuditRecord {
                    principal,
                    account_id: audit_account,
                    operation: "search.saved.delete",
                    resource_kind: "saved_search",
                    resource_id: Some(id),
                    allowed: true,
                    violated_layer: None,
                    required_capability: Some("mail:read"),
                    undo_op: None,
                    occurred_at: now,
                },
            )
            .await?;
            emit_outbox_event(
                self.workspace.storage(),
                audit_account,
                "saved_search.deleted",
                "saved_search",
                id,
                serde_json::json!({ "saved_search_id": id }),
                now,
            )
            .await?;
        }
        Ok(deleted)
    }

    /// Executes a visible [`SavedSearch`] through [`ScopedSearch::search`].
    pub async fn run_saved_search(
        &self,
        id: &str,
        options: RunSavedSearchOptions,
    ) -> CorvusResult<SearchResponse> {
        let saved = self.get_saved_search(id).await?;
        let request = SearchRequest {
            query: saved.query,
            mode: options.mode.unwrap_or(SearchMode::Hybrid),
            account_ids: saved.account_ids,
            profile_id: saved.profile_id,
            include_spam_trash: options.include_spam_trash,
            limit: options.limit.unwrap_or(50),
            cursor: options.cursor,
            rrf_config: options.rrf_config,
        };
        self.search(request).await
    }

    async fn require_workspace_mail_read(
        &self,
        operation: &'static str,
        resource_id: Option<&str>,
    ) -> CorvusResult<()> {
        let principal = self.workspace.principal();
        ensure_active_principal(principal)?;

        let l1 = self.workspace.engine().instance_policy().resolve();
        if !l1.contains(PermissionSet::MAIL_READ) {
            let _ = append_audit(
                self.workspace.storage(),
                AuditRecord {
                    principal,
                    account_id: None,
                    operation,
                    resource_kind: "saved_search",
                    resource_id,
                    allowed: false,
                    violated_layer: Some(PolicyLayerKind::Instance),
                    required_capability: Some("mail:read"),
                    undo_op: None,
                    occurred_at: Utc::now(),
                },
            )
            .await?;
            return Err(policy_denied_error(
                PolicyLayerKind::Instance,
                PermissionSet::MAIL_READ,
                format!("operation '{operation}' denied by instance policy"),
            ));
        }

        let l4 = principal.policy.resolve();
        if !l4.contains(PermissionSet::MAIL_READ) {
            let _ = append_audit(
                self.workspace.storage(),
                AuditRecord {
                    principal,
                    account_id: None,
                    operation,
                    resource_kind: "saved_search",
                    resource_id,
                    allowed: false,
                    violated_layer: Some(PolicyLayerKind::Principal),
                    required_capability: Some("mail:read"),
                    undo_op: None,
                    occurred_at: Utc::now(),
                },
            )
            .await?;
            return Err(policy_denied_error(
                PolicyLayerKind::Principal,
                PermissionSet::MAIL_READ,
                format!("operation '{operation}' requires mail:read capability"),
            ));
        }

        Ok(())
    }

    async fn authorize_saved_search_accounts(
        &self,
        requested_accounts: &[AccountId],
        profile_id: Option<ProfileId>,
        operation: &str,
    ) -> CorvusResult<Vec<AccountId>> {
        let principal = self.workspace.principal();
        let is_restricted = is_account_restricted(principal);

        if !requested_accounts.is_empty() {
            let profile_set: Option<BTreeSet<AccountId>> = match profile_id {
                Some(pid) => Some(
                    self.workspace
                        .accounts()
                        .list_accounts(Some(pid))
                        .await?
                        .into_iter()
                        .map(|a| a.id)
                        .collect(),
                ),
                None => None,
            };
            let mut dedup = BTreeSet::new();
            for &aid in requested_accounts {
                let (_, effective) = self.workspace.resolve_account_permissions(aid).await?;
                require_capability(
                    self.workspace.storage(),
                    principal,
                    aid,
                    &effective,
                    PermissionSet::MAIL_READ,
                    operation,
                    "saved_search",
                    None,
                )
                .await?;
                if let Some(ref pset) = profile_set
                    && !pset.contains(&aid)
                {
                    return Err(CorvusError::Validation {
                        code: "saved_search.account_profile_mismatch".to_owned(),
                        detail: format!("account '{aid}' does not belong to the requested profile"),
                    });
                }
                dedup.insert(aid);
            }
            return Ok(dedup.into_iter().collect());
        }

        let visible_accounts = self.workspace.accounts().list_accounts(profile_id).await?;
        let mut permitted = Vec::new();
        let mut first_denial = None;
        for acc in &visible_accounts {
            let (_, effective) = self.workspace.resolve_account_permissions(acc.id).await?;
            match require_capability(
                self.workspace.storage(),
                principal,
                acc.id,
                &effective,
                PermissionSet::MAIL_READ,
                operation,
                "saved_search",
                None,
            )
            .await
            {
                Ok(()) => permitted.push(acc.id),
                Err(err) => {
                    if first_denial.is_none() {
                        first_denial = Some(err);
                    }
                }
            }
        }
        if permitted.is_empty()
            && let Some(err) = first_denial
        {
            return Err(err);
        }

        // Pin restricted principals to their concrete visible accounts so cross-tenant
        // callers never create unscoped global saved searches or observe another tenant's.
        if is_restricted {
            if permitted.is_empty() {
                return Err(CorvusError::Validation {
                    code: "saved_search.no_accessible_accounts".to_owned(),
                    detail: "restricted principal has no accessible accounts for this saved search"
                        .to_owned(),
                });
            }
            permitted.sort_unstable();
            permitted.dedup();
            Ok(permitted)
        } else {
            Ok(Vec::new())
        }
    }

    async fn is_saved_search_visible(&self, saved: &SavedSearch) -> CorvusResult<bool> {
        let principal = self.workspace.principal();
        if !saved.account_ids.is_empty() {
            return Ok(saved
                .account_ids
                .iter()
                .all(|&aid| principal.scope.is_account_visible(aid)));
        }

        let restricted = is_account_restricted(principal);
        if let Some(pid) = saved.profile_id {
            let profile_accounts = self
                .workspace
                .storage()
                .accounts
                .list_accounts(Some(pid))
                .await?;
            if profile_accounts.is_empty() {
                return Ok(!restricted);
            }
            return Ok(profile_accounts
                .iter()
                .all(|a| principal.scope.is_account_visible(a.id)));
        }

        Ok(!restricted)
    }
}

fn is_account_restricted(principal: &core_model::Principal) -> bool {
    principal.scope.allowed_accounts.is_some() || !principal.scope.denied_accounts.is_empty()
}
