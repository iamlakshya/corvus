//! Workspace-scoped append-only audit log and 7-day reversible undo handle (`ScopedAudit`).

use chrono::Utc;
use core_model::{
    AccountId, ActorKind, AuditEntry, AuditId, CorvusError, Page, PageCursor, PermissionSet,
    PolicyLayerKind, Principal, PrincipalId,
};

use crate::audit::{emit_outbox_event, ensure_active_principal};
use crate::guardrails::policy_denied_error;
use crate::mail::undo::{UndoPayload, execute_undo_payload};
use crate::workspace::{CorvusEngine, filter_visible_page};

/// Result of [`ScopedAudit::undo_many`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BulkUndoReceipt {
    pub undone: Vec<AuditEntry>,
    pub failed: Vec<(AuditId, CorvusError)>,
}

/// Workspace-scoped handle for querying the audit log and executing 7-day reversible undo.
#[derive(Clone)]
pub struct ScopedAudit {
    engine: CorvusEngine,
    principal: Principal,
}

impl ScopedAudit {
    #[must_use]
    pub(crate) const fn new(engine: CorvusEngine, principal: Principal) -> Self {
        Self { engine, principal }
    }

    pub async fn list_audit(
        &self,
        principal_id: Option<PrincipalId>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> Result<Page<AuditEntry>, CorvusError> {
        ensure_active_principal(&self.principal)?;

        let human_gate = PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN;
        let eff = if let Some(acc_id) = account_id {
            let eff = self.engine.require_human_plane(
                &self.principal,
                human_gate,
                "query account audit logs",
            )?;
            if !self.principal.scope.is_account_visible(acc_id) {
                return Err(CorvusError::NotFound {
                    resource: "account",
                    id: acc_id.to_string(),
                });
            }
            eff
        } else {
            self.engine.instance_policy().resolve() & self.principal.policy.resolve()
        };

        let has_human_read = eff.intersects(human_gate);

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

        Ok(filter_visible_page(page, |entry| {
            self.is_audit_visible_with_eff(entry, eff)
        }))
    }

    pub async fn get_audit(&self, id: AuditId) -> Result<AuditEntry, CorvusError> {
        ensure_active_principal(&self.principal)?;
        let eff = self.engine.instance_policy().resolve() & self.principal.policy.resolve();
        let (entry, _) = self
            .engine
            .storage()
            .accounts
            .get_audit_with_undo(id)
            .await?
            .filter(|(e, _)| self.is_audit_visible_with_eff(e, eff))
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
        let eff = self.engine.instance_policy().resolve() & self.principal.policy.resolve();
        let (mut entry, undo_opt) = self
            .engine
            .storage()
            .accounts
            .get_audit_with_undo(id)
            .await?
            .filter(|(e, _)| self.is_audit_visible_with_eff(e, eff))
            .ok_or_else(|| CorvusError::NotFound {
                resource: "audit",
                id: id.to_string(),
            })?;

        let can_undo_actor = entry.principal_id == self.principal.id
            || self.principal.actor_kind == ActorKind::Human
            || eff.contains(PermissionSet::ADMIN);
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

    /// Undoes several entries, newest first, so that changes to the same message unwind in order.
    /// Fails only if nothing could be undone.
    pub async fn undo_many(&self, ids: &[AuditId]) -> Result<BulkUndoReceipt, CorvusError> {
        let mut ids = ids.to_vec();
        ids.sort_unstable_by(|a, b| b.cmp(a));
        ids.dedup();
        let mut receipt = BulkUndoReceipt::default();
        for id in ids {
            match self.undo_audit(id).await {
                Ok(entry) => receipt.undone.push(entry),
                Err(err) => receipt.failed.push((id, err)),
            }
        }
        match receipt.failed.first() {
            Some((_, err)) if receipt.undone.is_empty() => Err(err.clone()),
            _ => Ok(receipt),
        }
    }

    fn is_audit_visible_with_eff(&self, entry: &AuditEntry, eff: PermissionSet) -> bool {
        if entry.operation.starts_with("agent_mail.") {
            return entry.principal_id == self.principal.id
                || eff.contains(PermissionSet::AGENT_MAIL_ADMIN);
        }
        match entry.account_id {
            Some(acc_id) => {
                eff.intersects(PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN)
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
