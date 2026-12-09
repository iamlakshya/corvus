//! Internal audit logging, outbox event emission, and active-principal guards
//! shared across `workspace`, `guardrails`, `mail`, and `workflows`.

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AuditEntry, AuditId, CorvusError, EffectivePermissions, EventSeqId, PermissionSet,
    PolicyLayerKind, Principal,
};
use storage_core::{AuditUndoOp, NewOutboxEvent, StorageBundle};

use crate::guardrails::policy_denied_error;

/// Verifies that `principal` is neither revoked nor expired as of `Utc::now()`.
pub(crate) fn ensure_active_principal(principal: &Principal) -> Result<(), CorvusError> {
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

/// Parameters for appending a single [`AuditEntry`] to `AccountAndPrincipalStore`.
pub(crate) struct AuditRecord<'a> {
    pub principal: &'a Principal,
    pub account_id: Option<AccountId>,
    pub operation: &'a str,
    pub resource_kind: &'a str,
    pub resource_id: Option<&'a str>,
    pub allowed: bool,
    pub violated_layer: Option<PolicyLayerKind>,
    pub required_capability: Option<&'a str>,
    pub undo_op: Option<&'a AuditUndoOp>,
    pub occurred_at: DateTime<Utc>,
}

/// Appends an [`AuditEntry`] (and optional [`AuditUndoOp`]) and returns its [`AuditId`].
pub(crate) async fn append_audit(
    storage: &StorageBundle,
    rec: AuditRecord<'_>,
) -> Result<AuditId, CorvusError> {
    let audit_id = rec.undo_op.map_or_else(AuditId::new_v7, |u| u.audit_id);
    let entry = AuditEntry {
        id: audit_id,
        principal_id: rec.principal.id,
        actor_kind: rec.principal.actor_kind,
        account_id: rec.account_id,
        operation: rec.operation.to_owned(),
        resource_kind: rec.resource_kind.to_owned(),
        resource_id: rec.resource_id.map(ToOwned::to_owned),
        allowed: rec.allowed,
        violated_layer: rec.violated_layer,
        required_capability: rec.required_capability.map(ToOwned::to_owned),
        undoable: rec.undo_op.is_some(),
        undone_at: None,
        occurred_at: rec.occurred_at,
    };
    storage.accounts.append_audit(&entry, rec.undo_op).await?;
    Ok(audit_id)
}

/// Checks `required` against `effective`, recording a denied audit entry on failure.
pub(crate) async fn require_capability(
    storage: &StorageBundle,
    principal: &Principal,
    account_id: AccountId,
    effective: &EffectivePermissions,
    required: PermissionSet,
    operation: &str,
    resource_kind: &str,
    resource_id: Option<&str>,
) -> Result<(), CorvusError> {
    if let Err(layer) = effective.require(required) {
        let cap_name = required.single_capability_name();
        let _ = append_audit(
            storage,
            AuditRecord {
                principal,
                account_id: Some(account_id),
                operation,
                resource_kind,
                resource_id,
                allowed: false,
                violated_layer: Some(layer),
                required_capability: cap_name,
                undo_op: None,
                occurred_at: Utc::now(),
            },
        )
        .await?;
        return Err(policy_denied_error(
            layer,
            required,
            format!("operation '{operation}' requires capability"),
        ));
    }
    Ok(())
}

/// Appends a version-1 event to the transactional [`storage_core::EventOutboxStore`].
pub(crate) async fn emit_outbox_event(
    storage: &StorageBundle,
    account_id: Option<AccountId>,
    event_type: &str,
    resource_kind: &str,
    resource_id: &str,
    payload_json: serde_json::Value,
    occurred_at: DateTime<Utc>,
) -> Result<(), CorvusError> {
    let _ = storage
        .outbox
        .append_event(&NewOutboxEvent {
            id: EventSeqId::new_v7(),
            event_type: event_type.to_owned(),
            schema_version: "1".to_owned(),
            account_id,
            resource_kind: resource_kind.to_owned(),
            resource_id: resource_id.to_owned(),
            payload_json,
            occurred_at,
        })
        .await?;
    Ok(())
}
