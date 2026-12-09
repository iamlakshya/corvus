//! Account-scoped workflows (`ScopedWorkflows` for Snooze, Reply Reminders, and
//! Blocked Senders) and workspace-scoped headless `ScopedApprovals`.

pub mod approvals;
pub mod reminders;
pub mod snooze;

use chrono::{Duration, Utc};
use core_model::{
    AuditEntry, AuditId, ConnectedAccount, CorvusError, EffectivePermissions, EventSeqId, Keyword,
    MessageId, PermissionSet, Principal, StandardContainerRole,
};
use storage_core::{AuditUndoOp, NewOutboxEvent};

use crate::guardrails::policy_denied_error;
use crate::mail::triage::{UNDO_TTL_DAYS, UndoPayload};
use crate::workspace::CorvusEngine;

pub use approvals::{ApprovedSendOutcome, ScopedApprovals};
pub use reminders::{check_due_reminders, disarm_on_human_reply, is_human_reply};
pub use snooze::{auto_unsnooze_on_incoming_reply, wake_due_snoozes};

/// Pre-resolved handle for account-scoped workflow automations (snoozes, reply
/// reminders, and blocked senders).
#[derive(Clone)]
pub struct ScopedWorkflows {
    pub(crate) engine: CorvusEngine,
    pub(crate) principal: Principal,
    pub(crate) account: ConnectedAccount,
    pub(crate) effective: EffectivePermissions,
}

impl ScopedWorkflows {
    #[must_use]
    pub(crate) fn new(
        engine: CorvusEngine,
        principal: Principal,
        account: ConnectedAccount,
        effective: EffectivePermissions,
    ) -> Self {
        Self {
            engine,
            principal,
            account,
            effective,
        }
    }

    pub(crate) async fn require(
        &self,
        required: PermissionSet,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        if let Err(layer) = self.effective.require(required) {
            let entry = AuditEntry {
                id: AuditId::new_v7(),
                principal_id: self.principal.id,
                actor_kind: self.principal.actor_kind,
                account_id: Some(self.account.id),
                operation: operation.to_owned(),
                resource_kind: resource_kind.to_owned(),
                resource_id: resource_id.map(ToOwned::to_owned),
                allowed: false,
                violated_layer: Some(layer),
                required_capability: required.single_capability_name().map(ToOwned::to_owned),
                undoable: false,
                undone_at: None,
                occurred_at: Utc::now(),
            };
            self.engine
                .storage()
                .accounts
                .append_audit(&entry, None)
                .await?;
            return Err(policy_denied_error(
                layer,
                required,
                format!("workflow operation '{operation}' requires capability"),
            ));
        }
        Ok(())
    }

    pub(crate) async fn emit_event(
        &self,
        event_type: &str,
        resource_kind: &str,
        resource_id: &str,
        payload_json: serde_json::Value,
    ) -> Result<(), CorvusError> {
        self.engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: event_type.to_owned(),
                schema_version: "1".to_owned(),
                account_id: Some(self.account.id),
                resource_kind: resource_kind.to_owned(),
                resource_id: resource_id.to_owned(),
                payload_json,
                occurred_at: Utc::now(),
            })
            .await?;
        Ok(())
    }

    // ── Blocked Senders ──────────────────────────────────────────────────

    /// Blocks a sender email address for this account and records a 7-day undo entry.
    pub async fn block_sender(&self, address: &str) -> Result<AuditId, CorvusError> {
        self.require(
            PermissionSet::WORKFLOWS_WRITE,
            "workflows.blocked_senders.add",
            "blocked_sender",
            Some(address),
        )
        .await?;

        let normalized = address.trim().to_ascii_lowercase();
        if normalized.is_empty() || !normalized.contains('@') {
            return Err(CorvusError::Validation {
                code: "blocked_sender.invalid_address".to_owned(),
                detail: format!("invalid sender address '{address}'"),
            });
        }

        self.engine
            .storage()
            .mail
            .add_blocked_sender(self.account.id, &normalized)
            .await?;

        let audit_id = AuditId::new_v7();
        let undo_op = AuditUndoOp {
            audit_id,
            op_kind: "workflows.blocked_senders.add".to_owned(),
            inverse_payload_json: serde_json::to_value(UndoPayload::UnblockSender {
                account_id: self.account.id,
                address: normalized.clone(),
            })
            .map_err(|err| CorvusError::Internal {
                detail: format!("failed to serialize unblock undo payload: {err}"),
            })?,
            expires_at: Utc::now() + Duration::days(UNDO_TTL_DAYS),
        };

        let entry = AuditEntry {
            id: audit_id,
            principal_id: self.principal.id,
            actor_kind: self.principal.actor_kind,
            account_id: Some(self.account.id),
            operation: "workflows.blocked_senders.add".to_owned(),
            resource_kind: "blocked_sender".to_owned(),
            resource_id: Some(normalized.clone()),
            allowed: true,
            violated_layer: None,
            required_capability: Some("workflows:write".to_owned()),
            undoable: true,
            undone_at: None,
            occurred_at: Utc::now(),
        };
        self.engine
            .storage()
            .accounts
            .append_audit(&entry, Some(&undo_op))
            .await?;

        self.emit_event(
            "sender.blocked",
            "blocked_sender",
            &normalized,
            serde_json::json!({ "address": normalized, "audit_id": audit_id }),
        )
        .await?;

        Ok(audit_id)
    }

    /// Removes a sender from this account's blocked list.
    pub async fn unblock_sender(&self, address: &str) -> Result<bool, CorvusError> {
        self.require(
            PermissionSet::WORKFLOWS_WRITE,
            "workflows.blocked_senders.remove",
            "blocked_sender",
            Some(address),
        )
        .await?;
        let normalized = address.trim().to_ascii_lowercase();
        Ok(self
            .engine
            .storage()
            .mail
            .remove_blocked_sender(self.account.id, &normalized)
            .await?)
    }

    /// Lists blocked sender addresses for this account.
    pub async fn list_blocked_senders(&self) -> Result<Vec<String>, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "workflows.blocked_senders.list",
            "blocked_sender",
            None,
        )
        .await?;
        Ok(self
            .engine
            .storage()
            .mail
            .list_blocked_senders(self.account.id)
            .await?)
    }

    /// Evaluates whether an incoming message's sender is blocked; if so, automatically
    /// moves the message out of Inbox into `Trash` (or `Junk`) and marks it `$seen`.
    /// Returns `true` if the message was turned away.
    pub async fn turn_away_if_blocked(&self, message_id: MessageId) -> Result<bool, CorvusError> {
        self.require(
            PermissionSet::WORKFLOWS_WRITE,
            "workflows.blocked_senders.turn_away",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let Some(mut msg) = self.engine.storage().mail.get_message(message_id).await? else {
            return Err(CorvusError::NotFound {
                resource: "message",
                id: message_id.to_string(),
            });
        };
        if msg.account_id != self.account.id {
            return Err(CorvusError::NotFound {
                resource: "message",
                id: message_id.to_string(),
            });
        }

        let blocked = self
            .engine
            .storage()
            .mail
            .list_blocked_senders(self.account.id)
            .await?;
        let is_blocked = msg.from.iter().any(|sender| {
            let lower = sender.address.trim().to_ascii_lowercase();
            blocked.iter().any(|b| b.eq_ignore_ascii_case(&lower))
        });

        if !is_blocked {
            return Ok(false);
        }

        let containers = self
            .engine
            .storage()
            .mail
            .list_containers(self.account.id)
            .await?;
        let sink_id = containers
            .iter()
            .find(|c| c.effective_role() == Some(StandardContainerRole::Trash))
            .or_else(|| {
                containers
                    .iter()
                    .find(|c| c.effective_role() == Some(StandardContainerRole::Junk))
            })
            .map(|c| c.id);
        let virtual_ids: std::collections::BTreeSet<_> = containers
            .iter()
            .filter(|c| c.is_virtual())
            .map(|c| c.id)
            .collect();

        msg.container_ids.retain(|cid| virtual_ids.contains(cid));
        if let Some(sink) = sink_id {
            msg.container_ids.push(sink);
        }
        if !msg.keywords.contains(&Keyword::Seen) {
            msg.keywords.push(Keyword::Seen);
        }
        msg.version = msg.version.saturating_add(1);
        self.engine.storage().mail.upsert_message(&msg).await?;

        self.emit_event(
            "message.turned_away_blocked_sender",
            "message",
            &message_id.to_string(),
            serde_json::json!({ "message_id": message_id }),
        )
        .await?;
        Ok(true)
    }
}
