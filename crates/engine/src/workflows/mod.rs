//! Account-scoped workflows (`ScopedWorkflows` for Snooze, Reply Reminders, and
//! Blocked Senders) and workspace-scoped headless `ScopedApprovals`.

pub mod approvals;
pub mod incoming;
pub mod reminders;
pub mod snooze;

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use core_model::{
    AuditId, ConnectedAccount, ContainerId, CorvusError, EffectivePermissions, Message, MessageId,
    PermissionSet, Principal,
};
use storage_core::AuditUndoOp;

use crate::audit::{AuditRecord, append_audit, emit_outbox_event, require_capability};
use crate::mail::undo::{UNDO_TTL_DAYS, UndoPayload};
use crate::workspace::CorvusEngine;

pub use approvals::{ApprovedSendOutcome, ScopedApprovals};
pub use incoming::{IncomingMailReport, handle_incoming_message};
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
        require_capability(
            self.engine.storage(),
            &self.principal,
            self.account.id,
            &self.effective,
            required,
            operation,
            resource_kind,
            resource_id,
        )
        .await
    }

    pub(crate) async fn emit_event(
        &self,
        event_type: &str,
        resource_kind: &str,
        resource_id: &str,
        payload_json: serde_json::Value,
    ) -> Result<(), CorvusError> {
        emit_outbox_event(
            self.engine.storage(),
            Some(self.account.id),
            event_type,
            resource_kind,
            resource_id,
            payload_json,
            Utc::now(),
        )
        .await
    }

    pub(crate) async fn virtual_container_ids(&self) -> Result<BTreeSet<ContainerId>, CorvusError> {
        self.engine.virtual_container_ids(self.account.id).await
    }

    pub(crate) async fn load_visible_message(
        &self,
        message_id: MessageId,
    ) -> Result<Message, CorvusError> {
        let msg = self
            .engine
            .storage()
            .mail
            .get_message(message_id)
            .await?
            .filter(|m| m.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "message",
                id: message_id.to_string(),
            })?;
        let virtual_ids = self.virtual_container_ids().await?;
        if !self
            .principal
            .scope
            .is_message_visible(&msg.container_ids, &virtual_ids)
        {
            return Err(CorvusError::NotFound {
                resource: "message",
                id: message_id.to_string(),
            });
        }
        Ok(msg)
    }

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
        if !is_plain_address(&normalized) {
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

        let _ = append_audit(
            self.engine.storage(),
            AuditRecord {
                principal: &self.principal,
                account_id: Some(self.account.id),
                operation: "workflows.blocked_senders.add",
                resource_kind: "blocked_sender",
                resource_id: Some(&normalized),
                allowed: true,
                violated_layer: None,
                required_capability: Some("workflows:write"),
                undo_op: Some(&undo_op),
                occurred_at: Utc::now(),
            },
        )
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

    /// Evaluates whether an incoming visible message's sender is blocked; if so,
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

        let message = self.load_visible_message(message_id).await?;
        if !incoming::is_sender_blocked(&self.engine, &message).await? {
            return Ok(false);
        }
        incoming::turn_away(&self.engine, message).await?;
        Ok(true)
    }
}

/// Returns `true` for a bare `local@domain` address, without a name or angle brackets.
pub(crate) fn is_plain_address(address: &str) -> bool {
    address.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
            && !address
                .chars()
                .any(|c| c.is_whitespace() || c.is_ascii_control())
    })
}
