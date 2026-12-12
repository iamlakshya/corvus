//! Headless outbound send approval queue (`ScopedApprovals`): `list_approvals`,
//! `get_approval`, `approve_send` (mints [`crate::guardrails::VerifiedOutbound`]
//! and dispatches immediately!), and `reject_send`.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, ActorKind, ApprovalId, ApprovalRequest, ApprovalStatus, AuditId, CorvusError,
    GuardrailViolation, Page, PageCursor, PermissionSet, PolicyLayerKind, Principal, SendMode,
};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditRecord, append_audit, emit_outbox_event, ensure_active_principal};
use crate::drivers::{DriverCtx, DriverError, SendResult, SentCopyPolicy};
use crate::guardrails::{GuardrailGate, PendingApprovalPayload, policy_denied_error, sha256_hex};
use crate::mail::dispatch::{append_to_sent_container, park_new_maybe_sent_automation};
use crate::workspace::CorvusEngine;

/// Outcome returned when an operator approves a queued outbound send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedSendOutcome {
    pub approval: ApprovalRequest,
    pub audit_id: AuditId,
    pub send_result: SendResult,
}

/// Workspace-scoped handle for reviewing headless outbound [`ApprovalRequest`]s.
#[derive(Clone)]
pub struct ScopedApprovals {
    engine: CorvusEngine,
    principal: Principal,
}

impl ScopedApprovals {
    #[must_use]
    pub(crate) fn new(engine: CorvusEngine, principal: Principal) -> Self {
        Self { engine, principal }
    }

    /// Lists approval requests filtered by the caller's effective human-plane capability
    /// and [`core_model::ResourceScope`].
    pub async fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> Result<Page<ApprovalRequest>, CorvusError> {
        ensure_active_principal(&self.principal)?;
        if !self.has_human_plane_approval_access() {
            return Ok(Page::new(Vec::new(), None, Some(0)));
        }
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
            .list_approvals(status, account_id, limit, cursor)
            .await?;

        let tail_visible = page
            .items
            .last()
            .is_some_and(|last| self.is_approval_visible(last));
        let visible: Vec<ApprovalRequest> = page
            .items
            .into_iter()
            .filter(|req| self.is_approval_visible(req))
            .collect();
        // Never leak an unfiltered next_cursor pointing to an invisible human approval row.
        let storage_had_more = page.next_cursor.is_some();
        let next_cursor = if !visible.is_empty() && tail_visible {
            page.next_cursor
        } else {
            None
        };
        let total = (!storage_had_more && next_cursor.is_none()).then_some(visible.len() as u64);
        Ok(Page::new(visible, next_cursor, total))
    }

    /// Retrieves a single approval request if caller holds human-plane capability and
    /// the approval's account and requester are within caller scope.
    pub async fn get_approval(&self, id: ApprovalId) -> Result<ApprovalRequest, CorvusError> {
        ensure_active_principal(&self.principal)?;
        if !self.has_human_plane_approval_access() {
            return Err(CorvusError::NotFound {
                resource: "approval",
                id: id.to_string(),
            });
        }
        let req = self
            .engine
            .storage()
            .accounts
            .get_approval(id)
            .await?
            .filter(|r| self.is_approval_visible(r))
            .ok_or_else(|| CorvusError::NotFound {
                resource: "approval",
                id: id.to_string(),
            })?;
        Ok(req)
    }

    /// Approves a `Pending` outbound send, verifying `SendMode`, effective permissions,
    /// expiry, tamper-evident `payload_sha256`, and atomic CAS `Pending -> Approved`
    /// before minting [`crate::guardrails::VerifiedOutbound`] and dispatching.
    pub async fn approve_send(
        &self,
        id: ApprovalId,
        review_note: Option<&str>,
    ) -> Result<ApprovedSendOutcome, CorvusError> {
        let mut approval = self.get_approval(id).await?;
        self.ensure_reviewer_authorized(&approval, true).await?;

        let now = Utc::now();
        if approval.status != ApprovalStatus::Pending {
            return Err(CorvusError::Conflict {
                code: "approval.not_pending".to_owned(),
                detail: format!(
                    "approval '{}' is in state {:?}, expected pending",
                    approval.id, approval.status
                ),
            });
        }
        self.expire_if_past_due(&approval, now).await?;

        let blob_bytes = self
            .engine
            .storage()
            .blobs
            .get_bytes(&approval.payload_sha256)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "approval_payload",
                id: approval.payload_sha256.clone(),
            })?;
        if sha256_hex(&blob_bytes) != approval.payload_sha256 {
            return Err(CorvusError::Conflict {
                code: "approval.payload_integrity_mismatch".to_owned(),
                detail: "stored approval payload digest does not match approval record".to_owned(),
            });
        }

        let pending: PendingApprovalPayload =
            serde_json::from_slice(&blob_bytes).map_err(|err| CorvusError::Internal {
                detail: format!("failed to decode pending approval payload: {err}"),
            })?;
        if pending.account_id != approval.account_id
            || pending.raw_mime.subject != approval.subject
            || pending.raw_mime.envelope_recipients != approval.recipients
        {
            return Err(CorvusError::Conflict {
                code: "approval.payload_metadata_mismatch".to_owned(),
                detail: "approval payload metadata does not match approval request".to_owned(),
            });
        }

        // Ensure driver is registered BEFORE transitioning Pending -> Approved so
        // missing drivers never strand approvals in an undispatched Approved state.
        let driver = self
            .engine
            .drivers()
            .mail_driver(approval.account_id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "mail_driver",
                id: approval.account_id.to_string(),
            })?;

        let claimed = self
            .engine
            .storage()
            .accounts
            .update_approval_status(
                approval.id,
                ApprovalStatus::Pending,
                ApprovalStatus::Approved,
                Some(self.principal.id),
                review_note,
                now,
            )
            .await?;
        if !claimed {
            return Err(CorvusError::Conflict {
                code: "approval.concurrent_review".to_owned(),
                detail: format!("approval '{}' was already reviewed", approval.id),
            });
        }

        let message_id = pending.raw_mime.message_id.clone();
        let raw_mime_copy = pending.raw_mime.raw_mime.clone();
        let sent_copy_policy = pending.raw_mime.sent_copy_policy;

        let witness = GuardrailGate::mint_approved_mail_outbound(
            self.engine.storage(),
            &self.principal,
            &approval,
            pending.raw_mime,
            pending.stamp_auto_submitted,
        )
        .await?;
        let audit_id = witness.audit_id();

        let ctx = DriverCtx::new(approval.account_id, Arc::clone(self.engine.runtime()));
        let mut send_result = match driver.send_raw(&ctx, witness).await {
            Ok(res) => res,
            Err(DriverError::AmbiguousSend { reason }) => {
                // Keep status `Approved` (never revert to `Pending`) and park a `MaybeSent`
                // automation so neither reviewers nor background workers double-send.
                let automation_id = park_new_maybe_sent_automation(
                    self.engine.storage(),
                    approval.account_id,
                    &message_id,
                    audit_id,
                    &reason,
                )
                .await?;
                emit_outbox_event(
                    self.engine.storage(),
                    Some(approval.account_id),
                    "outbox.maybe_sent",
                    "automation",
                    &automation_id,
                    serde_json::json!({
                        "automation_id": automation_id,
                        "approval_id": approval.id,
                        "message_id": message_id,
                        "reason": reason,
                        "audit_id": audit_id,
                    }),
                    Utc::now(),
                )
                .await?;
                return Err(CorvusError::Internal {
                    detail: format!("approved send outcome ambiguous (maybe sent): {reason}"),
                });
            }
            Err(err) => return Err(CorvusError::from(err)),
        };

        if !send_result.sent_copy_filed
            && sent_copy_policy == SentCopyPolicy::AppendToSent
            && !driver.capabilities().submission_auto_files_sent
        {
            send_result.sent_copy_filed = append_to_sent_container(
                self.engine.storage(),
                driver.as_ref(),
                &ctx,
                approval.account_id,
                raw_mime_copy,
            )
            .await?;
        }

        let dispatched_at = Utc::now();
        let _ = self
            .engine
            .storage()
            .accounts
            .update_approval_status(
                approval.id,
                ApprovalStatus::Approved,
                ApprovalStatus::Dispatched,
                Some(self.principal.id),
                review_note,
                dispatched_at,
            )
            .await?;

        if let Some(draft_id) = pending.draft_id {
            let _ = self.engine.storage().mail.delete_draft(draft_id).await;
        }

        approval.status = ApprovalStatus::Dispatched;
        approval.reviewed_by = Some(self.principal.id);
        approval.review_note = review_note.map(ToOwned::to_owned);
        approval.reviewed_at = Some(dispatched_at);

        emit_outbox_event(
            self.engine.storage(),
            Some(approval.account_id),
            "approval.approved",
            "approval",
            &approval.id.to_string(),
            serde_json::json!({
                "approval_id": approval.id,
                "reviewed_by": self.principal.id,
                "audit_id": audit_id,
            }),
            dispatched_at,
        )
        .await?;

        Ok(ApprovedSendOutcome {
            approval,
            audit_id,
            send_result,
        })
    }

    /// Rejects a `Pending` outbound send approval request.
    pub async fn reject_send(
        &self,
        id: ApprovalId,
        review_note: Option<&str>,
    ) -> Result<ApprovalRequest, CorvusError> {
        let mut approval = self.get_approval(id).await?;
        self.ensure_reviewer_authorized(&approval, false).await?;

        let now = Utc::now();
        if approval.status == ApprovalStatus::Pending {
            self.expire_if_past_due(&approval, now).await?;
        }

        let updated = self
            .engine
            .storage()
            .accounts
            .update_approval_status(
                approval.id,
                ApprovalStatus::Pending,
                ApprovalStatus::Rejected,
                Some(self.principal.id),
                review_note,
                now,
            )
            .await?;
        if !updated {
            return Err(CorvusError::Conflict {
                code: "approval.not_pending".to_owned(),
                detail: format!("approval '{}' is no longer pending", approval.id),
            });
        }

        approval.status = ApprovalStatus::Rejected;
        approval.reviewed_by = Some(self.principal.id);
        approval.review_note = review_note.map(ToOwned::to_owned);
        approval.reviewed_at = Some(now);

        let _ = append_audit(
            self.engine.storage(),
            AuditRecord {
                principal: &self.principal,
                account_id: Some(approval.account_id),
                operation: "mail.send.rejected",
                resource_kind: "approval",
                resource_id: Some(&approval.id.to_string()),
                allowed: true,
                violated_layer: None,
                required_capability: Some("mail:send"),
                undo_op: None,
                occurred_at: now,
            },
        )
        .await?;

        emit_outbox_event(
            self.engine.storage(),
            Some(approval.account_id),
            "approval.rejected",
            "approval",
            &approval.id.to_string(),
            serde_json::json!({
                "approval_id": approval.id,
                "reviewed_by": self.principal.id,
                "review_note": review_note,
            }),
            now,
        )
        .await?;

        Ok(approval)
    }

    async fn expire_if_past_due(
        &self,
        approval: &ApprovalRequest,
        now: DateTime<Utc>,
    ) -> Result<(), CorvusError> {
        if !approval.expires_at.is_some_and(|exp| exp <= now) {
            return Ok(());
        }
        let _ = self
            .engine
            .storage()
            .accounts
            .update_approval_status(
                approval.id,
                ApprovalStatus::Pending,
                ApprovalStatus::Expired,
                Some(self.principal.id),
                Some("expired before review"),
                now,
            )
            .await?;
        Err(CorvusError::Conflict {
            code: "approval.expired".to_owned(),
            detail: format!("approval '{}' has expired", approval.id),
        })
    }

    fn has_human_plane_approval_access(&self) -> bool {
        let l1 = self.engine.instance_policy().resolve();
        let l4 = self.principal.policy.resolve();
        (l1 & l4).intersects(
            PermissionSet::HUMAN_PLANE_READ | PermissionSet::MAIL_SEND | PermissionSet::ADMIN,
        )
    }

    fn is_approval_visible(&self, req: &ApprovalRequest) -> bool {
        if !self.has_human_plane_approval_access() {
            return false;
        }
        if !self.principal.scope.is_account_visible(req.account_id) {
            return false;
        }
        self.principal.actor_kind == ActorKind::Human
            || self.engine.is_effective_admin(&self.principal)
            || req.requested_by == self.principal.id
    }

    async fn ensure_reviewer_authorized(
        &self,
        approval: &ApprovalRequest,
        for_dispatch: bool,
    ) -> Result<(), CorvusError> {
        let ws = self.engine.scope(&self.principal);
        let (_, effective) = ws.resolve_account_permissions(approval.account_id).await?;

        let is_human_or_admin =
            self.principal.actor_kind == ActorKind::Human || effective.allows(PermissionSet::ADMIN);
        if !is_human_or_admin {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.approval_requires_human_or_admin".to_owned(),
                required_capability: Some("admin".to_owned()),
                detail: "only human or admin principals may approve or reject queued sends"
                    .to_owned(),
                remediation: Some(
                    "Have a human operator or admin principal review this approval request."
                        .to_owned(),
                ),
            });
        }

        if for_dispatch {
            if self.principal.send_mode == SendMode::Disabled {
                return Err(CorvusError::GuardrailDenied(
                    GuardrailViolation::SendDisabled,
                ));
            }
            if approval.requested_by == self.principal.id
                && self.principal.send_mode != SendMode::Autonomous
            {
                return Err(CorvusError::PolicyDenied {
                    layer: PolicyLayerKind::Principal,
                    code: "policy.self_approval_forbidden".to_owned(),
                    required_capability: Some("mail:send".to_owned()),
                    detail: "principal with non-autonomous send_mode cannot self-approve its own queued send"
                        .to_owned(),
                    remediation: Some(
                        "Have another authorized human/admin reviewer approve this request."
                            .to_owned(),
                    ),
                });
            }
            if let Err(layer) = effective.require(PermissionSet::MAIL_SEND) {
                return Err(policy_denied_error(
                    layer,
                    PermissionSet::MAIL_SEND,
                    "mail:send capability must be enabled across all policy layers to dispatch an approved send",
                ));
            }
        } else if !effective.allows(PermissionSet::ADMIN)
            && let Err(layer) = effective.require(PermissionSet::MAIL_SEND)
        {
            return Err(policy_denied_error(
                layer,
                PermissionSet::MAIL_SEND,
                "reviewer must hold mail:send or admin capability on the target account",
            ));
        }

        Ok(())
    }
}
