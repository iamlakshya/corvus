//! Headless outbound send approval queue (`ScopedApprovals`): `list_approvals`,
//! `get_approval`, `approve_send` (mints [`crate::guardrails::VerifiedOutbound`]
//! and dispatches immediately!), and `reject_send`.

use std::sync::Arc;

use chrono::Utc;
use core_model::{
    AccountId, ActorKind, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId,
    CorvusError, EventSeqId, Page, PageCursor, PermissionSet, PolicyLayerKind, Principal,
};
use serde::{Deserialize, Serialize};
use storage_core::NewOutboxEvent;

use crate::drivers::{DriverCtx, DriverError, SendResult};
use crate::guardrails::{GuardrailGate, PendingApprovalPayload, policy_denied_error, sha256_hex};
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

    /// Lists approval requests filtered by the caller's [`core_model::ResourceScope`].
    pub async fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
        account_id: Option<AccountId>,
        limit: u32,
        cursor: Option<&PageCursor>,
    ) -> Result<Page<ApprovalRequest>, CorvusError> {
        self.ensure_active_principal()?;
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

        let visible: Vec<ApprovalRequest> = page
            .items
            .into_iter()
            .filter(|req| self.principal.scope.is_account_visible(req.account_id))
            .collect();
        let total = Some(visible.len() as u64);
        Ok(Page::new(visible, page.next_cursor, total))
    }

    /// Retrieves a single approval request if its account is within caller scope.
    pub async fn get_approval(&self, id: ApprovalId) -> Result<ApprovalRequest, CorvusError> {
        self.ensure_active_principal()?;
        let req = self
            .engine
            .storage()
            .accounts
            .get_approval(id)
            .await?
            .filter(|r| self.principal.scope.is_account_visible(r.account_id))
            .ok_or_else(|| CorvusError::NotFound {
                resource: "approval",
                id: id.to_string(),
            })?;
        Ok(req)
    }

    /// Approves a `Pending` outbound send, verifies payload integrity against
    /// `payload_sha256`, mints an unforgeable [`crate::guardrails::VerifiedOutbound`],
    /// and dispatches through the account's [`crate::drivers::MailDriver`].
    pub async fn approve_send(
        &self,
        id: ApprovalId,
        review_note: Option<&str>,
    ) -> Result<ApprovedSendOutcome, CorvusError> {
        let mut approval = self.get_approval(id).await?;
        self.ensure_reviewer_authorized(&approval).await?;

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
        if approval.expires_at.is_some_and(|exp| exp <= now) {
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
            return Err(CorvusError::Conflict {
                code: "approval.expired".to_owned(),
                detail: format!("approval '{}' has expired", approval.id),
            });
        }

        // Load and verify content-addressed payload integrity before minting witness.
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
        let computed_sha = sha256_hex(&blob_bytes);
        if computed_sha != approval.payload_sha256 {
            return Err(CorvusError::Conflict {
                code: "approval.payload_integrity_mismatch".to_owned(),
                detail: "stored approval payload digest does not match approval record".to_owned(),
            });
        }

        let pending: PendingApprovalPayload =
            serde_json::from_slice(&blob_bytes).map_err(|err| CorvusError::Internal {
                detail: format!("failed to decode pending approval payload: {err}"),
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

        let driver = self
            .engine
            .drivers()
            .mail_driver(approval.account_id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "mail_driver",
                id: approval.account_id.to_string(),
            })?;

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
        let send_result = match driver.send_raw(&ctx, witness).await {
            Ok(res) => res,
            Err(DriverError::AmbiguousSend { reason }) => {
                return Err(CorvusError::Internal {
                    detail: format!("approved send outcome ambiguous (maybe sent): {reason}"),
                });
            }
            Err(err) => return Err(CorvusError::from(err)),
        };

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

        let _ = self
            .engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "approval.approved".to_owned(),
                schema_version: "1".to_owned(),
                account_id: Some(approval.account_id),
                resource_kind: "approval".to_owned(),
                resource_id: approval.id.to_string(),
                payload_json: serde_json::json!({
                    "approval_id": approval.id,
                    "reviewed_by": self.principal.id,
                    "audit_id": audit_id,
                }),
                occurred_at: dispatched_at,
            })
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
        self.ensure_reviewer_authorized(&approval).await?;

        let now = Utc::now();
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

        let entry = AuditEntry {
            id: AuditId::new_v7(),
            principal_id: self.principal.id,
            actor_kind: self.principal.actor_kind,
            account_id: Some(approval.account_id),
            operation: "mail.send.rejected".to_owned(),
            resource_kind: "approval".to_owned(),
            resource_id: Some(approval.id.to_string()),
            allowed: true,
            violated_layer: None,
            required_capability: Some("mail:send".to_owned()),
            undoable: false,
            undone_at: None,
            occurred_at: now,
        };
        self.engine
            .storage()
            .accounts
            .append_audit(&entry, None)
            .await?;

        let _ = self
            .engine
            .storage()
            .outbox
            .append_event(&NewOutboxEvent {
                id: EventSeqId::new_v7(),
                event_type: "approval.rejected".to_owned(),
                schema_version: "1".to_owned(),
                account_id: Some(approval.account_id),
                resource_kind: "approval".to_owned(),
                resource_id: approval.id.to_string(),
                payload_json: serde_json::json!({
                    "approval_id": approval.id,
                    "reviewed_by": self.principal.id,
                    "review_note": review_note,
                }),
                occurred_at: now,
            })
            .await?;

        Ok(approval)
    }

    fn ensure_active_principal(&self) -> Result<(), CorvusError> {
        if !self.principal.is_active(Utc::now()) {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.principal_inactive".to_owned(),
                required_capability: None,
                detail: "caller principal is revoked or expired".to_owned(),
                remediation: Some("Issue a fresh active principal token.".to_owned()),
            });
        }
        Ok(())
    }

    async fn ensure_reviewer_authorized(
        &self,
        approval: &ApprovalRequest,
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

        if !effective.allows(PermissionSet::ADMIN)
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
