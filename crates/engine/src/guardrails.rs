//! Unforgeable compile-time [`VerifiedOutbound<T>`] witness and [`GuardrailGate`].
//!
//! Because [`VerifiedOutbound`] has private fields and a private constructor,
//! **no module outside `crate::guardrails`** can construct an instance. Every
//! driver send method (`MailDriver::send_raw`, `MtaRelayDriver::send_raw`,
//! `CalendarDriver::send_scheduling`, `FilesDriver::create_share_link`) accepts
//! `VerifiedOutbound<T>`, making guardrail bypass a compile error.

use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditEntry, AuditId, AutoReplySafety,
    CorvusError, DraftId, EffectivePermissions, EventSeqId, GuardrailOutcome, OutboundCheckInput,
    PermissionSet, PolicyLayerKind, Principal, evaluate_outbound_guardrails,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use storage_core::{
    IdempotencyRecord, IdempotencyReservation, IdempotencyState, NewOutboxEvent, StorageBundle,
};

use crate::drivers::{RawMimePayload, SchedulingPayload, ShareLinkRequest};

/// Default TTL for idempotency reservations (24 hours).
pub const IDEMPOTENCY_TTL_HOURS: i64 = 24;

/// Default expiry window for queued headless send approvals (7 days).
pub const APPROVAL_TTL_DAYS: i64 = 7;

/// Unforgeable compile-time witness proving an outbound payload passed all 5 policy
/// and guardrail layers and was recorded in the append-only audit log.
#[derive(Debug, Clone)]
pub struct VerifiedOutbound<T> {
    payload: T,
    audit_id: AuditId,
    stamp_auto_submitted: bool,
}

impl<T> VerifiedOutbound<T> {
    /// Private constructor — strictly accessible only inside `crate::guardrails`.
    const fn new(payload: T, audit_id: AuditId, stamp_auto_submitted: bool) -> Self {
        Self {
            payload,
            audit_id,
            stamp_auto_submitted,
        }
    }

    /// Borrows the verified outbound payload.
    #[must_use]
    pub const fn payload(&self) -> &T {
        &self.payload
    }

    /// Consumes the witness and returns the underlying payload.
    #[must_use]
    pub fn into_payload(self) -> T {
        self.payload
    }

    /// Returns the append-only [`AuditId`] recording this outbound decision.
    #[must_use]
    pub const fn audit_id(&self) -> AuditId {
        self.audit_id
    }

    /// Returns `true` when RFC 3834 `Auto-Submitted` stamping is required.
    #[must_use]
    pub const fn stamp_auto_submitted(&self) -> bool {
        self.stamp_auto_submitted
    }
}

/// Verified mail submission metadata minted by [`GuardrailGate::verify_mail_outbound`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundSubmission {
    pub raw_mime: RawMimePayload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_id: Option<DraftId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub payload_sha256: String,
    pub undo_send_secs: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_at: Option<DateTime<Utc>>,
}

/// Tamper-evident payload stored in `BlobCasStore` under `ApprovalRequest.payload_sha256`
/// while an outbound send awaits headless operator review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingApprovalPayload {
    pub account_id: AccountId,
    pub raw_mime: RawMimePayload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_id: Option<DraftId>,
    pub stamp_auto_submitted: bool,
}

/// Outcome of passing an outbound mail submission through [`GuardrailGate`].
#[derive(Debug, Clone)]
pub enum OutboundDecision<T> {
    /// All policy and guardrail checks passed; caller holds an unforgeable witness.
    Verified(VerifiedOutbound<T>),
    /// `SendMode::ApprovalQueue` intercepted the send and persisted a durable review request.
    ApprovalRequired(ApprovalRequest),
    /// A matching completed `Idempotency-Key` already exists; return cached response without re-sending.
    IdempotentReplay(serde_json::Value),
}

/// Input parameters evaluated by [`GuardrailGate::verify_mail_outbound`].
#[derive(Debug, Clone)]
pub struct MailOutboundVerifyInput {
    pub account_id: AccountId,
    pub submission: OutboundSubmission,
    pub reply_target_safety: Option<AutoReplySafety>,
    pub override_auto_reply_block: bool,
}

/// Central policy and L5 guardrail gate — the sole authority capable of minting
/// [`VerifiedOutbound<T>`] witnesses.
pub struct GuardrailGate;

impl GuardrailGate {
    /// Evaluates L1–L4 `MAIL_SEND` capability, idempotency reservation, sliding-window
    /// rate limits, domain allow/blocklists, RFC 3834 auto-reply loop safety, and `SendMode`.
    pub async fn verify_mail_outbound(
        storage: &StorageBundle,
        principal: &Principal,
        effective: &EffectivePermissions,
        mut input: MailOutboundVerifyInput,
    ) -> Result<OutboundDecision<OutboundSubmission>, CorvusError> {
        let now = Utc::now();

        if let Err(layer) = effective.require(PermissionSet::MAIL_SEND) {
            record_audit(
                storage,
                principal,
                Some(input.account_id),
                "mail.send",
                "message",
                None,
                false,
                Some(layer),
                Some("mail:send"),
                now,
            )
            .await?;
            return Err(policy_denied_error(
                layer,
                PermissionSet::MAIL_SEND,
                "mail:send capability is not enabled for this principal/account",
            ));
        }

        let payload_sha256 = if input.submission.payload_sha256.is_empty() {
            sha256_hex(&input.submission.raw_mime.raw_mime)
        } else {
            input.submission.payload_sha256.clone()
        };
        input.submission.payload_sha256 = payload_sha256.clone();

        let idempotency_key = input
            .submission
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(ToOwned::to_owned);

        let mut reserved_key: Option<String> = None;
        if let Some(key) = &idempotency_key {
            let record = IdempotencyRecord {
                principal_id: principal.id,
                operation: "mail.send".to_owned(),
                idempotency_key: key.clone(),
                request_payload_sha256: payload_sha256.clone(),
                state: IdempotencyState::InProgress,
                response_json: None,
                created_at: now,
                expires_at: now + Duration::hours(IDEMPOTENCY_TTL_HOURS),
            };
            match storage.accounts.reserve_idempotency(&record, now).await? {
                IdempotencyReservation::Acquired => {
                    reserved_key = Some(key.clone());
                }
                IdempotencyReservation::Existing(existing) => {
                    if existing.request_payload_sha256 != payload_sha256 {
                        return Err(CorvusError::Conflict {
                            code: "idempotency.payload_mismatch".to_owned(),
                            detail: format!(
                                "Idempotency-Key '{key}' was already used with a different payload"
                            ),
                        });
                    }
                    match existing.state {
                        IdempotencyState::Completed => {
                            if let Some(cached) = existing.response_json {
                                return Ok(OutboundDecision::IdempotentReplay(cached));
                            }
                            return Err(CorvusError::Conflict {
                                code: "idempotency.already_completed".to_owned(),
                                detail: format!("Idempotency-Key '{key}' already completed"),
                            });
                        }
                        IdempotencyState::InProgress => {
                            return Err(CorvusError::Conflict {
                                code: "idempotency.in_progress".to_owned(),
                                detail: format!("Idempotency-Key '{key}' is currently in progress"),
                            });
                        }
                        IdempotencyState::Failed => {
                            return Err(CorvusError::Conflict {
                                code: "idempotency.previously_failed".to_owned(),
                                detail: format!(
                                    "Idempotency-Key '{key}' previously failed; use a new key"
                                ),
                            });
                        }
                    }
                }
            }
        }

        let sends_last_hour = storage
            .accounts
            .count_recent_sends(principal.id, now - Duration::hours(1))
            .await?;
        let sends_last_day = storage
            .accounts
            .count_recent_sends(principal.id, now - Duration::hours(24))
            .await?;

        let check_input = OutboundCheckInput {
            actor_kind: principal.actor_kind,
            send_mode: principal.send_mode,
            recipients: input.submission.raw_mime.envelope_recipients.clone(),
            sends_last_hour,
            sends_last_day,
            idempotency_key_present: idempotency_key.is_some(),
            reply_target_safety: input.reply_target_safety,
            override_auto_reply_block: input.override_auto_reply_block,
        };

        let outcome = match evaluate_outbound_guardrails(&principal.guardrails, &check_input) {
            Ok(outcome) => outcome,
            Err(violation) => {
                if let Some(key) = &reserved_key {
                    let _ = storage
                        .accounts
                        .fail_idempotency(principal.id, "mail.send", key)
                        .await;
                }
                record_audit(
                    storage,
                    principal,
                    Some(input.account_id),
                    "mail.send",
                    "message",
                    None,
                    false,
                    Some(PolicyLayerKind::Guardrail),
                    Some("mail:send"),
                    now,
                )
                .await?;
                return Err(CorvusError::GuardrailDenied(violation));
            }
        };

        match outcome {
            GuardrailOutcome::RequireApproval {
                stamp_auto_submitted,
            } => {
                let pending = PendingApprovalPayload {
                    account_id: input.account_id,
                    raw_mime: input.submission.raw_mime.clone(),
                    draft_id: input.submission.draft_id,
                    stamp_auto_submitted,
                };
                let encoded =
                    serde_json::to_vec(&pending).map_err(|err| CorvusError::Internal {
                        detail: format!("failed to serialize pending approval payload: {err}"),
                    })?;
                let blob = storage.blobs.put_bytes(Bytes::from(encoded)).await?;

                let approval = ApprovalRequest {
                    id: ApprovalId::new_v7(),
                    account_id: input.account_id,
                    requested_by: principal.id,
                    draft_id: input.submission.draft_id,
                    recipients: input.submission.raw_mime.envelope_recipients.clone(),
                    subject: input.submission.raw_mime.subject.clone(),
                    payload_sha256: blob.sha256,
                    status: ApprovalStatus::Pending,
                    reviewed_by: None,
                    review_note: None,
                    created_at: now,
                    expires_at: Some(now + Duration::days(APPROVAL_TTL_DAYS)),
                    reviewed_at: None,
                };

                storage.accounts.create_approval(&approval).await?;
                record_audit(
                    storage,
                    principal,
                    Some(input.account_id),
                    "mail.send.approval_requested",
                    "approval",
                    Some(&approval.id.to_string()),
                    true,
                    None,
                    Some("mail:send"),
                    now,
                )
                .await?;
                let _ = storage
                    .outbox
                    .append_event(&NewOutboxEvent {
                        id: EventSeqId::new_v7(),
                        event_type: "approval.requested".to_owned(),
                        schema_version: "1".to_owned(),
                        account_id: Some(input.account_id),
                        resource_kind: "approval".to_owned(),
                        resource_id: approval.id.to_string(),
                        payload_json: serde_json::json!({
                            "approval_id": approval.id,
                            "requested_by": principal.id,
                            "subject": approval.subject,
                            "recipients": approval.recipients,
                        }),
                        occurred_at: now,
                    })
                    .await?;

                Ok(OutboundDecision::ApprovalRequired(approval))
            }
            GuardrailOutcome::Allowed {
                stamp_auto_submitted,
            } => {
                let audit_id = record_audit(
                    storage,
                    principal,
                    Some(input.account_id),
                    "mail.send",
                    "message",
                    Some(&input.submission.raw_mime.message_id),
                    true,
                    None,
                    Some("mail:send"),
                    now,
                )
                .await?;
                Ok(OutboundDecision::Verified(VerifiedOutbound::new(
                    input.submission,
                    audit_id,
                    stamp_auto_submitted,
                )))
            }
        }
    }

    /// Projects a verified [`OutboundSubmission`] witness into a [`RawMimePayload`] witness
    /// without allowing external code to fabricate a [`VerifiedOutbound`].
    #[must_use]
    pub(crate) fn into_raw_mime_witness(
        verified: VerifiedOutbound<OutboundSubmission>,
    ) -> VerifiedOutbound<RawMimePayload> {
        let audit_id = verified.audit_id;
        let stamp_auto_submitted = verified.stamp_auto_submitted;
        let raw_mime = verified.payload.raw_mime;
        VerifiedOutbound::new(raw_mime, audit_id, stamp_auto_submitted)
    }

    /// Mints a [`VerifiedOutbound<RawMimePayload>`] for an approved [`ApprovalRequest`],
    /// recording the approval audit entry first.
    pub(crate) async fn mint_approved_mail_outbound(
        storage: &StorageBundle,
        reviewer: &Principal,
        approval: &ApprovalRequest,
        raw_mime: RawMimePayload,
        stamp_auto_submitted: bool,
    ) -> Result<VerifiedOutbound<RawMimePayload>, CorvusError> {
        let now = Utc::now();
        let audit_id = record_audit(
            storage,
            reviewer,
            Some(approval.account_id),
            "mail.send.approved",
            "approval",
            Some(&approval.id.to_string()),
            true,
            None,
            Some("mail:send"),
            now,
        )
        .await?;
        Ok(VerifiedOutbound::new(
            raw_mime,
            audit_id,
            stamp_auto_submitted,
        ))
    }

    /// Re-mints a [`VerifiedOutbound<RawMimePayload>`] for a due scheduled send whose
    /// originating [`AuditId`] was already approved by [`Self::verify_mail_outbound`].
    pub(crate) async fn mint_scheduled_mail_outbound(
        storage: &StorageBundle,
        audit_id: AuditId,
        raw_mime: RawMimePayload,
        stamp_auto_submitted: bool,
    ) -> Result<VerifiedOutbound<RawMimePayload>, CorvusError> {
        let Some((entry, _)) = storage.accounts.get_audit_with_undo(audit_id).await? else {
            return Err(CorvusError::NotFound {
                resource: "audit",
                id: audit_id.to_string(),
            });
        };
        if !entry.allowed {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Guardrail,
                code: "policy.scheduled_send_not_authorized".to_owned(),
                required_capability: Some("mail:send".to_owned()),
                detail: format!("originating audit '{audit_id}' was not allowed"),
                remediation: Some("Re-submit the outbound send through GuardrailGate.".to_owned()),
            });
        }
        Ok(VerifiedOutbound::new(
            raw_mime,
            audit_id,
            stamp_auto_submitted,
        ))
    }

    /// Verifies calendar scheduling permission (`CALENDAR_WRITE`) and mints a witness.
    pub async fn verify_scheduling_outbound(
        storage: &StorageBundle,
        principal: &Principal,
        account_id: AccountId,
        effective: &EffectivePermissions,
        payload: SchedulingPayload,
    ) -> Result<VerifiedOutbound<SchedulingPayload>, CorvusError> {
        let now = Utc::now();
        if let Err(layer) = effective.require(PermissionSet::CALENDAR_WRITE) {
            record_audit(
                storage,
                principal,
                Some(account_id),
                "calendar.scheduling.send",
                "calendar",
                Some(&payload.calendar_id.to_string()),
                false,
                Some(layer),
                Some("calendar:write"),
                now,
            )
            .await?;
            return Err(policy_denied_error(
                layer,
                PermissionSet::CALENDAR_WRITE,
                "calendar:write capability is required to send scheduling updates",
            ));
        }

        let audit_id = record_audit(
            storage,
            principal,
            Some(account_id),
            "calendar.scheduling.send",
            "calendar",
            Some(&payload.calendar_id.to_string()),
            true,
            None,
            Some("calendar:write"),
            now,
        )
        .await?;
        let stamp = principal.actor_kind != core_model::ActorKind::Human;
        Ok(VerifiedOutbound::new(payload, audit_id, stamp))
    }

    /// Verifies external file sharing permission (`FILES_SHARE`) and mints a witness.
    pub async fn verify_share_link_outbound(
        storage: &StorageBundle,
        principal: &Principal,
        account_id: AccountId,
        effective: &EffectivePermissions,
        request: ShareLinkRequest,
    ) -> Result<VerifiedOutbound<ShareLinkRequest>, CorvusError> {
        let now = Utc::now();
        if let Err(layer) = effective.require(PermissionSet::FILES_SHARE) {
            record_audit(
                storage,
                principal,
                Some(account_id),
                "files.share_link.create",
                "file_node",
                Some(&request.node_id.to_string()),
                false,
                Some(layer),
                Some("files:share"),
                now,
            )
            .await?;
            return Err(policy_denied_error(
                layer,
                PermissionSet::FILES_SHARE,
                "files:share capability is required to create external share links",
            ));
        }

        let audit_id = record_audit(
            storage,
            principal,
            Some(account_id),
            "files.share_link.create",
            "file_node",
            Some(&request.node_id.to_string()),
            true,
            None,
            Some("files:share"),
            now,
        )
        .await?;
        let stamp = principal.actor_kind != core_model::ActorKind::Human;
        Ok(VerifiedOutbound::new(request, audit_id, stamp))
    }
}

/// Computes lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Constructs a canonical RFC 9457-ready [`CorvusError::PolicyDenied`] for a failed layer check.
#[must_use]
pub(crate) fn policy_denied_error(
    layer: PolicyLayerKind,
    required: PermissionSet,
    detail: impl Into<String>,
) -> CorvusError {
    let cap = required
        .single_capability_name()
        .map(ToOwned::to_owned)
        .or_else(|| {
            let names = required.capability_names();
            (!names.is_empty()).then(|| names.join(","))
        });

    let (code, remediation) = match layer {
        PolicyLayerKind::Instance => (
            "policy.instance_capability_disabled",
            "Enable the required capability on the instance policy layer.",
        ),
        PolicyLayerKind::Account => (
            "policy.account_capability_disabled",
            "Enable the required capability on the connected account policy.",
        ),
        PolicyLayerKind::ProviderGrant => (
            "policy.provider_grant_insufficient",
            "Reauthorize the account with broader upstream OAuth scopes.",
        ),
        PolicyLayerKind::Principal => (
            "policy.principal_capability_disabled",
            "Grant the required capability on the caller principal policy.",
        ),
        PolicyLayerKind::Guardrail => (
            "policy.guardrail_denied",
            "Review outbound guardrail settings for this principal.",
        ),
    };

    CorvusError::PolicyDenied {
        layer,
        code: code.to_owned(),
        required_capability: cap,
        detail: detail.into(),
        remediation: Some(remediation.to_owned()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn record_audit(
    storage: &StorageBundle,
    principal: &Principal,
    account_id: Option<AccountId>,
    operation: &str,
    resource_kind: &str,
    resource_id: Option<&str>,
    allowed: bool,
    violated_layer: Option<PolicyLayerKind>,
    required_capability: Option<&str>,
    occurred_at: DateTime<Utc>,
) -> Result<AuditId, CorvusError> {
    let audit_id = AuditId::new_v7();
    let entry = AuditEntry {
        id: audit_id,
        principal_id: principal.id,
        actor_kind: principal.actor_kind,
        account_id,
        operation: operation.to_owned(),
        resource_kind: resource_kind.to_owned(),
        resource_id: resource_id.map(ToOwned::to_owned),
        allowed,
        violated_layer,
        required_capability: required_capability.map(ToOwned::to_owned),
        undoable: false,
        undone_at: None,
        occurred_at,
    };
    storage.accounts.append_audit(&entry, None).await?;
    Ok(audit_id)
}
