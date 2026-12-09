//! Unforgeable compile-time [`VerifiedOutbound<T>`] witness and [`GuardrailGate`].
//!
//! Because [`VerifiedOutbound`] has private fields, a private constructor, and
//! intentionally does NOT implement `Clone`, `Default`, `From`, or `Deserialize`,
//! **no module outside `crate::guardrails`** can construct or duplicate an instance.
//! Every driver send method (`MailDriver::send_raw`, `MtaRelayDriver::send_raw`,
//! `CalendarDriver::send_scheduling`, `FilesDriver::create_share_link`) consumes
//! `VerifiedOutbound<T>` by value, making guardrail bypass or witness replay a
//! compile-time error.

use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, ApprovalId, ApprovalRequest, ApprovalStatus, AuditId, AutoReplySafety, CorvusError,
    DraftId, EffectivePermissions, GuardrailOutcome, OutboundCheckInput, PermissionSet,
    PolicyLayerKind, Principal, evaluate_outbound_guardrails,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use storage_core::{IdempotencyRecord, IdempotencyReservation, IdempotencyState, StorageBundle};

use crate::audit::{AuditRecord, append_audit, emit_outbox_event, ensure_active_principal};
use crate::drivers::{RawMimePayload, SchedulingPayload, ShareLinkRequest};

/// Default TTL for idempotency reservations (24 hours).
pub const IDEMPOTENCY_TTL_HOURS: i64 = 24;

/// Default expiry window for queued headless send approvals (7 days).
pub const APPROVAL_TTL_DAYS: i64 = 7;

/// Unforgeable, single-use compile-time witness proving an outbound payload passed
/// all 5 policy and guardrail layers and was recorded in the append-only audit log.
///
/// Intentionally NOT `Clone`, `Copy`, `Default`, or `Deserialize` so a witness
/// cannot be fabricated or duplicated to bypass rate limits or audit logging.
#[derive(Debug)]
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
#[derive(Debug)]
pub enum OutboundDecision<T> {
    /// All policy and guardrail checks passed; caller holds a single-use witness.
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
    /// Evaluates active-principal + account scope, L1–L4 `MAIL_SEND` capability,
    /// idempotency reservation, sliding-window rate limits, domain allow/blocklists,
    /// RFC 3834 auto-reply loop safety, `SendMode`, and `Auto-Submitted` stamping.
    pub async fn verify_mail_outbound(
        storage: &StorageBundle,
        principal: &Principal,
        effective: &EffectivePermissions,
        mut input: MailOutboundVerifyInput,
    ) -> Result<OutboundDecision<OutboundSubmission>, CorvusError> {
        ensure_active_principal(principal)?;
        ensure_account_in_scope(principal, input.account_id)?;

        let now = Utc::now();
        if let Err(layer) = effective.require(PermissionSet::MAIL_SEND) {
            let _ = append_audit(
                storage,
                AuditRecord {
                    principal,
                    account_id: Some(input.account_id),
                    operation: "mail.send",
                    resource_kind: "message",
                    resource_id: None,
                    allowed: false,
                    violated_layer: Some(layer),
                    required_capability: Some("mail:send"),
                    undo_op: None,
                    occurred_at: now,
                },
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
                IdempotencyReservation::Acquired => reserved_key = Some(key.clone()),
                IdempotencyReservation::Existing(existing) => {
                    return handle_existing_idempotency(key, &payload_sha256, existing);
                }
            }
        }

        let result =
            Self::evaluate_and_mint_mail(storage, principal, input, idempotency_key.is_some(), now)
                .await;

        if result.is_err()
            && let Some(key) = &reserved_key
        {
            let _ = storage
                .accounts
                .fail_idempotency(principal.id, "mail.send", key)
                .await;
        }
        result
    }

    async fn evaluate_and_mint_mail(
        storage: &StorageBundle,
        principal: &Principal,
        mut input: MailOutboundVerifyInput,
        idempotency_key_present: bool,
        now: DateTime<Utc>,
    ) -> Result<OutboundDecision<OutboundSubmission>, CorvusError> {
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
            idempotency_key_present,
            reply_target_safety: input.reply_target_safety,
            override_auto_reply_block: input.override_auto_reply_block,
        };

        let outcome = match evaluate_outbound_guardrails(&principal.guardrails, &check_input) {
            Ok(outcome) => outcome,
            Err(violation) => {
                let _ = append_audit(
                    storage,
                    AuditRecord {
                        principal,
                        account_id: Some(input.account_id),
                        operation: "mail.send",
                        resource_kind: "message",
                        resource_id: None,
                        allowed: false,
                        violated_layer: Some(PolicyLayerKind::Guardrail),
                        required_capability: Some("mail:send"),
                        undo_op: None,
                        occurred_at: now,
                    },
                )
                .await?;
                return Err(CorvusError::GuardrailDenied(violation));
            }
        };

        if outcome.stamp_auto_submitted() {
            ensure_auto_submitted_header(&mut input.submission.raw_mime);
        }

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
                let _ = append_audit(
                    storage,
                    AuditRecord {
                        principal,
                        account_id: Some(input.account_id),
                        operation: "mail.send.approval_requested",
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
                    storage,
                    Some(input.account_id),
                    "approval.requested",
                    "approval",
                    &approval.id.to_string(),
                    serde_json::json!({
                        "approval_id": approval.id,
                        "requested_by": principal.id,
                        "subject": approval.subject,
                        "recipients": approval.recipients,
                    }),
                    now,
                )
                .await?;

                Ok(OutboundDecision::ApprovalRequired(approval))
            }
            GuardrailOutcome::Allowed {
                stamp_auto_submitted,
            } => {
                let audit_id = append_audit(
                    storage,
                    AuditRecord {
                        principal,
                        account_id: Some(input.account_id),
                        operation: "mail.send",
                        resource_kind: "message",
                        resource_id: Some(&input.submission.raw_mime.message_id),
                        allowed: true,
                        violated_layer: None,
                        required_capability: Some("mail:send"),
                        undo_op: None,
                        occurred_at: now,
                    },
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
        mut raw_mime: RawMimePayload,
        stamp_auto_submitted: bool,
    ) -> Result<VerifiedOutbound<RawMimePayload>, CorvusError> {
        if stamp_auto_submitted {
            ensure_auto_submitted_header(&mut raw_mime);
        }
        let audit_id = append_audit(
            storage,
            AuditRecord {
                principal: reviewer,
                account_id: Some(approval.account_id),
                operation: "mail.send.approved",
                resource_kind: "approval",
                resource_id: Some(&approval.id.to_string()),
                allowed: true,
                violated_layer: None,
                required_capability: Some("mail:send"),
                undo_op: None,
                occurred_at: Utc::now(),
            },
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
        account_id: AccountId,
        audit_id: AuditId,
        mut raw_mime: RawMimePayload,
        stamp_auto_submitted: bool,
    ) -> Result<VerifiedOutbound<RawMimePayload>, CorvusError> {
        let Some((entry, _)) = storage.accounts.get_audit_with_undo(audit_id).await? else {
            return Err(CorvusError::NotFound {
                resource: "audit",
                id: audit_id.to_string(),
            });
        };
        if !entry.allowed
            || entry.operation != "mail.send"
            || entry.account_id != Some(account_id)
            || entry.resource_id.as_deref() != Some(raw_mime.message_id.as_str())
        {
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Guardrail,
                code: "policy.scheduled_send_not_authorized".to_owned(),
                required_capability: Some("mail:send".to_owned()),
                detail: format!(
                    "originating audit '{audit_id}' does not authorize this scheduled send"
                ),
                remediation: Some("Re-submit the outbound send through GuardrailGate.".to_owned()),
            });
        }
        if stamp_auto_submitted {
            ensure_auto_submitted_header(&mut raw_mime);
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
        ensure_active_principal(principal)?;
        ensure_account_in_scope(principal, account_id)?;
        let now = Utc::now();
        let resource_id = payload.calendar_id.to_string();

        if let Err(layer) = effective.require(PermissionSet::CALENDAR_WRITE) {
            let _ = append_audit(
                storage,
                AuditRecord {
                    principal,
                    account_id: Some(account_id),
                    operation: "calendar.scheduling.send",
                    resource_kind: "calendar",
                    resource_id: Some(&resource_id),
                    allowed: false,
                    violated_layer: Some(layer),
                    required_capability: Some("calendar:write"),
                    undo_op: None,
                    occurred_at: now,
                },
            )
            .await?;
            return Err(policy_denied_error(
                layer,
                PermissionSet::CALENDAR_WRITE,
                "calendar:write capability is required to send scheduling updates",
            ));
        }

        let audit_id = append_audit(
            storage,
            AuditRecord {
                principal,
                account_id: Some(account_id),
                operation: "calendar.scheduling.send",
                resource_kind: "calendar",
                resource_id: Some(&resource_id),
                allowed: true,
                violated_layer: None,
                required_capability: Some("calendar:write"),
                undo_op: None,
                occurred_at: now,
            },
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
        ensure_active_principal(principal)?;
        ensure_account_in_scope(principal, account_id)?;
        let now = Utc::now();
        let resource_id = request.node_id.to_string();

        if let Err(layer) = effective.require(PermissionSet::FILES_SHARE) {
            let _ = append_audit(
                storage,
                AuditRecord {
                    principal,
                    account_id: Some(account_id),
                    operation: "files.share_link.create",
                    resource_kind: "file_node",
                    resource_id: Some(&resource_id),
                    allowed: false,
                    violated_layer: Some(layer),
                    required_capability: Some("files:share"),
                    undo_op: None,
                    occurred_at: now,
                },
            )
            .await?;
            return Err(policy_denied_error(
                layer,
                PermissionSet::FILES_SHARE,
                "files:share capability is required to create external share links",
            ));
        }

        let audit_id = append_audit(
            storage,
            AuditRecord {
                principal,
                account_id: Some(account_id),
                operation: "files.share_link.create",
                resource_kind: "file_node",
                resource_id: Some(&resource_id),
                allowed: true,
                violated_layer: None,
                required_capability: Some("files:share"),
                undo_op: None,
                occurred_at: now,
            },
        )
        .await?;
        let stamp = principal.actor_kind != core_model::ActorKind::Human;
        Ok(VerifiedOutbound::new(request, audit_id, stamp))
    }
}

fn ensure_account_in_scope(
    principal: &Principal,
    account_id: AccountId,
) -> Result<(), CorvusError> {
    if !principal.scope.is_account_visible(account_id) {
        return Err(CorvusError::NotFound {
            resource: "account",
            id: account_id.to_string(),
        });
    }
    Ok(())
}

fn handle_existing_idempotency(
    key: &str,
    payload_sha256: &str,
    existing: IdempotencyRecord,
) -> Result<OutboundDecision<OutboundSubmission>, CorvusError> {
    if existing.request_payload_sha256 != payload_sha256 {
        return Err(CorvusError::Conflict {
            code: "idempotency.payload_mismatch".to_owned(),
            detail: format!("Idempotency-Key '{key}' was already used with a different payload"),
        });
    }
    match existing.state {
        IdempotencyState::Completed => {
            if let Some(cached) = existing.response_json {
                return Ok(OutboundDecision::IdempotentReplay(cached));
            }
            Err(CorvusError::Conflict {
                code: "idempotency.already_completed".to_owned(),
                detail: format!("Idempotency-Key '{key}' already completed"),
            })
        }
        IdempotencyState::InProgress => Err(CorvusError::Conflict {
            code: "idempotency.in_progress".to_owned(),
            detail: format!("Idempotency-Key '{key}' is currently in progress"),
        }),
        IdempotencyState::Failed => Err(CorvusError::Conflict {
            code: "idempotency.previously_failed".to_owned(),
            detail: format!("Idempotency-Key '{key}' previously failed; use a new key"),
        }),
    }
}

/// Ensures `raw_mime` carries an RFC 3834 `Auto-Submitted` header before witness minting.
fn ensure_auto_submitted_header(payload: &mut RawMimePayload) {
    let raw = payload.raw_mime.as_ref();
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len());
    let header_block = String::from_utf8_lossy(&raw[..header_end]);
    let already_present = header_block.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("Auto-Submitted"))
    });
    if !already_present {
        let mut stamped = Vec::with_capacity(raw.len() + 32);
        stamped.extend_from_slice(b"Auto-Submitted: auto-generated\r\n");
        stamped.extend_from_slice(raw);
        payload.raw_mime = Bytes::from(stamped);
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
